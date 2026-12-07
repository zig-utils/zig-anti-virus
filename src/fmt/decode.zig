//! Decoder set-up shared by compression wrappers (gzip, bzip2, xz, zstd files) and archive
//! members (zip methods): take the window from the big-window budget, allocate it from scratch,
//! put a `Meter` on the output and scan the output as one stream child. Decoder failures become
//! notices: malformed, unsupported, or the window_size limit.
const std = @import("std");
const Io = std.Io;
const container = @import("../engine/container.zig");
const Source = @import("../engine/source.zig").Source;
const Walker = container.Walker;
const Error = container.Error;
const gzip = @import("gzip.zig");
const bzip2 = @import("bzip2.zig");
const xz = @import("xz.zig");
const lzma = @import("lzma.zig");
const zstd = @import("zstd.zig");
const inflate = @import("inflate.zig");

pub const Codec = enum {
    gzip,
    bzip2,
    xz,
    zstd,
    /// Raw deflate (zip method 8).
    deflate_raw,
    /// zip method 14: a 4-byte zip LZMA header, the 5-byte properties, then LZMA data.
    lzma_zip,
};

/// Decode an archive member's compressed bytes (a positional source).
pub fn child(w: *Walker, codec: Codec, data: Source, name: []const u8, size_hint: ?u64) Error!void {
    const buf = w.alloc(u8, container.block_len) orelse return;
    var sr: container.SourceReader = .init(w.io, data, buf);
    try childFrom(w, codec, &sr.interface, &sr.pulled, name, size_hint, .member);
}

/// Decode from `in`; `pulled` counts compressed bytes read (for the ratio guard).
pub fn childFrom(
    w: *Walker,
    codec: Codec,
    in: *Io.Reader,
    pulled: *const u64,
    name: []const u8,
    size_hint: ?u64,
    kind: container.Kind,
) Error!void {
    return childFromKnown(w, codec, in, pulled, name, size_hint, false, kind);
}

/// Like `childFrom`, also marking whether `size_hint` is a known container size carried into
/// sequential stream cursors (`.tar`, `.cpio`) so large children can stream without spilling.
pub fn childFromKnown(
    w: *Walker,
    codec: Codec,
    in: *Io.Reader,
    pulled: *const u64,
    name: []const u8,
    size_hint: ?u64,
    size_known: bool,
    kind: container.Kind,
) Error!void {
    const meter_buf = w.alloc(u8, container.block_len) orelse return;
    const c: Child = .{ .w = w, .in = in, .pulled = pulled, .meter_buf = meter_buf, .name = name, .size_hint = size_hint, .size_known = size_known, .kind = kind };
    // One frame per codec, each never inlined: this frame recurs once per decoded level of a
    // nest, and holding every codec's decoder at once (as one function's locals do in Debug,
    // where they do not share stack slots) would put each level's whole set on the stack.
    return switch (codec) {
        .gzip => gzipChild(c),
        .deflate_raw => deflateChild(c),
        .bzip2 => bzip2Child(c),
        .xz => xzChild(c),
        .zstd => zstdChild(c),
        .lzma_zip => lzmaZipChild(c),
    };
}

/// What every codec's decoding takes.
const Child = struct {
    w: *Walker,
    in: *Io.Reader,
    pulled: *const u64,
    meter_buf: []u8,
    name: []const u8,
    size_hint: ?u64,
    size_known: bool = false,
    kind: container.Kind,
};

noinline fn gzipChild(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const window = w.alloc(u8, gzip.window_len) orelse return;
    var dec = gzip.Decoder.init(in, window);
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) w.notice(.malformed, @errorName(e));
}

noinline fn deflateChild(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const window = w.alloc(u8, gzip.window_len) orelse return;
    var dec = inflate.Inflate.init(in, .raw, window);
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) w.notice(.malformed, @errorName(e));
}

noinline fn bzip2Child(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const head = in.peek(4) catch return w.notice(.malformed, "bzip2: truncated");
    const level = bzip2.Decoder.peekLevel(head) orelse return w.notice(.malformed, "bzip2: header");
    const token = w.window(bzip2.workingSet(level), 0) orelse return;
    defer token.release();
    const mark = w.scratch.mark();
    defer w.scratch.release(mark);
    const tt = w.alloc(u32, @as(usize, level) * 100_000) orelse return;
    const tables = w.scratch.allocator().create(bzip2.Decoder.TablesType) catch return w.limit(.memory);
    var dec = bzip2.Decoder.init(in, tt, tables, &.{}) catch |e| return w.notice(.malformed, @errorName(e));
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) switch (e) {
        error.Randomised => w.notice(.unsupported, "bzip2: randomised block"),
        else => w.notice(.malformed, @errorName(e)),
    };
}

noinline fn xzChild(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const plan = xz.plan(in) catch |e| switch (e) {
        error.Unsupported => return w.notice(.unsupported, "xz: filter chain"),
        else => return w.notice(.malformed, @errorName(e)),
    };
    const dict_len = @max(plan.dict_size, 4096);
    const token = w.window(dict_len, lzma.Lzma2.probs_len * 2) orelse return;
    defer token.release();
    const mark = w.scratch.mark();
    defer w.scratch.release(mark);
    const dict = w.alloc(u8, @intCast(dict_len)) orelse return;
    const probs = w.alloc(u16, lzma.Lzma2.probs_len) orelse return;
    var dec = xz.Decoder.init(in, dict, probs, &.{}, &.{});
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) switch (e) {
        error.Unsupported => w.notice(.unsupported, "xz: filter chain"),
        error.DictTooLarge => w.limit(.window_size),
        else => w.notice(.malformed, @errorName(e)),
    };
}

noinline fn zstdChild(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const head = in.peek(@min(18, in.buffer.len)) catch in.buffered();
    const window = zstd.frameWindow(head, w.tracker.limits.max_window) catch |e| return w.notice(.malformed, @errorName(e));
    if (window > w.tracker.limits.max_window) return w.limit(.window_size);
    const s = zstd.sizing(window);
    const token = w.window(s.window_len, s.buffer_len - s.window_len) orelse return;
    defer token.release();
    const mark = w.scratch.mark();
    defer w.scratch.release(mark);
    const buffer = w.alloc(u8, s.buffer_len) orelse return;
    var dec = zstd.decode.Decoder.init(in, buffer, s.window_len);
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) switch (e) {
        error.WindowOversize => w.limit(.window_size),
        error.DictionaryIdFlagUnsupported => w.notice(.unsupported, "zstd: dictionary"),
        else => w.notice(.malformed, @errorName(e)),
    };
}

noinline fn lzmaZipChild(c: Child) Error!void {
    const w = c.w;
    const in = c.in;
    const head = in.takeArray(9) catch return w.notice(.malformed, "lzma: truncated header");
    if (std.mem.readInt(u16, head[2..4], .little) != 5) return w.notice(.malformed, "lzma: properties size");
    const header = lzma.Alone.parseHeader(head[4..9]) catch return w.notice(.malformed, "lzma: properties");
    if (@as(u5, header.props.lc) + header.props.lp > 8) return w.notice(.unsupported, "lzma: lc + lp over 8");
    // The dictionary never needs to exceed the member's declared size.
    const dict_len: u64 = @max(@min(header.dict_size, c.size_hint orelse header.dict_size), 4096);
    const probs_len = header.props.probCount();
    const token = w.window(dict_len, probs_len * 2) orelse return;
    defer token.release();
    const mark = w.scratch.mark();
    defer w.scratch.release(mark);
    const dict_buf = w.alloc(u8, @intCast(dict_len)) orelse return;
    const probs = w.alloc(u16, probs_len) orelse return;
    var dict: lzma.Dict = .{ .buf = dict_buf };
    var dec = lzma.Alone.init(in, header, c.size_hint, probs, &dict, &.{}) catch |e| return w.notice(.malformed, @errorName(e));
    var meter: container.Meter = .init(w, &dec.interface, c.pulled, c.meter_buf);
    try emit(w, c.name, &meter, c.size_hint, c.size_known, c.kind);
    if (dec.err) |e| if (meter.tripped == null) w.notice(.malformed, @errorName(e));
}

fn emit(w: *Walker, name: []const u8, meter: *container.Meter, size_hint: ?u64, size_known: bool, kind: container.Kind) Error!void {
    try w.child(name, .{ .stream = .{ .reader = &meter.interface, .len_hint = size_hint, .size_known = size_known } }, kind);
}
