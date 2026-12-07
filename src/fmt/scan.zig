//! The format dispatcher: the `ParseFn` a `Walker` calls for every object. It detects the format
//! from the first bytes, hands the raw bytes to the visitor, and recurses into children.
//!
//! Positional sources are fed raw with positional reads, then parsed positionally (members of a
//! stored archive become slices, never copies). Streams are fed through a `Tee` while they are
//! parsed, so one pass both scans and parses them; a stream whose format needs random access is
//! materialised first (scratch up to 8 MiB, spill file beyond).
const std = @import("std");
const Io = std.Io;
const engine = struct {
    const container = @import("../engine/container.zig");
    const source = @import("../engine/source.zig");
};
const container = engine.container;
const Walker = container.Walker;
const Object = container.Object;
const Source = engine.source.Source;
const Error = container.Error;
const detect = @import("detect.zig");
const Format = detect.Format;
const decode = @import("decode.zig");
const gzip = @import("gzip.zig");
const archive = @import("archive.zig");
const tar = @import("tar.zig");
const cpio = @import("cpio.zig");
const zip = @import("zip.zig");
const pe = @import("pe.zig");
const elf = @import("elf.zig");
const macho = @import("macho.zig");
const ole2 = @import("ole2.zig");
const iso9660 = @import("iso9660.zig");
const cab = @import("cab.zig");
const dmg = @import("dmg.zig");
const nsis = @import("nsis.zig");
const chm = @import("chm.zig");
const mime = @import("mime.zig");
const pdf = @import("pdf.zig");
const rtf = @import("rtf.zig");
const sevenzip = @import("sevenzip.zig");
const upx = @import("unpack/upx.zig");
const html_norm = @import("html_norm.zig");
const js_norm = @import("js_norm.zig");
const text_norm = @import("text_norm.zig");
const js_file = @import("js_file.zig");
const heuristics = @import("../engine/heuristics.zig");
const ftm = @import("ftm.zig");
const types = @import("types.zig");
const vm = @import("../match/verify_vm.zig");

pub fn parse(w: *Walker, obj: *Object, src: Source) Error!void {
    switch (src) {
        .stream => |st| return parseStream(w, obj, st),
        else => return parsePositional(w, obj, src),
    }
}

fn parsePositional(w: *Walker, obj: *Object, src: Source) Error!void {
    obj.format = positionalFormat(w, obj, src);
    try w.begin(obj);
    try w.feedSource(obj, src);
    return walkFormat(w, obj, src);
}

/// Walk an object the caller has already begun and fed: `parsePositional` without `begin` and
/// `feedSource`, for a caller that scans each object's bytes itself (engine/scan.zig). The
/// format comes from `src` as `parse` finds it, with `Options.types` as the caller set it;
/// children go through `w.child` and so through `w.parse`. `src` must be positional. A memory
/// source is typed from subslices of itself, with no copy and no read.
pub fn walk(w: *Walker, obj: *Object, src: Source) Error!void {
    std.debug.assert(src != .stream);
    obj.format = positionalFormat(w, obj, src);
    return walkFormat(w, obj, src);
}

/// The format of a positional source, from its head and the deep probes.
fn positionalFormat(w: *Walker, obj: *Object, src: Source) Format {
    var buf: [detect.head_len]u8 = undefined;
    const head = switch (src) {
        .memory => |m| m[0..@min(m.len, detect.head_len)],
        else => buf[0 .. src.readAt(w.io, 0, &buf) catch 0],
    };
    return retype(w, obj, head, deepPositional(w, src, detect.detect(head)));
}

/// Everything `parsePositional` does after the raw bytes are fed: name and entropy checks,
/// children, normalised forms.
fn walkFormat(w: *Walker, obj: *Object, src: Source) Error!void {
    const derived = w.options.derived_streams;
    checkName(w, obj);
    checkEntropy(w, obj.format, src);
    switch (obj.format) {
        .gzip, .bzip2, .xz, .zstd => try walkCompressed(w, obj, src),
        .tar => try walkTarPositional(w, src),
        .cpio => try walkCpioPositional(w, src),
        .zip => try zip.walk(w, src),
        .pe => {
            try pe.walk(w, src);
            try upx.walk(w, src, .pe);
        },
        .elf => {
            try elf.walk(w, src);
            try upx.walk(w, src, .elf);
        },
        .macho => {
            try macho.walk(w, src);
            try upx.walk(w, src, .macho);
        },
        .macho_fat => try macho.walkFat(w, src),
        .ole2 => try ole2.walk(w, src),
        .iso9660 => try iso9660.walk(w, src),
        .cab => try cab.walk(w, src),
        .dmg => try dmg.walk(w, src),
        .nsis => try nsis.walk(w, src),
        .chm => try chm.walk(w, src),
        .mail => try mime.walk(w, src),
        .pdf => try pdf.walk(w, src),
        .sevenzip => try sevenzip.walk(w, src),
        .rtf => try walkRtfPositional(w, src),
        .html => {
            if (derived) try normalizeHtml(w, src);
            try walkEmbeddedArchives(w, src);
        },
        .binary, .text => {
            if (obj.format == .text and derived) try walkTextPositional(w, src);
            try walkEmbeddedArchives(w, src);
        },
    }
    if (derived and obj.kind == .script and (obj.format == .text or obj.format == .binary or obj.format == .html)) try normalizeJs(w, src);
}

noinline fn walkCompressed(w: *Walker, obj: *Object, src: Source) Error!void {
    const buf = w.alloc(u8, container.block_len) orelse return;
    var sr: container.SourceReader = .init(w.io, src, buf);
    const size_hint: ?u64 = if (obj.format == .gzip) gzip.trailerSize(w.io, src) else null;
    try decompressWithSize(w, obj, &sr.interface, &sr.pulled, size_hint, size_hint != null);
}

noinline fn walkTarPositional(w: *Walker, src: Source) Error!void {
    var cursor: archive.Cursor = .{ .w = w, .positional = src };
    try tar.walk(w, &cursor);
}

noinline fn walkCpioPositional(w: *Walker, src: Source) Error!void {
    var cursor: archive.Cursor = .{ .w = w, .positional = src };
    try cpio.walk(w, &cursor);
}

noinline fn walkRtfPositional(w: *Walker, src: Source) Error!void {
    const buf = w.alloc(u8, container.block_len) orelse return;
    var sr: container.SourceReader = .init(w.io, src, buf);
    try rtf.walk(w, &sr.interface);
}

noinline fn walkTextPositional(w: *Walker, src: Source) Error!void {
    const buf = w.alloc(u8, container.block_len) orelse return;
    var sr: container.SourceReader = .init(w.io, src, buf);
    try normalizeText(w, &sr.interface);
}

/// Whether `data` holds an appended or embedded ZIP, CAB or 7z archive past offset 0
/// (P6.27, #114). Cheap enough to call on every non-container object.
pub fn hasEmbeddedArchive(data: []const u8) bool {
    return zip.hasTrailerBytes(data) or
        zip.findEmbedded(data) != null or
        cab.findEmbedded(data) != null or
        sevenzip.findEmbedded(data) != null;
}

/// Walk archives (ZIP, CAB, 7z) appended to or embedded in a non-container object (P6.27, #114).
fn walkEmbeddedArchives(w: *Walker, src: Source) Error!void {
    const total = src.len() orelse return;
    if (zip.hasTrailer(w, src)) {
        // Data with a zip appended (a self-extractor stub, a polyglot): walk the zip too.
        w.notice(.mismatch, "zip: archive appended to other data");
        try zip.walk(w, src);
    } else if (zip.findEmbeddedSource(w, src)) |off| {
        if (src.slice(off, total - off)) |sub| {
            w.notice(.mismatch, "zip: archive appended to other data");
            try zip.walk(w, sub);
        } else |_| {}
    }
    if (cab.findEmbeddedSource(w, src)) |off| {
        if (src.slice(off, total - off)) |sub| {
            w.notice(.mismatch, "cab: archive appended to other data");
            try cab.walk(w, sub);
        } else |_| {}
    }
    if (sevenzip.findEmbeddedSource(w, src)) |off| {
        if (src.slice(off, total - off)) |sub| {
            w.notice(.mismatch, "7z: archive appended to other data");
            try sevenzip.walk(w, sub);
        } else |_| {}
    }
}

/// The normalised JavaScript of an extracted script (a PDF /JS value), as a derived child "js".
/// Input past MaxScriptNormalize is reported and left unnormalised.
fn normalizeJs(w: *Walker, src: Source) Error!void {
    const total = src.len() orelse return;
    const j = w.scratch.allocator().create(js_norm.Normalizer) catch return w.limit(.memory);
    const buf = w.alloc(u8, container.block_len) orelse return;
    var sink: JsSink = .{ .w = w };
    try w.beginDerived(&sink.obj, "js", .normalized_js);
    defer w.endDerived(&sink.obj);
    j.initInPlace(.{ .ctx = &sink, .write = JsSink.write }, false);
    const max = w.tracker.limits.max_script_normalize;
    var off: u64 = 0;
    while (off < total) {
        if (off >= max) {
            w.limit(.script_normalize);
            break;
        }
        const want: usize = @intCast(@min(buf.len, max - off));
        const got = src.readAt(w.io, off, buf[0..want]) catch break;
        if (got == 0) break;
        j.feed(buf[0..got]) catch return error.Halted;
        off += got;
    }
    j.finish() catch return error.Halted;
}

const JsSink = struct {
    w: *Walker,
    obj: Object = undefined,

    fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const s: *JsSink = @ptrCast(@alignCast(ctx));
        s.w.feed(&s.obj, bytes) catch return error.Stop;
    }
};

fn parseStream(w: *Walker, obj: *Object, st: Source.Stream) Error!void {
    const r = st.reader;
    r.fill(@min(detect.head_len, r.buffer.len)) catch |e| switch (e) {
        error.EndOfStream => {},
        error.ReadFailed => return if (w.halt != null) error.Halted else {},
    };
    obj.format = detect.detect(r.buffered());
    if (obj.format == .binary) obj.format = deepStream(r);
    obj.format = retype(w, obj, r.buffered(), obj.format);
    try w.begin(obj);
    checkName(w, obj);
    const tee_buf = w.alloc(u8, container.block_len) orelse return w.drain(r);
    var tee: container.Tee = .init(w, obj, r, tee_buf);
    defer tee.interface = undefined;
    const derived = w.options.derived_streams;
    if (derived and obj.kind == .script and (obj.format == .text or obj.format == .binary or obj.format == .html)) {
        // An extracted script gets its text or HTML stream and its normalised JavaScript: two
        // passes, so it is materialised first (scripts are bounded by MaxScriptNormalize).
        var mat = try w.materialize(&tee.interface, st.len_hint) orelse return w.drain(&tee.interface);
        defer mat.deinit(w.io);
        try w.drain(&tee.interface);
        switch (obj.format) {
            .text => {
                const buf = w.alloc(u8, container.block_len) orelse return;
                var sr: container.SourceReader = .init(w.io, mat.source, buf);
                try normalizeText(w, &sr.interface);
            },
            .html => try normalizeHtml(w, mat.source),
            else => {},
        }
        return normalizeJs(w, mat.source);
    }
    switch (obj.format) {
        .gzip, .bzip2, .xz, .zstd => try decompress(w, obj, &tee.interface, &tee.pulled),
        .tar => {
            var cursor: archive.Cursor = .{ .w = w, .reader = &tee.interface, .container_size = st.len_hint };
            try tar.walk(w, &cursor);
        },
        .cpio => {
            var cursor: archive.Cursor = .{ .w = w, .reader = &tee.interface, .container_size = st.len_hint };
            try cpio.walk(w, &cursor);
        },
        // Normalised text is produced in the same pass that feeds the raw bytes.
        .text => if (derived) try normalizeText(w, &tee.interface),
        .rtf => try rtf.walk(w, &tee.interface),
        .zip, .pe, .elf, .macho, .macho_fat, .ole2, .iso9660, .cab, .dmg, .nsis, .chm, .mail, .pdf, .sevenzip, .html => {
            var mat = try w.materialize(&tee.interface, st.len_hint) orelse return w.drain(&tee.interface);
            defer mat.deinit(w.io);
            checkEntropy(w, obj.format, mat.source);
            try randomAccess(w, obj.format, mat.source);
        },
        else => {},
    }
    try w.drain(&tee.interface);
}

/// Re-typing by the database's type magics (fmt/ftm.zig): text and binary data that clamscan
/// types as HTML, mail or PDF from the magics in their head are parsed as such.
fn retype(w: *Walker, obj: *Object, head: []const u8, f: Format) Format {
    _ = obj;
    if (f != .binary and f != .text) return f;
    const magics = w.options.types orelse return f;
    var budget: vm.Budget = .{};
    const c = ftm.classify(magics, head, .{ .file_size = std.math.maxInt(u64) }, &budget);
    return switch (c.type) {
        .html => .html,
        .mail => .mail,
        .pdf => .pdf,
        else => f,
    };
}

/// Formats recognised past the detection head, for positional sources: ISO 9660 by its volume
/// descriptor (`detect.detectDeep`), and disk images by their trailer. A disk image's data fork
/// starts with its first chunk, so its head can look like raw data or a compression wrapper.
fn deepPositional(w: *Walker, src: Source, head_format: Format) Format {
    switch (head_format) {
        .binary, .gzip, .bzip2, .xz, .zstd => {},
        else => return head_format,
    }
    if (dmg.hasTrailer(w, src)) return .dmg;
    if (head_format != .binary) return head_format;
    if (src == .memory) {
        const m = src.memory;
        if (m.len < detect.deep_probe_end) return .binary;
        return detect.detectDeep(m[detect.deep_probe_off..detect.deep_probe_end]) orelse .binary;
    }
    var probe: [detect.deep_probe_end - detect.deep_probe_off]u8 = undefined;
    src.readAllAt(w.io, detect.deep_probe_off, &probe) catch return .binary;
    return detect.detectDeep(&probe) orelse .binary;
}

/// The same for a stream, when its buffer can hold the probe without consuming anything.
fn deepStream(r: *Io.Reader) Format {
    if (r.buffer.len < detect.deep_probe_end) return .binary;
    r.fill(detect.deep_probe_end) catch return .binary;
    return detect.detectDeep(r.buffered()[detect.deep_probe_off..detect.deep_probe_end]) orelse .binary;
}

/// Heuristics.Guardian.ExtensionMismatch: a document, image or text name on an executable.
fn checkName(w: *Walker, obj: *const Object) void {
    if (heuristics.extensionMismatch(obj.name, obj.format) != null) heuristics.report(w, .extension_mismatch);
}

/// Heuristics.Guardian.HighEntropy: both ends of an executable (or of anything, in a risky
/// context) look random.
fn checkEntropy(w: *Walker, format: Format, src: Source) void {
    const cfg = w.options.heuristics orelse return;
    if (!cfg.wants(.high_entropy) or !(cfg.risky or heuristics.isExecutable(format))) return;
    const total = src.len() orelse return;
    const block = cfg.entropy_block;
    if (total < 2 * block) return;
    const buf = w.alloc(u8, 2 * block) orelse return;
    defer w.free(buf);
    src.readAllAt(w.io, 0, buf[0..block]) catch return;
    src.readAllAt(w.io, total - block, buf[block..]) catch return;
    if (heuristics.highEntropy(buf[0..block], buf[block..], cfg)) heuristics.report(w, .high_entropy);
}

fn reportScript(w: *Walker, s: *const heuristics.ScriptScanner) void {
    const found = s.finish();
    var it = found.iterator();
    while (it.next()) |id| heuristics.report(w, id);
}

/// Formats parsed positionally, after a stream was materialised.
fn randomAccess(w: *Walker, format: Format, src: Source) Error!void {
    switch (format) {
        .zip => try zip.walk(w, src),
        .pe => {
            try pe.walk(w, src);
            try upx.walk(w, src, .pe);
        },
        .elf => {
            try elf.walk(w, src);
            try upx.walk(w, src, .elf);
        },
        .macho => {
            try macho.walk(w, src);
            try upx.walk(w, src, .macho);
        },
        .macho_fat => try macho.walkFat(w, src),
        .ole2 => try ole2.walk(w, src),
        .iso9660 => try iso9660.walk(w, src),
        .cab => try cab.walk(w, src),
        .dmg => try dmg.walk(w, src),
        .nsis => try nsis.walk(w, src),
        .chm => try chm.walk(w, src),
        .mail => try mime.walk(w, src),
        .pdf => try pdf.walk(w, src),
        .sevenzip => try sevenzip.walk(w, src),
        .html => if (w.options.derived_streams) try normalizeHtml(w, src),
        else => unreachable,
    }
}

/// The target type 7 stream of a text object, as a derived child named "text". Input past
/// MaxScriptNormalize is reported and left unnormalised (its raw bytes are still scanned).
fn normalizeText(w: *Walker, r: *Io.Reader) Error!void {
    const buf = w.alloc(u8, container.block_len) orelse return w.drain(r);
    defer w.free(buf);
    var d: Object = undefined;
    try w.beginDerived(&d, "text", .normalized_text);
    defer w.endDerived(&d);
    var n: text_norm.Normalizer = .{ .seams = .{ .pages = .{ .page = @intCast(std.heap.pageSize()) } } };
    var markers: heuristics.ScriptScanner = .{};
    const max = w.tracker.limits.max_script_normalize;
    var total: u64 = 0;
    while (true) {
        const want = @min(buf.len / 2, max - @min(max, total));
        if (want == 0) {
            w.limit(.script_normalize);
            return w.drain(r);
        }
        const got = r.readSliceShort(buf[0..want]) catch |e| switch (e) {
            error.ReadFailed => return if (w.halt != null) error.Halted else {},
        };
        if (got == 0) return reportScript(w, &markers);
        total += got;
        if (w.options.heuristics != null) markers.update(buf[0..got]);
        const out = buf[want..][0..got];
        const len = n.feed(buf[0..got], out);
        try w.feed(&d, out[0..len]);
    }
}

/// The target type 3 streams of an HTML object, as derived children: "nocomment" and "notags"
/// (normalized_html) and "js", the JavaScript file of its scripts (normalized_js). Input past
/// MaxHTMLNormalize is reported and left out; a notags form over MaxHTMLNoTags too.
fn normalizeHtml(w: *Walker, src: Source) Error!void {
    const total = src.len() orelse return;
    const Pass = enum { nocomment, notags, js };
    const norm = w.scratch.allocator().create(html_norm.Normalizer) catch return w.limit(.memory);
    const js = w.scratch.allocator().create(js_file.JavascriptFile) catch return w.limit(.memory);
    const buf = w.alloc(u8, container.block_len) orelse return;
    defer w.free(buf);
    const max = w.tracker.limits.max_html_normalize;
    for ([_]Pass{ .nocomment, .notags, .js }) |pass| {
        var sink: HtmlSink = .{ .w = w };
        const kind: container.Kind = if (pass == .js) .normalized_js else .normalized_html;
        try w.beginDerived(&sink.obj, @tagName(pass), kind);
        defer w.endDerived(&sink.obj);
        const out: html_norm.Output = .{ .ctx = &sink, .write = HtmlSink.write };
        js.initInPlace(out);
        norm.* = .init(switch (pass) {
            .nocomment => .{ .nocomment = out },
            .notags => .{ .notags = out },
            .js => .{ .scripts = js.pieces() },
        });
        var markers: heuristics.ScriptScanner = .{};
        var off: u64 = 0;
        while (off < total and off < max) {
            const want: usize = @intCast(@min(buf.len, max - off, total - off));
            const got = src.readAt(w.io, off, buf[0..want]) catch break;
            if (got == 0) break;
            if (pass == .nocomment and w.options.heuristics != null) markers.update(buf[0..got]);
            norm.feed(buf[0..got]) catch break;
            off += got;
        }
        norm.finish() catch {};
        if (pass == .nocomment and w.options.heuristics != null) reportScript(w, &markers);
        if (sink.halted) return error.Halted;
        if (pass == .nocomment and total > max) w.limit(.html_normalize);
        if (pass == .notags and sink.bytes > w.tracker.limits.max_html_notags) w.limit(.html_notags);
    }
}

const HtmlSink = struct {
    w: *Walker,
    obj: Object = undefined,
    bytes: u64 = 0,
    halted: bool = false,

    fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const s: *HtmlSink = @ptrCast(@alignCast(ctx));
        s.bytes += bytes.len;
        if (s.bytes > s.w.tracker.limits.max_html_notags and s.obj.kind == .normalized_html and std.mem.eql(u8, s.obj.name, "notags")) return error.Stop;
        s.w.feed(&s.obj, bytes) catch {
            s.halted = true;
            return error.Stop;
        };
    }
};

/// Name for a compression wrapper's output: the parent's name without its extension.
fn innerName(name: []const u8, format: Format) []const u8 {
    const exts: []const []const u8 = switch (format) {
        .gzip => &.{ ".gz", ".tgz", ".z" },
        .bzip2 => &.{ ".bz2", ".tbz2", ".tbz" },
        .xz => &.{ ".xz", ".txz" },
        .zstd => &.{ ".zst", ".zstd", ".tzst" },
        else => &.{},
    };
    const base = if (std.mem.lastIndexOfScalar(u8, name, '/')) |i| name[i + 1 ..] else name;
    for (exts) |e| {
        if (base.len > e.len and std.ascii.endsWithIgnoreCase(base, e)) {
            return base[0 .. base.len - e.len];
        }
    }
    return @tagName(format);
}

/// Decode a compression wrapper read from `in` and scan its output as one stream child.
fn decompress(w: *Walker, obj: *const Object, in: *Io.Reader, pulled: *const u64) Error!void {
    return decompressWithSize(w, obj, in, pulled, null, false);
}

fn decompressWithSize(w: *Walker, obj: *const Object, in: *Io.Reader, pulled: *const u64, size_hint: ?u64, size_known: bool) Error!void {
    const codec: decode.Codec = switch (obj.format) {
        .gzip => .gzip,
        .bzip2 => .bzip2,
        .xz => .xz,
        .zstd => .zstd,
        else => unreachable,
    };
    try decode.childFromKnown(w, codec, in, pulled, innerName(obj.name, obj.format), size_hint, size_known, .decompressed);
}

// ---------------------------------------------------------------------------------------------
// Test support: a walker over the real dispatcher with a recording visitor.

pub const TestRig = struct {
    scratch: @import("../engine/scratch.zig").Scratch,
    tracker: @import("../engine/limits.zig").Tracker,
    budget: @import("../engine/budget.zig").Budget,
    rec: container.Recorder,
    tmp: std.testing.TmpDir,
    walker: Walker,

    pub fn init(rig: *TestRig, lim: @import("../engine/limits.zig").Limits) !void {
        rig.scratch = try .init(64 * 1024 * 1024);
        rig.tracker = .init(lim);
        rig.budget = .init(64 * 1024 * 1024);
        rig.rec = .{ .gpa = std.testing.allocator };
        rig.tmp = std.testing.tmpDir(.{});
        rig.walker = .{
            .io = std.testing.io,
            .scratch = &rig.scratch,
            .tracker = &rig.tracker,
            .budget = &rig.budget,
            .spill_dir = rig.tmp.dir,
            .visitor = rig.rec.visitor(),
            .parse = parse,
            .options = .{ .budget_wait_ms = 1 },
        };
    }

    pub fn deinit(rig: *TestRig) void {
        rig.rec.deinit();
        rig.tmp.cleanup();
        rig.scratch.deinit();
    }

    /// Scan `bytes` as a memory source, and again as a forward-only stream.
    pub fn scanBoth(rig: *TestRig, bytes: []const u8, name: []const u8) !void {
        rig.walker.scan(.{ .memory = bytes }, name) catch |e| if (rig.walker.halt == null) return e;
        rig.tracker.reset();
        var r: Io.Reader = .fixed(bytes);
        rig.walker.scan(.{ .stream = .{ .reader = &r } }, name) catch |e| if (rig.walker.halt == null) return e;
    }
};

const fixtures = @import("fixtures/fixtures.zig");

test "every compression vector scans end to end, positional and streamed" {
    inline for (.{ "gzip", "bzip2", "xz", "zstd" }) |group| {
        for (@field(fixtures, group ++ "_vectors")) |v| {
            var rig: TestRig = undefined;
            try rig.init(.{});
            defer rig.deinit();
            const name = group ++ ".bin";
            try rig.scanBoth(v.compressed, name);
            const limited = std.mem.eql(u8, v.name, "dict-64m") or std.mem.eql(u8, v.name, "window-128m");
            var children: usize = 0;
            for (rig.rec.objects.items) |e| {
                if (e.kind != .decompressed) continue;
                children += 1;
                try std.testing.expectEqualStrings(name ++ "/" ++ group, e.path);
                try std.testing.expectEqual(@as(u64, v.plain_len), e.bytes);
                try std.testing.expectEqual(v.plain_crc, e.crc);
            }
            if (limited) {
                try std.testing.expect(rig.rec.hasLimit(.window_size));
                try std.testing.expectEqual(@as(usize, 0), children);
            } else {
                if (rig.rec.notices.items.len != 0) {
                    std.debug.print("{s} {s}:\n", .{ group, v.name });
                    rig.rec.dump();
                }
                try std.testing.expectEqual(@as(usize, 0), rig.rec.notices.items.len);
                try std.testing.expectEqual(@as(usize, 2), children);
            }
            try std.testing.expectEqual(@as(usize, 0), rig.scratch.used());
        }
    }
}

test "nested wrappers: a gzip stream inside a zstd frame" {
    // The zstd frame stores the gzip vector in one raw block, so the gzip decoder reads from
    // the zstd decoder's output stream.
    const gz = fixtures.gzip_vectors[0];
    var rig: TestRig = undefined;
    try rig.init(.{});
    defer rig.deinit();
    // A raw zstd frame of the gzip bytes, stored as one raw block (frame header with
    // single-segment content size, then a raw last block).
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(std.testing.allocator);
    const gpa = std.testing.allocator;
    try frame.appendSlice(gpa, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x60 }); // FHD: single segment, 2-byte FCS
    var fcs: [2]u8 = undefined;
    std.mem.writeInt(u16, &fcs, @intCast(gz.compressed.len - 256), .little);
    try frame.appendSlice(gpa, &fcs);
    const bh: u24 = @intCast((gz.compressed.len << 3) | 1); // raw block, last
    var bhb: [3]u8 = undefined;
    std.mem.writeInt(u24, &bhb, bh, .little);
    try frame.appendSlice(gpa, &bhb);
    try frame.appendSlice(gpa, gz.compressed);
    try rig.scanBoth(frame.items, "x.tar.gz.zst");
    const inner = rig.rec.find("x.tar.gz.zst/x.tar.gz/x.tar") orelse {
        rig.rec.dump();
        return error.TestUnexpectedResult;
    };
    try std.testing.expectEqual(@as(u64, gz.plain_len), inner.bytes);
    try std.testing.expectEqual(@as(u8, 2), inner.depth);
}

test "a decompression bomb of each format stops at the ratio limit with an event" {
    for (fixtures.bomb_vectors) |v| {
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.scanBoth(v.compressed, "bomb.bin") catch |e| {
            std.debug.print("bomb {s}: {t}\n", .{ v.name, e });
            return e;
        };
        try std.testing.expect(rig.rec.hasLimit(.ratio));
        // Stopped once output passed 100x the compressed bytes read (the whole small file is read
        // in the first block), not at 64 MiB.
        const bound = 100 * @max(v.compressed.len, 1024 * 1024 / 100) + 2 * container.block_len;
        for (rig.rec.objects.items) |e| if (e.kind == .decompressed) try std.testing.expect(e.bytes <= bound);
    }
}

test "archives: every tar, cpio and zip variant, positional and streamed" {
    for (fixtures.archives) |a| {
        if (std.mem.indexOf(u8, a.name, "bomb") != null) continue;
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        try rig.scanBoth(a.bytes, a.name);
        for (a.members) |m| {
            var path_buf: [2048]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ a.name, m.path });
            var seen: usize = 0;
            for (rig.rec.objects.items) |e| if (std.mem.eql(u8, e.path, path)) {
                seen += 1;
                std.testing.expectEqual(@as(u64, m.len), e.bytes) catch |err| {
                    std.debug.print("{s}: {s}\n", .{ a.name, path });
                    return err;
                };
                try std.testing.expectEqual(m.crc, e.crc);
            };
            // Appended zips and disk images are found by their trailers, which only positional
            // sources can reach.
            const want: usize = if (std.mem.eql(u8, a.name, "sfx.zip") or std.mem.endsWith(u8, a.name, ".dmg")) 1 else 2;
            if (seen != want) {
                std.debug.print("{s}: member {s} seen {d} times\n", .{ a.name, path, seen });
                rig.rec.dump();
                return error.TestUnexpectedResult;
            }
        }
        if (a.malformed != rig.rec.has(.malformed)) {
            std.debug.print("{s}: malformed expected {}\n", .{ a.name, a.malformed });
            rig.rec.dump();
            return error.TestUnexpectedResult;
        }
        const Expect = struct { name: []const u8, what: std.meta.Tag(container.Notice.What) };
        for ([_]Expect{
            .{ .name = "hidden-entry.zip", .what = .mismatch },
            .{ .name = "method-mismatch.zip", .what = .mismatch },
            .{ .name = "encrypted.zip", .what = .encrypted },
            .{ .name = "deflate64.zip", .what = .unsupported },
            .{ .name = "macro.docm", .what = .macros },
            .{ .name = "macro.docm", .what = .external },
            .{ .name = "macro.docm", .what = .embedded },
            .{ .name = "quantum.cab", .what = .unsupported },
            .{ .name = "overlap.cab", .what = .overlap },
            .{ .name = "dupes.chm", .what = .overlap },
        }) |x| if (std.mem.eql(u8, a.name, x.name) and !rig.rec.has(x.what)) {
            std.debug.print("{s}: expected a {t} notice\n", .{ a.name, x.what });
            rig.rec.dump();
            return error.TestUnexpectedResult;
        };
        if (std.mem.eql(u8, a.name, "encrypted.zip")) try std.testing.expect(rig.rec.find("encrypted.zip/secret.bin") == null);
        if (std.mem.eql(u8, a.name, "plain.docx")) try std.testing.expect(!rig.rec.has(.macros) and !rig.rec.has(.external));
        try std.testing.expectEqual(@as(usize, 0), rig.scratch.used());
    }
}

test "overlapping-entry zip bombs are reported and bounded" {
    for (fixtures.archives) |a| {
        if (std.mem.indexOf(u8, a.name, "overlap-bomb") == null and std.mem.indexOf(u8, a.name, "entry-bomb") == null) continue;
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        try rig.scanBoth(a.bytes, a.name);
        try std.testing.expect(rig.rec.has(.overlap));
        var members: usize = 0;
        var bytes: u64 = 0;
        for (rig.rec.objects.items) |e| if (e.depth == 1) {
            members += 1;
            bytes += e.bytes;
        };
        // One entry per scan decoded (the rest share its bytes), and that one stopped by the
        // ratio guard: nowhere near the 2 GB and 8 GB the entries claim.
        try std.testing.expectEqual(@as(usize, 2), members);
        try std.testing.expect(bytes < 16 * 1024 * 1024);
    }
}

test "executables: children from overlays and resources, positional and streamed" {
    for (fixtures.exes) |e| {
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        try rig.scanBoth(e.bytes, e.name);
        for (e.members) |m| {
            var path_buf: [2048]u8 = undefined;
            const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ e.name, m.path });
            var seen: usize = 0;
            for (rig.rec.objects.items) |o| if (std.mem.eql(u8, o.path, path)) {
                seen += 1;
                try std.testing.expectEqual(@as(u64, m.len), o.bytes);
                try std.testing.expectEqual(m.crc, o.crc);
            };
            if (seen != 2) {
                std.debug.print("{s}: {s} seen {d} times\n", .{ e.name, path, seen });
                rig.rec.dump();
                return error.TestUnexpectedResult;
            }
        }
        if (e.malformed != rig.rec.has(.malformed)) {
            std.debug.print("{s}: malformed expected {}\n", .{ e.name, e.malformed });
            rig.rec.dump();
            return error.TestUnexpectedResult;
        }
    }
}

test "heuristics: each one fires on its positive fixture, and only when enabled" {
    const H = heuristics.Id;
    const Case = struct { name: []const u8, bytes: []const u8, id: H };
    var rnd: [16384]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(5);
    prng.random().bytes(&rnd);
    // A PE header in front of random data: packed-looking at both ends.
    var packed_pe: [16384]u8 = rnd;
    @memcpy(packed_pe[0..2], "MZ");
    const evil_js = "var p = 'x'; eval(atob('YWxlcnQoMSk=')); eval(unescape('%61%6c%65%72%74'));";
    const page = "<html><script>" ++ evil_js ++ "</script></html>";
    const exe = struct {
        fn find(name: []const u8) []const u8 {
            for (fixtures.exes) |e| if (std.mem.eql(u8, e.name, name)) return e.bytes;
            unreachable;
        }
    }.find;
    const cases = [_]Case{
        .{ .name = "pe-ep-outside.exe", .bytes = exe("pe-ep-outside.exe"), .id = .pe_entry_outside_sections },
        .{ .name = "pe-wx.exe", .bytes = exe("pe-wx.exe"), .id = .pe_write_exec_section },
        .{ .name = "pe-overlap.exe", .bytes = exe("pe-overlap.exe"), .id = .pe_overlapping_sections },
        .{ .name = "ep-outside.elf", .bytes = exe("ep-outside.elf"), .id = .elf_entry_outside_segments },
        .{ .name = "wx.elf", .bytes = exe("wx.elf"), .id = .elf_write_exec_segment },
        .{ .name = "ep-outside.macho", .bytes = exe("ep-outside.macho"), .id = .macho_entry_outside_segments },
        .{ .name = "wx.macho", .bytes = exe("wx.macho"), .id = .macho_write_exec_segment },
        .{ .name = "invoice.pdf", .bytes = exe("pe32.exe"), .id = .extension_mismatch },
        .{ .name = "packed.bin", .bytes = &packed_pe, .id = .high_entropy },
        .{ .name = "page.html", .bytes = page, .id = .script_eval_chain },
    };
    for (cases) |case| {
        for ([_]bool{ true, false }) |enabled| {
            var cfg: heuristics.Config = .{ .min_severity = .low };
            if (!enabled) cfg.disabled.insert(case.id);
            var rig: TestRig = undefined;
            try rig.init(.{});
            defer rig.deinit();
            rig.walker.options.heuristics = &cfg;
            try rig.scanBoth(case.bytes, case.name);
            var fired = false;
            for (rig.rec.notices.items) |nt| {
                if (nt.what == .heuristic and std.mem.eql(u8, nt.detail, case.id.name())) fired = true;
            }
            if (fired != enabled) {
                std.debug.print("{s}: {s} fired={} enabled={}\n", .{ case.name, case.id.name(), fired, enabled });
                rig.rec.dump();
                return error.TestUnexpectedResult;
            }
        }
    }
    // Clean fixtures raise nothing at the default (medium) severity.
    for ([_][]const u8{ "pe32.exe", "pe64.exe", "x86_64.elf", "x86_64-main.macho", "universal.fat" }) |name| {
        var cfg: heuristics.Config = .{};
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.walker.options.heuristics = &cfg;
        try rig.scanBoth(exe(name), name);
        try std.testing.expect(!rig.rec.has(.heuristic));
    }
}

test "container metadata (.cdb) signatures fire on zip members, filename regex included" {
    const gpa = std.testing.allocator;
    const ir = @import("../compile/ir.zig");
    const cdb = @import("../compile/cdb.zig");
    const cdb_match = @import("../match/container.zig");
    const regex_pool = @import("../match/regex_pool.zig");
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var column: u32 = 0;
    const rules = [_]ir.CdbRule{
        // The fourth entry (the directory counts), stored: 68 bytes in and out, not encrypted.
        try cdb.parseLine(arena, "Zip.Eicar.Meta-1-0:CL_TYPE_ZIP:*:eicar\\.com$:68:68:0:4:6851cf3c:*", &column),
        try cdb.parseLine(arena, "Zip.Encrypted-2-0:CL_TYPE_ZIP:*:^secret:*:*:1:*:*:*", &column),
        // tar: the third file (directories and links do not count); cpio: the fourth entry (they
        // do). The cpio CRC variant is its own type.
        try cdb.parseLine(arena, "Tar.Eicar-3-0:CL_TYPE_POSIX_TAR:*:eicar\\.com$:68:68:0:3:*:*", &column),
        try cdb.parseLine(arena, "Cpio.Bin-4-0:CL_TYPE_CPIO_NEWC:*:^b\\.bin$:3000:*:*:4:*:*", &column),
        // Needs the container's size, which a stream does not carry: decided on positional scans.
        try cdb.parseLine(arena, "Cpio.Sized-5-0:CL_TYPE_CPIO_CRC:1-100000:*:68:*:*:*:*:*", &column),
    };
    const pool_bytes = try regex_pool.build(arena, &.{ rules[0].filename_program.?, rules[1].filename_program.?, rules[2].filename_program.?, rules[3].filename_program.? });
    const pool_image = try arena.alignedAlloc(u8, .@"8", pool_bytes.len);
    @memcpy(pool_image, pool_bytes);
    const pool = try regex_pool.RegexPool.init(pool_image);
    const table_bytes = try cdb_match.build(arena, &rules, &.{ 1, 2, 3, 4, 5 }, &.{ 0, 1, 2, 3, null });
    const table_image = try arena.alignedAlloc(u8, .@"8", table_bytes.len);
    @memcpy(table_image, table_bytes);
    const mem = try arena.alignedAlloc(u8, .@"8", pool.scratchBytes(64));
    var scratch = try regex_pool.Scratch.initBuffer(mem, pool, 64);
    const hook: container.CdbHook = .{ .table = try cdb_match.CdbTable.init(table_image, pool), .scratch = &scratch };

    const Case = struct { []const u8, ?u32, []const u8 };
    for ([_]Case{
        .{ "stored.zip", 1, "stored.zip/eicar.com" },
        .{ "deflate.zip", null, "" }, // compressed: the stored size differs
        .{ "encrypted.zip", 2, "encrypted.zip/secret.bin" },
        .{ "ustar.tar", 3, "ustar.tar/eicar.com" },
        .{ "newc.cpio", 4, "newc.cpio/b.bin" },
        .{ "crc.cpio", 5, "crc.cpio/eicar.com" },
    }) |c| {
        const a = for (fixtures.archives) |x| {
            if (std.mem.eql(u8, x.name, c[0])) break x;
        } else unreachable;
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.walker.options.cdb = &hook;
        try rig.scanBoth(a.bytes, a.name);
        var hit: ?u32 = null;
        for (rig.rec.notices.items) |n| if (n.what == .container_signature) {
            hit = n.what.container_signature;
            try std.testing.expectEqualStrings(c[2], n.path);
        };
        try std.testing.expectEqual(c[1], hit);
        // The streamed pass cannot tell the cpio's size: that record is reported undecided.
        if (std.mem.eql(u8, c[0], "crc.cpio")) try std.testing.expect(rig.rec.hasLimit(.container_size_unknown));
    }
}

test "container metadata (.cdb) checks follow libclamav: none in DMG or CHM, every record in ISO 9660" {
    const gpa = std.testing.allocator;
    const ir = @import("../compile/ir.zig");
    const cdb = @import("../compile/cdb.zig");
    const cdb_match = @import("../match/container.zig");
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var column: u32 = 0;
    const rules = [_]ir.CdbRule{try cdb.parseLine(arena, "Any-1-0:*:*:*:*:*:*:*:*:*", &column)};
    const table_bytes = try cdb_match.build(arena, &rules, &.{1}, &.{null});
    const table_image = try arena.alignedAlloc(u8, .@"8", table_bytes.len);
    @memcpy(table_image, table_bytes);
    const hook: container.CdbHook = .{ .table = try cdb_match.CdbTable.init(table_image, null) };
    // libclamav 1.5.4 checks no DMG partition and no CHM file (black-box, cdb.case); in ISO 9660
    // it checks every record, the directories DOCS, MANUAL and TOOLS too.
    const Case = struct { []const u8, usize };
    for ([_]Case{ .{ "udif.dmg", 0 }, .{ "lzx.chm", 0 }, .{ "primary.iso", 6 }, .{ "stored.zip", 4 } }) |c| {
        const a = for (fixtures.archives) |x| {
            if (std.mem.eql(u8, x.name, c[0])) break x;
        } else unreachable;
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.walker.options.cdb = &hook;
        try rig.walker.scan(.{ .memory = a.bytes }, a.name);
        var hits: usize = 0;
        for (rig.rec.notices.items) |n| {
            if (n.what == .container_signature) hits += 1;
        }
        std.testing.expectEqual(c[1], hits) catch |err| {
            std.debug.print("{s}\n", .{c[0]});
            return err;
        };
    }
}

/// Whether two recorded walks saw the same objects (path, kind, format, depth, bytes, CRC) and
/// the same notices, in order.
fn sameTree(a: *const container.Recorder, b: *const container.Recorder) bool {
    if (a.objects.items.len != b.objects.items.len or a.notices.items.len != b.notices.items.len) return false;
    for (a.objects.items, b.objects.items) |x, y| {
        if (!std.mem.eql(u8, x.path, y.path) or x.kind != y.kind or x.format != y.format or x.depth != y.depth or x.bytes != y.bytes or x.crc != y.crc) return false;
    }
    for (a.notices.items, b.notices.items) |x, y| {
        if (!std.meta.eql(x.what, y.what) or !std.mem.eql(u8, x.path, y.path) or !std.mem.eql(u8, x.detail, y.detail)) return false;
    }
    return true;
}

/// A zip of one stored member.
fn storedZip(gpa: std.mem.Allocator, name: []const u8, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const crc = std.hash.Crc32.hash(data);
    const Put = struct {
        fn int(o: *std.ArrayList(u8), g: std.mem.Allocator, comptime T: type, v: T) !void {
            var b: [@sizeOf(T)]u8 = undefined;
            std.mem.writeInt(T, &b, v, .little);
            try o.appendSlice(g, &b);
        }
    };
    const n16: u16 = @intCast(name.len);
    const n32: u32 = @intCast(data.len);
    // Local header: signature, version 2.0, flags, stored, time, date, CRC, sizes, name, extra.
    try Put.int(&out, gpa, u32, 0x04034b50);
    for ([_]u16{ 20, 0, 0, 0, 0 }) |v| try Put.int(&out, gpa, u16, v);
    for ([_]u32{ crc, n32, n32 }) |v| try Put.int(&out, gpa, u32, v);
    for ([_]u16{ n16, 0 }) |v| try Put.int(&out, gpa, u16, v);
    try out.appendSlice(gpa, name);
    try out.appendSlice(gpa, data);
    const cd_off: u32 = @intCast(out.items.len);
    try Put.int(&out, gpa, u32, 0x02014b50);
    for ([_]u16{ 20, 20, 0, 0, 0, 0 }) |v| try Put.int(&out, gpa, u16, v);
    for ([_]u32{ crc, n32, n32 }) |v| try Put.int(&out, gpa, u32, v);
    for ([_]u16{ n16, 0, 0, 0, 0 }) |v| try Put.int(&out, gpa, u16, v);
    for ([_]u32{ 0, 0 }) |v| try Put.int(&out, gpa, u32, v);
    try out.appendSlice(gpa, name);
    const cd_len: u32 = @intCast(out.items.len - cd_off);
    try Put.int(&out, gpa, u32, 0x06054b50);
    for ([_]u16{ 0, 0, 1, 1 }) |v| try Put.int(&out, gpa, u16, v);
    for ([_]u32{ cd_len, cd_off }) |v| try Put.int(&out, gpa, u32, v);
    try Put.int(&out, gpa, u16, 0);
    return out.toOwnedSlice(gpa);
}

/// A gzip member of `data` as stored deflate blocks.
fn storedGzip(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var rest = data;
    while (true) {
        const n: u16 = @intCast(@min(rest.len, 0xffff));
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, n, .little);
        try out.append(gpa, if (n == rest.len) 1 else 0); // BFINAL on the last, stored
        try out.appendSlice(gpa, &len);
        try out.appendSlice(gpa, &.{ ~len[0], ~len[1] });
        try out.appendSlice(gpa, rest[0..n]);
        rest = rest[n..];
        if (rest.len == 0) break;
    }
    var trailer: [8]u8 = undefined;
    std.mem.writeInt(u32, trailer[0..4], std.hash.Crc32.hash(data), .little);
    std.mem.writeInt(u32, trailer[4..8], @truncate(data.len), .little);
    try out.appendSlice(gpa, &trailer);
    return out.toOwnedSlice(gpa);
}

/// A `ParseFn` that begins and feeds every positional object itself and then hands it to
/// `walk`, as engine/scan.zig does.
fn feedThenWalk(w: *Walker, obj: *Object, src: Source) Error!void {
    if (src == .stream) return parse(w, obj, src);
    try w.begin(obj);
    try w.feedSource(obj, src);
    return walk(w, obj, src);
}

test "walk on a fed object yields the tree parse yields" {
    const docs = @import("fixtures/docs.zig");
    const Case = struct { []const u8, []const u8 };
    var cases: std.ArrayList(Case) = .empty;
    defer cases.deinit(std.testing.allocator);
    for (fixtures.archives) |a| try cases.append(std.testing.allocator, .{ a.name, a.bytes });
    for (fixtures.exes) |e| try cases.append(std.testing.allocator, .{ e.name, e.bytes });
    for (docs.docs) |d| try cases.append(std.testing.allocator, .{ d.name, d.bytes });
    try cases.append(std.testing.allocator, .{ "p.html", "<html><script>var a = 'x' + 'y';</script></html>" });
    try cases.append(std.testing.allocator, .{ "t.txt", "plain text, long enough to scan\n" });
    for (cases.items) |c| {
        var want: TestRig = undefined;
        try want.init(.{});
        defer want.deinit();
        var got: TestRig = undefined;
        try got.init(.{});
        defer got.deinit();
        got.walker.parse = feedThenWalk;
        want.walker.scan(.{ .memory = c[1] }, c[0]) catch |e| if (want.walker.halt == null) return e;
        got.walker.scan(.{ .memory = c[1] }, c[0]) catch |e| if (got.walker.halt == null) return e;
        if (!sameTree(&want.rec, &got.rec)) {
            std.debug.print("{s}: parse\n", .{c[0]});
            want.rec.dump();
            std.debug.print("{s}: feed then walk\n", .{c[0]});
            got.rec.dump();
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqual(@as(usize, 0), got.scratch.used());
    }
}

test "derived_streams off: no normalised forms, the same raw objects" {
    const docs = @import("fixtures/docs.zig");
    const pdf_js = for (docs.docs) |d| {
        if (std.mem.eql(u8, d.name, "js-embedded.pdf")) break d.bytes;
    } else unreachable;
    const Case = struct { []const u8, []const u8 };
    for ([_]Case{
        .{ "p.html", "<html><!-- c --><body><script>var P = 'EV' + 'AL'; window[P]('1');</script></body></html>" },
        .{ "t.txt", "Some text, LONG enough to normalise.\r\n" },
        .{ "js-embedded.pdf", pdf_js },
    }) |c| {
        var on: TestRig = undefined;
        try on.init(.{});
        defer on.deinit();
        var off: TestRig = undefined;
        try off.init(.{});
        defer off.deinit();
        off.walker.options.derived_streams = false;
        try on.scanBoth(c[1], c[0]);
        try off.scanBoth(c[1], c[0]);
        const isForm = struct {
            fn f(k: container.Kind) bool {
                return k == .normalized_html or k == .normalized_text or k == .normalized_js;
            }
        }.f;
        var forms: usize = 0;
        for (on.rec.objects.items) |e| forms += @intFromBool(isForm(e.kind));
        try std.testing.expect(forms != 0);
        // The objects without the forms, in the same order with the same bytes.
        var i: usize = 0;
        for (on.rec.objects.items) |e| {
            if (isForm(e.kind)) continue;
            const o = off.rec.objects.items[i];
            try std.testing.expectEqualStrings(e.path, o.path);
            try std.testing.expectEqual(e.kind, o.kind);
            try std.testing.expectEqual(e.bytes, o.bytes);
            try std.testing.expectEqual(e.crc, o.crc);
            i += 1;
        }
        try std.testing.expectEqual(off.rec.objects.items.len, i);
        try std.testing.expectEqual(@as(usize, 0), off.scratch.used());
    }
}

test "CdbHook.root_type_at types a docx nested in a zip as OOXML" {
    const gpa = std.testing.allocator;
    const ir = @import("../compile/ir.zig");
    const cdb = @import("../compile/cdb.zig");
    const cdb_match = @import("../match/container.zig");
    const regex_pool = @import("../match/regex_pool.zig");
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var column: u32 = 0;
    // tests/differential/cases/cdb.case: Diff.Cdb.Ooxml.Word.
    const rules = [_]ir.CdbRule{try cdb.parseLine(arena, "Ooxml.Word-1-0:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*", &column)};
    const pool_bytes = try regex_pool.build(arena, &.{rules[0].filename_program.?});
    const pool_image = try arena.alignedAlloc(u8, .@"8", pool_bytes.len);
    @memcpy(pool_image, pool_bytes);
    const pool = try regex_pool.RegexPool.init(pool_image);
    const table_bytes = try cdb_match.build(arena, &rules, &.{1}, &.{0});
    const table_image = try arena.alignedAlloc(u8, .@"8", table_bytes.len);
    @memcpy(table_image, table_bytes);
    const mem = try arena.alignedAlloc(u8, .@"8", pool.scratchBytes(64));
    var scratch = try regex_pool.Scratch.initBuffer(mem, pool, 64);
    const docx = for (fixtures.archives) |x| {
        if (std.mem.eql(u8, x.name, "plain.docx")) break x.bytes;
    } else unreachable;
    const outer = try storedZip(gpa, "plain.docx", docx);
    defer gpa.free(outer);
    // The caller's per-depth types, reached through root_type_ctx.
    const frames = [_]?types.ClType{ .zip, .ooxml_word };
    const At = struct {
        fn at(ctx: ?*const anyopaque, depth: u8) ?types.ClType {
            const table: *const [frames.len]?types.ClType = @ptrCast(@alignCast(ctx orelse return null));
            return if (depth < table.len) table[depth] else null;
        }
    };
    for ([_]bool{ false, true }) |with_at| {
        var hook: container.CdbHook = .{ .table = try cdb_match.CdbTable.init(table_image, pool), .scratch = &scratch };
        if (with_at) {
            hook.root_type_at = At.at;
            hook.root_type_ctx = &frames;
        }
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.walker.options.cdb = &hook;
        try rig.walker.scan(.{ .memory = outer }, "outer.zip");
        var hit: ?[]const u8 = null;
        for (rig.rec.notices.items) |n| if (n.what == .container_signature) {
            hit = n.path;
        };
        if (with_at) {
            try std.testing.expectEqualStrings("outer.zip/plain.docx/word/document.xml", hit orelse return error.TestUnexpectedResult);
        } else {
            // Without it the hook answers only at depth 0: the nested docx is a plain zip.
            try std.testing.expect(hit == null);
        }
    }
}

test "eight gzip-wrapped zips of a 6 MiB payload fit in scratch; a scratch floor spills them" {
    const gpa = std.testing.allocator;
    const levels = 8;
    const payload_len = 6 * 1024 * 1024;
    var cur = try gpa.alloc(u8, payload_len);
    for (cur, 0..) |*b, i| b.* = @truncate(i *% 0x9e37);
    var name: []const u8 = "payload.bin";
    for (0..levels) |_| {
        const z = try storedZip(gpa, name, cur);
        gpa.free(cur);
        defer gpa.free(z);
        cur = try storedGzip(gpa, z);
        name = "n.zip.gz";
    }
    defer gpa.free(cur);
    var baseline: TestRig = undefined;
    try baseline.init(.{});
    defer baseline.deinit();
    for ([_]usize{ 0, 16 * 1024 * 1024 }) |floor| {
        var rig: TestRig = undefined;
        try rig.init(.{});
        defer rig.deinit();
        rig.walker.options.scratch_floor = floor;
        try rig.walker.scan(.{ .memory = cur }, "top.zip.gz");
        if (rig.rec.hasLimit(.memory) or rig.rec.notices.items.len != 0) {
            rig.rec.dump();
            return error.TestUnexpectedResult;
        }
        var deepest: ?container.Recorder.Entry = null;
        for (rig.rec.objects.items) |e| if (std.mem.endsWith(u8, e.path, "/payload.bin")) {
            deepest = e;
        };
        const p = deepest orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u8, 2 * levels), p.depth);
        try std.testing.expectEqual(@as(u64, payload_len), p.bytes);
        try std.testing.expectEqual(@as(usize, 0), rig.scratch.used());
        if (floor == 0) {
            // Every level materialised in scratch at about its own size (an 8 MiB first
            // buffer a level fills scratch at the seventh and spills the eighth), none spilled.
            // high_water is the true peak, the deepest buffer counted at its 8 MiB doubling.
            try std.testing.expectEqual(@as(u32, 0), rig.walker.spills);
            try std.testing.expect(rig.scratch.high_water < levels * (payload_len + 1024 * 1024));
            try baseline.walker.scan(.{ .memory = cur }, "top.zip.gz");
        } else {
            // The deep levels spilled, and scanned the same.
            try std.testing.expect(rig.walker.spills != 0);
            try std.testing.expect(sameTree(&baseline.rec, &rig.rec));
        }
    }
}
