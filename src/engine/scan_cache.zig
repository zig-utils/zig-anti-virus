//! The scan-cache hook (P6.03): what a scan cache is asked, and with what key. P6.04 owns the
//! cache itself, its persistence and the racy-timestamp rule; this file is the interface the
//! pipeline calls (`scan.Pipeline.scanFileCached`) and a test double.
//!
//! - The key names one version of one file under one database and one set of options: its
//!   device and inode, its size, modification and change times, the database's `db_version`
//!   and `options`, a hash of everything the caller can set that can change a verdict.
//! - The cache is asked once per file, after the caller's fstat and before the first byte is
//!   read. A hit is a clean result with `flags.cached` and nothing read.
//! - A result is inserted only when it is clean, raised no event, is not environmental, and the
//!   file's closing stat equals its opening one in size, modification time and change time.
//! - A file whose device cannot be found has no key: the cache is neither asked nor told,
//!   rather than keyed with a guessed device.
//!
//! Nothing here allocates.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const limits = @import("limits.zig");
const result_mod = @import("result.zig");

pub const CacheKey = extern struct {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    db_version: u64,
    options: u64,
};

comptime {
    // No padding: equal keys are equal bytes, so a cache may hash or compare them as bytes.
    std.debug.assert(@sizeOf(CacheKey) == 56);
    std.debug.assert(std.meta.hasUniqueRepresentation(CacheKey));
}

pub const Cache = struct {
    ctx: *anyopaque,
    /// Whether a clean result was inserted under `key`.
    probe: *const fn (ctx: *anyopaque, key: *const CacheKey) bool,
    /// Remember that the file under `key` scanned clean.
    insert: *const fn (ctx: *anyopaque, key: *const CacheKey) void,
};

/// What `options` covers besides the limits. Bump it when a change to the scan can turn a
/// clean verdict into another one for the same bytes, database and options, so keys made by
/// an older scan never match.
pub const scan_model: u64 = 1;

/// What the scan of a file depends on besides its bytes and the database, as one value:
/// - every field of `limits.Limits`, by name and value, since each bounds what is scanned (the
///   deadline too: a result that met it is never inserted, but a shorter one could meet it);
/// - whether PUA signatures are reported, for whole-file hashes and for everything else
///   (`Engine.setDetectPua` sets both, but either alone hides or shows a detection);
/// - the depth objects are scanned to (`layerscan.max_depth`), which is not a limit the caller
///   sets but moves verdicts when it changes;
/// - `scan_model`.
///
/// Settings that do not change a `Result` (the feed block, the fused loop, the in-memory and
/// spill thresholds) are left out, and so is the shared big-window budget: a scan it held back
/// is environmental, never inserted. The value is XxHash3 with seed 0 over each name and
/// value as little-endian bytes: the same on every run, platform and build, and blind to
/// pointers and padding.
pub fn options(lim: limits.Limits, detect_pua_body: bool, detect_pua_hashes: bool, max_depth: u8) u64 {
    var h: std.hash.XxHash3 = .init(0);
    const info = @typeInfo(limits.Limits).@"struct";
    inline for (info.field_names, info.field_types) |name, T| {
        comptime std.debug.assert(@typeInfo(T).int.signedness == .unsigned and @typeInfo(T).int.bits <= 64);
        field(&h, name, @field(lim, name));
    }
    field(&h, "detect_pua_body", @intFromBool(detect_pua_body));
    field(&h, "detect_pua_hashes", @intFromBool(detect_pua_hashes));
    field(&h, "max_depth", max_depth);
    field(&h, "scan_model", scan_model);
    return h.final();
}

fn field(h: *std.hash.XxHash3, name: []const u8, value: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, value, .little);
    h.update(name);
    h.update(&[_]u8{0});
    h.update(&bytes);
}

/// The key of `file`, open with `stat` (the caller's opening fstat), under a database of
/// `db_version` and `options`. Null when the file's device cannot be found.
pub fn key(file: Io.File, stat: Io.File.Stat, db_version: u64, opts: u64) ?CacheKey {
    return keyOf(device(file) orelse return null, stat, db_version, opts);
}

/// The key of a file on device `dev` with `stat`.
pub fn keyOf(dev: u64, stat: Io.File.Stat, db_version: u64, opts: u64) CacheKey {
    return .{
        .dev = dev,
        .ino = bits64(stat.inode),
        .size = stat.size,
        .mtime_ns = clampNs(stat.mtime.nanoseconds),
        .ctime_ns = clampNs(stat.ctime.nanoseconds),
        .db_version = db_version,
        .options = opts,
    };
}

/// Whether a scan's result may be inserted: clean, no event raised, not environmental, not
/// itself a cache hit, and `unchanged`: the file's closing stat equal to its opening one in
/// size, modification time and change time.
pub fn insertable(r: *const result_mod.Result, unchanged: bool) bool {
    return unchanged and r.verdict == .clean and r.limit == result_mod.no_limit and r.events == 0 and
        !r.flags.environmental and !r.flags.cached;
}

fn clampNs(ns: i96) i64 {
    return @intCast(std.math.clamp(ns, std.math.minInt(i64), std.math.maxInt(i64)));
}

/// An inode number as 64 bits, whatever its type (a signed LARGE_INTEGER on Windows).
fn bits64(x: anytype) u64 {
    const T = @TypeOf(x);
    return switch (@typeInfo(T).int.signedness) {
        .signed => @bitCast(@as(i64, x)),
        .unsigned => @as(u64, x),
    };
}

/// The device `file` is on, as host/sys.zig gives it: on Linux `statx`'s major and minor,
/// on Darwin `fstat`'s `st_dev`, on Windows the volume serial number. Null where it cannot be
/// found: an error, a Linux without `statx` (before 4.11), or another system.
pub fn device(file: Io.File) ?u64 {
    switch (builtin.os.tag) {
        .linux => {
            const linux = std.os.linux;
            var stx: linux.Statx = undefined;
            // The device is filled whatever the mask asks for.
            const rc = linux.statx(file.handle, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx);
            if (linux.errno(rc) != .SUCCESS) return null;
            return (@as(u64, stx.dev_major) << 32) | stx.dev_minor;
        },
        .windows => {
            const windows = std.os.windows;
            // The volume label follows the fixed part; with no room for it the call reports
            // BUFFER_OVERFLOW and still fills the serial number.
            var buf: [@sizeOf(windows.FILE.FS_VOLUME_INFORMATION) + 64]u8 align(@alignOf(windows.FILE.FS_VOLUME_INFORMATION)) = undefined;
            var iosb: windows.IO_STATUS_BLOCK = undefined;
            switch (windows.ntdll.NtQueryVolumeInformationFile(file.handle, &iosb, &buf, buf.len, .Volume)) {
                .SUCCESS, .BUFFER_OVERFLOW => {},
                else => return null,
            }
            const info: *const windows.FILE.FS_VOLUME_INFORMATION = @ptrCast(&buf);
            return info.VolumeSerialNumber;
        },
        else => if (comptime builtin.os.tag.isDarwin()) {
            var st: std.c.Stat = undefined;
            if (std.c.fstat(file.handle, &st) != 0) return null;
            return @bitCast(@as(i64, st.dev));
        } else return null,
    }
}

// ---------------------------------------------------------------------------------------------
// Tests

const testing = std.testing;
const scan = @import("scan.zig");
const layerscan = @import("layerscan.zig");
const source = @import("source.zig");
const fault = @import("../rt/fault.zig");
const sys = @import("../host/sys.zig");
const Compiler = @import("../compile/compiler.zig").Compiler;
const builtin_rules = @import("../compile/builtin.zig");
const budget_mod = @import("budget.zig");

/// A cache that records what it was asked and told, answers hits for the keys it holds (or
/// for every key when `hit_all`), and can run `on_probe` when it is asked, which is after the
/// opening stat and before the first read.
const Double = struct {
    hit_all: bool = false,
    probes: u32 = 0,
    inserts: u32 = 0,
    last_probe: ?CacheKey = null,
    last_insert: ?CacheKey = null,
    held: [8]CacheKey = undefined,
    held_len: usize = 0,
    on_probe: ?struct { ctx: *anyopaque, call: *const fn (ctx: *anyopaque) void } = null,

    fn cache(d: *Double) Cache {
        return .{ .ctx = d, .probe = probeFn, .insert = insertFn };
    }

    fn probeFn(ctx: *anyopaque, k: *const CacheKey) bool {
        const d: *Double = @ptrCast(@alignCast(ctx));
        d.probes += 1;
        d.last_probe = k.*;
        if (d.on_probe) |h| h.call(h.ctx);
        if (d.hit_all) return true;
        for (d.held[0..d.held_len]) |*h| if (std.mem.eql(u8, std.mem.asBytes(h), std.mem.asBytes(k))) return true;
        return false;
    }

    fn insertFn(ctx: *anyopaque, k: *const CacheKey) void {
        const d: *Double = @ptrCast(@alignCast(ctx));
        d.inserts += 1;
        d.last_insert = k.*;
        if (d.held_len < d.held.len) {
            d.held[d.held_len] = k.*;
            d.held_len += 1;
        }
    }
};

const probe_body = "ZAVCACHEPROBE";

/// The built-in signatures, a body signature on `probe_body` and `files` (name, text),
/// compiled with `db_version`.
fn testEngine(dir: Io.Dir, db_name: []const u8, db_version: u64, files: []const [2][]const u8) !scan.Engine {
    const io = testing.io;
    var c = Compiler.init(testing.allocator);
    defer c.deinit();
    try c.addBuiltin();
    try c.addFile("t.ndb", std.fmt.comptimePrint("Test.Cache:0:*:{x}\n", .{probe_body}));
    for (files) |f| try c.addFile(f[0], f[1]);
    _ = try c.write(io, dir, db_name, .{ .db_version = db_version });
    return scan.Engine.open(testing.allocator, io, dir, db_name, .{ .allow_unsigned = true });
}

fn pipeline(engine: *const scan.Engine, dir: Io.Dir) !*scan.Pipeline {
    const p = try scan.Pipeline.init(testing.allocator, testing.io, engine);
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = dir;
    return p;
}

/// Write `data` as `name`, then scan it as a file through `cache`, opened for writing so a
/// hook can change it under the scan.
fn scanWritten(p: *scan.Pipeline, dir: Io.Dir, name: []const u8, data: []const u8, cache: ?Cache) !scan.Result {
    const io = testing.io;
    try dir.writeFile(io, .{ .sub_path = name, .data = data });
    const file = try dir.openFile(io, name, .{ .mode = .read_write });
    defer file.close(io);
    return p.scanFileCached(file, try file.stat(io), name, cache);
}

/// `n` bytes of text with no signature in them.
fn plain(a: std.mem.Allocator, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    for (out, 0..) |*b, i| b.* = "plain text, nothing to see\n"[i % 27];
    return out;
}

test "options: the same for the same settings, on every run; another for any one that differs" {
    const base = options(.{}, false, false, layerscan.max_depth);
    try testing.expectEqual(base, options(.{}, false, false, layerscan.max_depth));
    // Pinned (updated when layerscan.max_depth moved from 8 to 17), so a change to what is
    // hashed, or how, is a deliberate one: it invalidates every key a cache holds.
    try testing.expectEqual(@as(u64, 0x1480_06c6_f99c_aec1), base);
    var seen: [32]u64 = undefined;
    var n: usize = 0;
    seen[n] = base;
    n += 1;
    const info = @typeInfo(limits.Limits).@"struct";
    inline for (info.field_names) |name| {
        var lim: limits.Limits = .{};
        @field(lim, name) +%= 1;
        seen[n] = options(lim, false, false, layerscan.max_depth);
        n += 1;
    }
    seen[n] = options(.{}, true, false, layerscan.max_depth);
    n += 1;
    seen[n] = options(.{}, false, true, layerscan.max_depth);
    n += 1;
    seen[n] = options(.{}, false, false, layerscan.max_depth + 1);
    n += 1;
    for (seen[0..n], 0..) |a, i| for (seen[i + 1 .. n]) |b| try testing.expect(a != b);
}

test "the key: from the file's device and inode and the caller's stat; each part changes it" {
    if (!(builtin.os.tag == .linux or builtin.os.tag.isDarwin())) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.txt", .data = "one" });
    try tmp.dir.writeFile(io, .{ .sub_path = "b.txt", .data = "two" });
    const a = try tmp.dir.openFile(io, "a.txt", .{});
    defer a.close(io);
    const b = try tmp.dir.openFile(io, "b.txt", .{});
    defer b.close(io);
    const sa = try a.stat(io);
    const ka = key(a, sa, 7, 9).?;
    const kb = key(b, try b.stat(io), 7, 9).?;
    // The device and inode the host checks see (host/sys.zig).
    const host = try sys.statAt(tmp.dir, "a.txt", false);
    try testing.expectEqual(host.dev, ka.dev);
    try testing.expectEqual(host.ino, ka.ino);
    try testing.expectEqual(ka.dev, kb.dev);
    try testing.expect(ka.ino != kb.ino);
    try testing.expectEqual(sa.size, ka.size);
    try testing.expectEqual(@as(i64, @intCast(sa.mtime.nanoseconds)), ka.mtime_ns);
    try testing.expectEqual(@as(i64, @intCast(sa.ctime.nanoseconds)), ka.ctime_ns);
    try testing.expectEqual(@as(u64, 7), ka.db_version);
    try testing.expectEqual(@as(u64, 9), ka.options);

    const same = keyOf(ka.dev, sa, 7, 9);
    try testing.expect(std.mem.eql(u8, std.mem.asBytes(&ka), std.mem.asBytes(&same)));
    var st = sa;
    st.size += 1;
    const by_size = keyOf(ka.dev, st, 7, 9);
    st = sa;
    st.mtime.nanoseconds += 1;
    const by_mtime = keyOf(ka.dev, st, 7, 9);
    st = sa;
    st.ctime.nanoseconds += 1;
    const by_ctime = keyOf(ka.dev, st, 7, 9);
    st = sa;
    st.inode += 1;
    const by_ino = keyOf(ka.dev, st, 7, 9);
    const others = [_]CacheKey{ by_size, by_mtime, by_ctime, by_ino, keyOf(ka.dev, sa, 8, 9), keyOf(ka.dev, sa, 7, 10), keyOf(ka.dev +% 1, sa, 7, 9) };
    for (others) |k| try testing.expect(!std.mem.eql(u8, std.mem.asBytes(&ka), std.mem.asBytes(&k)));
}

test "a probe hit is clean and cached, with nothing read, mapped or fed" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const Seen = struct {
        maps: u32 = 0,
        fn call(ctx: *anyopaque, _: source.Source.FileRange, _: u8) void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            s.maps += 1;
        }
    };
    var seen: Seen = .{};
    p.seams.mapped = .{ .ctx = &seen, .call = Seen.call };
    // EICAR read whole, and a body signature at the end of a root large enough to be mapped.
    const big = try plain(gpa, 2 * 1024 * 1024);
    defer gpa.free(big);
    @memcpy(big[big.len - probe_body.len ..], probe_body);
    for ([_]struct { []const u8, []const u8 }{ .{ "eicar.com", builtin_rules.eicar }, .{ "big.bin", big } }) |case| {
        var d: Double = .{};
        const found = try scanWritten(p, tmp.dir, case[0], case[1], d.cache());
        try testing.expectEqual(result_mod.Verdict.found, found.verdict);
        try testing.expectEqual(@as(u32, 1), d.probes);
        try testing.expect(p.probe.feeds > 0);

        d = .{ .hit_all = true };
        const maps = seen.maps;
        const r = try scanWritten(p, tmp.dir, case[0], case[1], d.cache());
        const want: scan.Result = .{ .flags = .{ .cached = true } };
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&r)));
        try testing.expectEqual(@as(u32, 1), d.probes);
        try testing.expectEqual(@as(u32, 0), d.inserts);
        try testing.expectEqual(@as(u64, 0), p.probe.feeds);
        try testing.expect(!p.probe.root_mapped);
        try testing.expectEqual(maps, seen.maps);
        try testing.expectEqual(p.base, p.scratch.mark());
    }
}

test "a clean scan on a miss is inserted once under its key, and then hits" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 41, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const data = try plain(gpa, 3000);
    defer gpa.free(data);
    var d: Double = .{};
    const r = try scanWritten(p, tmp.dir, "clean.txt", data, d.cache());
    try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
    try testing.expect(!r.flags.cached);
    try testing.expectEqual(@as(u32, 1), d.probes);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    const k = d.last_insert.?;
    try testing.expect(std.mem.eql(u8, std.mem.asBytes(&d.last_probe.?), std.mem.asBytes(&k)));
    const st = try tmp.dir.statFile(io, "clean.txt", .{});
    try testing.expectEqual(@as(u64, data.len), k.size);
    try testing.expectEqual(bits64(st.inode), k.ino);
    try testing.expectEqual(clampNs(st.mtime.nanoseconds), k.mtime_ns);
    try testing.expectEqual(clampNs(st.ctime.nanoseconds), k.ctime_ns);
    try testing.expectEqual(@as(u64, 41), k.db_version);
    try testing.expectEqual(options(p.limits, false, false, layerscan.max_depth), k.options);
    if (builtin.os.tag == .linux or builtin.os.tag.isDarwin()) {
        try testing.expectEqual((try sys.statAt(tmp.dir, "clean.txt", false)).dev, k.dev);
    }

    // Unchanged, the same file hits; under other limits or with PUA reported it does not.
    const file = try tmp.dir.openFile(io, "clean.txt", .{});
    defer file.close(io);
    const hit = p.scanFileCached(file, try file.stat(io), "clean.txt", d.cache());
    try testing.expect(hit.flags.cached);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    p.limits.max_files += 1;
    try testing.expect(!p.scanFileCached(file, try file.stat(io), "clean.txt", d.cache()).flags.cached);
    p.limits.max_files -= 1;
    try testing.expectEqual(@as(u32, 2), d.inserts);
    engine.setDetectPua(true);
    defer engine.setDetectPua(false);
    try testing.expect(!p.scanFileCached(file, try file.stat(io), "clean.txt", d.cache()).flags.cached);
}

test "either PUA flag alone misses the key a clean scan inserted with neither" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    var d: Double = .{};
    const data = "nothing in here but text\n";
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p, tmp.dir, "t.txt", data, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    const file = try tmp.dir.openFile(io, "t.txt", .{});
    defer file.close(io);
    const st = try file.stat(io);
    try testing.expect(p.scanFileCached(file, st, "t.txt", d.cache()).flags.cached);
    // Each flag is read from its own scanner: either one alone hides or shows a detection.
    defer engine.setDetectPua(false);
    for ([_][2]bool{ .{ false, true }, .{ true, false } }) |pua| {
        engine.body.detect_pua = pua[0];
        engine.hashes.detect_pua = pua[1];
        try testing.expect(!p.scanFileCached(file, st, "t.txt", d.cache()).flags.cached);
        try testing.expectEqual(options(p.limits, pua[0], pua[1], layerscan.max_depth), d.last_probe.?.options);
    }
}

test "a database of another version misses the key a clean scan inserted" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var one = try testEngine(tmp.dir, "one.zavdb", 1, &.{});
    defer one.close(gpa);
    var two = try testEngine(tmp.dir, "two.zavdb", 2, &.{});
    defer two.close(gpa);
    const p1 = try pipeline(&one, tmp.dir);
    defer p1.deinit();
    const p2 = try pipeline(&two, tmp.dir);
    defer p2.deinit();
    var d: Double = .{};
    const data = "nothing in here but text\n";
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p1, tmp.dir, "t.txt", data, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    const file = try tmp.dir.openFile(testing.io, "t.txt", .{});
    defer file.close(testing.io);
    const st = try file.stat(testing.io);
    try testing.expect(p1.scanFileCached(file, st, "t.txt", d.cache()).flags.cached);
    const r = p2.scanFileCached(file, st, "t.txt", d.cache());
    try testing.expect(!r.flags.cached);
    try testing.expectEqual(@as(u64, 2), d.last_probe.?.db_version);
}

test "nothing is inserted for a result found, with an event, or environmental" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const testmix = @import("testmix.zig");

    // Found: EICAR, and the body signature.
    var d: Double = .{};
    try testing.expectEqual(result_mod.Verdict.found, (try scanWritten(p, tmp.dir, "e.com", builtin_rules.eicar, d.cache())).verdict);
    try testing.expectEqual(result_mod.Verdict.found, (try scanWritten(p, tmp.dir, "b.txt", "text with " ++ probe_body ++ " in it\n", d.cache())).verdict);
    try testing.expectEqual(@as(u32, 2), d.probes);
    try testing.expectEqual(@as(u32, 0), d.inserts);

    // Clean, with an event: a zip of clean members past MaxFiles.
    const zip = try testmix.storedZip(a, &.{ .{ "a.txt", "member one\n" }, .{ "b.txt", "member two\n" }, .{ "c.txt", "member three\n" } });
    p.limits.max_files = 1;
    const many = try scanWritten(p, tmp.dir, "m.zip", zip, d.cache());
    p.limits.max_files = (limits.Limits{}).max_files;
    try testing.expectEqual(result_mod.Verdict.clean, many.verdict);
    try testing.expect(many.hasEvent(.files));
    try testing.expect(!many.flags.environmental);
    try testing.expectEqual(@as(u32, 0), d.inserts);
    // The same zip under the default limits is inserted: only the event kept it out.
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p, tmp.dir, "m.zip", zip, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.inserts);

    // Clean, with an event of a limit that is only an event: MaxScanSize.
    d = .{};
    p.limits.max_scan_size = 4;
    const cut = try scanWritten(p, tmp.dir, "big.txt", try plain(a, 64 * 1024), d.cache());
    p.limits.max_scan_size = (limits.Limits{}).max_scan_size;
    try testing.expectEqual(result_mod.Verdict.clean, cut.verdict);
    try testing.expect(cut.hasEvent(.scan_size));
    try testing.expectEqual(@as(u32, 0), d.inserts);

    // Environmental: a decoder window a shared big-window budget another worker exhausted
    // refused. The zstd frame declares a 2 MiB window, over the 1 MiB that needs a token, and
    // holds text as one raw last block.
    d = .{};
    const body = "zstd text with nothing in it\n";
    var frame: std.ArrayList(u8) = .empty;
    try frame.appendSlice(a, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 11 << 3 });
    var bh: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh, @intCast((body.len << 3) | 1), .little);
    try frame.appendSlice(a, &bh);
    try frame.appendSlice(a, body);
    var shared = budget_mod.Budget.init(budget_mod.default_capacity);
    p.budget = &shared;
    p.budget_wait_ms = 1;
    defer {
        p.budget = null;
        p.budget_wait_ms = null;
    }
    const held = shared.tryAcquire(budget_mod.default_capacity).?;
    const refused = try scanWritten(p, tmp.dir, "w.zst", frame.items, d.cache());
    try testing.expect(refused.flags.environmental);
    try testing.expectEqual(@as(?limits.Event, .big_window_budget), refused.limitEvent());
    try testing.expectEqual(@as(u32, 0), d.inserts);
    held.release();
    // Once the budget is free the same file is clean and inserted.
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p, tmp.dir, "w.zst", frame.items, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.inserts);
}

test "nothing is inserted for a result a body limit kept from deciding" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // A PCRE subsig that runs out of regex steps, with nothing else found.
    var engine = try testEngine(tmp.dir, "re.zavdb", 1, &.{.{ "t.ldb", "Test.Pcre;Engine:81-255,Target:0;0&1;6161;0/[ab]*[ab]*[ab]*c/\n" }});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const data: [4096]u8 = @splat('a');
    var d: Double = .{};
    p.regex.?.setStepBudget(1);
    const r = try scanWritten(p, tmp.dir, "a.bin", &data, d.cache());
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .regex_steps), r.limitEvent());
    try testing.expect(!r.flags.environmental);
    try testing.expectEqual(@as(u32, 1), d.probes);
    try testing.expectEqual(@as(u32, 0), d.inserts);
}

/// Changes a file when the cache is asked about it: after the opening stat, before the read.
const Change = struct {
    file: Io.File,
    what: enum { grow, mtime, ctime },
    stat: Io.File.Stat,
    /// Whether the change time differs from the opening stat's once the change is made.
    moved: bool = false,

    fn call(ctx: *anyopaque) void {
        const c: *Change = @ptrCast(@alignCast(ctx));
        const io = testing.io;
        switch (c.what) {
            .grow => c.file.setLength(io, c.stat.size + 1) catch unreachable,
            .mtime => c.file.setTimestamps(io, .{ .modify_timestamp = .{ .new = .{ .nanoseconds = c.stat.mtime.nanoseconds - std.time.ns_per_s } } }) catch unreachable,
            // The same permissions again: only the change time moves. A file system with
            // coarse timestamps (ext4 before multigrain timestamps ticks once a jiffy) can
            // stamp the change with the opening stat's time, so it is made again until the
            // clock has ticked, for up to two seconds.
            .ctime => for (0..2000) |_| {
                c.file.setPermissions(io, c.stat.permissions) catch unreachable;
                const now = c.file.stat(io) catch unreachable;
                if (now.ctime.nanoseconds != c.stat.ctime.nanoseconds) {
                    c.moved = true;
                    return;
                }
                io.sleep(.fromMilliseconds(1), .awake) catch return;
            },
        }
    }
};

test "nothing is inserted when the file changes under the scan, in size, modification or change time" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const data = try plain(gpa, 3000);
    defer gpa.free(data);
    inline for (.{ .grow, .mtime, .ctime }) |what| {
        const name = "c-" ++ @tagName(what) ++ ".txt";
        try tmp.dir.writeFile(io, .{ .sub_path = name, .data = data });
        const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer file.close(io);
        const stat = try file.stat(io);
        var change: Change = .{ .file = file, .what = what, .stat = stat };
        var d: Double = .{ .on_probe = .{ .ctx = &change, .call = Change.call } };
        const r = p.scanFileCached(file, stat, name, d.cache());
        try testing.expectEqual(@as(u32, 1), d.probes);
        // A file system whose clock never ticked cannot show a change-time change, and the
        // unchanged closing stat rightly lets the clean result in. Skipped before the insert
        // count, which would otherwise fail on it.
        if (what == .ctime and !change.moved) return error.SkipZigTest;
        try testing.expectEqual(@as(u32, 0), d.inserts);
        switch (what) {
            // Size and modification time are the closing stat's: the scan is limited.
            .grow, .mtime => {
                try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
                try testing.expect(r.flags.environmental);
            },
            // A change time alone does not move the result (zav-diff parity): only the cache
            // sees it.
            .ctime => {
                try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
                try testing.expectEqual(@as(u32, 0), r.events);
            },
            else => unreachable,
        }
    }
}

test "a root mapped and grown under the scan is not inserted" {
    // The stage-6 seam: changed once mapped, where only the closing stat sees it.
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const n = 2 * 1024 * 1024;
    const data = try plain(gpa, n);
    defer gpa.free(data);
    const Grow = struct {
        fn call(_: *anyopaque, f: source.Source.FileRange, depth: u8) void {
            if (depth == 0) f.file.setLength(testing.io, n + 4096) catch unreachable;
        }
    };
    var d: Double = .{};
    p.seams.mapped = .{ .ctx = &d, .call = Grow.call };
    const r = try scanWritten(p, tmp.dir, "grow.bin", data, d.cache());
    try testing.expect(p.probe.root_mapped);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqual(@as(u32, 1), d.probes);
    try testing.expectEqual(@as(u32, 0), d.inserts);
}

test "with no cache, or one that misses, a scan's result is scanFile's byte for byte" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const testmix = @import("testmix.zig");
    const zip = try testmix.storedZip(a, &.{ .{ "a.txt", "member\n" }, .{ "eicar.com", builtin_rules.eicar } });
    const big = try plain(a, 2 * 1024 * 1024);
    for ([_]struct { []const u8, []const u8 }{
        .{ "eicar.com", builtin_rules.eicar },
        .{ "e.zip", zip },
        .{ "clean.txt", "nothing in here\n" },
        .{ "tiny", "abc" },
        .{ "big.bin", big },
        .{ "b.txt", "x " ++ probe_body ++ " y\n" },
    }) |case| {
        const io = testing.io;
        try tmp.dir.writeFile(io, .{ .sub_path = case[0], .data = case[1] });
        const file = try tmp.dir.openFile(io, case[0], .{});
        defer file.close(io);
        const st = try file.stat(io);
        const want = p.scanFile(file, st, case[0]);
        const none = p.scanFileCached(file, st, case[0], null);
        var d: Double = .{};
        const miss = p.scanFileCached(file, st, case[0], d.cache());
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&none)));
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&miss)));
        try testing.expectEqual(@as(u32, 1), d.probes);
    }
}

test "device returns a stable volume identifier for files on the same volume" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.bin", .data = "alpha" });
    try tmp.dir.writeFile(io, .{ .sub_path = "b.bin", .data = "beta" });
    const fa = try tmp.dir.openFile(io, "a.bin", .{});
    defer fa.close(io);
    const fb = try tmp.dir.openFile(io, "b.bin", .{});
    defer fb.close(io);
    const da = device(fa) orelse return error.TestUnexpectedResult;
    const db = device(fb) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(da, db);
    const sa = try fa.stat(io);
    const ka = key(fa, sa, 7, 0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(da, ka.dev);
    try testing.expectEqual(@as(u64, 5), ka.size);
}
