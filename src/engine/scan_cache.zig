//! The scan-cache hook (P6.03, keyed for P6.04): what a scan cache is asked, and with what key.
//! P6.04's cache itself, its persistence and its admission rules live elsewhere; this file is
//! the interface the pipeline calls (`scan.Pipeline.scanFileCached`, `scanFileStat`) and a test
//! double.
//!
//! - The key names one version of one file under one database and one set of options: its
//!   device and inode, its size, its modification, change and birth times, the database's
//!   identity (`Database.identity`: its `db_version` and the hash of its section table) and
//!   `options`, a hash of everything the caller can set that can change a verdict.
//! - The key comes from the open descriptor's own `statx`, never from a stat the caller took
//!   earlier: a name replaced between the caller's stat and its open would otherwise key the
//!   bytes read with another file's version. A descriptor whose stat is not the caller's version
//!   is scanned uncached.
//! - Only Linux 5.8 or newer makes keys (P6.04 design, decision D1): macOS and Windows have
//!   timestamps a writer can keep or set while the bytes change, and an older Linux reports no
//!   mount id for the cache's mount gate. Nor does a file that is not regular, or one in the CPU
//!   direct-access state (DAX), whose writes bypass the page cache, have a key. A file with no
//!   key is scanned as if there were no cache: neither asked nor told.
//! - The cache is asked once per file, after the descriptor's stat and before the first byte
//!   is read. A hit is a clean result with `flags.cached` and nothing read. On a miss it may be
//!   asked, still before the first read, whether this scan may be inserted (`admit`).
//! - A result is inserted only when it is clean, raised no event, is not environmental, was
//!   admitted, and the file's closing stat equals its opening one in size, modification time and
//!   change time.
//!
//! Nothing here allocates.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const limits = @import("limits.zig");
const result_mod = @import("result.zig");

pub const CacheKey = extern struct {
    /// The device; on a file system that reports a subvolume (btrfs), mixed with it.
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    /// The birth time where the file system reports one, else 0.
    btime_ns: i64,
    /// `Database.identity()` of the database the file was scanned under.
    db_id: u64,
    options: u64,
};

comptime {
    // No padding: equal keys are equal bytes, so a cache may hash or compare them as bytes.
    std.debug.assert(@sizeOf(CacheKey) == 64);
    std.debug.assert(std.meta.hasUniqueRepresentation(CacheKey));
}

/// What a cache is asked about: a key, and the mount the file is on.
pub const Query = struct {
    key: CacheKey,
    /// `statx`'s mount id: unique within a boot when `mount_unique` (Linux 6.8), else one the
    /// kernel may reuse once the mount is gone.
    mount: u64,
    mount_unique: bool,
    /// True when `statx` reported `STATX_SUBVOL` (required for btrfs mounts, Linux 6.10+).
    has_subvol: bool = false,
};

pub const Cache = struct {
    ctx: *anyopaque,
    /// Whether a clean result was inserted under `q.key`.
    probe: *const fn (ctx: *anyopaque, q: *const Query) bool,
    /// Asked once per miss, with the open file, after the probe and before the first byte is
    /// read. False keeps this scan's result out. Null admits every scan.
    admit: ?*const fn (ctx: *anyopaque, file: Io.File, q: *const Query) bool = null,
    /// Remember that the file under `q.key` scanned clean.
    insert: *const fn (ctx: *anyopaque, q: *const Query) void,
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

/// A descriptor's own stat, and its query when the file can have a key.
pub const Queried = struct {
    stat: Io.File.Stat,
    q: ?Query,
};

/// The stat of `file`'s own descriptor and, when the file can have a key, its query under a
/// database of identity `db_id` and `opts`, from one system call: on Linux one `statx`. Where
/// that call fails or reports too little, and on every other system (D1), the stat is
/// `file.stat`'s and there is no query.
pub fn queryOf(io: Io, file: Io.File, db_id: u64, opts: u64) Io.File.StatError!Queried {
    if (builtin.os.tag == .linux) {
        if (statxOf(file)) |stx| if (Io.Threaded.statFromLinux(&stx)) |st| {
            return .{ .stat = st, .q = fromStatx(&stx, db_id, opts) };
        } else |_| {};
    }
    return .{ .stat = try file.stat(io), .q = null };
}

/// What `queryOf` asks `statx` for: what `Io.File.Stat` needs, and the birth time, the
/// subvolume and the mount id, unique where the kernel has one.
const statx_mask: std.os.linux.STATX = blk: {
    var m = Io.Threaded.linux_statx_request;
    m.BTIME = true;
    m.SUBVOL = true;
    m.MNT_ID = true;
    m.MNT_ID_UNIQUE = true;
    break :blk m;
};

/// `statx` system calls `statxOf` made on this thread, retries included. Test builds only.
threadlocal var statx_calls: if (builtin.is_test) u32 else void = if (builtin.is_test) 0 else {};

fn statxOf(file: Io.File) ?std.os.linux.Statx {
    const linux = std.os.linux;
    var stx = std.mem.zeroes(linux.Statx);
    while (true) {
        if (builtin.is_test) statx_calls += 1;
        switch (linux.errno(linux.statx(file.handle, "", linux.AT.EMPTY_PATH, statx_mask, &stx))) {
            .SUCCESS => return stx,
            .INTR => continue,
            else => return null,
        }
    }
}

/// The query `statx` reported, or null when the file can have no key:
/// - the kernel reported no mount id (before Linux 5.8), which the cache's mount gate needs;
/// - it is not a regular file;
/// - it is in the CPU direct-access state, where stores reach the media without the page cache
///   and no rule about dirty pages or writers can vouch for the bytes;
/// - it lacks a field of the key.
///
/// `dev` is `major << 32 | minor`, or, when the kernel reports a subvolume (btrfs, Linux 6.10),
/// XxHash3 with seed 0 over the major, minor (each 4 bytes) and subvolume (8 bytes), little
/// endian: btrfs gives subvolumes anonymous device numbers that change at remount while their
/// inode numbers repeat across subvolumes, and the subvolume id is fixed and unique within one
/// file system. `btime_ns` is 0 where no birth time is reported.
pub fn fromStatx(stx: *const std.os.linux.Statx, db_id: u64, opts: u64) ?Query {
    const m = stx.mask;
    if (!m.MNT_ID and !m.MNT_ID_UNIQUE) return null;
    if (!(m.TYPE and m.INO and m.SIZE and m.MTIME and m.CTIME)) return null;
    if (stx.mode & std.os.linux.S.IFMT != std.os.linux.S.IFREG) return null;
    if (@as(u64, @bitCast(stx.attributes)) & statx_attr_dax != 0) return null;
    const dev: u64 = if (m.SUBVOL) blk: {
        var b: [16]u8 = undefined;
        std.mem.writeInt(u32, b[0..4], stx.dev_major, .little);
        std.mem.writeInt(u32, b[4..8], stx.dev_minor, .little);
        std.mem.writeInt(u64, b[8..16], stx.subvol, .little);
        break :blk std.hash.XxHash3.hash(0, &b);
    } else (@as(u64, stx.dev_major) << 32) | stx.dev_minor;
    return .{
        .key = .{
            .dev = dev,
            .ino = stx.ino,
            .size = stx.size,
            .mtime_ns = statxNs(stx.mtime),
            .ctime_ns = statxNs(stx.ctime),
            .btime_ns = if (m.BTIME) statxNs(stx.btime) else 0,
            .db_id = db_id,
            .options = opts,
        },
        .mount = stx.mnt_id,
        .mount_unique = m.MNT_ID_UNIQUE,
        .has_subvol = m.SUBVOL,
    };
}

/// The kernel's `STATX_ATTR_DAX` (include/uapi/linux/stat.h), read from `stx_attributes` by
/// value: std's `STATX_ATTR` places every flag from `COMPRESSED` on at the wrong bit, and its
/// `DAX` reads 0x1000, the kernel's `STATX_ATTR_AUTOMOUNT`, which no regular file has.
const statx_attr_dax: u64 = 0x0020_0000;

fn statxNs(t: std.os.linux.statx_timestamp) i64 {
    return clampNs(@as(i96, t.sec) * std.time.ns_per_s + t.nsec);
}

/// Whether `a`, the descriptor's stat a query came from, is the version `b` (the caller's
/// stat) names: the same inode, size, modification and change time. Otherwise the key would
/// name another version than the one the caller's stat bounds the scan by.
pub fn sameVersion(a: Io.File.Stat, b: Io.File.Stat) bool {
    return a.inode == b.inode and a.size == b.size and a.mtime.nanoseconds == b.mtime.nanoseconds and
        a.ctime.nanoseconds == b.ctime.nanoseconds;
}

/// `queryOf` with a query on macOS and Windows too, made as P6.03 made keys there, for tests
/// that exercise the cache on systems it does not trust (D1). Test builds only.
pub fn queryAnywhere(io: Io, file: Io.File, db_id: u64, opts: u64) Io.File.StatError!Queried {
    comptime std.debug.assert(builtin.is_test);
    if (comptime builtin.os.tag.isDarwin()) {
        // One fstat gives the stat, the device and the birth time.
        var st: std.c.Stat = undefined;
        if (std.c.fstat(file.handle, &st) != 0) return .{ .stat = try file.stat(io), .q = null };
        const stat = Io.Threaded.statFromPosix(&st);
        if (stat.kind != .file) return .{ .stat = stat, .q = null };
        const birth = st.birthtime();
        return .{ .stat = stat, .q = .{
            .key = .{
                .dev = @bitCast(@as(i64, st.dev)),
                .ino = bits64(stat.inode),
                .size = stat.size,
                .mtime_ns = clampNs(stat.mtime.nanoseconds),
                .ctime_ns = clampNs(stat.ctime.nanoseconds),
                .btime_ns = clampNs(@as(i96, birth.sec) * std.time.ns_per_s + birth.nsec),
                .db_id = db_id,
                .options = opts,
            },
            .mount = 0,
            .mount_unique = false,
        } };
    }
    if (builtin.os.tag == .windows) {
        const stat = try file.stat(io);
        if (stat.kind != .file) return .{ .stat = stat, .q = null };
        return .{ .stat = stat, .q = .{
            .key = .{
                .dev = volumeSerial(file) orelse return .{ .stat = stat, .q = null },
                .ino = bits64(stat.inode),
                .size = stat.size,
                .mtime_ns = clampNs(stat.mtime.nanoseconds),
                .ctime_ns = clampNs(stat.ctime.nanoseconds),
                .btime_ns = 0,
                .db_id = db_id,
                .options = opts,
            },
            .mount = 0,
            .mount_unique = false,
        } };
    }
    return queryOf(io, file, db_id, opts);
}

/// The volume serial number of the volume `file` is on (Windows), or null.
fn volumeSerial(file: Io.File) ?u64 {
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
/// descriptor's stat and before the first read. With `admit` set it has an admission rule that
/// runs `on_admit` and answers `admit`; null leaves `Cache.admit` null, as P6.03's double was.
const Double = struct {
    hit_all: bool = false,
    probes: u32 = 0,
    admits: u32 = 0,
    inserts: u32 = 0,
    /// `probes` when `admit` was last asked.
    probes_at_admit: u32 = 0,
    last_probe: ?CacheKey = null,
    last_insert: ?CacheKey = null,
    held: [8]CacheKey = undefined,
    held_len: usize = 0,
    on_probe: ?Hook = null,
    admit: ?bool = null,
    on_admit: ?Hook = null,

    const Hook = struct { ctx: *anyopaque, call: *const fn (ctx: *anyopaque) void };

    fn cache(d: *Double) Cache {
        return .{ .ctx = d, .probe = probeFn, .admit = if (d.admit != null) admitFn else null, .insert = insertFn };
    }

    fn probeFn(ctx: *anyopaque, q: *const Query) bool {
        const d: *Double = @ptrCast(@alignCast(ctx));
        const k = &q.key;
        d.probes += 1;
        d.last_probe = k.*;
        if (d.on_probe) |h| h.call(h.ctx);
        if (d.hit_all) return true;
        for (d.held[0..d.held_len]) |*h| if (std.mem.eql(u8, std.mem.asBytes(h), std.mem.asBytes(k))) return true;
        return false;
    }

    fn admitFn(ctx: *anyopaque, _: Io.File, _: *const Query) bool {
        const d: *Double = @ptrCast(@alignCast(ctx));
        d.admits += 1;
        d.probes_at_admit = d.probes;
        if (d.on_admit) |h| h.call(h.ctx);
        return d.admit.?;
    }

    fn insertFn(ctx: *anyopaque, q: *const Query) void {
        const d: *Double = @ptrCast(@alignCast(ctx));
        d.inserts += 1;
        d.last_insert = q.key;
        if (d.held_len < d.held.len) {
            d.held[d.held_len] = q.key;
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

/// A pipeline that makes cache queries on every system with them, macOS and Windows too
/// (`scan.Pipeline`'s `platform` seam), so the hook's tests run there.
fn pipeline(engine: *const scan.Engine, dir: Io.Dir) !*scan.Pipeline {
    const p = try scan.Pipeline.init(testing.allocator, testing.io, engine);
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = dir;
    p.seams.platform = true;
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

test "the query: from the descriptor's own stat, with its device, inode and birth time" {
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
    const qa = try queryAnywhere(io, a, 7, 9);
    const ka = qa.q.?.key;
    const kb = (try queryAnywhere(io, b, 7, 9)).q.?.key;
    // The stat is the descriptor's, the one std gives.
    const sa = try a.stat(io);
    try testing.expect(sameVersion(qa.stat, sa));
    try testing.expectEqual(sa.kind, qa.stat.kind);
    try testing.expectEqual(bits64(sa.inode), ka.ino);
    try testing.expectEqual(sa.size, ka.size);
    try testing.expectEqual(clampNs(sa.mtime.nanoseconds), ka.mtime_ns);
    try testing.expectEqual(clampNs(sa.ctime.nanoseconds), ka.ctime_ns);
    try testing.expectEqual(@as(u64, 7), ka.db_id);
    try testing.expectEqual(@as(u64, 9), ka.options);
    // The device and inode the host checks see (host/sys.zig), the device mixed with the
    // subvolume where the kernel reports one.
    const host = try sys.statAt(tmp.dir, "a.txt", false);
    try testing.expectEqual(host.ino, ka.ino);
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var stx = std.mem.zeroes(linux.Statx);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.statx(a.handle, "", linux.AT.EMPTY_PATH, .{ .BTIME = true, .SUBVOL = true, .MNT_ID = true, .MNT_ID_UNIQUE = true }, &stx)));
        if (stx.mask.SUBVOL) {
            var bytes: [16]u8 = undefined;
            std.mem.writeInt(u32, bytes[0..4], stx.dev_major, .little);
            std.mem.writeInt(u32, bytes[4..8], stx.dev_minor, .little);
            std.mem.writeInt(u64, bytes[8..16], stx.subvol, .little);
            try testing.expectEqual(std.hash.XxHash3.hash(0, &bytes), ka.dev);
        } else try testing.expectEqual(host.dev, ka.dev);
        try testing.expectEqual(if (stx.mask.BTIME) statxNs(stx.btime) else 0, ka.btime_ns);
        // The mount id the kernel gives: its unique one where it has one (Linux 6.8), which
        // it reports in place of the reusable one when both are asked for.
        try testing.expectEqual(stx.mask.MNT_ID_UNIQUE, qa.q.?.mount_unique);
        try testing.expectEqual(stx.mnt_id, qa.q.?.mount);
    } else {
        try testing.expectEqual(host.dev, ka.dev);
        // APFS and HFS+ keep a birth time.
        try testing.expect(ka.btime_ns != 0);
    }
    try testing.expectEqual(ka.dev, kb.dev);
    try testing.expect(ka.ino != kb.ino);
}

/// `testing.io` with a `fileStat` that counts its calls, for counting the stats a function
/// makes through `Io` rather than the calls a caller makes to it.
const CountingIo = struct {
    var calls: u32 = 0;
    var vtable: Io.VTable = undefined;

    fn io() Io {
        vtable = testing.io.vtable.*;
        vtable.fileStat = fileStat;
        calls = 0;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn fileStat(userdata: ?*anyopaque, file: Io.File) Io.File.StatError!Io.File.Stat {
        calls += 1;
        return testing.io.vtable.fileStat(userdata, file);
    }
};

test "queryOf: the stat and the query from one system call, the descriptor's statx on Linux" {
    // The stats `queryOf` makes, counted where they are made: through `Io` (every stat std
    // takes) and by `statxOf` (its own statx).
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.txt", .data = "one" });
    const a = try tmp.dir.openFile(io, "a.txt", .{});
    defer a.close(io);
    statx_calls = 0;
    const qd = try queryOf(CountingIo.io(), a, 7, 9);
    if (builtin.os.tag == .linux) {
        // The stat is statx's own: a second stat could describe another version than the key.
        try testing.expectEqual(@as(u32, 1), statx_calls);
        try testing.expectEqual(@as(u32, 0), CountingIo.calls);
        const k = qd.q.?.key;
        try testing.expectEqual(bits64(qd.stat.inode), k.ino);
        try testing.expectEqual(qd.stat.size, k.size);
        try testing.expectEqual(clampNs(qd.stat.mtime.nanoseconds), k.mtime_ns);
        try testing.expectEqual(clampNs(qd.stat.ctime.nanoseconds), k.ctime_ns);
    } else {
        // No query elsewhere (D1), and the one stat std gives.
        try testing.expectEqual(@as(?Query, null), qd.q);
        try testing.expectEqual(@as(u32, 1), CountingIo.calls);
    }
    try testing.expect(sameVersion(qd.stat, try a.stat(io)));
}

test "fromStatx: no key without a mount id, for a file that is not regular, in DAX, or short of a field" {
    const linux = std.os.linux;
    var stx = std.mem.zeroes(linux.Statx);
    stx.mask = .{ .TYPE = true, .MODE = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true, .NLINK = true, .MNT_ID = true };
    stx.mode = linux.S.IFREG | 0o644;
    stx.ino = 77;
    stx.size = 5;
    stx.mtime = .{ .sec = 10, .nsec = 1, .__pad1 = 0 };
    stx.ctime = .{ .sec = 11, .nsec = 2, .__pad1 = 0 };
    stx.btime = .{ .sec = 9, .nsec = 3, .__pad1 = 0 };
    stx.dev_major = 259;
    stx.dev_minor = 3;
    stx.mnt_id = 42;
    stx.subvol = 256;
    const q = fromStatx(&stx, 7, 9).?;
    const want: CacheKey = .{ .dev = 259 << 32 | 3, .ino = 77, .size = 5, .mtime_ns = 10_000_000_001, .ctime_ns = 11_000_000_002, .btime_ns = 0, .db_id = 7, .options = 9 };
    try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&q.key)));
    try testing.expectEqual(@as(u64, 42), q.mount);
    try testing.expect(!q.mount_unique);

    // The birth time where it is reported; the unique mount id where it is.
    var s = stx;
    s.mask.BTIME = true;
    try testing.expectEqual(@as(i64, 9_000_000_003), fromStatx(&s, 7, 9).?.key.btime_ns);
    s = stx;
    s.mask.MNT_ID = false;
    s.mask.MNT_ID_UNIQUE = true;
    try testing.expect(fromStatx(&s, 7, 9).?.mount_unique);

    // A subvolume is mixed into the device: two subvolumes of one file system, whose inode
    // numbers repeat, have two devices.
    s = stx;
    s.mask.SUBVOL = true;
    const sub = fromStatx(&s, 7, 9).?.key;
    try testing.expect(sub.dev != want.dev);
    s.subvol = 257;
    try testing.expect(fromStatx(&s, 7, 9).?.key.dev != sub.dev);
    try testing.expectEqual(want.ino, sub.ino);
    // The device stays in the mix: one subvolume id on two file systems (btrfs's top level is
    // 5 on every one) has two devices.
    s.subvol = 256;
    s.dev_minor += 1;
    try testing.expect(fromStatx(&s, 7, 9).?.key.dev != sub.dev);
    s.dev_minor -= 1;
    s.dev_major += 1;
    try testing.expect(fromStatx(&s, 7, 9).?.key.dev != sub.dev);

    // No key: no mount id (before Linux 5.8), DAX, not a regular file, a field missing.
    s = stx;
    s.mask.MNT_ID = false;
    try testing.expectEqual(@as(?Query, null), fromStatx(&s, 7, 9));
    s = stx;
    s.attributes = @bitCast(statx_attr_dax);
    try testing.expectEqual(@as(?Query, null), fromStatx(&s, 7, 9));
    // The kernel's DAX bit, not std's `STATX_ATTR.DAX`, which is the kernel's automount bit (a
    // directory's, so a regular file that has it still has a key).
    s = stx;
    s.attributes = @bitCast(@as(u64, 0x1000));
    try testing.expect(fromStatx(&s, 7, 9) != null);
    for ([_]u16{ linux.S.IFDIR, linux.S.IFCHR, linux.S.IFBLK, linux.S.IFIFO, linux.S.IFLNK, linux.S.IFSOCK }) |kind| {
        s = stx;
        s.mode = kind | 0o644;
        try testing.expectEqual(@as(?Query, null), fromStatx(&s, 7, 9));
    }
    inline for (.{ "TYPE", "INO", "SIZE", "MTIME", "CTIME" }) |name| {
        s = stx;
        @field(s.mask, name) = false;
        try testing.expectEqual(@as(?Query, null), fromStatx(&s, 7, 9));
    }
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
    try testing.expectEqual(engine.database.identity(), k.db_id);
    // Above 48 bits too, so a key that cut the identity short would differ here.
    try testing.expect(k.db_id >> 48 != 0);
    try testing.expectEqual(options(p.limits, false, false, layerscan.max_depth), k.options);

    // Unchanged, the same file hits; under other limits or with PUA reported it does not.
    const file = try tmp.dir.openFile(io, "clean.txt", .{});
    defer file.close(io);
    // The device and birth time are the descriptor's (tested above, with the subvolume).
    const own = (try queryAnywhere(io, file, k.db_id, k.options)).q.?.key;
    try testing.expect(std.mem.eql(u8, std.mem.asBytes(&own), std.mem.asBytes(&k)));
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
    try testing.expectEqual(two.database.identity(), d.last_probe.?.db_id);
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

/// Changes a file when the cache is asked about it: after the descriptor's stat, before the
/// read.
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

test "a name replaced between the caller's stat and its open: the cache is not asked, and the new bytes are found" {
    // Finding H3: a key from the caller's stat would name the old inode's version while the
    // descriptor reads the new one, and a hit would be a clean result for bytes never read.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const eicar = builtin_rules.eicar;
    const old = try plain(gpa, eicar.len);
    defer gpa.free(old);
    try tmp.dir.writeFile(io, .{ .sub_path = "n.com", .data = old });
    const before = try tmp.dir.statFile(io, "n.com", .{});
    // EICAR of the same length and modification time, renamed over the name.
    try tmp.dir.writeFile(io, .{ .sub_path = "t.tmp", .data = eicar });
    {
        const t = try tmp.dir.openFile(io, "t.tmp", .{ .mode = .read_write });
        defer t.close(io);
        try t.setTimestamps(io, .{ .modify_timestamp = .{ .new = before.mtime } });
    }
    try tmp.dir.rename("t.tmp", tmp.dir, "n.com", io);
    const file = try tmp.dir.openFile(io, "n.com", .{});
    defer file.close(io);
    var d: Double = .{ .hit_all = true };
    const r = p.scanFileCached(file, before, "n.com", d.cache());
    try testing.expectEqual(@as(u32, 0), d.probes);
    try testing.expectEqual(@as(u32, 0), d.inserts);
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expect(!r.flags.cached);
    // The same descriptor with its own stat is asked.
    _ = p.scanFileCached(file, try file.stat(io), "n.com", d.cache());
    try testing.expectEqual(@as(u32, 1), d.probes);
}

test "a caller's stat of another version of the same inode: the cache is not asked" {
    // The caller's stat bounds the scan; a key from a descriptor that has since grown, been
    // written or been touched names another version than the one that stat names.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "v.txt", .data = "one version\n" });
    const file = try tmp.dir.openFile(io, "v.txt", .{});
    defer file.close(io);
    const st = try file.stat(io);
    const Field = enum { inode, size, mtime, ctime };
    inline for (@typeInfo(Field).@"enum".field_names) |name| {
        var stale = st;
        switch (@field(Field, name)) {
            .inode => stale.inode +%= 1,
            .size => stale.size -= 1,
            .mtime => stale.mtime.nanoseconds -= 1,
            .ctime => stale.ctime.nanoseconds -= 1,
        }
        try testing.expect(!sameVersion(st, stale));
        var d: Double = .{ .hit_all = true, .admit = true };
        const r = p.scanFileCached(file, stale, "v.txt", d.cache());
        try testing.expectEqual(@as(u32, 0), d.probes);
        try testing.expectEqual(@as(u32, 0), d.admits);
        try testing.expectEqual(@as(u32, 0), d.inserts);
        try testing.expect(!r.flags.cached);
    }
    // The same version is asked.
    var d: Double = .{ .hit_all = true };
    try testing.expect(p.scanFileCached(file, st, "v.txt", d.cache()).flags.cached);
    try testing.expectEqual(@as(u32, 1), d.probes);
}

test "two databases with one db_version: a file clean under the first is found under the second" {
    // Finding C4: `db_version` is the compiling caller's choice, and library callers and tests
    // pass 1.
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const marker = "ZAVSECONDDATABASE";
    var one = try testEngine(tmp.dir, "one.zavdb", 1, &.{});
    defer one.close(gpa);
    var two = try testEngine(tmp.dir, "two.zavdb", 1, &.{.{ "two.ndb", std.fmt.comptimePrint("Test.Two:0:*:{x}\n", .{marker}) }});
    defer two.close(gpa);
    try testing.expectEqual(one.database.header().db_version, two.database.header().db_version);
    try testing.expect(one.database.identity() != two.database.identity());
    const p1 = try pipeline(&one, tmp.dir);
    defer p1.deinit();
    const p2 = try pipeline(&two, tmp.dir);
    defer p2.deinit();
    var d: Double = .{};
    const data = "text the second database knows: " ++ marker ++ "\n";
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p1, tmp.dir, "t.txt", data, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    const file = try tmp.dir.openFile(testing.io, "t.txt", .{});
    defer file.close(testing.io);
    const st = try file.stat(testing.io);
    try testing.expect(p1.scanFileCached(file, st, "t.txt", d.cache()).flags.cached);
    const r = p2.scanFileCached(file, st, "t.txt", d.cache());
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expectEqualStrings("Test.Two", r.nameText());
    try testing.expectEqual(@as(u32, 3), d.probes);
}

/// Writes EICAR over the start of a file when the cache's admission rule runs.
const Overwrite = struct {
    file: Io.File,

    fn call(ctx: *anyopaque) void {
        const o: *Overwrite = @ptrCast(@alignCast(ctx));
        o.file.writePositionalAll(testing.io, builtin_rules.eicar, 0) catch unreachable;
    }
};

test "admit: asked once per miss, after the probe and before the first read; never on a hit; false keeps a clean result out" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    const data = try plain(gpa, builtin_rules.eicar.len);
    defer gpa.free(data);

    // Before the read: what the rule's hook writes is what the scan reads.
    {
        try tmp.dir.writeFile(io, .{ .sub_path = "w.com", .data = data });
        const file = try tmp.dir.openFile(io, "w.com", .{ .mode = .read_write });
        defer file.close(io);
        var o: Overwrite = .{ .file = file };
        var d: Double = .{ .admit = true, .on_admit = .{ .ctx = &o, .call = Overwrite.call } };
        const r = p.scanFileCached(file, try file.stat(io), "w.com", d.cache());
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqual(@as(u32, 1), d.probes);
        try testing.expectEqual(@as(u32, 1), d.admits);
        try testing.expectEqual(@as(u32, 1), d.probes_at_admit);
        try testing.expectEqual(@as(u32, 0), d.inserts);
    }

    // Refused: clean, not inserted. Admitted: inserted. A hit: not asked.
    var d: Double = .{ .admit = false };
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(p, tmp.dir, "c.txt", data, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.admits);
    try testing.expectEqual(@as(u32, 0), d.inserts);
    const file = try tmp.dir.openFile(io, "c.txt", .{});
    defer file.close(io);
    const st = try file.stat(io);
    try testing.expect(!p.scanFileCached(file, st, "c.txt", d.cache()).flags.cached);
    try testing.expectEqual(@as(u32, 2), d.admits);
    d.admit = true;
    try testing.expectEqual(result_mod.Verdict.clean, p.scanFileCached(file, st, "c.txt", d.cache()).verdict);
    try testing.expectEqual(@as(u32, 3), d.admits);
    try testing.expectEqual(@as(u32, 1), d.inserts);
    try testing.expect(p.scanFileCached(file, st, "c.txt", d.cache()).flags.cached);
    try testing.expectEqual(@as(u32, 3), d.admits);
    try testing.expectEqual(@as(u32, 4), d.probes);

    // A result the rule admitted is still kept out when it is not insertable.
    d = .{ .admit = true };
    try testing.expectEqual(result_mod.Verdict.found, (try scanWritten(p, tmp.dir, "e.com", builtin_rules.eicar, d.cache())).verdict);
    try testing.expectEqual(@as(u32, 1), d.admits);
    try testing.expectEqual(@as(u32, 0), d.inserts);
}

test "scanFileStat: one stat for the opening stat and the query, and scanFile's result" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    // The stats a scan makes. On Linux the system calls themselves: `statxOf`'s statx and every
    // stat std takes through the pipeline's `Io`. Elsewhere only the pipeline's own count
    // (`seams.stats`), as `queryAnywhere` stats there with libc's `fstat`.
    const own_io = p.io;
    p.io = CountingIo.io();
    defer p.io = own_io;
    const Stats = struct {
        fn reset(pp: *scan.Pipeline) void {
            pp.seams.stats = 0;
            CountingIo.calls = 0;
            statx_calls = 0;
        }
        fn expect(pp: *scan.Pipeline, statx: u32, others: u32) !void {
            if (builtin.os.tag == .linux) {
                try testing.expectEqual(statx, statx_calls);
                try testing.expectEqual(others, CountingIo.calls);
            }
            try testing.expectEqual(statx + others, pp.seams.stats);
        }
    };
    const big = try plain(gpa, 2 * 1024 * 1024);
    defer gpa.free(big);
    for ([_]struct { []const u8, []const u8 }{
        .{ "clean.txt", "nothing in here\n" },
        .{ "eicar.com", builtin_rules.eicar },
        .{ "big.bin", big },
    }) |case| {
        try tmp.dir.writeFile(io, .{ .sub_path = case[0], .data = case[1] });
        const file = try tmp.dir.openFile(io, case[0], .{});
        defer file.close(io);
        const want = p.scanFile(file, try file.stat(io), case[0]);
        // Without a cache: the opening stat and the closing one.
        Stats.reset(p);
        const none = try p.scanFileStat(file, case[0], null);
        try Stats.expect(p, 0, 2);
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&none)));
        // A miss: the query, which is the opening stat too, and the closing stat.
        var d: Double = .{};
        Stats.reset(p);
        const miss = try p.scanFileStat(file, case[0], d.cache());
        try Stats.expect(p, 1, 1);
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&miss)));
        try testing.expectEqual(@as(u32, 1), d.probes);
        try testing.expectEqual(@as(u32, if (want.verdict == .clean) 1 else 0), d.inserts);
        // The key is the one `scanFileCached` makes from the same descriptor.
        const k = d.last_probe.?;
        _ = p.scanFileCached(file, try file.stat(io), case[0], d.cache());
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&k), std.mem.asBytes(&d.last_probe.?)));
        // A hit: the query alone.
        d = .{ .hit_all = true };
        Stats.reset(p);
        try testing.expect((try p.scanFileStat(file, case[0], d.cache())).flags.cached);
        try Stats.expect(p, 1, 0);
    }
}

test "only Linux makes keys: elsewhere the cache is never asked, and the result is scanFile's" {
    // P6.04 decision D1. The other tests here make keys on macOS and Windows through the
    // pipeline's `platform` seam; this one runs without it.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "c.zavdb", 1, &.{});
    defer engine.close(gpa);
    const p = try pipeline(&engine, tmp.dir);
    defer p.deinit();
    p.seams.platform = false;
    try tmp.dir.writeFile(io, .{ .sub_path = "e.com", .data = builtin_rules.eicar });
    const file = try tmp.dir.openFile(io, "e.com", .{});
    defer file.close(io);
    const st = try file.stat(io);
    const want = p.scanFile(file, st, "e.com");
    var d: Double = .{ .hit_all = true, .admit = true };
    const r = p.scanFileCached(file, st, "e.com", d.cache());
    const by_stat = try p.scanFileStat(file, "e.com", d.cache());
    if (builtin.os.tag == .linux) {
        try testing.expectEqual(@as(u32, 2), d.probes);
        try testing.expect(r.flags.cached and by_stat.flags.cached);
    } else {
        try testing.expectEqual(@as(u32, 0), d.probes);
        try testing.expectEqual(@as(u32, 0), d.admits);
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&r)));
        try testing.expect(std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&by_stat)));
    }
}

test "queryAnywhere: one device for the files of one volume, on Windows its serial number" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.bin", .data = "alpha" });
    try tmp.dir.writeFile(io, .{ .sub_path = "b.bin", .data = "beta" });
    const fa = try tmp.dir.openFile(io, "a.bin", .{});
    defer fa.close(io);
    const fb = try tmp.dir.openFile(io, "b.bin", .{});
    defer fb.close(io);
    const ka = ((try queryAnywhere(io, fa, 7, 0)).q orelse return error.TestUnexpectedResult).key;
    const kb = ((try queryAnywhere(io, fb, 7, 0)).q orelse return error.TestUnexpectedResult).key;
    try testing.expectEqual(ka.dev, kb.dev);
    try testing.expect(ka.ino != kb.ino);
    try testing.expectEqual(@as(u64, 5), ka.size);
    if (builtin.os.tag == .windows) try testing.expectEqual(volumeSerial(fa) orelse return error.TestUnexpectedResult, ka.dev);
}
