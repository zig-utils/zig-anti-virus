//! File digest cache keyed by (device, inode) and validated by size, mtime and ctime, so a deep
//! scan does not hash an unchanged file twice. ctime is in the key because it changes on every
//! metadata or content change and cannot be set from userspace, unlike mtime.
//!
//! On disk: a 16-byte header (`ZAVFC\0\r\n`, version, count) and fixed 112-byte records. A file
//! that fails any check is ignored and rebuilt, never trusted partially.
const std = @import("std");
const sys = @import("sys.zig");
const Host = @import("host.zig").Host;
const engine_cache = @import("../engine/cache.zig");
const scan_cache = @import("../engine/scan_cache.zig");

pub const Algo = enum(u8) { md5 = 1, sha1 = 2, sha256 = 3, sha384 = 4, sha512 = 5 };

pub const magic = "ZAVFC\x00\r\n".*;
pub const version: u32 = 1;
pub const max_records = 4 * 1024 * 1024;

pub const Record = extern struct {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    algo: u8,
    len: u8,
    _pad: [6]u8 = @splat(0),
    digest: [64]u8,
};

comptime {
    std.debug.assert(@sizeOf(Record) == 112);
}

const Key = struct { dev: u64, ino: u64, algo: u8 };

pub const Cache = struct {
    gpa: std.mem.Allocator,
    map: std.AutoHashMapUnmanaged(Key, Record) = .empty,
    /// Optional shared persisted engine seqlock cache (`scan-cache.zavc`) for host-check verdicts
    /// stored under separate `flag_host_check_clean` / `flag_host_integrity_ok` bits.
    engine_cache: ?*engine_cache.ScanCache = null,
    hits: u64 = 0,
    misses: u64 = 0,
    bytes_read: u64 = 0,
    bytes_skipped: u64 = 0,
    dirty: bool = false,

    pub fn init(gpa: std.mem.Allocator) Cache {
        return .{ .gpa = gpa };
    }

    pub fn attachEngineCache(c: *Cache, sc: *engine_cache.ScanCache) void {
        c.engine_cache = sc;
    }

    /// The engine-cache key of a host check of `st`: no birth time and no database (`db_id`
    /// 0), the check named by `options`. Host entries stay apart from malware ones by their flag
    /// bits and by `options`.
    pub fn hostCacheKey(st: sys.Stat, check_tag: u64) scan_cache.CacheKey {
        return .{
            .dev = st.dev,
            .ino = st.ino,
            .size = st.size,
            .mtime_ns = clampNs(st.mtime_ns),
            .ctime_ns = clampNs(st.ctime_ns),
            .btime_ns = 0,
            .db_id = 0,
            .options = check_tag,
        };
    }

    /// Ask the shared persisted engine cache whether `st` was previously checked clean under
    /// `check_tag` (with separate host-check verdict bits, never colliding with malware verdicts).
    pub fn isHostClean(c: *const Cache, st: sys.Stat, check_tag: u64) bool {
        const sc = c.engine_cache orelse return false;
        const key = hostCacheKey(st, check_tag);
        return sc.probeHost(&key, engine_cache.flag_host_check_clean);
    }

    /// Record a host-check clean result for `st` into the shared persisted engine cache.
    pub fn markHostClean(c: *Cache, st: sys.Stat, check_tag: u64) void {
        const sc = c.engine_cache orelse return;
        const key = hostCacheKey(st, check_tag);
        sc.insertHost(&key, engine_cache.flag_host_check_clean);
    }

    /// Record a verified package/integrity digest match for `st` into the shared persisted
    /// engine cache. Callers MUST only invoke this after the computed digest matches the
    /// expected reference digest.
    pub fn markHostIntegrityOk(c: *Cache, st: sys.Stat, check_tag: u64) void {
        const sc = c.engine_cache orelse return;
        const key = hostCacheKey(st, check_tag);
        sc.insertHost(&key, engine_cache.flag_host_check_clean | engine_cache.flag_host_integrity_ok);
    }

    /// Ask whether `st` was previously verified as integrity-ok under `check_tag`.
    pub fn isHostIntegrityOk(c: *const Cache, st: sys.Stat, check_tag: u64) bool {
        const sc = c.engine_cache orelse return false;
        const key = hostCacheKey(st, check_tag);
        return sc.probeHost(&key, engine_cache.flag_host_integrity_ok);
    }

    pub fn deinit(c: *Cache) void {
        c.map.deinit(c.gpa);
    }

    fn clampNs(ns: i128) i64 {
        return @intCast(std.math.clamp(ns, std.math.minInt(i64), std.math.maxInt(i64)));
    }

    pub fn lookup(c: *Cache, st: sys.Stat, algo: Algo) ?[]const u8 {
        const r = c.map.getPtr(.{ .dev = st.dev, .ino = st.ino, .algo = @backingInt(algo) }) orelse {
            c.misses += 1;
            return null;
        };
        if (r.size != st.size or r.mtime_ns != clampNs(st.mtime_ns) or r.ctime_ns != clampNs(st.ctime_ns)) {
            c.misses += 1;
            return null;
        }
        c.hits += 1;
        return r.digest[0..r.len];
    }

    pub fn store(c: *Cache, st: sys.Stat, algo: Algo, digest: []const u8) !void {
        if (digest.len > 64) return;
        var r: Record = .{ .dev = st.dev, .ino = st.ino, .size = st.size, .mtime_ns = clampNs(st.mtime_ns), .ctime_ns = clampNs(st.ctime_ns), .algo = @backingInt(algo), .len = @intCast(digest.len), .digest = @splat(0) };
        @memcpy(r.digest[0..digest.len], digest);
        try c.map.put(c.gpa, .{ .dev = st.dev, .ino = st.ino, .algo = r.algo }, r);
        c.dirty = true;
    }

    /// Load a cache file; a missing or malformed file leaves the cache empty.
    pub fn load(c: *Cache, io: std.Io, dir: std.Io.Dir, name: []const u8) !void {
        const bytes = dir.readFileAlloc(io, name, c.gpa, .limited(16 + max_records * @sizeOf(Record))) catch return;
        defer c.gpa.free(bytes);
        try c.loadBytes(bytes);
    }

    pub fn loadBytes(c: *Cache, bytes: []const u8) !void {
        if (bytes.len < 16 or !std.mem.eql(u8, bytes[0..8], &magic)) return;
        if (std.mem.readInt(u32, bytes[8..12], .little) != version) return;
        const count = std.mem.readInt(u32, bytes[12..16], .little);
        if (count > max_records or 16 + @as(usize, count) * @sizeOf(Record) != bytes.len) return;
        try c.map.ensureTotalCapacity(c.gpa, count);
        for (0..count) |i| {
            var r: Record = undefined;
            @memcpy(std.mem.asBytes(&r), bytes[16 + i * @sizeOf(Record) ..][0..@sizeOf(Record)]);
            if (r.len > 64 or r.algo == 0 or r.algo > 5) continue;
            c.map.putAssumeCapacity(.{ .dev = r.dev, .ino = r.ino, .algo = r.algo }, r);
        }
    }

    /// Write the cache atomically (temp file and rename).
    pub fn save(c: *Cache, io: std.Io, dir: std.Io.Dir, name: []const u8) !void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(c.gpa);
        try c.serialize(&buf);
        var tmp_name_buf: [256]u8 = undefined;
        const tmp_name = try std.fmt.bufPrint(&tmp_name_buf, "{s}.tmp", .{name});
        try dir.writeFile(io, .{ .sub_path = tmp_name, .data = buf.items });
        try dir.rename(tmp_name, dir, name, io);
        c.dirty = false;
    }

    pub fn serialize(c: *Cache, out: *std.ArrayList(u8)) !void {
        const count: u32 = @intCast(@min(c.map.count(), max_records));
        try out.appendSlice(c.gpa, &magic);
        try out.appendSlice(c.gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, version)));
        try out.appendSlice(c.gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, count)));
        var it = c.map.valueIterator();
        var n: u32 = 0;
        while (it.next()) |r| : (n += 1) {
            if (n == count) break;
            try out.appendSlice(c.gpa, std.mem.asBytes(r));
        }
    }
};

pub fn digestLen(algo: Algo) usize {
    return switch (algo) {
        .md5 => 16,
        .sha1 => 20,
        .sha256 => 32,
        .sha384 => 48,
        .sha512 => 64,
    };
}

/// Stat an already-opened file descriptor into `sys.Stat` so cache keys come from the opened
/// file itself rather than a pre-open path stat that could race a replacement.
fn fstatOpened(io: std.Io, file: std.Io.File) !sys.Stat {
    const builtin = @import("builtin");
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var stx = std.mem.zeroes(linux.Statx);
        const mask = linux.STATX{ .TYPE = true, .MODE = true, .NLINK = true, .UID = true, .GID = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true };
        while (true) {
            switch (linux.errno(linux.statx(file.handle, "", linux.AT.EMPTY_PATH, mask, &stx))) {
                .SUCCESS => return .{
                    .dev = (@as(u64, stx.dev_major) << 32) | stx.dev_minor,
                    .ino = stx.ino,
                    .nlink = stx.nlink,
                    .mode = stx.mode,
                    .uid = stx.uid,
                    .gid = stx.gid,
                    .size = stx.size,
                    .mtime_ns = @as(i128, stx.mtime.sec) * std.time.ns_per_s + stx.mtime.nsec,
                    .ctime_ns = @as(i128, stx.ctime.sec) * std.time.ns_per_s + stx.ctime.nsec,
                },
                .INTR => continue,
                else => break,
            }
        }
    } else if (builtin.os.tag == .macos) {
        var raw: std.c.Stat = undefined;
        if (std.c.fstat(file.handle, &raw) == 0) {
            const st = std.Io.Threaded.statFromPosix(&raw);
            return .{
                .dev = @bitCast(@as(i64, raw.dev)),
                .ino = @intCast(st.inode),
                .nlink = @intCast(raw.nlink),
                .mode = @intCast(raw.mode),
                .uid = raw.uid,
                .gid = raw.gid,
                .size = st.size,
                .mtime_ns = st.mtime.nanoseconds,
                .ctime_ns = st.ctime.nanoseconds,
            };
        }
    }
    const st = try file.stat(io);
    return .{
        .dev = 0,
        .ino = @intCast(st.inode),
        .nlink = st.nlink,
        .mode = 0o100644,
        .uid = 0,
        .gid = 0,
        .size = st.size,
        .mtime_ns = st.mtime.nanoseconds,
        .ctime_ns = st.ctime.nanoseconds,
    };
}

/// Hash a file under the host root with `algo`, through the cache when given. Opens the file
/// first and keys the cache from the opened descriptor's own stat (P6.40), verifying the
/// closing stat matches before storing. Never records `flag_host_integrity_ok` here; callers
/// call `Cache.markHostIntegrityOk` only after the digest matches the expected value.
pub fn digestFile(h: Host, path: []const u8, algo: Algo, cache: ?*Cache, out: *[64]u8) !struct { digest: []const u8, cached: bool, stat: sys.Stat } {
    var file = try h.root.openFile(h.io, Host.rel(path), .{});
    defer file.close(h.io);
    const st = try fstatOpened(h.io, file);
    if (cache) |c| if (c.lookup(st, algo)) |d| {
        c.bytes_skipped +|= st.size;
        @memcpy(out[0..d.len], d);
        return .{ .digest = out[0..d.len], .cached = true, .stat = st };
    };
    var read_buf: [64 * 1024]u8 = undefined;
    var reader = file.reader(h.io, &read_buf);
    var total_read: u64 = 0;
    const len = digestLen(algo);
    switch (algo) {
        inline else => |a| {
            const H = switch (a) {
                .md5 => std.crypto.hash.Md5,
                .sha1 => std.crypto.hash.Sha1,
                .sha256 => std.crypto.hash.sha2.Sha256,
                .sha384 => std.crypto.hash.sha2.Sha384,
                .sha512 => std.crypto.hash.sha2.Sha512,
            };
            var hasher = H.init(.{});
            while (true) {
                const chunk = reader.interface.peekGreedy(1) catch |e| switch (e) {
                    error.EndOfStream => break,
                    error.ReadFailed => return reader.err.?,
                };
                hasher.update(chunk);
                total_read += chunk.len;
                reader.interface.toss(chunk.len);
            }
            hasher.final(out[0..H.digest_length]);
        },
    }
    const end_st = fstatOpened(h.io, file) catch st;
    const unchanged = end_st.ino == st.ino and end_st.size == st.size and
        end_st.mtime_ns == st.mtime_ns and end_st.ctime_ns == st.ctime_ns;
    if (cache) |c| {
        c.bytes_read +|= total_read;
        if (unchanged) {
            try c.store(st, algo, out[0..len]);
        }
    }
    return .{ .digest = out[0..len], .cached = false, .stat = st };
}

test "cache hits only while size, mtime and ctime are unchanged, and survives a round trip" {
    const gpa = std.testing.allocator;
    const Fixture = @import("host.zig").Fixture;
    var fx = try Fixture.init();
    defer fx.deinit();
    try fx.file("/usr/bin/tool", "hello");
    const h = fx.host(.linux);
    var c = Cache.init(gpa);
    defer c.deinit();
    var out: [64]u8 = undefined;
    const first = try digestFile(h, "/usr/bin/tool", .sha256, &c, &out);
    try std.testing.expect(!first.cached);
    var want: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("hello", &want, .{});
    try std.testing.expectEqualSlices(u8, &want, first.digest);
    const second = try digestFile(h, "/usr/bin/tool", .sha256, &c, &out);
    try std.testing.expect(second.cached);
    try std.testing.expectEqual(@as(u64, 1), c.hits);

    // A different size invalidates.
    var st = second.stat;
    st.size += 1;
    try std.testing.expect(c.lookup(st, .sha256) == null);
    st = second.stat;
    st.ctime_ns += 1;
    try std.testing.expect(c.lookup(st, .sha256) == null);
    try std.testing.expect(c.lookup(second.stat, .md5) == null);

    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try c.serialize(&bytes);
    var back = Cache.init(gpa);
    defer back.deinit();
    try back.loadBytes(bytes.items);
    try std.testing.expectEqualSlices(u8, &want, back.lookup(second.stat, .sha256).?);
    // Truncated or foreign files load as empty.
    var bad = Cache.init(gpa);
    defer bad.deinit();
    try bad.loadBytes(bytes.items[0 .. bytes.items.len - 1]);
    try std.testing.expectEqual(@as(u32, 0), bad.map.count());
}

test "host_cache P7.10: shared engine scan cache isolates host vs malware verdict bits and cuts repeat read bytes >= 95%" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Fixture = @import("host.zig").Fixture;

    var fx = try Fixture.init();
    defer fx.deinit();
    var state = std.testing.tmpDir(.{});
    defer state.cleanup();

    // Create 16 files of 4 KiB each (64 KiB total).
    var body: [4096]u8 = @splat('H');
    var paths: [16][32]u8 = undefined;
    var path_lens: [16]usize = undefined;
    for (0..16) |i| {
        const p = std.fmt.bufPrint(&paths[i], "/usr/bin/host_bin_{d:0>2}", .{i}) catch unreachable;
        path_lens[i] = p.len;
        body[0] = @intCast('A' + i);
        try fx.file(p, &body);
    }

    const h = fx.host(.linux);

    // Virtual clock 60s in the future so freshly created fixture files pass the 2s racy rule.
    var future_now: i64 = engine_cache.wallClockNs() + 60 * std.time.ns_per_s;
    const Clock = struct {
        fn now(ctx: ?*anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ctx.?))).*;
        }
    };
    var sc = try engine_cache.ScanCache.open(io, state.dir, "scan-cache.zavc", .{
        .bucket_count = 64,
        .now_ns_fn = Clock.now,
        .now_ns_ctx = &future_now,
        .allow_non_linux_for_test = true,
        .allow_mount_for_test = true,
    });
    defer sc.close();

    // Run 1: cold deep host scan reads all 64 KiB and populates both file_cache and scan-cache.zavc.
    var first_read: u64 = 0;
    {
        var c1 = Cache.init(gpa);
        defer c1.deinit();
        c1.attachEngineCache(&sc);
        var out: [64]u8 = undefined;
        for (0..16) |i| {
            const p = paths[i][0..path_lens[i]];
            const r = try digestFile(h, p, .sha256, &c1, &out);
            try std.testing.expect(!r.cached);
            c1.markHostClean(r.stat, 0x7001);
        }
        first_read = c1.bytes_read;
        try std.testing.expectEqual(@as(u64, 16 * 4096), first_read);
        try c1.save(io, state.dir, "file-cache.zavc");

        // Verify verdict bit isolation: host-clean entry must NOT satisfy malware probe()!
        const st0 = try h.stat(paths[0][0..path_lens[0]], true);
        const host_key = Cache.hostCacheKey(st0, 0x7001);
        try std.testing.expect(sc.probeHost(&host_key, engine_cache.flag_host_check_clean));
        try std.testing.expect(!sc.probe(&host_key));
        // digestFile alone MUST NOT mark flag_host_integrity_ok before the caller verifies a digest match.
        try std.testing.expect(!c1.isHostIntegrityOk(st0, @backingInt(Algo.sha256)));
        c1.markHostIntegrityOk(st0, @backingInt(Algo.sha256));
        try std.testing.expect(c1.isHostIntegrityOk(st0, @backingInt(Algo.sha256)));
        // Inserting malware-clean for the same key preserves both verdict bits.
        sc.insert(&host_key);
        try std.testing.expect(sc.probe(&host_key));
        try std.testing.expect(sc.probeHost(&host_key, engine_cache.flag_host_check_clean));
    }

    // Run 2: reload persisted cache and repeat deep host scan -> 0 bytes read (100% reduction >= 95%).
    {
        var c2 = Cache.init(gpa);
        defer c2.deinit();
        try c2.load(io, state.dir, "file-cache.zavc");
        c2.attachEngineCache(&sc);
        var out: [64]u8 = undefined;
        for (0..16) |i| {
            const p = paths[i][0..path_lens[i]];
            const r = try digestFile(h, p, .sha256, &c2, &out);
            try std.testing.expect(r.cached);
            try std.testing.expect(c2.isHostClean(r.stat, 0x7001));
        }
        try std.testing.expectEqual(@as(u64, 0), c2.bytes_read);
        try std.testing.expectEqual(first_read, c2.bytes_skipped);
        try std.testing.expect(c2.bytes_read * 20 <= first_read); // <= 5% (95%+ reduction)
    }
}

test "a host scan with a state directory opens the engine scan cache on Linux only; elsewhere it runs without one and leaves no file" {
    // `Scan.init` ignores the refusal of `ScanCache.open`, and the checks hash through the
    // digest cache alone. Without it every `zav host` run with a state directory would create
    // and map `scan-cache.zavc` on macOS.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const builtin = @import("builtin");
    const scan = @import("scan.zig");
    const Fixture = @import("host.zig").Fixture;
    var fx = try Fixture.init();
    defer fx.deinit();
    try fx.file("/usr/bin/tool", "hello");
    var state = std.testing.tmpDir(.{});
    defer state.cleanup();

    const Digest = struct {
        var cached: [2]bool = undefined;
        var runs: usize = 0;
        fn run(s: *scan.Scan) anyerror!void {
            var out: [64]u8 = undefined;
            for (&cached) |*c| c.* = (try digestFile(s.host, "/usr/bin/tool", .sha256, &s.file_cache, &out)).cached;
            runs += 1;
        }
    };
    Digest.runs = 0;
    const registry = [_]scan.Check{
        .{ .id = "integrity.digest", .category = .integrity, .tier = .fast, .privilege = .none, .os = .linux, .summary = "", .run = Digest.run },
    };
    var s = scan.Scan.init(gpa, fx.host(.linux), .{ .state_dir = state.dir, .context = .{ .role = .server } });
    defer s.deinit();
    try s.runChecks(&registry);

    // The check ran, hashed the file once and answered from the digest cache the second time,
    // and the digest cache was saved, on every system.
    try std.testing.expectEqual(@as(usize, 1), Digest.runs);
    try std.testing.expectEqual([2]bool{ false, true }, Digest.cached);
    try std.testing.expectEqual(@as(usize, 0), s.coverage.items.len);
    _ = try state.dir.statFile(io, scan.Scan.cache_file, .{});

    if (builtin.os.tag == .linux) {
        try std.testing.expect(s.scan_cache_store != null);
        try std.testing.expect(s.file_cache.engine_cache != null);
        _ = try state.dir.statFile(io, scan.Scan.engine_cache_file, .{});
    } else {
        try std.testing.expect(s.scan_cache_store == null);
        try std.testing.expect(s.file_cache.engine_cache == null);
        try std.testing.expectError(error.FileNotFound, state.dir.statFile(io, scan.Scan.engine_cache_file, .{}));
    }
}
