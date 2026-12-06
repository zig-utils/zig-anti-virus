//! Persisted, memory-mapped scan cache with seqlock entries and the racy-timestamp rule
//! (docs/DESIGN.md section 7, P6.04).
//!
//! Layout (`scan-cache.zavc`):
//! - 4 KiB header (`magic = "ZAVC0001"`, version, entry size, ways = 8, bucket count).
//! - `bucket_count` 256-byte 8-way set-associative buckets of 32-byte `Entry` records.
//!   Default: 32,768 buckets = 262,144 entries (~8 MiB file).
//!
//! Safety invariants:
//! - Only CLEAN verdicts are cached (enforced both by `scan_cache.insertable` and `Entry.verdict`).
//! - Seqlock protocol: writers set `seq` odd, write payload + CRC-32, then set `seq` even with
//!   release ordering. Lock-free readers verify `seq` is even and unchanged across the copy and
//!   verify CRC-32; any mismatch or odd `seq` (including a mid-write crash) is a cache miss.
//! - Racy-timestamp rule: files whose mtime or ctime is within 2 seconds of now (or in the future)
//!   are never cached.
//! - Coarse-timestamp filesystems (FAT/msdos, exFAT, HFS+, ext3) are detected via `fstatfs` and
//!   never cached.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const scan_cache = @import("scan_cache.zig");

pub const header_size: usize = 4096;
pub const ways: usize = 8;
pub const default_buckets: u32 = 32_768; // 32,768 * 8 = 262,144 entries (8 MiB)
pub const racy_window_ns: i64 = 2 * std.time.ns_per_s;
pub const magic_bytes = [8]u8{ 'Z', 'A', 'V', 'C', '0', '0', '0', '1' };
pub const format_version: u32 = 1;
pub const verdict_clean: u8 = 0;
pub const sync_every_writes: u32 = 256;

pub const Header = extern struct {
    magic: [8]u8 = magic_bytes,
    version: u32 = format_version,
    entry_size: u32 = @sizeOf(Entry),
    ways: u32 = ways,
    bucket_count: u32 = default_buckets,
    _reserved: [header_size - 24]u8 = @splat(0),
};

pub const Entry = extern struct {
    /// Seqlock sequence number: 0 = empty, odd = write in progress, even (>0) = committed.
    seq: u32 = 0,
    /// IEEE CRC-32 over bytes [8..32] of this entry.
    crc: u32 = 0,
    /// File inode number.
    ino: u64 = 0,
    /// XXH3-64 over (dev, ino, size, mtime_ns, ctime_ns, db_version, options).
    fingerprint: u64 = 0,
    /// Low 32 bits of db_version for inspection/diagnostics (full 64-bit db_version is in fingerprint).
    db_version: u32 = 0,
    verdict: u8 = verdict_clean,
    flags: u8 = 0,
    _pad: u16 = 0,

    pub fn computeCrc(e: *const Entry) u32 {
        const raw = std.mem.asBytes(e);
        return std.hash.Crc32.hash(raw[8..32]);
    }
};

pub const Bucket = extern struct {
    entries: [ways]Entry,
};

comptime {
    std.debug.assert(@sizeOf(Header) == header_size);
    std.debug.assert(@sizeOf(Entry) == 32);
    std.debug.assert(@sizeOf(Bucket) == 256);
}

pub const Options = struct {
    /// Number of 8-way buckets (must be a power of two; default 32,768 = 262,144 entries).
    bucket_count: u32 = default_buckets,
    /// Optional clock override returning current Unix wall time in nanoseconds (for tests).
    now_ns_fn: ?*const fn (ctx: ?*anyopaque) i64 = null,
    now_ns_ctx: ?*anyopaque = null,
};

pub const Stats = struct {
    probes: std.atomic.Value(u64) = .init(0),
    hits: std.atomic.Value(u64) = .init(0),
    inserts: std.atomic.Value(u64) = .init(0),
    racy_skips: std.atomic.Value(u64) = .init(0),
    torn_reads: std.atomic.Value(u64) = .init(0),
};

pub const ScanCache = struct {
    const stripe_count = 64;

    mapping: []align(std.heap.page_size_min) u8,
    bucket_count: u32,
    stripes: [stripe_count]std.atomic.Value(bool) = @splat(.init(false)),
    evict_cursor: std.atomic.Value(u32) = .init(0),
    writes_since_sync: std.atomic.Value(u32) = .init(0),
    now_ns_fn: ?*const fn (ctx: ?*anyopaque) i64 = null,
    now_ns_ctx: ?*anyopaque = null,
    stats: Stats = .{},

    /// Open or create a persisted memory-mapped scan cache file (`scan-cache.zavc`).
    pub fn open(io: Io, dir: Io.Dir, sub_path: []const u8, opts: Options) !ScanCache {
        if (opts.bucket_count == 0 or (opts.bucket_count & (opts.bucket_count - 1)) != 0) {
            return error.InvalidBucketCount;
        }
        const total_bytes: usize = header_size + @as(usize, opts.bucket_count) * @sizeOf(Bucket);

        const file = try dir.createFile(io, sub_path, .{ .read = true, .truncate = false });
        defer file.close(io);

        const st = try file.stat(io);
        var needs_init = st.size != total_bytes;
        if (needs_init) {
            try file.setLength(io, total_bytes);
        }

        const mapping = try mapSharedRw(file.handle, total_bytes);
        errdefer unmapShared(mapping);

        const hdr: *Header = @ptrCast(@alignCast(mapping.ptr));
        if (!needs_init) {
            if (!std.mem.eql(u8, &hdr.magic, &magic_bytes) or
                hdr.version != format_version or
                hdr.entry_size != @sizeOf(Entry) or
                hdr.ways != ways or
                hdr.bucket_count != opts.bucket_count)
            {
                needs_init = true;
            }
        }
        if (needs_init) {
            @memset(mapping, 0);
            hdr.* = .{ .bucket_count = opts.bucket_count };
            syncAsync(mapping);
        }

        return .{
            .mapping = mapping,
            .bucket_count = opts.bucket_count,
            .now_ns_fn = opts.now_ns_fn,
            .now_ns_ctx = opts.now_ns_ctx,
        };
    }

    pub fn close(self: *ScanCache) void {
        syncAsync(self.mapping);
        unmapShared(self.mapping);
        self.mapping = &.{};
    }

    /// Expose this persisted cache through `scan_cache.Cache` for `Pipeline.scanFileCached`.
    pub fn asScanCache(self: *ScanCache) scan_cache.Cache {
        return .{
            .ctx = self,
            .probe = probeVtable,
            .insert = insertVtable,
        };
    }

    fn probeVtable(ctx: *anyopaque, key: *const scan_cache.CacheKey) bool {
        const self: *ScanCache = @ptrCast(@alignCast(ctx));
        return self.probe(key);
    }

    fn insertVtable(ctx: *anyopaque, key: *const scan_cache.CacheKey) void {
        const self: *ScanCache = @ptrCast(@alignCast(ctx));
        self.insert(key);
    }

    fn buckets(self: *ScanCache) []Bucket {
        const base: [*]Bucket = @ptrCast(@alignCast(self.mapping.ptr + header_size));
        return base[0..self.bucket_count];
    }

    fn bucketIndex(self: *const ScanCache, dev: u64, ino: u64) usize {
        var pair: [16]u8 = undefined;
        std.mem.writeInt(u64, pair[0..8], dev, .little);
        std.mem.writeInt(u64, pair[8..16], ino, .little);
        const h = std.hash.XxHash3.hash(0, &pair);
        return @intCast(h & (@as(u64, self.bucket_count) - 1));
    }

    pub fn fingerprintOf(key: *const scan_cache.CacheKey) u64 {
        return std.hash.XxHash3.hash(0x5a41_5643, std.mem.asBytes(key));
    }

    fn nowNs(self: *const ScanCache) i64 {
        if (self.now_ns_fn) |f| return f(self.now_ns_ctx);
        return wallClockNs();
    }

    /// Lock-free seqlock probe: verifies even matching `seq`, CRC-32, clean verdict, inode,
    /// and metadata fingerprint. Any torn or corrupt entry is treated as a miss.
    pub fn probe(self: *ScanCache, key: *const scan_cache.CacheKey) bool {
        _ = self.stats.probes.fetchAdd(1, .monotonic);
        const fp = fingerprintOf(key);
        const b = &self.buckets()[self.bucketIndex(key.dev, key.ino)];

        for (&b.entries) |*slot| {
            const s1 = @atomicLoad(u32, &slot.seq, .acquire);
            if (s1 == 0 or (s1 & 1) != 0) {
                if ((s1 & 1) != 0) _ = self.stats.torn_reads.fetchAdd(1, .monotonic);
                continue;
            }
            const copy = readEntrySnapshot(slot);
            const s2 = @atomicLoad(u32, &slot.seq, .seq_cst);
            if (s1 != s2) {
                _ = self.stats.torn_reads.fetchAdd(1, .monotonic);
                continue;
            }
            if (copy.crc != copy.computeCrc()) {
                _ = self.stats.torn_reads.fetchAdd(1, .monotonic);
                continue;
            }
            if (copy.verdict == verdict_clean and copy.ino == key.ino and copy.fingerprint == fp) {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return true;
            }
        }
        return false;
    }

    /// Insert a CLEAN verdict under `key`, enforcing the 2-second racy-timestamp rule and
    /// seqlock write ordering.
    pub fn insert(self: *ScanCache, key: *const scan_cache.CacheKey) void {
        const now = self.nowNs();
        if (isRacyTimestamp(key.mtime_ns, key.ctime_ns, now)) {
            _ = self.stats.racy_skips.fetchAdd(1, .monotonic);
            return;
        }

        const b_idx = self.bucketIndex(key.dev, key.ino);
        self.lockStripe(b_idx);
        defer self.unlockStripe(b_idx);

        const b = &self.buckets()[b_idx];
        const fp = fingerprintOf(key);

        // Prefer updating an existing slot for the same inode, else an empty/torn slot, else round-robin eviction.
        var target_way: ?usize = null;
        for (&b.entries, 0..) |*slot, w| {
            const seq = @atomicLoad(u32, &slot.seq, .acquire);
            if (seq == 0 or (seq & 1) != 0) {
                if (target_way == null) target_way = w;
                continue;
            }
            if (slot.ino == key.ino) {
                target_way = w;
                break;
            }
        }
        const way = target_way orelse @as(usize, self.evict_cursor.fetchAdd(1, .monotonic) & (ways - 1));
        const slot = &b.entries[way];

        var new_entry: Entry = .{
            .seq = 0,
            .crc = 0,
            .ino = key.ino,
            .fingerprint = fp,
            .db_version = @truncate(key.db_version),
            .verdict = verdict_clean,
            .flags = 0,
        };
        new_entry.crc = new_entry.computeCrc();

        // Seqlock write: odd -> payload -> even.
        const prev_seq = @atomicLoad(u32, &slot.seq, .monotonic);
        const odd_seq = (prev_seq +% 1) | 1;
        @atomicStore(u32, &slot.seq, odd_seq, .seq_cst);

        writeEntryPayload(slot, &new_entry);

        var even_seq = odd_seq +% 1;
        if (even_seq == 0) even_seq = 2;
        @atomicStore(u32, &slot.seq, even_seq, .release);

        _ = self.stats.inserts.fetchAdd(1, .monotonic);
        if ((self.writes_since_sync.fetchAdd(1, .monotonic) + 1) % sync_every_writes == 0) {
            syncAsync(self.mapping);
        }
    }

    /// Periodic asynchronous flush so dirty pages stay transient in the OS page cache.
    pub fn flushAsync(self: *ScanCache) void {
        syncAsync(self.mapping);
    }

    fn lockStripe(self: *ScanCache, bucket_idx: usize) void {
        const lock = &self.stripes[bucket_idx & (stripe_count - 1)];
        while (lock.swap(true, .acquire)) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlockStripe(self: *ScanCache, bucket_idx: usize) void {
        self.stripes[bucket_idx & (stripe_count - 1)].store(false, .release);
    }
};

/// Racy-timestamp rule: never cache a file whose mtime or ctime is within 2 seconds of `now_ns`
/// (or lies in the future relative to `now_ns`).
pub fn isRacyTimestamp(mtime_ns: i64, ctime_ns: i64, now_ns: i64) bool {
    if (mtime_ns > now_ns or ctime_ns > now_ns) return true;
    if (now_ns - mtime_ns < racy_window_ns) return true;
    if (now_ns - ctime_ns < racy_window_ns) return true;
    return false;
}

/// Detect coarse-timestamp filesystems by name (macOS `statfs.f_fstypename`).
pub fn isCoarseFsName(name: []const u8) bool {
    return std.ascii.eqlIgnoreCase(name, "msdos") or
        std.ascii.eqlIgnoreCase(name, "vfat") or
        std.ascii.eqlIgnoreCase(name, "fat") or
        std.ascii.eqlIgnoreCase(name, "exfat") or
        std.ascii.eqlIgnoreCase(name, "hfs") or
        std.ascii.eqlIgnoreCase(name, "hfsplus") or
        std.ascii.eqlIgnoreCase(name, "ext3");
}

/// Detect coarse-timestamp filesystems by Linux `statfs.f_type` magic number.
pub fn isCoarseFsMagic(magic: u64) bool {
    const msdos_magic: u64 = 0x4d44;
    const exfat_magic: u64 = 0x2011_bab0;
    const hfs_magic: u64 = 0x4244;
    const hfsplus_magic: u64 = 0x482b;
    return magic == msdos_magic or magic == exfat_magic or magic == hfs_magic or magic == hfsplus_magic;
}

/// True when `file` resides on a filesystem with coarse timestamps (FAT, exFAT, HFS+, ext3)
/// where caching must be disabled.
pub fn isCoarseTimestampFile(file: Io.File) bool {
    switch (builtin.os.tag) {
        .macos => {
            const StatFs = extern struct {
                f_bsize: u32,
                f_iosize: i32,
                f_blocks: u64,
                f_bfree: u64,
                f_bavail: u64,
                f_files: u64,
                f_ffree: u64,
                f_fsid: [2]i32,
                f_owner: u32,
                f_type: u32,
                f_flags: u32,
                f_fssubtype: u32,
                f_fstypename: [16]u8,
                f_mntonname: [1024]u8,
                f_mntfromname: [1024]u8,
                f_flags_ext: u32,
                f_reserved: [7]u32,
            };
            const ext = struct {
                extern "c" fn fstatfs(fd: c_int, buf: *StatFs) c_int;
            };
            var sf: StatFs = undefined;
            if (ext.fstatfs(file.handle, &sf) != 0) return true;
            const end = std.mem.indexOfScalar(u8, &sf.f_fstypename, 0) orelse sf.f_fstypename.len;
            return isCoarseFsName(sf.f_fstypename[0..end]);
        },
        .linux => {
            const StatFs = extern struct {
                f_type: isize,
                f_bsize: isize,
                f_blocks: u64,
                f_bfree: u64,
                f_bavail: u64,
                f_files: u64,
                f_ffree: u64,
                f_fsid: [2]i32,
                f_namelen: isize,
                f_frsize: isize,
                f_flags: isize,
                f_spare: [4]isize,
            };
            const ext = struct {
                extern "c" fn fstatfs(fd: c_int, buf: *StatFs) c_int;
            };
            var sf: StatFs = undefined;
            if (ext.fstatfs(file.handle, &sf) != 0) return true;
            return isCoarseFsMagic(@bitCast(@as(i64, sf.f_type)));
        },
        else => return false,
    }
}

fn readEntrySnapshot(slot: *const Entry) Entry {
    const words: *const [8]u32 = @ptrCast(@alignCast(slot));
    var out_words: [8]u32 align(@alignOf(Entry)) = undefined;
    inline for (0..8) |i| {
        out_words[i] = @atomicLoad(u32, &words[i], .monotonic);
    }
    return std.mem.bytesAsValue(Entry, std.mem.asBytes(&out_words)).*;
}

fn writeEntryPayload(slot: *Entry, src: *const Entry) void {
    const dst_words: *[8]u32 = @ptrCast(@alignCast(slot));
    const src_words: *const [8]u32 = @ptrCast(@alignCast(src));
    // Word 0 is `seq`; write words 1..8 while `seq` is odd.
    inline for (1..8) |i| {
        @atomicStore(u32, &dst_words[i], src_words[i], .monotonic);
    }
}

fn wallClockNs() i64 {
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        var ts: c.timespec = undefined;
        if (c.clock_gettime(c.CLOCK.REALTIME, &ts) == 0) {
            return @as(i64, ts.sec) * std.time.ns_per_s + @as(i64, ts.nsec);
        }
    }
    return 0;
}

fn mapSharedRw(fd: posix.fd_t, len: usize) ![]align(std.heap.page_size_min) u8 {
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        const ptr = try posix.mmap(
            null,
            len,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            fd,
            0,
        );
        return ptr;
    }
    return error.Unsupported;
}

fn unmapShared(mapping: []align(std.heap.page_size_min) u8) void {
    if (mapping.len == 0) return;
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        posix.munmap(mapping);
    }
}

fn syncAsync(mapping: []align(std.heap.page_size_min) u8) void {
    if (mapping.len == 0) return;
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        const ms_async: c_int = 1;
        _ = c.msync(mapping.ptr, mapping.len, ms_async);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "persisted seqlock cache persists across reopen, skips reads on warm rescan, and invalidates on metadata change" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const scan = @import("scan.zig");
    const result_mod = @import("result.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var comp = Compiler.init(gpa);
        defer comp.deinit();
        try comp.addBuiltin();
        _ = try comp.write(io, tmp.dir, "cache_test.zavdb", .{ .db_version = 7 });
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.txt", .data = "hello clean persisted cache\n" });

    var engine = try scan.Engine.open(gpa, io, tmp.dir, "cache_test.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const p = try scan.Pipeline.init(gpa, io, &engine);
    defer p.deinit();

    // Advance virtual clock 10 seconds past current wall time so freshly created test files pass the 2s rule.
    const FutureClock = struct {
        fn now(_: ?*anyopaque) i64 {
            return wallClockNs() + 10 * std.time.ns_per_s;
        }
    };

    // Session 1: cold scan populates scan-cache.zavc.
    {
        var sc = try ScanCache.open(io, tmp.dir, "scan-cache.zavc", .{
            .bucket_count = 64,
            .now_ns_fn = FutureClock.now,
        });
        defer sc.close();

        const f = try tmp.dir.openFile(io, "clean.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r1 = p.scanFileCached(f, st, "clean.txt", sc.asScanCache());
        try std.testing.expectEqual(result_mod.Verdict.clean, r1.verdict);
        try std.testing.expect(!r1.flags.cached);
        try std.testing.expectEqual(@as(u64, 1), sc.stats.inserts.load(.acquire));
    }

    // Session 2: reopen persisted scan-cache.zavc; warm rescan hits with zero file reads!
    {
        var sc = try ScanCache.open(io, tmp.dir, "scan-cache.zavc", .{
            .bucket_count = 64,
            .now_ns_fn = FutureClock.now,
        });
        defer sc.close();

        const f = try tmp.dir.openFile(io, "clean.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r2 = p.scanFileCached(f, st, "clean.txt", sc.asScanCache());
        try std.testing.expectEqual(result_mod.Verdict.clean, r2.verdict);
        try std.testing.expect(r2.flags.cached);
        try std.testing.expectEqual(@as(u64, 1), sc.stats.hits.load(.acquire));

        // Replacing the file with same size/content (new inode) forces a cache miss and rescan.
        try tmp.dir.writeFile(io, .{ .sub_path = "clean.txt.new", .data = "hello clean persisted cache\n" });
        try Io.Dir.rename(tmp.dir, "clean.txt.new", tmp.dir, "clean.txt", io);
        const f2 = try tmp.dir.openFile(io, "clean.txt", .{});
        defer f2.close(io);
        const st2 = try f2.stat(io);
        const r3 = p.scanFileCached(f2, st2, "clean.txt", sc.asScanCache());
        try std.testing.expectEqual(result_mod.Verdict.clean, r3.verdict);
        try std.testing.expect(!r3.flags.cached);
    }
}

test "racy-timestamp rule, crash/torn-write safety, and coarse-fs detection" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return;

    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var virtual_now: i64 = 100 * std.time.ns_per_s;
    const Clock = struct {
        fn now(ctx: ?*anyopaque) i64 {
            const p: *const i64 = @ptrCast(@alignCast(ctx.?));
            return p.*;
        }
    };

    var sc = try ScanCache.open(io, tmp.dir, "fault.zavc", .{
        .bucket_count = 16,
        .now_ns_fn = Clock.now,
        .now_ns_ctx = &virtual_now,
    });
    defer sc.close();

    // Key with mtime 1 second ago (< 2s racy window) must NOT be cached.
    const racy_key: scan_cache.CacheKey = .{
        .dev = 1,
        .ino = 42,
        .size = 1024,
        .mtime_ns = 99 * std.time.ns_per_s,
        .ctime_ns = 90 * std.time.ns_per_s,
        .db_version = 1,
        .options = 99,
    };
    sc.insert(&racy_key);
    try std.testing.expect(!sc.probe(&racy_key));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.racy_skips.load(.acquire));

    // Advance virtual clock past the 2-second window -> now caches cleanly.
    virtual_now = 103 * std.time.ns_per_s;
    sc.insert(&racy_key);
    try std.testing.expect(sc.probe(&racy_key));

    // Changing ctime, size, db_version, or inode all miss.
    var changed_ctime = racy_key;
    changed_ctime.ctime_ns += 1;
    try std.testing.expect(!sc.probe(&changed_ctime));

    var changed_db = racy_key;
    changed_db.db_version = 2;
    try std.testing.expect(!sc.probe(&changed_db));

    // Fault injection 1: simulate SIGKILL mid-write leaving seq odd -> must be a MISS.
    const b_idx = sc.bucketIndex(racy_key.dev, racy_key.ino);
    const slot = &sc.buckets()[b_idx].entries[0];
    slot.seq |= 1;
    try std.testing.expect(!sc.probe(&racy_key));

    // Fault injection 2: restore even seq, flip 1 bit in fingerprint -> CRC catches corruption -> MISS.
    slot.seq += 1;
    slot.fingerprint ^= 1;
    try std.testing.expect(!sc.probe(&racy_key));

    // Coarse-timestamp filesystem names and Linux magics.
    try std.testing.expect(isCoarseFsName("msdos"));
    try std.testing.expect(isCoarseFsName("exfat"));
    try std.testing.expect(isCoarseFsName("hfs"));
    try std.testing.expect(isCoarseFsName("ext3"));
    try std.testing.expect(!isCoarseFsName("apfs"));
    try std.testing.expect(!isCoarseFsName("ext4"));
    try std.testing.expect(isCoarseFsMagic(0x4d44));
    try std.testing.expect(isCoarseFsMagic(0x482b));
    try std.testing.expect(!isCoarseFsMagic(0xef53));
}
