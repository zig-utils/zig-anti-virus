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
const layerscan = @import("layerscan.zig");
const result_mod = @import("result.zig");
const scan_mod = @import("scan.zig");
const scan_cache = @import("scan_cache.zig");

pub const header_size: usize = 4096;
pub const ways: usize = 8;
pub const default_buckets: u32 = 32_768; // 32,768 * 8 = 262,144 entries (8 MiB)
pub const racy_window_ns: i64 = 2 * std.time.ns_per_s;
pub const magic_bytes = [8]u8{ 'Z', 'A', 'V', 'C', '0', '0', '0', '1' };
pub const format_version: u32 = 1;
pub const verdict_clean: u8 = 0;
pub const sync_every_writes: u32 = 256;
/// Verdict bit: file scanned clean against the malware engine (`Pipeline`).
pub const flag_malware_clean: u8 = 1 << 0;
/// Verdict bit: file scanned clean by host-protection checks (`src/host/`).
pub const flag_host_check_clean: u8 = 1 << 1;
/// Verdict bit: file integrity/package digest verified by host checks.
pub const flag_host_integrity_ok: u8 = 1 << 2;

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
    delta_hits: std.atomic.Value(u64) = .init(0),
    delta_clean: std.atomic.Value(u64) = .init(0),
    delta_found: std.atomic.Value(u64) = .init(0),
    delta_chain_misses: std.atomic.Value(u64) = .init(0),
};

pub const ProbeStatus = union(enum) {
    miss,
    exact_hit,
    /// File metadata matches a clean entry from an older database version (`old_db_version < current`).
    stale_version: u32,
};

pub const DeltaStep = struct {
    from_version: u32,
    to_version: u32,
    engine: *const layerscan.Engine,
};

pub const DeltaChain = struct {
    steps: []const DeltaStep = &.{},
    /// Set once when a missing delta link forces a full-scan fallback (logged once per chain).
    missing_logged: std.atomic.Value(bool) = .init(false),
    missing_events: std.atomic.Value(u64) = .init(0),

    /// Find a contiguous sequence of step indices covering `from_v -> to_v`.
    /// Returns the slice of step indices in execution order, or null when no chain covers the gap.
    pub fn findChain(self: *const DeltaChain, from_v: u32, to_v: u32, out: []usize) ?[]usize {
        if (from_v >= to_v or out.len == 0) return null;
        var cur = from_v;
        var count: usize = 0;
        while (cur < to_v) {
            if (count >= out.len) return null;
            // Pick the step starting at `cur` that makes the largest forward jump <= `to_v`.
            var best_idx: ?usize = null;
            var best_to: u32 = cur;
            for (self.steps, 0..) |st, idx| {
                if (st.from_version == cur and st.to_version > best_to and st.to_version <= to_v) {
                    best_to = st.to_version;
                    best_idx = idx;
                }
            }
            const chosen = best_idx orelse return null;
            out[count] = chosen;
            count += 1;
            cur = best_to;
        }
        return out[0..count];
    }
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

    /// Hash of all file identity & scan option fields except the low 32 bits of `db_version`
    /// (which are stored verbatim in `Entry.db_version` so older-version cache hits can trigger
    /// delta rescanning while still checking all 64 bits of `db_version`).
    pub fn fingerprintOf(key: *const scan_cache.CacheKey) u64 {
        var masked = key.*;
        masked.db_version &= ~@as(u64, std.math.maxInt(u32));
        return std.hash.XxHash3.hash(0x5a41_5643, std.mem.asBytes(&masked));
    }

    fn nowNs(self: *const ScanCache) i64 {
        if (self.now_ns_fn) |f| return f(self.now_ns_ctx);
        return wallClockNs();
    }

    /// Lock-free seqlock probe returning whether the file is an exact hit, cached clean under an
    /// older database version (eligible for delta rescan), or a miss.
    pub fn probeStatus(self: *ScanCache, key: *const scan_cache.CacheKey) ProbeStatus {
        _ = self.stats.probes.fetchAdd(1, .monotonic);
        const fp = fingerprintOf(key);
        const want_ver: u32 = @truncate(key.db_version);
        const b = &self.buckets()[self.bucketIndex(key.dev, key.ino)];
        var best_stale: ?u32 = null;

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
            if (copy.verdict == verdict_clean and (copy.flags & flag_malware_clean) != 0 and copy.ino == key.ino and copy.fingerprint == fp) {
                if (copy.db_version == want_ver) {
                    _ = self.stats.hits.fetchAdd(1, .monotonic);
                    return .exact_hit;
                }
                if (copy.db_version < want_ver) {
                    if (best_stale == null or copy.db_version > best_stale.?) {
                        best_stale = copy.db_version;
                    }
                }
            }
        }
        if (best_stale) |old_v| return .{ .stale_version = old_v };
        return .miss;
    }

    /// Lock-free seqlock probe: returns true only on an exact hit for `key` (including `db_version`).
    pub fn probe(self: *ScanCache, key: *const scan_cache.CacheKey) bool {
        return self.probeStatus(key) == .exact_hit;
    }

    /// Scan `file` using persisted cache + delta rescanning (P6.05):
    /// - Exact version hit -> clean with `flags.cached`, zero file reads.
    /// - Older version hit with a complete delta chain -> scan only against the chained delta DBs
    ///   using `delta_pipeline` (rebound in place with zero heap allocations) and promote the cache
    ///   entry to the current DB version when clean.
    /// - Missing delta link -> log once and fall back to a full scan via `full_pipeline`.
    pub fn scanFileWithDelta(
        self: *ScanCache,
        full_pipeline: *scan_mod.Pipeline,
        delta_pipeline: *scan_mod.Pipeline,
        chain: *DeltaChain,
        file: Io.File,
        stat: Io.File.Stat,
        label: []const u8,
    ) result_mod.Result {
        if (isCoarseTimestampFile(file)) {
            return full_pipeline.scanFile(file, stat, label);
        }
        const key = full_pipeline.cacheKey(file, stat) orelse {
            return full_pipeline.scanFile(file, stat, label);
        };
        const target_ver: u32 = @truncate(key.db_version);

        switch (self.probeStatus(&key)) {
            .exact_hit => return .{ .flags = .{ .cached = true } },
            .stale_version => |old_ver| {
                var step_indices: [32]usize = undefined;
                if (chain.findChain(old_ver, target_ver, &step_indices)) |indices| {
                    _ = self.stats.delta_hits.fetchAdd(1, .monotonic);
                    var all_clean_unchanged = true;
                    for (indices) |si| {
                        const step = chain.steps[si];
                        if (delta_pipeline.engine != step.engine) {
                            delta_pipeline.rebindEngine(step.engine) catch {
                                all_clean_unchanged = false;
                                break;
                            };
                        }
                        const r = delta_pipeline.scanFile(file, stat, label);
                        if (r.verdict != .clean) {
                            if (r.verdict == .found) _ = self.stats.delta_found.fetchAdd(1, .monotonic);
                            return r;
                        }
                        if (!scan_cache.insertable(&r, delta_pipeline.root_unchanged)) {
                            all_clean_unchanged = false;
                            break;
                        }
                    }
                    if (all_clean_unchanged) {
                        _ = self.stats.delta_clean.fetchAdd(1, .monotonic);
                        self.insert(&key);
                        return .{ .verdict = .clean };
                    }
                    return full_pipeline.scanFileCached(file, stat, label, self.asScanCache());
                } else {
                    _ = self.stats.delta_chain_misses.fetchAdd(1, .monotonic);
                    _ = chain.missing_events.fetchAdd(1, .monotonic);
                    if (!chain.missing_logged.swap(true, .acq_rel)) {
                        std.log.warn("zav: missing delta chain from db version {d} to {d}; falling back to full scan", .{ old_ver, target_ver });
                    }
                    return full_pipeline.scanFileCached(file, stat, label, self.asScanCache());
                }
            },
            .miss => return full_pipeline.scanFileCached(file, stat, label, self.asScanCache()),
        }
    }

    /// Lock-free seqlock probe for host-check verdicts carrying all bits in `required_flags`
    /// (isolated from malware-scan verdicts via separate `Entry.flags` bits).
    pub fn probeHost(self: *ScanCache, key: *const scan_cache.CacheKey, required_flags: u8) bool {
        if (required_flags == 0) return false;
        _ = self.stats.probes.fetchAdd(1, .monotonic);
        const fp = fingerprintOf(key);
        const want_ver: u32 = @truncate(key.db_version);
        const b = &self.buckets()[self.bucketIndex(key.dev, key.ino)];

        for (&b.entries) |*slot| {
            const s1 = @atomicLoad(u32, &slot.seq, .acquire);
            if (s1 == 0 or (s1 & 1) != 0) continue;
            const copy = readEntrySnapshot(slot);
            const s2 = @atomicLoad(u32, &slot.seq, .seq_cst);
            if (s1 != s2 or copy.crc != copy.computeCrc()) continue;
            if (copy.verdict == verdict_clean and
                (copy.flags & required_flags) == required_flags and
                copy.ino == key.ino and
                copy.fingerprint == fp and
                copy.db_version == want_ver)
            {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return true;
            }
        }
        return false;
    }

    /// Insert a host-check clean verdict with separate verdict bits (`host_flags`), preserving
    /// any existing malware-clean bit on the same unchanged file entry.
    pub fn insertHost(self: *ScanCache, key: *const scan_cache.CacheKey, host_flags: u8) void {
        self.insertWithFlags(key, host_flags);
    }

    /// Insert a CLEAN malware-scan verdict under `key`, enforcing the 2-second racy-timestamp rule
    /// and seqlock write ordering.
    pub fn insert(self: *ScanCache, key: *const scan_cache.CacheKey) void {
        self.insertWithFlags(key, flag_malware_clean);
    }

    fn insertWithFlags(self: *ScanCache, key: *const scan_cache.CacheKey, new_flags: u8) void {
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
        const ver32: u32 = @truncate(key.db_version);

        // Prefer updating an existing slot for the same inode, else an empty/torn slot, else round-robin eviction.
        var target_way: ?usize = null;
        var merged_flags: u8 = new_flags;
        for (&b.entries, 0..) |*slot, w| {
            const seq = @atomicLoad(u32, &slot.seq, .acquire);
            if (seq == 0 or (seq & 1) != 0) {
                if (target_way == null) target_way = w;
                continue;
            }
            if (slot.ino == key.ino) {
                target_way = w;
                if (slot.fingerprint == fp and slot.db_version == ver32 and slot.verdict == verdict_clean and slot.crc == slot.computeCrc()) {
                    merged_flags |= slot.flags;
                }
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
            .db_version = ver32,
            .verdict = verdict_clean,
            .flags = merged_flags,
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

pub fn wallClockNs() i64 {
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

test "delta rescan property test: random corpora and multi-step additions match full scan identically" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const delta_mod = @import("../compile/delta.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Generate 24 random corpus files (mix of plain, hex-tagged, and logical-signature targets).
    var prng = std.Random.DefaultPrng.init(0x5a41_5605);
    const rng = prng.random();

    const file_count = 24;
    var file_names: [file_count][16]u8 = undefined;
    var file_lens: [file_count]usize = undefined;
    var file_bodies: [file_count][512]u8 = undefined;

    for (0..file_count) |i| {
        const name = std.fmt.bufPrint(&file_names[i], "corpus_{d:0>2}.bin", .{i}) catch unreachable;
        file_lens[i] = name.len;
        rng.bytes(&file_bodies[i]);
        // Embed deterministic markers in subsets of files so random rules hit predictably.
        if (i % 3 == 0) @memcpy(file_bodies[i][64..][0..12], "MARK_V2_HIT!");
        if (i % 4 == 1) @memcpy(file_bodies[i][128..][0..12], "MARK_V3_HIT!");
        if (i % 5 == 2) {
            @memcpy(file_bodies[i][32..][0..8], "LOG_P1!!");
            @memcpy(file_bodies[i][240..][0..8], "LOG_P2!!");
        }
        try tmp.dir.writeFile(io, .{ .sub_path = name, .data = &file_bodies[i] });
    }

    // Build 3 database versions:
    // v1: base rules (clean for corpus; contains a rule removed in v2)
    // v2: removes old rule, adds NDB rule matching MARK_V2_HIT!
    // v3: adds LDB rule matching LOG_P1!! & LOG_P2!! and NDB matching MARK_V3_HIT!
    const v1_ndb =
        \\Base.Noise.One:0:*:deadbeefcafebabe01020304
        \\Base.Removed.InV2:0:*:fefefefefefefefe00112233
        \\
    ;
    const v2_ndb =
        \\Base.Noise.One:0:*:deadbeefcafebabe01020304
        \\Added.In.V2:0:*:4d41524b5f56325f48495421
        \\
    ;
    const v3_ndb =
        \\Base.Noise.One:0:*:deadbeefcafebabe01020304
        \\Added.In.V2:0:*:4d41524b5f56325f48495421
        \\Added.In.V3:0:*:4d41524b5f56335f48495421
        \\
    ;
    const v3_ldb = "Added.Ldb.V3;Engine:81-255,Target:0;0&1;4c4f475f50312121;4c4f475f50322121\n";

    // Compile full v1 and full v3.
    {
        var c1 = Compiler.init(gpa);
        defer c1.deinit();
        try c1.addFile("base.ndb", v1_ndb);
        _ = try c1.write(io, tmp.dir, "full_v1.zavdb", .{ .db_version = 1 });
    }
    {
        var c3 = Compiler.init(gpa);
        defer c3.deinit();
        try c3.addFile("base.ndb", v3_ndb);
        try c3.addFile("extra.ldb", v3_ldb);
        _ = try c3.write(io, tmp.dir, "full_v3.zavdb", .{ .db_version = 3 });
    }
    // Compile chained deltas v1->v2 and v2->v3.
    _ = try delta_mod.buildDelta(
        gpa,
        io,
        tmp.dir,
        "delta-1-to-2.zavdb",
        1,
        2,
        &.{.{ .name = "base.ndb", .content = v1_ndb }},
        &.{.{ .name = "base.ndb", .content = v2_ndb }},
        null,
    );
    _ = try delta_mod.buildDelta(
        gpa,
        io,
        tmp.dir,
        "delta-2-to-3.zavdb",
        2,
        3,
        &.{.{ .name = "base.ndb", .content = v2_ndb }},
        &.{
            .{ .name = "base.ndb", .content = v3_ndb },
            .{ .name = "extra.ldb", .content = v3_ldb },
        },
        null,
    );

    var eng_v1 = try layerscan.Engine.open(gpa, io, tmp.dir, "full_v1.zavdb", .{ .allow_unsigned = true });
    defer eng_v1.close(gpa);
    var eng_v3 = try layerscan.Engine.open(gpa, io, tmp.dir, "full_v3.zavdb", .{ .allow_unsigned = true });
    defer eng_v3.close(gpa);
    var eng_d12 = try layerscan.Engine.open(gpa, io, tmp.dir, "delta-1-to-2.zavdb", .{ .allow_unsigned = true });
    defer eng_d12.close(gpa);
    var eng_d23 = try layerscan.Engine.open(gpa, io, tmp.dir, "delta-2-to-3.zavdb", .{ .allow_unsigned = true });
    defer eng_d23.close(gpa);

    const pipe_v1 = try scan_mod.Pipeline.init(gpa, io, &eng_v1);
    defer pipe_v1.deinit();
    const pipe_v3 = try scan_mod.Pipeline.init(gpa, io, &eng_v3);
    defer pipe_v3.deinit();
    const pipe_delta = try scan_mod.Pipeline.init(gpa, io, &eng_d12);
    defer pipe_delta.deinit();

    // Virtual clock 60s in the future so every freshly written corpus file passes the 2s racy rule.
    var future_now: i64 = wallClockNs() + 60 * std.time.ns_per_s;
    const Clock = struct {
        fn now(ctx: ?*anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ctx.?))).*;
        }
    };
    var sc = try ScanCache.open(io, tmp.dir, "delta.zavc", .{
        .bucket_count = 64,
        .now_ns_fn = Clock.now,
        .now_ns_ctx = &future_now,
    });
    defer sc.close();

    // Step 1: Warm-cache all 24 files under v1 (all clean under v1).
    for (0..file_count) |i| {
        const name = file_names[i][0..file_lens[i]];
        const f = try tmp.dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe_v1.scanFileCached(f, st, name, sc.asScanCache());
        try std.testing.expectEqual(result_mod.Verdict.clean, r.verdict);
    }

    // Step 2: Rescan all 24 files under v3 using delta chain v1->v2->v3 and compare against full v3.
    const steps = [_]DeltaStep{
        .{ .from_version = 1, .to_version = 2, .engine = &eng_d12 },
        .{ .from_version = 2, .to_version = 3, .engine = &eng_d23 },
    };
    var chain: DeltaChain = .{ .steps = &steps };

    var found_count: usize = 0;
    var clean_count: usize = 0;
    for (0..file_count) |i| {
        const name = file_names[i][0..file_lens[i]];
        const f = try tmp.dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);

        const full_r = pipe_v3.scanFile(f, st, name);
        const delta_r = sc.scanFileWithDelta(pipe_v3, pipe_delta, &chain, f, st, name);

        try std.testing.expectEqual(full_r.verdict, delta_r.verdict);
        if (full_r.verdict == .found) {
            try std.testing.expectEqualStrings(full_r.nameText(), delta_r.nameText());
            found_count += 1;
        } else {
            clean_count += 1;
        }
    }
    try std.testing.expect(found_count > 0);
    try std.testing.expect(clean_count > 0);
    try std.testing.expectEqual(@as(u64, file_count), sc.stats.delta_hits.load(.acquire));
    try std.testing.expectEqual(@as(u64, clean_count), sc.stats.delta_clean.load(.acquire));
    try std.testing.expectEqual(@as(u64, found_count), sc.stats.delta_found.load(.acquire));

    // Step 3: Clean files were promoted to v3 -> second pass hits cache directly (`flags.cached`).
    for (0..file_count) |i| {
        const name = file_names[i][0..file_lens[i]];
        const f = try tmp.dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const full_r = pipe_v3.scanFile(f, st, name);
        if (full_r.verdict == .clean) {
            const cached_r = sc.scanFileWithDelta(pipe_v3, pipe_delta, &chain, f, st, name);
            try std.testing.expect(cached_r.flags.cached);
        }
    }

    // Step 4: Missing delta link (only v1->v2 present, v2->v3 missing) logs once and falls back to full scan.
    var sc_miss = try ScanCache.open(io, tmp.dir, "delta_miss.zavc", .{
        .bucket_count = 64,
        .now_ns_fn = Clock.now,
        .now_ns_ctx = &future_now,
    });
    defer sc_miss.close();
    const broken_steps = [_]DeltaStep{
        .{ .from_version = 1, .to_version = 2, .engine = &eng_d12 },
    };
    var broken_chain: DeltaChain = .{ .steps = &broken_steps };
    for (0..4) |i| {
        const name = file_names[i][0..file_lens[i]];
        const f = try tmp.dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        _ = pipe_v1.scanFileCached(f, st, name, sc_miss.asScanCache());
        const full_r = pipe_v3.scanFile(f, st, name);
        const fb_r = sc_miss.scanFileWithDelta(pipe_v3, pipe_delta, &broken_chain, f, st, name);
        try std.testing.expectEqual(full_r.verdict, fb_r.verdict);
    }
    try std.testing.expect(broken_chain.missing_logged.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4), broken_chain.missing_events.load(.acquire));
    try std.testing.expectEqual(@as(u64, 4), sc_miss.stats.delta_chain_misses.load(.acquire));
}
