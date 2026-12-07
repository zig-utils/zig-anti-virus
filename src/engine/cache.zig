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
//! - Keys come from the scanned file's descriptor (`scan_cache.queryOf`) and name the database by
//!   its identity (`Database.identity`), not by `db_version` alone. `Entry.fingerprint` covers the
//!   whole key; `Entry.db_version` holds the low 32 bits of the identity as a tag.
//! - Admission (`asScanCache().admit`), asked on a miss before the first byte is read: a file
//!   whose ctime is a whole second (A1) is never cached, nor one whose mtime or ctime is within
//!   2 seconds of the clock read there, or in the future (A2). Reading the clock before the read
//!   is what makes the rule sound: a change made after it moves ctime past the key's.
//! - Racy-timestamp rule at insert: files whose mtime or ctime is within 2 seconds of now (or in
//!   the future) are never cached, as a second guard for callers of `insert`.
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
    /// `ScanCache.fingerprintOf` the key: XXH3-64 over all 64 bytes of it.
    fingerprint: u64 = 0,
    /// Low 32 bits of the key's `db_id` (`Database.identity()`), a tag: the stale lookup
    /// recomputes the fingerprint only for a candidate database whose identity carries it. The
    /// full identity is in the fingerprint.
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
    /// Scans `admit` refused for a whole-second change time (A1).
    whole_second_skips: std.atomic.Value(u64) = .init(0),
    torn_reads: std.atomic.Value(u64) = .init(0),
    delta_hits: std.atomic.Value(u64) = .init(0),
    delta_clean: std.atomic.Value(u64) = .init(0),
    delta_found: std.atomic.Value(u64) = .init(0),
    delta_chain_misses: std.atomic.Value(u64) = .init(0),
    /// Delta rescans scanned in full instead because a step's scan would run under other
    /// options than the key's (`Pipeline.cacheOptions`).
    delta_option_fallbacks: std.atomic.Value(u64) = .init(0),
};

pub const ProbeStatus = union(enum) {
    miss,
    exact_hit,
    /// The file's key, under the database of this identity (a delta step's `from_id`) instead
    /// of the current one, matches a clean entry.
    stale_version: u64,
};

pub const DeltaStep = struct {
    /// `Database.identity()` of the full database the step starts from.
    from_id: u64,
    /// `Database.identity()` of the full database the step leads to: its `from_id` plus the
    /// delta's signatures. Not the delta database's own identity.
    to_id: u64,
    /// The delta database's engine.
    engine: *const layerscan.Engine,
};

pub const DeltaChain = struct {
    steps: []const DeltaStep = &.{},
    /// Set once when a missing delta link forces a full-scan fallback (logged once per chain).
    missing_logged: std.atomic.Value(bool) = .init(false),
    missing_events: std.atomic.Value(u64) = .init(0),

    /// The indices of steps leading from the database of identity `from_id` to the one of
    /// `to_id`, in the order they run, at most `out.len` of them; null when none do within that
    /// bound. Identities have no order: the walk follows `to_id`s from `from_id`, taking a step
    /// straight to `to_id` where there is one and otherwise the first step from where it is. A
    /// fork or a cycle can make it miss a chain that exists, which costs a full scan; every
    /// chain it returns leads from `from_id` to `to_id`.
    pub fn findChain(self: *const DeltaChain, from_id: u64, to_id: u64, out: []usize) ?[]usize {
        if (from_id == to_id) return null;
        var cur = from_id;
        var count: usize = 0;
        while (cur != to_id) {
            if (count >= out.len) return null;
            var chosen: ?usize = null;
            for (self.steps, 0..) |st, idx| {
                if (st.from_id != cur) continue;
                if (st.to_id == to_id) {
                    chosen = idx;
                    break;
                }
                if (chosen == null) chosen = idx;
            }
            const i = chosen orelse return null;
            out[count] = i;
            count += 1;
            cur = self.steps[i].to_id;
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
            .admit = admitVtable,
            .insert = insertVtable,
        };
    }

    fn probeVtable(ctx: *anyopaque, q: *const scan_cache.Query) bool {
        const self: *ScanCache = @ptrCast(@alignCast(ctx));
        return self.probe(&q.key);
    }

    fn admitVtable(ctx: *anyopaque, _: Io.File, q: *const scan_cache.Query) bool {
        const self: *ScanCache = @ptrCast(@alignCast(ctx));
        return self.admit(&q.key);
    }

    fn insertVtable(ctx: *anyopaque, q: *const scan_cache.Query) void {
        const self: *ScanCache = @ptrCast(@alignCast(ctx));
        self.insert(&q.key);
    }

    /// Whether a scan of the file of `key` that is about to read it may be inserted, by A1 and
    /// A2 (`admission`) against the clock read now, before the read. Counts a refusal.
    pub fn admit(self: *ScanCache, key: *const scan_cache.CacheKey) bool {
        const refusal = admission(key, self.nowNs()) orelse return true;
        switch (refusal) {
            .whole_second_ctime => _ = self.stats.whole_second_skips.fetchAdd(1, .monotonic),
            .racy => _ = self.stats.racy_skips.fetchAdd(1, .monotonic),
        }
        return false;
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

    /// XXH3-64 with seed `fingerprint_seed` over all 64 bytes of `key`, the database identity
    /// included: an entry answers for one version of one file under one database and options.
    pub fn fingerprintOf(key: *const scan_cache.CacheKey) u64 {
        return std.hash.XxHash3.hash(fingerprint_seed, std.mem.asBytes(key));
    }

    /// What `Entry.db_version` holds for a database of identity `db_id`.
    pub fn idTag(db_id: u64) u32 {
        return @truncate(db_id);
    }

    fn nowNs(self: *const ScanCache) i64 {
        if (self.now_ns_fn) |f| return f(self.now_ns_ctx);
        return wallClockNs();
    }

    /// Lock-free seqlock probe returning whether the file is an exact hit, cached clean under
    /// the database a step of `candidates` starts from (eligible for delta rescan), or a miss.
    /// For each candidate the fingerprint is computed again with its `from_id` in place of the
    /// key's `db_id`, for the entries of the file's inode whose tag is that identity's.
    pub fn probeStatus(self: *ScanCache, key: *const scan_cache.CacheKey, candidates: []const DeltaStep) ProbeStatus {
        _ = self.stats.probes.fetchAdd(1, .monotonic);
        const fp = fingerprintOf(key);
        const want_tag = idTag(key.db_id);
        const b = &self.buckets()[self.bucketIndex(key.dev, key.ino)];
        // Clean malware entries of this inode under another tag, for the stale lookup.
        var others: [ways]Entry = undefined;
        var n_others: usize = 0;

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
            if (copy.verdict != verdict_clean or (copy.flags & flag_malware_clean) == 0 or copy.ino != key.ino) continue;
            if (copy.db_version == want_tag and copy.fingerprint == fp) {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return .exact_hit;
            }
            others[n_others] = copy;
            n_others += 1;
        }
        for (candidates) |step| {
            if (step.from_id == key.db_id) continue;
            const tag = idTag(step.from_id);
            var stale_fp: ?u64 = null;
            for (others[0..n_others]) |*e| {
                if (e.db_version != tag) continue;
                if (stale_fp == null) {
                    var from_key = key.*;
                    from_key.db_id = step.from_id;
                    stale_fp = fingerprintOf(&from_key);
                }
                if (e.fingerprint == stale_fp.?) return .{ .stale_version = step.from_id };
            }
        }
        return .miss;
    }

    /// Lock-free seqlock probe: returns true only on an exact hit for `key` (its database
    /// identity included).
    pub fn probe(self: *ScanCache, key: *const scan_cache.CacheKey) bool {
        return self.probeStatus(key, &.{}) == .exact_hit;
    }

    /// Scan `file` using persisted cache + delta rescanning (P6.05):
    /// - The key is the descriptor's (`Pipeline.cacheQuery`), used only when it is the version
    ///   `stat` names; otherwise, or with no key, the file is scanned in full, uncached.
    /// - Exact hit -> clean with `flags.cached`, zero file reads.
    /// - A clean entry under the database a step of `chain` starts from, with a chain of steps
    ///   from it to the current database -> scan only against the chained delta DBs using
    ///   `delta_pipeline` (rebound in place with zero heap allocations), and promote the cache
    ///   entry to the current database when clean and admitted (`admit`, asked before the first
    ///   delta read).
    /// - A step whose scan would run under other options than the key's (`delta_pipeline`'s
    ///   limits, or PUA reporting on its engine, not `full_pipeline`'s) cannot answer for the
    ///   key -> full scan.
    /// - Missing delta link -> log once and fall back to a full scan via `full_pipeline`.
    /// - A miss or a fallback scans in full under the same query, without asking the cache
    ///   again: one probe and one `admit` for the file, whichever way it is scanned.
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
        const qd = full_pipeline.cacheQuery(file) catch return full_pipeline.scanFile(file, stat, label);
        const q: scan_cache.Query = (if (scan_cache.sameVersion(qd.stat, stat)) qd.q else null) orelse
            return full_pipeline.scanFile(file, stat, label);
        const key = &q.key;

        switch (self.probeStatus(key, chain.steps)) {
            .exact_hit => return .{ .flags = .{ .cached = true } },
            .stale_version => |old_id| {
                var step_indices: [32]usize = undefined;
                if (chain.findChain(old_id, key.db_id, &step_indices)) |indices| {
                    // A delta scan with PUA reporting off under a key whose options have it on
                    // would call a file with a new PUA rule's bytes clean, and promote it.
                    for (indices) |si| {
                        if (delta_pipeline.cacheOptions(chain.steps[si].engine) == key.options) continue;
                        _ = self.stats.delta_option_fallbacks.fetchAdd(1, .monotonic);
                        return full_pipeline.scanMissed(file, stat, q, null, label, self.asScanCache());
                    }
                    _ = self.stats.delta_hits.fetchAdd(1, .monotonic);
                    // Before the first delta read, as `Pipeline.scanFileCached` asks it.
                    const admitted = self.admit(key);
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
                        if (admitted) self.insert(key);
                        return .{ .verdict = .clean };
                    }
                    // The full scan reads after the delta's: `admitted`, from a clock read before
                    // either, holds for it too, and the cache is not asked twice for one file.
                    return full_pipeline.scanMissed(file, stat, q, admitted, label, self.asScanCache());
                } else {
                    _ = self.stats.delta_chain_misses.fetchAdd(1, .monotonic);
                    _ = chain.missing_events.fetchAdd(1, .monotonic);
                    if (!chain.missing_logged.swap(true, .acq_rel)) {
                        std.log.warn("zav: missing delta chain from database {x:0>16} to {x:0>16}; falling back to full scan", .{ old_id, key.db_id });
                    }
                    return full_pipeline.scanMissed(file, stat, q, null, label, self.asScanCache());
                }
            },
            .miss => return full_pipeline.scanMissed(file, stat, q, null, label, self.asScanCache()),
        }
    }

    /// Lock-free seqlock probe for host-check verdicts carrying all bits in `required_flags`
    /// (isolated from malware-scan verdicts via separate `Entry.flags` bits).
    pub fn probeHost(self: *ScanCache, key: *const scan_cache.CacheKey, required_flags: u8) bool {
        if (required_flags == 0) return false;
        _ = self.stats.probes.fetchAdd(1, .monotonic);
        const fp = fingerprintOf(key);
        const want_tag = idTag(key.db_id);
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
                copy.db_version == want_tag)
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
    /// and seqlock write ordering. A scan's result also needs `admit`, asked before its read
    /// (`Pipeline.scanFileCached` asks it); this rule is the guard for a caller that inserts
    /// directly.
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
        const ver32 = idTag(key.db_id);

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

/// The seed of `ScanCache.fingerprintOf`.
pub const fingerprint_seed: u64 = 0x5a41_5643;

/// Racy-timestamp rule: never cache a file whose mtime or ctime is within 2 seconds of `now_ns`
/// (or lies in the future relative to `now_ns`).
pub fn isRacyTimestamp(mtime_ns: i64, ctime_ns: i64, now_ns: i64) bool {
    if (mtime_ns > now_ns or ctime_ns > now_ns) return true;
    if (now_ns -| mtime_ns < racy_window_ns) return true;
    if (now_ns -| ctime_ns < racy_window_ns) return true;
    return false;
}

/// Why `admission` refuses a scan.
pub const Refusal = enum {
    /// A1: a change time on a whole second, as a file system that keeps whole seconds gives
    /// every file (ext3, ext4 with 128-byte inodes): a change within the second keeps it.
    whole_second_ctime,
    /// A2: a change or modification time within `racy_window_ns` of `t_read_ns`, or after it.
    racy,
};

/// Admission rules A1 and A2 (P6.04 design 7.2) for a scan of the file of `key`, where
/// `t_read_ns` is the clock read before the scan reads its first byte. A content change that
/// starts at or after `t_read_ns` stamps a change time past `t_read_ns - racy_window_ns`, so
/// a key that passes A2 names bytes that were in place when the read began (design 7.3). Null
/// admits.
pub fn admission(key: *const scan_cache.CacheKey, t_read_ns: i64) ?Refusal {
    if (@rem(key.ctime_ns, std.time.ns_per_s) == 0) return .whole_second_ctime;
    if (isRacyTimestamp(key.mtime_ns, key.ctime_ns, t_read_ns)) return .racy;
    return null;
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
    // Keys on macOS too, where only Linux makes them otherwise (P6.04 decision D1).
    p.seams.platform = true;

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
        .btime_ns = 0,
        .db_id = 1,
        .options = 99,
    };
    sc.insert(&racy_key);
    try std.testing.expect(!sc.probe(&racy_key));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.racy_skips.load(.acquire));

    // Advance virtual clock past the 2-second window -> now caches cleanly.
    virtual_now = 103 * std.time.ns_per_s;
    sc.insert(&racy_key);
    try std.testing.expect(sc.probe(&racy_key));

    // Changing ctime or the database identity misses.
    var changed_ctime = racy_key;
    changed_ctime.ctime_ns += 1;
    try std.testing.expect(!sc.probe(&changed_ctime));

    var changed_db = racy_key;
    changed_db.db_id = 2;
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

    // Compile full v1, v2 (only its identity is used: the delta steps name the full databases
    // at each end) and v3.
    {
        var c1 = Compiler.init(gpa);
        defer c1.deinit();
        try c1.addFile("base.ndb", v1_ndb);
        _ = try c1.write(io, tmp.dir, "full_v1.zavdb", .{ .db_version = 1 });
    }
    {
        var c2 = Compiler.init(gpa);
        defer c2.deinit();
        try c2.addFile("base.ndb", v2_ndb);
        _ = try c2.write(io, tmp.dir, "full_v2.zavdb", .{ .db_version = 2 });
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
    var eng_v2 = try layerscan.Engine.open(gpa, io, tmp.dir, "full_v2.zavdb", .{ .allow_unsigned = true });
    defer eng_v2.close(gpa);
    var eng_v3 = try layerscan.Engine.open(gpa, io, tmp.dir, "full_v3.zavdb", .{ .allow_unsigned = true });
    defer eng_v3.close(gpa);
    const id_v1 = eng_v1.database.identity();
    const id_v2 = eng_v2.database.identity();
    const id_v3 = eng_v3.database.identity();
    var eng_d12 = try layerscan.Engine.open(gpa, io, tmp.dir, "delta-1-to-2.zavdb", .{ .allow_unsigned = true });
    defer eng_d12.close(gpa);
    var eng_d23 = try layerscan.Engine.open(gpa, io, tmp.dir, "delta-2-to-3.zavdb", .{ .allow_unsigned = true });
    defer eng_d23.close(gpa);

    const pipe_v1 = try scan_mod.Pipeline.init(gpa, io, &eng_v1);
    defer pipe_v1.deinit();
    const pipe_v3 = try scan_mod.Pipeline.init(gpa, io, &eng_v3);
    defer pipe_v3.deinit();
    // Keys on macOS and Windows too, where only Linux makes them otherwise (P6.04 decision D1).
    pipe_v1.seams.platform = true;
    pipe_v3.seams.platform = true;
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
        .{ .from_id = id_v1, .to_id = id_v2, .engine = &eng_d12 },
        .{ .from_id = id_v2, .to_id = id_v3, .engine = &eng_d23 },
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
        .{ .from_id = id_v1, .to_id = id_v2, .engine = &eng_d12 },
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

test "every key field is in the fingerprint: a key that differs in any one misses, a database identity equal in its low 48 bits too" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var now: i64 = 1_800_000_000 * std.time.ns_per_s;
    const Clock = struct {
        fn read(ctx: ?*anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ctx.?))).*;
        }
    };
    var sc = try ScanCache.open(io, tmp.dir, "fields.zavc", .{ .bucket_count = 16, .now_ns_fn = Clock.read, .now_ns_ctx = &now });
    defer sc.close();
    const k: scan_cache.CacheKey = .{
        .dev = 1,
        .ino = 2,
        .size = 3,
        .mtime_ns = 1_700_000_000 * std.time.ns_per_s + 4,
        .ctime_ns = 1_700_000_000 * std.time.ns_per_s + 5,
        .btime_ns = 6,
        .db_id = 0x0123_4567_89ab_cdef,
        .options = 8,
    };
    sc.insert(&k);
    try std.testing.expect(sc.probe(&k));
    const info = @typeInfo(scan_cache.CacheKey).@"struct";
    inline for (info.field_names) |name| {
        var other = k;
        @field(other, name) +%= 1;
        // The device and inode pick the bucket. A key in another one misses whatever the
        // fingerprint holds, so each is moved to a value whose bucket is the entry's.
        while (sc.bucketIndex(other.dev, other.ino) != sc.bucketIndex(k.dev, k.ino)) @field(other, name) +%= 1;
        try std.testing.expect(!sc.probe(&other));
    }
    // The entry keeps 32 bits of the identity as its tag; the rest is only in the fingerprint.
    var high = k;
    high.db_id ^= 1 << 48;
    try std.testing.expectEqual(ScanCache.idTag(k.db_id), ScanCache.idTag(high.db_id));
    try std.testing.expect(!sc.probe(&high));
    try std.testing.expect(!sc.probeHost(&high, flag_malware_clean));
}

test "admission: A1 refuses a whole-second change time, A2 the racy rule against the clock read before the read" {
    const s = std.time.ns_per_s;
    const w = racy_window_ns;
    const ctime: i64 = 1_700_000_000 * s + 123_456_789;
    const k: scan_cache.CacheKey = .{ .dev = 1, .ino = 2, .size = 3, .mtime_ns = ctime - 60 * s, .ctime_ns = ctime, .btime_ns = 0, .db_id = 4, .options = 5 };
    // A2 on the change time (P6.04 design 11.5.8): within W of the clock refuses, W away admits,
    // and a change time after the clock refuses.
    try std.testing.expectEqual(@as(?Refusal, .racy), admission(&k, ctime + w - 1));
    try std.testing.expectEqual(@as(?Refusal, null), admission(&k, ctime + w));
    try std.testing.expectEqual(@as(?Refusal, .racy), admission(&k, ctime - 1));
    // On the modification time, in both directions, with a change time long past.
    var m = k;
    m.ctime_ns = ctime - 600 * s;
    m.mtime_ns = ctime;
    try std.testing.expectEqual(@as(?Refusal, .racy), admission(&m, ctime + w - 1));
    try std.testing.expectEqual(@as(?Refusal, null), admission(&m, ctime + w));
    try std.testing.expectEqual(@as(?Refusal, .racy), admission(&m, ctime - w + 1));
    try std.testing.expectEqual(@as(?Refusal, .racy), admission(&m, ctime - 3600 * s));
    // Times at either end of the range compare without overflow.
    m.mtime_ns = std.math.minInt(i64) + 1;
    try std.testing.expectEqual(@as(?Refusal, null), admission(&m, ctime + w));
    // A1: a change time on a whole second refuses at any clock; one nanosecond off it admits.
    var whole = k;
    whole.ctime_ns = 1_700_000_000 * s;
    try std.testing.expectEqual(@as(?Refusal, .whole_second_ctime), admission(&whole, whole.ctime_ns + 3600 * s));
    whole.ctime_ns += 1;
    try std.testing.expectEqual(@as(?Refusal, null), admission(&whole, whole.ctime_ns + 3600 * s));
    whole.ctime_ns -= 1;

    // Through the cache's `admit`, with its clock: each refusal counted by its reason.
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var clock_ns: i64 = whole.ctime_ns + 3600 * s;
    const Clock = struct {
        fn now(ctx: ?*anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ctx.?))).*;
        }
    };
    var sc = try ScanCache.open(io, tmp.dir, "admit.zavc", .{ .bucket_count = 16, .now_ns_fn = Clock.now, .now_ns_ctx = &clock_ns });
    defer sc.close();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "f" });
    const file = try tmp.dir.openFile(io, "f", .{});
    defer file.close(io);
    const iface = sc.asScanCache();
    try std.testing.expect(!iface.admit.?(iface.ctx, file, &.{ .key = whole, .mount = 0, .mount_unique = false }));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.whole_second_skips.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), sc.stats.racy_skips.load(.monotonic));
    clock_ns = ctime + w - 1;
    try std.testing.expect(!iface.admit.?(iface.ctx, file, &.{ .key = k, .mount = 0, .mount_unique = false }));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.racy_skips.load(.monotonic));
    clock_ns = ctime + w;
    try std.testing.expect(iface.admit.?(iface.ctx, file, &.{ .key = k, .mount = 0, .mount_unique = false }));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.whole_second_skips.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.racy_skips.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), sc.stats.inserts.load(.monotonic));
}

test "A2 reads the clock before the read: ctime + W - 1 then, ctime + 10 s at the insert, is refused" {
    // The clock moves past W while the file is read, as it does under a long scan. Read at the
    // insert, it would admit a file whose change landed within W of the read's start.
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    // The root's mapping is where the read is seen (`Pipeline.seams.mapped`).
    if (!@import("../rt/fault.zig").supported) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const source = @import("source.zig");
    const s = std.time.ns_per_s;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var comp = Compiler.init(gpa);
        defer comp.deinit();
        try comp.addBuiltin();
        _ = try comp.write(io, tmp.dir, "a2.zavdb", .{ .db_version = 1 });
    }
    var engine = try scan_mod.Engine.open(gpa, io, tmp.dir, "a2.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const p = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.seams.platform = true;

    // Mapped, not read into scratch: over 1 MiB. Its modification time a minute back, so only the
    // change time is near the clock.
    const data = try gpa.alloc(u8, 2 * 1024 * 1024);
    defer gpa.free(data);
    @memset(data, 'a');
    try tmp.dir.writeFile(io, .{ .sub_path = "r.bin", .data = data });
    {
        const w = try tmp.dir.openFile(io, "r.bin", .{ .mode = .read_write });
        defer w.close(io);
        try w.setTimestamps(io, .{ .modify_timestamp = .{ .new = .{ .nanoseconds = (try w.stat(io)).mtime.nanoseconds - 60 * s } } });
    }
    // Read-only: on macOS a shared mapping through a descriptor open for writing moves the change
    // time once it is unmapped, written to or not.
    const file = try tmp.dir.openFile(io, "r.bin", .{});
    defer file.close(io);
    const st = try file.stat(io);
    const ctime: i64 = @intCast(st.ctime.nanoseconds);
    // A1 would refuse a whole-second change time before A2 is asked.
    if (@rem(ctime, s) == 0) return error.SkipZigTest;

    const Clock = struct {
        now_ns: i64 = 0,
        after_read_ns: i64 = 0,
        read: bool = false,
        fn now(ctx: ?*anyopaque) i64 {
            return @as(*const @This(), @ptrCast(@alignCast(ctx.?))).now_ns;
        }
        fn mapped(ctx: *anyopaque, _: source.Source.FileRange, depth: u8) void {
            const clock: *@This() = @ptrCast(@alignCast(ctx));
            if (depth != 0) return;
            clock.read = true;
            clock.now_ns = clock.after_read_ns;
        }
    };
    var clock: Clock = .{};
    p.seams.mapped = .{ .ctx = &clock, .call = Clock.mapped };
    var sc = try ScanCache.open(io, tmp.dir, "a2.zavc", .{ .bucket_count = 64, .now_ns_fn = Clock.now, .now_ns_ctx = &clock });
    defer sc.close();
    const key = p.cacheKey(file, st).?;

    // W - 1 ns past the change time when the read starts: refused, though the insert's clock is
    // 10 s past it.
    clock = .{ .now_ns = ctime + racy_window_ns - 1, .after_read_ns = ctime + 10 * s };
    const refused = p.scanFileCached(file, st, "r.bin", sc.asScanCache());
    try std.testing.expect(clock.read);
    try std.testing.expectEqual(result_mod.Verdict.clean, refused.verdict);
    try std.testing.expect(!refused.flags.cached);
    try std.testing.expectEqual(@as(u64, 0), sc.stats.inserts.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), sc.stats.racy_skips.load(.monotonic));
    try std.testing.expect(!sc.probe(&key));

    // W past it: admitted, inserted, and the next scan hits with nothing read.
    clock = .{ .now_ns = ctime + racy_window_ns, .after_read_ns = ctime + 10 * s };
    try std.testing.expectEqual(result_mod.Verdict.clean, p.scanFileCached(file, st, "r.bin", sc.asScanCache()).verdict);
    try std.testing.expect(clock.read);
    try std.testing.expectEqual(@as(u64, 1), sc.stats.inserts.load(.monotonic));
    clock.read = false;
    try std.testing.expect(p.scanFileCached(file, st, "r.bin", sc.asScanCache()).flags.cached);
    try std.testing.expect(!clock.read);
}

test "delta lineage: a chain from another database with the entry's db_version never promotes it" {
    // Database A and database B1 share `db_version` 1; B2 is B1 plus a rule the file does not
    // match. A file clean under A but found by B1 and B2 has an entry under A. A chain for B's
    // lineage, B1 to B2, must not promote it: its delta finds nothing in the file.
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const delta_mod = @import("../compile/delta.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const marker = "ZAVLINEAGEMARKER";
    const a_ndb = "Lineage.Noise:0:*:deadbeefcafebabe01020304\n";
    const b1_ndb = a_ndb ++ std.fmt.comptimePrint("Lineage.B.Marker:0:*:{x}\n", .{marker});
    const b2_ndb = b1_ndb ++ "Lineage.B.Daily:0:*:6461696c792d6c696e65616765\n";
    inline for (.{ .{ "a.zavdb", a_ndb, 1 }, .{ "b1.zavdb", b1_ndb, 1 }, .{ "b2.zavdb", b2_ndb, 2 } }) |db| {
        var comp = Compiler.init(gpa);
        defer comp.deinit();
        try comp.addFile("base.ndb", db[1]);
        _ = try comp.write(io, tmp.dir, db[0], .{ .db_version = db[2] });
    }
    _ = try delta_mod.buildDelta(gpa, io, tmp.dir, "delta-b1-b2.zavdb", 1, 2, &.{.{ .name = "base.ndb", .content = b1_ndb }}, &.{.{ .name = "base.ndb", .content = b2_ndb }}, null);

    var eng_a = try layerscan.Engine.open(gpa, io, tmp.dir, "a.zavdb", .{ .allow_unsigned = true });
    defer eng_a.close(gpa);
    var eng_b1 = try layerscan.Engine.open(gpa, io, tmp.dir, "b1.zavdb", .{ .allow_unsigned = true });
    defer eng_b1.close(gpa);
    var eng_b2 = try layerscan.Engine.open(gpa, io, tmp.dir, "b2.zavdb", .{ .allow_unsigned = true });
    defer eng_b2.close(gpa);
    var eng_d = try layerscan.Engine.open(gpa, io, tmp.dir, "delta-b1-b2.zavdb", .{ .allow_unsigned = true });
    defer eng_d.close(gpa);
    try std.testing.expectEqual(eng_a.database.header().db_version, eng_b1.database.header().db_version);
    try std.testing.expect(eng_a.database.identity() != eng_b1.database.identity());

    const pipe_a = try scan_mod.Pipeline.init(gpa, io, &eng_a);
    defer pipe_a.deinit();
    const pipe_b1 = try scan_mod.Pipeline.init(gpa, io, &eng_b1);
    defer pipe_b1.deinit();
    const pipe_b2 = try scan_mod.Pipeline.init(gpa, io, &eng_b2);
    defer pipe_b2.deinit();
    const pipe_d = try scan_mod.Pipeline.init(gpa, io, &eng_d);
    defer pipe_d.deinit();
    // Keys on macOS and Windows too, where only Linux makes them otherwise (P6.04 decision D1).
    pipe_a.seams.platform = true;
    pipe_b1.seams.platform = true;
    pipe_b2.seams.platform = true;

    var future_now: i64 = wallClockNs() + 60 * std.time.ns_per_s;
    const Clock = struct {
        fn now(ctx: ?*anyopaque) i64 {
            return @as(*const i64, @ptrCast(@alignCast(ctx.?))).*;
        }
    };
    var sc = try ScanCache.open(io, tmp.dir, "lineage.zavc", .{ .bucket_count = 64, .now_ns_fn = Clock.now, .now_ns_ctx = &future_now });
    defer sc.close();
    const steps = [_]DeltaStep{.{ .from_id = eng_b1.database.identity(), .to_id = eng_b2.database.identity(), .engine = &eng_d }};
    var chain: DeltaChain = .{ .steps = &steps };

    try tmp.dir.writeFile(io, .{ .sub_path = "t.bin", .data = "text with " ++ marker ++ " in it\n" });
    const file = try tmp.dir.openFile(io, "t.bin", .{});
    defer file.close(io);
    const st = try file.stat(io);
    try std.testing.expectEqual(result_mod.Verdict.clean, pipe_a.scanFileCached(file, st, "t.bin", sc.asScanCache()).verdict);
    try std.testing.expectEqual(@as(u64, 1), sc.stats.inserts.load(.monotonic));
    // The delta alone finds nothing in it; the full B2 does.
    try std.testing.expectEqual(result_mod.Verdict.clean, pipe_d.scanFile(file, st, "t.bin").verdict);
    try std.testing.expectEqual(result_mod.Verdict.found, pipe_b2.scanFile(file, st, "t.bin").verdict);

    const r = sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, file, st, "t.bin");
    try std.testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try std.testing.expectEqualStrings("Lineage.B.Marker", r.nameText());
    try std.testing.expectEqual(@as(u64, 0), sc.stats.delta_hits.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), sc.stats.delta_clean.load(.monotonic));

    // The chain does promote an entry of its own lineage.
    try tmp.dir.writeFile(io, .{ .sub_path = "u.bin", .data = "text with nothing in it\n" });
    const clean = try tmp.dir.openFile(io, "u.bin", .{});
    defer clean.close(io);
    const cst = try clean.stat(io);
    try std.testing.expectEqual(result_mod.Verdict.clean, pipe_b1.scanFileCached(clean, cst, "u.bin", sc.asScanCache()).verdict);
    const promoted = sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, clean, cst, "u.bin");
    try std.testing.expectEqual(result_mod.Verdict.clean, promoted.verdict);
    try std.testing.expect(!promoted.flags.cached);
    try std.testing.expectEqual(@as(u64, 1), sc.stats.delta_clean.load(.monotonic));
    try std.testing.expect(sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, clean, cst, "u.bin").flags.cached);

    // A promotion is admitted as an insert is, with the clock read before the first delta read:
    // W - 1 ns past the file's change time then, and 10 s past it once the delta has read it
    // (the root's mapping is where the read is seen), the entry stays as it was.
    if (!@import("../rt/fault.zig").supported) return;
    const source = @import("source.zig");
    const big = try gpa.alloc(u8, 2 * 1024 * 1024);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = "more text with nothing in it\n"[i % 29];
    try tmp.dir.writeFile(io, .{ .sub_path = "v.bin", .data = big });
    const young = try tmp.dir.openFile(io, "v.bin", .{});
    defer young.close(io);
    const yst = try young.stat(io);
    try std.testing.expectEqual(result_mod.Verdict.clean, pipe_b1.scanFileCached(young, yst, "v.bin", sc.asScanCache()).verdict);
    const inserts = sc.stats.inserts.load(.monotonic);
    const ctime: i64 = @intCast(yst.ctime.nanoseconds);
    const Flip = struct {
        now: *i64,
        after_read: i64,
        fn mapped(ctx: *anyopaque, _: source.Source.FileRange, depth: u8) void {
            const f: *@This() = @ptrCast(@alignCast(ctx));
            if (depth == 0) f.now.* = f.after_read;
        }
    };
    var flip: Flip = .{ .now = &future_now, .after_read = ctime + 10 * std.time.ns_per_s };
    pipe_d.seams.mapped = .{ .ctx = &flip, .call = Flip.mapped };
    defer pipe_d.seams.mapped = null;
    future_now = ctime + racy_window_ns - 1;
    const unpromoted = sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, young, yst, "v.bin");
    try std.testing.expectEqual(result_mod.Verdict.clean, unpromoted.verdict);
    try std.testing.expect(!unpromoted.flags.cached);
    try std.testing.expectEqual(ctime + 10 * std.time.ns_per_s, future_now);
    try std.testing.expectEqual(@as(u64, 2), sc.stats.delta_clean.load(.monotonic));
    try std.testing.expectEqual(inserts, sc.stats.inserts.load(.monotonic));
    // Past W when the delta read starts: promoted, and the next scan hits.
    try std.testing.expect(!sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, young, yst, "v.bin").flags.cached);
    try std.testing.expectEqual(inserts + 1, sc.stats.inserts.load(.monotonic));
    try std.testing.expect(sc.scanFileWithDelta(pipe_b2, pipe_d, &chain, young, yst, "v.bin").flags.cached);
}

test "findChain: follows identities from the entry's database to the current one, within its bound" {
    // Never dereferenced: a chain is only walked here.
    const e: *const layerscan.Engine = @ptrFromInt(0x10000);
    const steps = [_]DeltaStep{
        .{ .from_id = 0xa1, .to_id = 0xb2, .engine = e },
        .{ .from_id = 0xb2, .to_id = 0x13, .engine = e },
        .{ .from_id = 0x13, .to_id = 0xf4, .engine = e },
        .{ .from_id = 0xb2, .to_id = 0xf4, .engine = e },
        .{ .from_id = 0x77, .to_id = 0x77, .engine = e },
    };
    const chain: DeltaChain = .{ .steps = &steps };
    var out: [4]usize = undefined;
    // No order among identities: a step straight to the target is taken where there is one.
    try std.testing.expectEqualSlices(usize, &.{ 0, 3 }, chain.findChain(0xa1, 0xf4, &out).?);
    try std.testing.expectEqualSlices(usize, &.{3}, chain.findChain(0xb2, 0xf4, &out).?);
    try std.testing.expectEqualSlices(usize, &.{1}, chain.findChain(0xb2, 0x13, &out).?);
    // Backwards, to the same database, from one no step starts at, or past the bound: none.
    try std.testing.expectEqual(@as(?[]usize, null), chain.findChain(0xf4, 0xa1, &out));
    try std.testing.expectEqual(@as(?[]usize, null), chain.findChain(0xa1, 0xa1, &out));
    try std.testing.expectEqual(@as(?[]usize, null), chain.findChain(0x99, 0xf4, &out));
    try std.testing.expectEqual(@as(?[]usize, null), chain.findChain(0xa1, 0xf4, out[0..1]));
    // A cycle ends at the bound.
    try std.testing.expectEqual(@as(?[]usize, null), chain.findChain(0x77, 0xf4, &out));
}

/// Databases B1 and B2, B2 being B1 plus a body rule and a PUA rule, a delta database of those
/// two rules, pipelines over the three (the full ones make keys on every system), a cache whose
/// clock is `clock`, and the chain from B1 to B2. Made in place: the cache and the chain point
/// into it.
const DeltaFixture = struct {
    const marker = "ZAVDELTAMARKERB1";
    const daily = "ZAVDELTADAILYB2";
    const pua = "ZAVDELTAPUAB2";

    tmp: std.testing.TmpDir,
    b1: layerscan.Engine,
    b2: layerscan.Engine,
    d: layerscan.Engine,
    pipe_b1: *scan_mod.Pipeline,
    pipe_b2: *scan_mod.Pipeline,
    pipe_d: *scan_mod.Pipeline,
    clock: Clock,
    sc: ScanCache,
    steps: [1]DeltaStep,
    chain: DeltaChain,

    const Clock = struct {
        now_ns: i64,
        /// Moved, the first time the clock is read, by setting the file's permissions again
        /// (`change`), which moves only its change time; then cleared.
        change: ?struct { file: Io.File, stat: Io.File.Stat } = null,
        /// The change time moved. A file system with coarse timestamps can stamp the change
        /// with the old time, so it is made again until it moves, for up to two seconds.
        moved: bool = false,

        fn read(ctx: ?*anyopaque) i64 {
            const clock: *Clock = @ptrCast(@alignCast(ctx.?));
            const change = clock.change orelse return clock.now_ns;
            clock.change = null;
            const io = std.testing.io;
            for (0..2000) |_| {
                change.file.setPermissions(io, change.stat.permissions) catch unreachable;
                const now = change.file.stat(io) catch unreachable;
                if (now.ctime.nanoseconds != change.stat.ctime.nanoseconds) {
                    clock.moved = true;
                    break;
                }
                io.sleep(.fromMilliseconds(1), .awake) catch break;
            }
            return clock.now_ns;
        }
    };

    const Opened = struct { file: Io.File, stat: Io.File.Stat };

    fn init(f: *DeltaFixture) !void {
        const gpa = std.testing.allocator;
        const io = std.testing.io;
        const Compiler = @import("../compile/compiler.zig").Compiler;
        f.tmp = std.testing.tmpDir(.{});
        errdefer f.tmp.cleanup();
        const b1_ndb = std.fmt.comptimePrint("Delta.B1.Marker:0:*:{x}\n", .{marker});
        const new_ndb = std.fmt.comptimePrint("Delta.B2.Daily:0:*:{x}\n", .{daily});
        const new_ndu = std.fmt.comptimePrint("Delta.B2.Pua:0:*:{x}\n", .{pua});
        inline for (.{
            .{ "b1.zavdb", 1, .{.{ "b.ndb", b1_ndb }} },
            .{ "b2.zavdb", 2, .{ .{ "b.ndb", b1_ndb ++ new_ndb }, .{ "b.ndu", new_ndu } } },
            .{ "d.zavdb", 2, .{ .{ "b.ndb", new_ndb }, .{ "b.ndu", new_ndu } } },
        }) |db| {
            var comp = Compiler.init(gpa);
            defer comp.deinit();
            inline for (db[2]) |src| try comp.addFile(src[0], src[1]);
            _ = try comp.write(io, f.tmp.dir, db[0], .{ .db_version = db[1] });
        }
        f.b1 = try layerscan.Engine.open(gpa, io, f.tmp.dir, "b1.zavdb", .{ .allow_unsigned = true });
        errdefer f.b1.close(gpa);
        f.b2 = try layerscan.Engine.open(gpa, io, f.tmp.dir, "b2.zavdb", .{ .allow_unsigned = true });
        errdefer f.b2.close(gpa);
        f.d = try layerscan.Engine.open(gpa, io, f.tmp.dir, "d.zavdb", .{ .allow_unsigned = true });
        errdefer f.d.close(gpa);
        f.pipe_b1 = try scan_mod.Pipeline.init(gpa, io, &f.b1);
        errdefer f.pipe_b1.deinit();
        f.pipe_b2 = try scan_mod.Pipeline.init(gpa, io, &f.b2);
        errdefer f.pipe_b2.deinit();
        f.pipe_d = try scan_mod.Pipeline.init(gpa, io, &f.d);
        errdefer f.pipe_d.deinit();
        // Keys on macOS and Windows too, where only Linux makes them otherwise (P6.04 decision D1).
        f.pipe_b1.seams.platform = true;
        f.pipe_b2.seams.platform = true;
        f.clock = .{ .now_ns = wallClockNs() + 60 * std.time.ns_per_s };
        f.sc = try ScanCache.open(io, f.tmp.dir, "delta.zavc", .{ .bucket_count = 64, .now_ns_fn = Clock.read, .now_ns_ctx = &f.clock });
        f.steps = .{.{ .from_id = f.b1.database.identity(), .to_id = f.b2.database.identity(), .engine = &f.d }};
        f.chain = .{ .steps = &f.steps };
    }

    fn deinit(f: *DeltaFixture) void {
        const gpa = std.testing.allocator;
        f.sc.close();
        f.pipe_d.deinit();
        f.pipe_b2.deinit();
        f.pipe_b1.deinit();
        f.d.close(gpa);
        f.b2.close(gpa);
        f.b1.close(gpa);
        f.tmp.cleanup();
    }

    /// Write `data` as `name` and open it to read.
    fn write(f: *DeltaFixture, name: []const u8, data: []const u8) !Opened {
        const io = std.testing.io;
        try f.tmp.dir.writeFile(io, .{ .sub_path = name, .data = data });
        const file = try f.tmp.dir.openFile(io, name, .{});
        errdefer file.close(io);
        return .{ .file = file, .stat = try file.stat(io) };
    }

    /// Scan `o` under B1 through the cache: clean, and inserted.
    fn cleanUnderB1(f: *DeltaFixture, o: Opened) !void {
        const inserts = f.sc.stats.inserts.load(.monotonic);
        try std.testing.expectEqual(result_mod.Verdict.clean, f.pipe_b1.scanFileCached(o.file, o.stat, "f", f.sc.asScanCache()).verdict);
        try std.testing.expectEqual(inserts + 1, f.sc.stats.inserts.load(.monotonic));
    }

    fn delta(f: *DeltaFixture, o: Opened) result_mod.Result {
        return f.sc.scanFileWithDelta(f.pipe_b2, f.pipe_d, &f.chain, o.file, o.stat, "f");
    }

    fn refusals(f: *const DeltaFixture) u64 {
        return f.sc.stats.racy_skips.load(.monotonic) + f.sc.stats.whole_second_skips.load(.monotonic);
    }
};

test "scanFileWithDelta: one probe and one admit for a file, on a miss, a missing chain and a fallback to a full scan" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const io = std.testing.io;
    var f: DeltaFixture = undefined;
    try f.init();
    defer f.deinit();
    const stats = &f.sc.stats;

    // A miss: one probe, then the full scan, admitted and inserted.
    {
        const o = try f.write("miss.txt", "nothing in it\n");
        defer o.file.close(io);
        const probes = stats.probes.load(.monotonic);
        const inserts = stats.inserts.load(.monotonic);
        try std.testing.expectEqual(result_mod.Verdict.clean, f.delta(o).verdict);
        try std.testing.expectEqual(probes + 1, stats.probes.load(.monotonic));
        try std.testing.expectEqual(inserts + 1, stats.inserts.load(.monotonic));
    }
    // An entry under B1 and no chain from it to B2: one probe, then the full scan, inserted.
    {
        const o = try f.write("astray.txt", "nothing in it either\n");
        defer o.file.close(io);
        try f.cleanUnderB1(o);
        const astray = [_]DeltaStep{.{ .from_id = f.b1.database.identity(), .to_id = 0x5eed, .engine = &f.d }};
        var broken: DeltaChain = .{ .steps = &astray };
        const probes = stats.probes.load(.monotonic);
        const inserts = stats.inserts.load(.monotonic);
        try std.testing.expectEqual(result_mod.Verdict.clean, f.sc.scanFileWithDelta(f.pipe_b2, f.pipe_d, &broken, o.file, o.stat, "f").verdict);
        try std.testing.expectEqual(@as(u64, 1), stats.delta_chain_misses.load(.monotonic));
        try std.testing.expectEqual(probes + 1, stats.probes.load(.monotonic));
        try std.testing.expectEqual(inserts + 1, stats.inserts.load(.monotonic));
    }
    // An entry under B1, refused when the delta is about to read, and whose change time moves
    // then: the delta's clean result cannot be inserted, and the full scan it falls back to
    // takes the refusal already made. One probe, one refusal, nothing inserted.
    {
        const o = try f.write("fallback.txt", "and nothing here\n");
        defer o.file.close(io);
        try f.cleanUnderB1(o);
        const probes = stats.probes.load(.monotonic);
        const inserts = stats.inserts.load(.monotonic);
        const refusals = f.refusals();
        f.clock = .{ .now_ns = @as(i64, @intCast(o.stat.ctime.nanoseconds)) + racy_window_ns - 1, .change = .{ .file = o.file, .stat = o.stat } };
        const r = f.delta(o);
        if (!f.clock.moved) return error.SkipZigTest; // the change time never moved
        try std.testing.expectEqual(result_mod.Verdict.clean, r.verdict);
        try std.testing.expect(!r.flags.cached);
        try std.testing.expectEqual(@as(u64, 1), stats.delta_hits.load(.monotonic));
        try std.testing.expectEqual(@as(u64, 0), stats.delta_clean.load(.monotonic));
        try std.testing.expectEqual(probes + 1, stats.probes.load(.monotonic));
        try std.testing.expectEqual(refusals + 1, f.refusals());
        try std.testing.expectEqual(inserts, stats.inserts.load(.monotonic));
    }
}

test "scanFileWithDelta: the caller's stat of another version is not looked up, nor an entry of another version promoted" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const io = std.testing.io;
    var f: DeltaFixture = undefined;
    try f.init();
    defer f.deinit();
    const stats = &f.sc.stats;

    // An entry under B2 itself, and a caller's stat that differs from the descriptor's in one
    // field: the cache is not asked, and the file is scanned in full, uncached.
    {
        const o = try f.write("v.txt", "one version\n");
        defer o.file.close(io);
        try std.testing.expectEqual(result_mod.Verdict.clean, f.pipe_b2.scanFileCached(o.file, o.stat, "f", f.sc.asScanCache()).verdict);
        try std.testing.expect(f.delta(o).flags.cached);
        const Field = enum { inode, size, mtime, ctime };
        inline for (@typeInfo(Field).@"enum".field_names) |name| {
            var other: DeltaFixture.Opened = o;
            switch (@field(Field, name)) {
                .inode => other.stat.inode +%= 1,
                .size => other.stat.size -= 1,
                .mtime => other.stat.mtime.nanoseconds -= 1,
                .ctime => other.stat.ctime.nanoseconds -= 1,
            }
            const probes = stats.probes.load(.monotonic);
            const inserts = stats.inserts.load(.monotonic);
            try std.testing.expect(!f.delta(other).flags.cached);
            try std.testing.expectEqual(probes, stats.probes.load(.monotonic));
            try std.testing.expectEqual(inserts, stats.inserts.load(.monotonic));
        }
    }
    // A clean entry under B1 for the file's inode, then the file rewritten in place with B1's
    // own marker in it: the entry is of another version (size, modification and change time),
    // so its tag alone must not let the delta, which lacks B1's rules, answer for the file.
    {
        const inode = blk: {
            const before = try f.write("w.txt", "clean text\n");
            defer before.file.close(io);
            try f.cleanUnderB1(before);
            break :blk before.stat.inode;
        };
        const o = try f.write("w.txt", "rewritten text with " ++ DeltaFixture.marker ++ " in it\n");
        defer o.file.close(io);
        try std.testing.expectEqual(inode, o.stat.inode);
        const r = f.delta(o);
        try std.testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try std.testing.expectEqualStrings("Delta.B1.Marker", r.nameText());
        try std.testing.expectEqual(@as(u64, 0), stats.delta_hits.load(.monotonic));
    }
}

test "scanFileWithDelta: a delta step under other options than the key's falls back to a full scan" {
    // The key's options are the full pipeline's. A delta engine that does not report PUA, under
    // a full one that does, would call a file with a new PUA rule's bytes clean and promote it.
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest; // no file layer
    const io = std.testing.io;
    var f: DeltaFixture = undefined;
    try f.init();
    defer f.deinit();
    const stats = &f.sc.stats;
    f.b1.setDetectPua(true);
    f.b2.setDetectPua(true);
    const data = "text with " ++ DeltaFixture.pua ++ " in it\n";

    const o = try f.write("p.txt", data);
    defer o.file.close(io);
    try f.cleanUnderB1(o);
    try std.testing.expectEqual(result_mod.Verdict.clean, f.pipe_d.scanFile(o.file, o.stat, "f").verdict);
    try std.testing.expectEqual(result_mod.Verdict.found, f.pipe_b2.scanFile(o.file, o.stat, "f").verdict);
    const probes = stats.probes.load(.monotonic);
    const r = f.delta(o);
    try std.testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try std.testing.expectEqualStrings("Delta.B2.Pua", r.nameText());
    try std.testing.expectEqual(@as(u64, 1), stats.delta_option_fallbacks.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), stats.delta_hits.load(.monotonic));
    try std.testing.expectEqual(probes + 1, stats.probes.load(.monotonic));

    // The delta reporting PUA as well: it answers, and finds it.
    f.d.setDetectPua(true);
    const same = try f.write("q.txt", data ++ "again\n");
    defer same.file.close(io);
    try f.cleanUnderB1(same);
    const found = f.delta(same);
    try std.testing.expectEqual(result_mod.Verdict.found, found.verdict);
    try std.testing.expectEqualStrings("Delta.B2.Pua", found.nameText());
    try std.testing.expectEqual(@as(u64, 1), stats.delta_hits.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), stats.delta_found.load(.monotonic));

    // Other limits on the delta pipeline: a full scan too, admitted and inserted.
    f.pipe_d.limits.max_recursion -= 1;
    const plain = try f.write("r.txt", "nothing in it\n");
    defer plain.file.close(io);
    try f.cleanUnderB1(plain);
    const inserts = stats.inserts.load(.monotonic);
    try std.testing.expectEqual(result_mod.Verdict.clean, f.delta(plain).verdict);
    try std.testing.expectEqual(@as(u64, 2), stats.delta_option_fallbacks.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), stats.delta_hits.load(.monotonic));
    try std.testing.expectEqual(inserts + 1, stats.inserts.load(.monotonic));
    try std.testing.expect(f.delta(plain).flags.cached);
}
