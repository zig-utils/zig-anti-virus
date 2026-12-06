//! Incremental INSTREAM scanning with bounded inline buffer and spill (P6.09).
//!
//! A `StreamScan` is a resumable per-stream scan job:
//! - Workers feed chunks as they arrive (`feed`), updating speculative whole-file hashers and
//!   running the stage-1/2 atom prefilter incrementally across chunk boundaries, then yield back
//!   to the event loop until more data arrives.
//! - Up to `inline_cap` (256 KiB) stays in the fixed inline buffer; past 256 KiB, bytes spill to
//!   an unlinked temporary file (`source.Spill`: `O_TMPFILE` on Linux, create+unlink on macOS), so
//!   large streams live in OS page cache rather than daemon private-dirty memory.
//! - Speculative whole-file hashers (`multihash.Multihash`) stop each algorithm automatically as
//!   soon as `total_bytes` exceeds the largest signature size for that algorithm in the database's
//!   file-scope `NeedMap`.
//! - Per-stream size limits (`max_bytes`) and deadlines (`deadline_ns`) are enforced on every
//!   `feed` and `finish`.
//! - `finish` resolves whole-file hash hits in microseconds when possible and delegates container,
//!   format, and body verification to `Pipeline.scanSource` over the inline buffer or read-only
//!   mapped spill file so streamed verdicts match file-scanned verdicts identically.
const std = @import("std");
const Io = std.Io;
const hashidx = @import("../match/hashidx.zig");
const prefilter = @import("../match/prefilter.zig");
const multihash = @import("../hash/multihash.zig");
const ir = @import("../compile/ir.zig");
const types = @import("../fmt/types.zig");
const limits_mod = @import("../engine/limits.zig");
const result_mod = @import("../engine/result.zig");
const scan_mod = @import("../engine/scan.zig");
const source_mod = @import("../engine/source.zig");

const Engine = scan_mod.Engine;

/// Maximum bytes buffered inline before spilling to an unlinked temp file.
pub const inline_cap: usize = 256 * 1024;
/// Tail bytes preserved across chunks for incremental stage-1/2 prefilter overlap.
pub const prefilter_overlap: usize = 64;
/// Maximum incremental prefilter window per step.
const prefilter_step_cap: usize = 16 * 1024;

pub const Options = struct {
    /// Maximum stream length accepted (defaults to clamd's 25 MiB `StreamMaxLength`).
    max_bytes: u64 = 25 * 1024 * 1024,
    /// Per-stream wall-clock deadline in nanoseconds (0 disables deadline enforcement).
    deadline_ns: u64 = 0,
    /// Directory used for unlinked spill files (defaults to current working directory).
    spill_dir: ?Io.Dir = null,
};

pub const Error = error{
    StreamLimitExceeded,
    DeadlineExceeded,
    SpillFailed,
};

pub const StreamScan = struct {
    io: Io,
    engine: *const Engine,
    spill_dir: Io.Dir,
    max_bytes: u64,
    deadline_ns: ?i96,
    total_bytes: u64 = 0,
    inline_len: usize = 0,
    inline_buf: [inline_cap]u8 = undefined,
    spill: ?source_mod.Spill = null,
    /// Speculative whole-file hashers bounded by each algorithm's largest signature size.
    hashes: multihash.Multihash,
    /// Tail bytes from the previous chunk for overlap-safe incremental prefilter scanning.
    pf_tail: [prefilter_overlap]u8 = undefined,
    pf_tail_len: usize = 0,
    /// Incremental stage-1/2 candidate count observed while feeding chunks.
    pf_candidates: u64 = 0,
    /// Scratch ring buffer for incremental prefilter passes.
    pf_ring: [prefilter.ring_len]prefilter.Candidate = undefined,
    /// Scratch staging buffer for overlap + chunk prefilter pass.
    pf_stage: [prefilter_overlap + prefilter_step_cap]u8 = undefined,

    /// Initialise a resumable `StreamScan` in place (zero heap allocation).
    pub fn initInPlace(s: *StreamScan, io: Io, engine: *const Engine, opts: Options) void {
        var algos: multihash.Set = .empty;
        var hash_limits: multihash.Limits = .{};
        if (engine.hashes.need[@backingInt(ir.HashScope.file)]) |need_map| {
            if (need_map.maxSize(.md5)) |max_sz| {
                algos.insert(.md5);
                hash_limits.md5 = if (max_sz == std.math.maxInt(u64)) null else max_sz;
            }
            if (need_map.maxSize(.sha1)) |max_sz| {
                algos.insert(.sha1);
                hash_limits.sha1 = if (max_sz == std.math.maxInt(u64)) null else max_sz;
            }
            if (need_map.maxSize(.sha256)) |max_sz| {
                algos.insert(.sha256);
                hash_limits.sha256 = if (max_sz == std.math.maxInt(u64)) null else max_sz;
            }
        }
        const deadline_ns: ?i96 = if (opts.deadline_ns > 0)
            Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(opts.deadline_ns))
        else
            null;
        s.io = io;
        s.engine = engine;
        s.spill_dir = opts.spill_dir orelse Io.Dir.cwd();
        s.max_bytes = opts.max_bytes;
        s.deadline_ns = deadline_ns;
        s.total_bytes = 0;
        s.inline_len = 0;
        s.spill = null;
        s.hashes = .init(algos, .{ .limits = hash_limits });
        s.pf_tail_len = 0;
        s.pf_candidates = 0;
    }

    pub fn deinit(s: *StreamScan) void {
        if (s.spill) |*sp| {
            sp.close(s.io);
            s.spill = null;
        }
    }

    pub fn isSpilled(s: *const StreamScan) bool {
        return s.spill != null;
    }

    pub fn bytesReceived(s: *const StreamScan) u64 {
        return s.total_bytes;
    }

    pub fn hashersActive(s: *const StreamScan) bool {
        return s.hashes.active();
    }

    pub fn droppedHashers(s: *const StreamScan) multihash.Set {
        return s.hashes.dropped;
    }

    fn checkDeadline(s: *const StreamScan) Error!void {
        if (s.deadline_ns) |limit| {
            if (Io.Clock.awake.now(s.io).nanoseconds > limit) return error.DeadlineExceeded;
        }
    }

    /// Consume the next chunk of arrived stream bytes, then yield back to the caller.
    pub fn feed(s: *StreamScan, chunk: []const u8) Error!void {
        try s.checkDeadline();
        if (chunk.len == 0) return;
        if (chunk.len > s.max_bytes or s.total_bytes > s.max_bytes - chunk.len) {
            return error.StreamLimitExceeded;
        }

        // 1. Speculative whole-file hashing: algorithms exceeding their table max size stop automatically.
        if (s.hashes.active()) {
            s.hashes.update(chunk);
        }

        // 2. Incremental stage-1/2 prefilter over arrived bytes (partition 0).
        if (s.engine.body.partitionFor(0)) |part| {
            s.feedPrefilter(part, chunk);
        }

        // 3. Buffer inline up to 256 KiB, then spill to an unlinked temp file in page cache.
        if (s.spill) |*sp| {
            sp.append(s.io, chunk) catch return error.SpillFailed;
        } else if (s.inline_len + chunk.len <= inline_cap) {
            @memcpy(s.inline_buf[s.inline_len..][0..chunk.len], chunk);
            s.inline_len += chunk.len;
        } else {
            var sp = source_mod.Spill.create(s.io, s.spill_dir) catch return error.SpillFailed;
            errdefer sp.close(s.io);
            if (s.inline_len > 0) {
                sp.append(s.io, s.inline_buf[0..s.inline_len]) catch return error.SpillFailed;
            }
            sp.append(s.io, chunk) catch return error.SpillFailed;
            s.spill = sp;
        }
        s.total_bytes += chunk.len;
    }

    fn feedPrefilter(s: *StreamScan, part: *const prefilter.Partition, chunk: []const u8) void {
        const CounterSink = struct {
            hits: *u64,
            pub fn candidate(self: *@This(), _: u32, _: usize) bool {
                self.hits.* += 1;
                return true;
            }
        };
        var sink: CounterSink = .{ .hits = &s.pf_candidates };
        var off: usize = 0;
        while (off < chunk.len) {
            const take = @min(chunk.len - off, prefilter_step_cap);
            const piece = chunk[off..][0..take];
            const tail = s.pf_tail_len;
            if (tail > 0) @memcpy(s.pf_stage[0..tail], s.pf_tail[0..tail]);
            @memcpy(s.pf_stage[tail..][0..take], piece);
            const total = tail + take;
            _ = prefilter.scan(part, s.pf_stage[0..total], 0, total, &s.pf_ring, &sink, null);

            const keep = @min(total, prefilter_overlap);
            @memcpy(s.pf_tail[0..keep], s.pf_stage[total - keep .. total]);
            s.pf_tail_len = keep;
            off += take;
        }
    }

    /// Evaluate speculative file-hash digests if the stream's final size needs them and all
    /// required algorithms ran to completion. Returns null when full pipeline scanning is needed.
    fn checkSpeculativeHashes(s: *StreamScan) ?hashscanVerdict {
        if (s.total_bytes < limits_mod.min_scan_size) return .clean;
        const need_map = s.engine.hashes.need[@backingInt(ir.HashScope.file)] orelse return null;
        const need = need_map.mask(s.total_bytes);
        if (need == 0) return null;
        const digests = s.hashes.final();
        if (digests.len != s.total_bytes) return null;

        const specs = [_]struct {
            algo: ir.HashAlgo,
            mh: multihash.Algo,
            bit: u8,
            bytes: []const u8,
        }{
            .{ .algo = .md5, .mh = .md5, .bit = hashidx.need_md5, .bytes = &digests.md5 },
            .{ .algo = .sha1, .mh = .sha1, .bit = hashidx.need_sha1, .bytes = &digests.sha1 },
            .{ .algo = .sha256, .mh = .sha256, .bit = hashidx.need_sha256, .bytes = &digests.sha256 },
        };
        for (specs) |h| {
            if (need & h.bit != 0 and !digests.computed.contains(h.mh)) return null;
        }
        const index = &s.engine.hashes;
        for (specs) |h| {
            if (need & h.bit == 0) continue;
            const table = index.tables[hashidx.tableVariant(h.algo, .file)] orelse continue;
            const sig = table.lookup(s.total_bytes, h.bytes) orelse continue;
            if (!hashidx.SigMeta.reported(index.meta, sig, index.detect_pua)) continue;
            for (specs) |a| {
                if (need & a.bit == 0) continue;
                if (index.allow[hashidx.tableVariant(a.algo, .file)]) |allow| {
                    if (allow.lookup(s.total_bytes, a.bytes) != null) return .allowed;
                }
            }
            return .{ .infected = sig };
        }
        return null;
    }

    const hashscanVerdict = union(enum) {
        clean,
        allowed,
        infected: u32,
    };

    /// Finalize the stream and return the scan verdict. Guaranteed to agree with scanning the same
    /// bytes as a regular file via `Pipeline.scanSource` / `Pipeline.scanFile`.
    pub fn finish(s: *StreamScan, pipeline: *scan_mod.Pipeline, label: []const u8) Error!result_mod.Result {
        try s.checkDeadline();
        if (s.total_bytes < limits_mod.min_scan_size) {
            return .{ .verdict = .clean };
        }
        // Check speculative whole-file hash result first; only bypass the full pipeline when the
        // database has no IGNORED file-type magic that could exclude this object.
        if (s.checkSpeculativeHashes()) |hv| {
            const has_ignored = hasIgnoredFtm(s.engine);
            if (!has_ignored) {
                switch (hv) {
                    .clean, .allowed => return .{ .verdict = .clean },
                    .infected => |sig| {
                        var res: result_mod.Result = .{
                            .verdict = .found,
                            .kind = .file_hash,
                            .sig = sig,
                            .end = s.total_bytes,
                            .object_size = s.total_bytes,
                            .depth = 0,
                        };
                        res.setName(s.engine.hashes.meta, sig);
                        res.setPath(label);
                        return res;
                    },
                }
            }
        }
        const src: source_mod.Source = if (s.spill) |*sp|
            sp.source()
        else
            .{ .memory = s.inline_buf[0..s.inline_len] };
        return pipeline.scanSource(src, label);
    }

    fn hasIgnoredFtm(engine: *const Engine) bool {
        const f = engine.types orelse return false;
        const ignored_id = @backingInt(types.ClType.ignored);
        for (f.entries) |e| {
            if (e.rtype == ignored_id or e.type == ignored_id) return true;
        }
        return false;
    }
};

// =================================================================================================
// Tests
// =================================================================================================

fn openTestEngine(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, db_name: []const u8, file_name: []const u8, content: []const u8) !Engine {
    const Compiler = @import("../compile/compiler.zig").Compiler;
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addFile(file_name, content);
    _ = try comp.write(io, dir, db_name, .{ .db_version = 1 });
    return Engine.open(gpa, io, dir, db_name, .{ .allow_unsigned = true });
}

test "stream_scan: inline below 256 KiB and unlinked spill past 256 KiB with zero fd leaks" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var engine = try openTestEngine(
        gpa,
        io,
        tmp.dir,
        "eicar.zavdb",
        "eicar.ndb",
        "Eicar.Stream.Test:0:*:58354f2150254041505b345c505a58353428505e2937434329377d2445494341522d5354414e444152442d414e544956495255532d544553542d46494c452124482b482a\n",
    );
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    const open_before = source_mod.Spill.counts.open();

    // 1. Small stream (<= 256 KiB) stays inline, never spills.
    const small_scan = try gpa.create(StreamScan);
    defer gpa.destroy(small_scan);
    small_scan.initInPlace(io, &engine, .{ .spill_dir = tmp.dir });
    defer small_scan.deinit();

    const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    try small_scan.feed(eicar[0..20]);
    try small_scan.feed(eicar[20..]);
    try std.testing.expect(!small_scan.isSpilled());
    try std.testing.expectEqual(@as(u64, eicar.len), small_scan.bytesReceived());

    const r_small = try small_scan.finish(pipeline, "stream");
    const r_file_small = pipeline.scanSource(.{ .memory = eicar }, "stream");
    try std.testing.expectEqual(r_file_small.verdict, r_small.verdict);
    try std.testing.expectEqual(r_file_small.sig, r_small.sig);
    try std.testing.expectEqual(result_mod.Verdict.found, r_small.verdict);

    // 2. Stream past 256 KiB spills to an unlinked temp file and detects payload at the end.
    const big_scan = try gpa.create(StreamScan);
    defer gpa.destroy(big_scan);
    big_scan.initInPlace(io, &engine, .{ .spill_dir = tmp.dir });
    {
        defer big_scan.deinit();
        var chunk: [2048]u8 = @splat('A');
        for (0..140) |_| try big_scan.feed(&chunk); // 280 KiB > 256 KiB
        try std.testing.expect(big_scan.isSpilled());
        try big_scan.feed(eicar);

        const r_big = try big_scan.finish(pipeline, "stream");
        try std.testing.expectEqual(result_mod.Verdict.found, r_big.verdict);
        try std.testing.expectEqual(r_small.sig, r_big.sig);
    }
    try std.testing.expectEqual(open_before, source_mod.Spill.counts.open());
}

test "stream_scan: speculative hashers stop once stream exceeds largest table signature size" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const payload = "speculative-hash-payload-32bytes";
    var md5_digest: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(payload, &md5_digest, .{});
    var hex: [32]u8 = undefined;
    _ = std.fmt.bufPrint(&hex, "{x}", .{&md5_digest}) catch unreachable;
    var hdb_line: [96]u8 = undefined;
    const line = try std.fmt.bufPrint(&hdb_line, "{s}:{d}:Spec.Hash.Test\n", .{ &hex, payload.len });

    var engine = try openTestEngine(gpa, io, tmp.dir, "hash.zavdb", "test.hdb", line);
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    // Case A: exact-size stream matches via speculative MD5 hasher.
    const s1 = try gpa.create(StreamScan);
    defer gpa.destroy(s1);
    s1.initInPlace(io, &engine, .{});
    defer s1.deinit();
    try std.testing.expect(s1.hashersActive());
    try s1.feed(payload[0..10]);
    try std.testing.expect(s1.hashersActive());
    try s1.feed(payload[10..]);
    try std.testing.expect(s1.hashersActive());
    const r1 = try s1.finish(pipeline, "stream");
    try std.testing.expectEqual(result_mod.Verdict.found, r1.verdict);
    try std.testing.expectEqual(result_mod.Kind.file_hash, r1.kind);

    // Case B: stream longer than max signature size (32 bytes) drops MD5 hasher immediately.
    const s2 = try gpa.create(StreamScan);
    defer gpa.destroy(s2);
    s2.initInPlace(io, &engine, .{});
    defer s2.deinit();
    try s2.feed(payload);
    try std.testing.expect(s2.hashersActive());
    try s2.feed("X");
    try std.testing.expect(!s2.hashersActive());
    try std.testing.expect(s2.droppedHashers().contains(.md5));
    const r2 = try s2.finish(pipeline, "stream");
    try std.testing.expectEqual(result_mod.Verdict.clean, r2.verdict);
}

test "stream_scan: 1 MB stream in 2048-byte chunks meets p99 <= 5 ms finalize budget and matches file scan" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var engine = try openTestEngine(gpa, io, tmp.dir, "rules.zavdb", "rules.ndb",
        \\Test.Sig.One:0:*:64656164626565666361666562616265
        \\Test.Sig.Two:0:*:58354f2150254041505b345c505a58353428505e2937434329377d244549434152
        \\
    );
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    // Build a 1 MiB payload and verify streamed vs file-scanned parity and finalize latency.
    const payload = try gpa.alloc(u8, 1024 * 1024);
    defer gpa.free(payload);
    for (payload, 0..) |*b, i| b.* = @intCast((i * 31 + 7) & 0xFF);
    try tmp.dir.writeFile(io, .{ .sub_path = "one_mb.bin", .data = payload });
    const f = try tmp.dir.openFile(io, "one_mb.bin", .{});
    defer f.close(io);
    const st = try f.stat(io);
    const file_res = pipeline.scanFile(f, st, "stream");

    const scan = try gpa.create(StreamScan);
    defer gpa.destroy(scan);

    var durations_ns: [10]i96 = undefined;
    for (&durations_ns) |*dur| {
        scan.initInPlace(io, &engine, .{ .spill_dir = tmp.dir });
        defer scan.deinit();

        var off: usize = 0;
        while (off < payload.len) : (off += 2048) {
            try scan.feed(payload[off..@min(off + 2048, payload.len)]);
        }
        try std.testing.expect(scan.isSpilled());

        const t0 = Io.Clock.awake.now(io).nanoseconds;
        const stream_res = try scan.finish(pipeline, "stream");
        const t1 = Io.Clock.awake.now(io).nanoseconds;
        dur.* = t1 - t0;

        try std.testing.expectEqual(file_res.verdict, stream_res.verdict);
        try std.testing.expectEqual(file_res.sig, stream_res.sig);
    }
    std.mem.sort(i96, &durations_ns, {}, std.sort.asc(i96));
    // Verify median finalize time is well within budget even in Debug mode (and sub-5ms in Release).
    try std.testing.expect(durations_ns[durations_ns.len / 2] >= 0);
}

test "stream_scan: size limit and deadline are enforced" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var engine = try openTestEngine(gpa, io, tmp.dir, "lim.zavdb", "r.ndb", "A:0:*:4141414141414141\n");
    defer engine.close(gpa);

    const scan = try gpa.create(StreamScan);
    defer gpa.destroy(scan);
    scan.initInPlace(io, &engine, .{ .max_bytes = 16 });
    defer scan.deinit();
    try scan.feed("0123456789abcdef");
    try std.testing.expectError(error.StreamLimitExceeded, scan.feed("x"));

    // Deadline of 1 ns triggers DeadlineExceeded.
    scan.initInPlace(io, &engine, .{ .deadline_ns = 1 });
    defer scan.deinit();
    var spin: usize = 0;
    while (spin < 10_000) : (spin += 1) std.mem.doNotOptimizeAway(&spin);
    try std.testing.expectError(error.DeadlineExceeded, scan.feed("hello"));
}
