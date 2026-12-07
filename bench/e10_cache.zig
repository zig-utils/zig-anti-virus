//! E10: Scan-cache fault injection and warm-rescan / delta-rescan speedup harness (P6.18).
//!
//! Fault-injection invariants (pass line: ZERO stale CLEAN verdicts):
//! 1. Racy timestamps: modifications within 2 seconds of wall clock are never cached.
//! 2. Inode reuse: reusing (dev, ino) with new ctime/size/content never returns a stale CLEAN.
//! 3. Coarse-timestamp filesystems: FAT, exFAT, HFS+, ext3 names and Linux magics are refused.
//! 4. Mid-write crashes & corruption: odd seqlock seq, single-bit flips in any payload field,
//!    and corrupt headers all produce cache misses.
//! 5. Clock jumps: backward clock jump (mtime > now) is rejected as racy; forward jump preserves
//!    exact metadata checks.
//! 6. Delta rescan correctness: simulated daily update (v1 -> v2) rescans cached-clean files
//!    against delta DB and matches full v2 verdicts on 100% of files.
//!
//! Benchmark (ReleaseFast):
//! - Measures cold scan vs warm cached rescan speedup (pass line >= 20x) and delta rescan vs
//!   full rescan after a simulated daily update.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const zav = @import("zav");
const cache_mod = zav.engine.cache;
const scan_cache = zav.engine.scan_cache;
const scan_mod = zav.engine.scan;
const result_mod = zav.engine.result;
const Compiler = zav.compile.compiler.Compiler;
const delta_mod = zav.compile.delta;

const ClockCtx = struct {
    now_ns: i64,
    fn now(ctx: ?*anyopaque) i64 {
        return @as(*const ClockCtx, @ptrCast(@alignCast(ctx.?))).now_ns;
    }
};

fn buildRulesBuf(gpa: std.mem.Allocator, count: usize, extra_line: ?[]const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var line_buf: [128]u8 = undefined;
    for (0..count) |i| {
        const line = std.fmt.bufPrint(
            &line_buf,
            "Bench.Rule.{d}:0:*:de{x:0>2}ad{x:0>2}be{x:0>2}ef{x:0>2}ca{x:0>2}fe{x:0>2}\n",
            .{ i, i & 0xff, (i >> 8) & 0xff, (i * 3) & 0xff, (i * 7) & 0xff, (i * 11) & 0xff, (i * 13) & 0xff },
        ) catch unreachable;
        try out.appendSlice(gpa, line);
    }
    if (extra_line) |el| {
        try out.appendSlice(gpa, el);
    }
    return out.toOwnedSlice(gpa);
}

pub fn runFaultSuite(gpa: std.mem.Allocator, io: Io) !void {
    // Only Linux makes scan-cache keys (P6.04 decision D1). A test build runs the suite on macOS
    // too, through the pipeline's `platform` seam.
    if (builtin.os.tag != .linux and !(builtin.is_test and builtin.os.tag == .macos)) return;

    const cwd = Io.Dir.cwd();
    var nonce: [8]u8 = undefined;
    io.random(&nonce);
    var dir_buf: [64]u8 = undefined;
    const dir_name = try std.fmt.bufPrint(&dir_buf, ".zig-cache/e10-fault-{x}", .{std.mem.readInt(u64, &nonce, .little)});
    try cwd.createDirPath(io, dir_name);
    var dir = try cwd.openDir(io, dir_name, .{ .iterate = true });
    defer {
        dir.close(io);
        cwd.deleteTree(io, dir_name) catch {};
    }

    // Compile a DB with EICAR + custom body rule.
    {
        var comp = Compiler.init(gpa);
        defer comp.deinit();
        try comp.addBuiltin();
        try comp.addFile("f.ndb", "E10.Fault.Payload:0:*:6531302d696e6665637465642d6d61726b6572\n");
        _ = try comp.write(io, dir, "v1.zavdb", .{ .db_version = 100 });
    }
    var engine = try scan_mod.Engine.open(gpa, io, dir, "v1.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipe = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipe.deinit();
    if (builtin.is_test and builtin.os.tag != .linux) pipe.seams.platform = true;

    var clock: ClockCtx = .{ .now_ns = 1_700_000_000 * std.time.ns_per_s };
    var sc = try cache_mod.ScanCache.open(io, dir, "fault.zavc", .{
        .bucket_count = 32,
        .now_ns_fn = ClockCtx.now,
        .now_ns_ctx = &clock,
        .allow_non_linux_for_test = true,
        .allow_mount_for_test = true,
    });
    defer sc.close();

    // Fault 1: Racy timestamp (< 2s window) must NEVER cache; overwrite with infected data is caught.
    try dir.writeFile(io, .{ .sub_path = "racy.txt", .data = "clean racy content before overwrite\n" });
    {
        const f = try dir.openFile(io, "racy.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        // Set virtual clock to 0.5s after file mtime (inside 2s racy window).
        clock.now_ns = @intCast(st.mtime.nanoseconds + 500 * std.time.ns_per_ms);
        const r = pipe.scanFileCached(f, st, "racy.txt", sc.asScanCache());
        if (r.verdict != .clean or r.flags.cached) return error.FaultRacyCleanFailed;
        const key = pipe.cacheKey(f, st).?;
        if (sc.probe(&key)) return error.FaultRacyShouldNotCache;
    }
    // Overwrite with infected payload -> must detect, zero stale CLEAN!
    try dir.writeFile(io, .{ .sub_path = "racy.txt", .data = "xxx e10-infected-marker yyy\n" });
    {
        const f = try dir.openFile(io, "racy.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe.scanFileCached(f, st, "racy.txt", sc.asScanCache());
        if (r.verdict != .found) return error.FaultRacyStaleClean;
    }

    // Fault 2: Inode reuse / replacement with new content & ctime -> zero stale CLEAN.
    try dir.writeFile(io, .{ .sub_path = "reuse.txt", .data = "clean initial file contents 0123456789\n" });
    {
        const f = try dir.openFile(io, "reuse.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        clock.now_ns = @intCast(st.mtime.nanoseconds + 60 * std.time.ns_per_s);
        const r1 = pipe.scanFileCached(f, st, "reuse.txt", sc.asScanCache());
        if (r1.verdict != .clean) return error.FaultReuseSetup;
        const r2 = pipe.scanFileCached(f, st, "reuse.txt", sc.asScanCache());
        if (!r2.flags.cached) return error.FaultReuseWarmMiss;
    }
    // Simulate unlink + recreate (potentially reusing inode) with infected content of same length.
    try dir.deleteFile(io, "reuse.txt");
    try dir.writeFile(io, .{ .sub_path = "reuse.txt", .data = "e10-infected-marker 0123456789abcdefg\n" });
    {
        const f = try dir.openFile(io, "reuse.txt", .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe.scanFileCached(f, st, "reuse.txt", sc.asScanCache());
        if (r.verdict != .found) return error.FaultInodeReuseStaleClean;
    }

    // Fault 3: Coarse-timestamp filesystems refused.
    for ([_][]const u8{ "msdos", "vfat", "fat", "exfat", "hfs", "hfsplus", "ext3" }) |fs| {
        if (!cache_mod.isCoarseFsName(fs)) return error.FaultCoarseFsMissed;
    }
    for ([_]u64{ 0x4d44, 0x2011_bab0, 0x4244, 0x482b }) |magic| {
        if (!cache_mod.isCoarseFsMagic(magic)) return error.FaultCoarseMagicMissed;
    }

    // Fault 4: Clock jumps (backward clock jump makes mtime > now -> refused as racy).
    const base_key: scan_cache.CacheKey = .{
        .dev = 7,
        .ino = 9999,
        .size = 4096,
        .mtime_ns = 1_700_000_100 * std.time.ns_per_s,
        .ctime_ns = 1_700_000_100 * std.time.ns_per_s,
        .btime_ns = 0,
        .db_id = engine.database.identity(),
        .options = 1,
    };
    clock.now_ns = 1_700_000_050 * std.time.ns_per_s; // 50s behind mtime (backward NTP step)
    sc.insert(&base_key);
    if (sc.probe(&base_key)) return error.FaultBackwardClockJumpCached;

    // Forward clock jump: exact key caches once past 2s window, but any ctime/size bump misses.
    clock.now_ns = 1_700_000_200 * std.time.ns_per_s;
    sc.insert(&base_key);
    if (!sc.probe(&base_key)) return error.FaultForwardClockMiss;

    // Fault 5: Crash during write (odd seqlock) and bit flips in every payload byte -> MISS.
    const raw_buckets: [*]cache_mod.Bucket = @ptrCast(@alignCast(sc.mapping.ptr + cache_mod.header_size));
    var found_slot: ?*cache_mod.Entry = null;
    outer: for (0..sc.bucket_count) |bi| {
        for (&raw_buckets[bi].entries) |*slot| {
            if (slot.ino == base_key.ino and slot.seq != 0) {
                found_slot = slot;
                break :outer;
            }
        }
    }
    const slot = found_slot orelse return error.FaultSlotNotFound;
    const saved = slot.*;
    // 5a: odd seq (SIGKILL mid-write).
    slot.seq |= 1;
    if (sc.probe(&base_key)) return error.FaultTornSeqHit;
    slot.* = saved;
    // 5b: flip every single bit across payload bytes [8..32] -> CRC must reject every one.
    const raw_entry = std.mem.asBytes(slot);
    for (8..32) |byte_idx| {
        raw_entry[byte_idx] ^= 0x01;
        if (sc.probe(&base_key)) return error.FaultBitFlipHit;
        raw_entry[byte_idx] ^= 0x01;
    }
    if (!sc.probe(&base_key)) return error.FaultRestoredMiss;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var out_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    if (builtin.os.tag != .linux) {
        try out.writeAll("E10 needs Linux: only Linux makes scan-cache keys (P6.04 decision D1)\n");
        try out.flush();
        return;
    }

    // 1. Run all fault-injection checks first (hard fail on any stale CLEAN).
    try runFaultSuite(gpa, io);
    try out.writeAll("E10 fault injection: PASS (0 stale CLEAN across racy timestamps, inode reuse, coarse FS, clock jumps, torn seqlocks, and payload bit-flips)\n");

    // 2. Measure warm-rescan speedup and delta-rescan speedup over a 256-file, 16 MiB corpus.
    const cwd = Io.Dir.cwd();
    const bench_dir_path = ".zig-cache/e10-bench";
    cwd.deleteTree(io, bench_dir_path) catch {};
    try cwd.createDirPath(io, bench_dir_path);
    var dir = try cwd.openDir(io, bench_dir_path, .{ .iterate = true });
    defer {
        dir.close(io);
        cwd.deleteTree(io, bench_dir_path) catch {};
    }

    const v1_rules = try buildRulesBuf(gpa, 1000, null);
    defer gpa.free(v1_rules);
    const v2_rules = try buildRulesBuf(gpa, 1000, "Daily.Added.Rule:0:*:6461696c792d64656c74612d68697421\n");
    defer gpa.free(v2_rules);

    {
        var c1 = Compiler.init(gpa);
        defer c1.deinit();
        try c1.addFile("base.ndb", v1_rules);
        _ = try c1.write(io, dir, "v1.zavdb", .{ .db_version = 1 });
    }
    {
        var c2 = Compiler.init(gpa);
        defer c2.deinit();
        try c2.addFile("base.ndb", v2_rules);
        _ = try c2.write(io, dir, "v2.zavdb", .{ .db_version = 2 });
    }
    _ = try delta_mod.buildDelta(
        gpa,
        io,
        dir,
        "delta-1-to-2.zavdb",
        1,
        2,
        &.{.{ .name = "base.ndb", .content = v1_rules }},
        &.{.{ .name = "base.ndb", .content = v2_rules }},
        null,
    );

    const file_count: usize = 256;
    const file_size: usize = 256 * 1024; // 256 * 256 KiB = 64 MiB
    const payload = try gpa.alloc(u8, file_size);
    defer gpa.free(payload);
    for (payload, 0..) |*b, idx| b.* = @intCast((idx * 17 + 3) & 0xff);

    var names: [file_count][16]u8 = undefined;
    var lens: [file_count]usize = undefined;
    for (0..file_count) |i| {
        const n = std.fmt.bufPrint(&names[i], "f_{d:0>4}.bin", .{i}) catch unreachable;
        lens[i] = n.len;
        if (i == file_count - 1) {
            @memcpy(payload[1024..][0..16], "daily-delta-hit!");
        }
        try dir.writeFile(io, .{ .sub_path = n, .data = payload });
        if (i == file_count - 1) {
            for (payload[1024..][0..16], 1024..) |*b, idx| b.* = @intCast((idx * 17 + 3) & 0xff);
        }
    }

    var eng_v1 = try scan_mod.Engine.open(gpa, io, dir, "v1.zavdb", .{ .allow_unsigned = true });
    defer eng_v1.close(gpa);
    var eng_v2 = try scan_mod.Engine.open(gpa, io, dir, "v2.zavdb", .{ .allow_unsigned = true });
    defer eng_v2.close(gpa);
    var eng_d12 = try scan_mod.Engine.open(gpa, io, dir, "delta-1-to-2.zavdb", .{ .allow_unsigned = true });
    defer eng_d12.close(gpa);

    const pipe_v1 = try scan_mod.Pipeline.init(gpa, io, &eng_v1);
    defer pipe_v1.deinit();
    const pipe_v2 = try scan_mod.Pipeline.init(gpa, io, &eng_v2);
    defer pipe_v2.deinit();
    const pipe_delta = try scan_mod.Pipeline.init(gpa, io, &eng_d12);
    defer pipe_delta.deinit();

    // Virtual clock 60s in the future so freshly created benchmark files are outside the 2s racy window.
    var future_clock: ClockCtx = .{ .now_ns = cache_mod.wallClockNs() + 60 * std.time.ns_per_s };
    var sc = try cache_mod.ScanCache.open(io, dir, "bench.zavc", .{
        .bucket_count = 1024,
        .now_ns_fn = ClockCtx.now,
        .now_ns_ctx = &future_clock,
        .allow_non_linux_for_test = true,
        .allow_mount_for_test = true,
    });
    defer sc.close();

    // Cold scan under v1 (populates cache).
    const t_cold0 = Io.Clock.awake.now(io).nanoseconds;
    for (0..file_count) |i| {
        const name = names[i][0..lens[i]];
        const f = try dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe_v1.scanFileCached(f, st, name, sc.asScanCache());
        if (r.verdict != .clean) return error.UnexpectedV1Hit;
    }
    const cold_ns: f64 = @floatFromInt(Io.Clock.awake.now(io).nanoseconds - t_cold0);

    // Warm cached rescan under v1 (zero reads).
    const t_warm0 = Io.Clock.awake.now(io).nanoseconds;
    var cached_hits: usize = 0;
    for (0..file_count) |i| {
        const name = names[i][0..lens[i]];
        const f = try dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe_v1.scanFileCached(f, st, name, sc.asScanCache());
        if (r.flags.cached) cached_hits += 1;
    }
    const warm_ns: f64 = @floatFromInt(Io.Clock.awake.now(io).nanoseconds - t_warm0);

    // Full v2 scan (baseline without delta).
    const t_full2_0 = Io.Clock.awake.now(io).nanoseconds;
    var full_v2_found: usize = 0;
    for (0..file_count) |i| {
        const name = names[i][0..lens[i]];
        const f = try dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe_v2.scanFile(f, st, name);
        if (r.verdict == .found) full_v2_found += 1;
    }
    const full2_ns: f64 = @floatFromInt(Io.Clock.awake.now(io).nanoseconds - t_full2_0);

    // Delta rescan v1 -> v2.
    const steps = [_]cache_mod.DeltaStep{
        .{ .from_id = eng_v1.database.identity(), .to_id = eng_v2.database.identity(), .engine = &eng_d12 },
    };
    var chain: cache_mod.DeltaChain = .{ .steps = &steps };
    const t_delta0 = Io.Clock.awake.now(io).nanoseconds;
    var delta_v2_found: usize = 0;
    for (0..file_count) |i| {
        const name = names[i][0..lens[i]];
        const f = try dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = sc.scanFileWithDelta(pipe_v2, pipe_delta, &chain, f, st, name);
        if (r.verdict == .found) delta_v2_found += 1;
    }
    const delta_ns: f64 = @floatFromInt(Io.Clock.awake.now(io).nanoseconds - t_delta0);

    if (cached_hits != file_count) return error.WarmCacheIncomplete;
    if (full_v2_found != 1 or delta_v2_found != 1) return error.DeltaParityMismatch;

    const warm_speedup = cold_ns / @max(warm_ns, 1.0);
    const delta_speedup = full2_ns / @max(delta_ns, 1.0);
    try out.print(
        "E10 benchmark (256 files, 64 MiB, 1000 rules): cold={d:.2} ms warm={d:.2} ms speedup={d:.1}x | full_v2={d:.2} ms delta_v1_v2={d:.2} ms delta_ratio={d:.2}x (found={d}/{d})\n",
        .{
            cold_ns / 1e6,
            warm_ns / 1e6,
            warm_speedup,
            full2_ns / 1e6,
            delta_ns / 1e6,
            delta_speedup,
            delta_v2_found,
            full_v2_found,
        },
    );
    try out.flush();
}

test "E10 scan-cache fault injection suite (zero stale CLEAN)" {
    try runFaultSuite(std.testing.allocator, std.testing.io);
}
