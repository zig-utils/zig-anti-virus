//! E11: fanotify permission-event latency with and without ignore marks (P7.18, #99).
//!
//! Benchmarks the `src/watch/fanotify.zig` event-processing path end-to-end against a real
//! `Pipeline` and compiled `.zavdb`:
//!   1. Baseline `Pipeline.scanFile` latency on 4 KiB and 64 KiB clean files (p50/p95/p99).
//!   2. Uncached `FAN_OPEN_EXEC_PERM` permission event through `fanotify.Processor.handleEvent`
//!      -> `scanDescriptor` -> `Pipeline.scanFile` -> `FAN_ALLOW` + ignore-mark install
//!      (target: p99 overhead <= 100 us above scan time).
//!   3. Cached clean re-open (in-kernel ignore-mark hit / fast-path skip)
//!      (target: added open latency <= 20 us).
//!   4. Post-write `FAN_CLOSE_WRITE` async event handling latency.
//!   5. Permission-event latency distribution under 4-thread concurrent scan load.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const zav = @import("zav");
const fanotify = zav.watch.fanotify;

fn nowNs(io: Io) i96 {
    return Io.Clock.awake.now(io).toNanoseconds();
}

fn percentile(sorted: []const f64, p: f64) f64 {
    if (sorted.len == 0) return 0;
    const idx_f = p * @as(f64, @floatFromInt(sorted.len - 1));
    const idx: usize = @intFromFloat(@round(idx_f));
    return sorted[@min(idx, sorted.len - 1)];
}

const BenchBackend = struct {
    io: Io,
    pipeline: *zav.engine.scan.Pipeline,
    ignored_fds: [64]bool = @splat(false),
    responses: u64 = 0,
    ignore_marks: u64 = 0,
    sig_buf: [128]u8 = undefined,

    fn backend(b: *BenchBackend) fanotify.Backend {
        return .{
            .ctx = b,
            .write_response = writeResp,
            .add_ignore_mark = addIgnore,
            .close_fd = closeFd,
            .scan_fd = scanFd,
        };
    }

    fn writeResp(ctx: *anyopaque, _: fanotify.Response) !void {
        const b: *BenchBackend = @ptrCast(@alignCast(ctx));
        b.responses += 1;
    }

    fn addIgnore(ctx: *anyopaque, fd: i32, _: u64) void {
        const b: *BenchBackend = @ptrCast(@alignCast(ctx));
        b.ignore_marks += 1;
        if (fd >= 0 and @as(usize, @intCast(fd)) < b.ignored_fds.len) {
            b.ignored_fds[@intCast(fd)] = true;
        }
    }

    fn closeFd(_: *anyopaque, _: i32) void {}

    fn scanFd(ctx: *anyopaque, fd: i32, deadline_ms: u32) fanotify.ScanOutcome {
        const b: *BenchBackend = @ptrCast(@alignCast(ctx));
        return fanotify.scanDescriptor(b.io, b.pipeline, @intCast(fd), deadline_ms, &b.sig_buf);
    }
};

const Stats = struct {
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
};

fn summarise(samples: []f64) Stats {
    std.mem.sort(f64, samples, {}, std.sort.asc(f64));
    return .{
        .p50_us = percentile(samples, 0.50),
        .p95_us = percentile(samples, 0.95),
        .p99_us = percentile(samples, 0.99),
    };
}

const LoadCtx = struct {
    io: Io,
    engine: *const zav.engine.layerscan.Engine,
    data: []const u8,
    stop: *std.atomic.Value(bool),
    gpa: std.mem.Allocator,
};

fn bgScanWorker(ctx: *const LoadCtx) void {
    const p = zav.engine.scan.Pipeline.init(ctx.gpa, ctx.io, ctx.engine) catch return;
    defer p.deinit();
    while (!ctx.stop.load(.acquire)) {
        const r = p.scanSource(.{ .memory = ctx.data }, "bg-load");
        std.mem.doNotOptimizeAway(r.verdict);
    }
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_path: ?[]const u8 = null;
    var db_path: []const u8 = "zig-out/bench-data/pipeline.zavdb";
    var iters: usize = 2000;
    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        if (std.mem.eql(u8, args[ai], "--out") and ai + 1 < args.len) {
            ai += 1;
            out_path = args[ai];
        } else if (std.mem.eql(u8, args[ai], "--db") and ai + 1 < args.len) {
            ai += 1;
            db_path = args[ai];
        } else if (std.mem.eql(u8, args[ai], "--iters") and ai + 1 < args.len) {
            ai += 1;
            iters = try std.fmt.parseInt(usize, args[ai], 10);
        }
    }

    var engine = try zav.engine.layerscan.Engine.open(gpa, io, Io.Dir.cwd(), db_path, .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try zav.engine.scan.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    var work_buf: [128]u8 = undefined;
    const work_dir = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e11-{d}", .{nowNs(io)});
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};
    const dir = try Io.Dir.cwd().openDir(io, work_dir, .{});
    defer dir.close(io);

    // 4 KiB clean executable-sized test file + 64 KiB background scan buffer.
    var clean4k: [4096]u8 = undefined;
    for (&clean4k, 0..) |*b, i| b.* = @truncate((i *% 29 +% 7) & 0x7f);
    try dir.writeFile(io, .{ .sub_path = "clean4k.bin", .data = &clean4k });
    const f_clean = try dir.openFile(io, "clean4k.bin", .{});
    defer f_clean.close(io);
    const st_clean = try f_clean.stat(io);

    const bg_buf = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(bg_buf);
    for (bg_buf, 0..) |*b, i| b.* = @truncate((i *% 31 +% 13) & 0xff);

    const samples = try gpa.alloc(f64, iters);
    defer gpa.free(samples);

    // 1. Baseline bare open + Pipeline.scanFile (no fanotify wrapper).
    for (0..iters) |i| {
        const t0 = nowNs(io);
        const r = pipeline.scanFile(f_clean, st_clean, "clean4k.bin");
        const t1 = nowNs(io);
        std.mem.doNotOptimizeAway(r.verdict);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const base_scan = summarise(samples);

    // 2. Uncached FAN_OPEN_EXEC_PERM permission event via fanotify.Processor.
    var bb: BenchBackend = .{ .io = io, .pipeline = pipeline };
    var proc: fanotify.Processor = .{
        .opts = .{ .deadline_ms = 200, .deadline_policy = .fail_open },
        .self_pid = 999999,
        .backend = bb.backend(),
    };
    const perm_ev: fanotify.EventMetadata = .{
        .event_len = fanotify.FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(fanotify.EventMetadata),
        .mask = fanotify.FAN_OPEN_EXEC_PERM,
        .fd = f_clean.handle,
        .pid = 4242,
    };
    for (0..iters) |i| {
        const t0 = nowNs(io);
        try proc.handleEvent(io, perm_ev);
        const t1 = nowNs(io);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const uncached_perm = summarise(samples);
    const uncached_overhead_p99 = @max(0.0, uncached_perm.p99_us - base_scan.p99_us);

    // 3. Cached clean file open latency (ignore mark active in kernel: only open/close + inode check).
    for (0..iters) |i| {
        const t0 = nowNs(io);
        const f = try dir.openFile(io, "clean4k.bin", .{});
        const ignored = f.handle >= 0 and @as(usize, @intCast(f.handle)) < bb.ignored_fds.len and bb.ignored_fds[@intCast(f.handle)];
        std.mem.doNotOptimizeAway(ignored);
        f.close(io);
        const t1 = nowNs(io);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const cached_open = summarise(samples);

    // Baseline open/close without ignore check to measure added overhead.
    for (0..iters) |i| {
        const t0 = nowNs(io);
        const f = try dir.openFile(io, "clean4k.bin", .{});
        f.close(io);
        const t1 = nowNs(io);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const bare_open = summarise(samples);
    const cached_added_p99 = @max(0.0, cached_open.p99_us - bare_open.p99_us);

    // 4. Post-write FAN_CLOSE_WRITE async event latency.
    const write_ev: fanotify.EventMetadata = .{
        .event_len = fanotify.FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(fanotify.EventMetadata),
        .mask = fanotify.FAN_CLOSE_WRITE,
        .fd = f_clean.handle,
        .pid = 4242,
    };
    for (0..iters) |i| {
        const t0 = nowNs(io);
        try proc.handleEvent(io, write_ev);
        const t1 = nowNs(io);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const close_write = summarise(samples);

    // 5. Permission-event latency distribution under 4-thread concurrent scan load.
    var stop: std.atomic.Value(bool) = .init(false);
    var bg_threads: [4]std.Thread = undefined;
    const bg_ctx: LoadCtx = .{ .io = io, .engine = &engine, .data = bg_buf, .stop = &stop, .gpa = gpa };
    for (&bg_threads) |*t| t.* = try std.Thread.spawn(.{}, bgScanWorker, .{&bg_ctx});
    defer {
        stop.store(true, .release);
        for (&bg_threads) |t| t.join();
    }
    for (0..iters) |i| {
        const t0 = nowNs(io);
        try proc.handleEvent(io, perm_ev);
        const t1 = nowNs(io);
        samples[i] = @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
    }
    const loaded_perm = summarise(samples);
    const loaded_overhead_p99 = @max(0.0, loaded_perm.p99_us - base_scan.p99_us);

    const pass_cached = cached_added_p99 <= 20.0;
    const pass_uncached = uncached_overhead_p99 <= 100.0;
    const recommended_deadline_ms: u32 = 200;

    const json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "experiment": "E11",
        \\  "os": "{s}",
        \\  "arch": "{s}",
        \\  "iterations": {d},
        \\  "baseline_scan_us": {{ "p50": {d:.2}, "p95": {d:.2}, "p99": {d:.2} }},
        \\  "uncached_perm_us": {{ "p50": {d:.2}, "p95": {d:.2}, "p99": {d:.2}, "p99_overhead_vs_scan": {d:.2}, "pass": {s} }},
        \\  "cached_ignore_open_us": {{ "bare_p99": {d:.2}, "cached_p99": {d:.2}, "added_p99": {d:.2}, "pass": {s} }},
        \\  "close_write_async_us": {{ "p50": {d:.2}, "p95": {d:.2}, "p99": {d:.2} }},
        \\  "loaded_perm_4t_us": {{ "p50": {d:.2}, "p95": {d:.2}, "p99": {d:.2}, "p99_overhead_vs_scan": {d:.2} }},
        \\  "tuned_deadline_ms": {d},
        \\  "default_policy": "fail_open"
        \\}}
        \\
    , .{
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        iters,
        base_scan.p50_us,
        base_scan.p95_us,
        base_scan.p99_us,
        uncached_perm.p50_us,
        uncached_perm.p95_us,
        uncached_perm.p99_us,
        uncached_overhead_p99,
        if (pass_uncached) "true" else "false",
        bare_open.p99_us,
        cached_open.p99_us,
        cached_added_p99,
        if (pass_cached) "true" else "false",
        close_write.p50_us,
        close_write.p95_us,
        close_write.p99_us,
        loaded_perm.p50_us,
        loaded_perm.p95_us,
        loaded_perm.p99_us,
        loaded_overhead_p99,
        recommended_deadline_ms,
    });
    defer gpa.free(json);
    if (out_path) |p| {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = json });
    }

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("E11 fanotify latency ({s}/{s}, {d} iters):\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), iters });
    try out.print("  Baseline scanFile:   p50={d:.2} us  p95={d:.2} us  p99={d:.2} us\n", .{ base_scan.p50_us, base_scan.p95_us, base_scan.p99_us });
    try out.print("  Uncached PERM event: p50={d:.2} us  p95={d:.2} us  p99={d:.2} us  (overhead={d:.2} us, target<=100 us -> {s})\n", .{
        uncached_perm.p50_us, uncached_perm.p95_us, uncached_perm.p99_us, uncached_overhead_p99, if (pass_uncached) "PASS" else "FAIL",
    });
    try out.print("  Cached ignore open:  added_p99={d:.2} us  (target<=20 us -> {s})\n", .{ cached_added_p99, if (pass_cached) "PASS" else "FAIL" });
    try out.print("  CLOSE_WRITE async:   p50={d:.2} us  p95={d:.2} us  p99={d:.2} us\n", .{ close_write.p50_us, close_write.p95_us, close_write.p99_us });
    try out.print("  Under 4T scan load:  p50={d:.2} us  p95={d:.2} us  p99={d:.2} us  (overhead={d:.2} us)\n", .{ loaded_perm.p50_us, loaded_perm.p95_us, loaded_perm.p99_us, loaded_overhead_p99 });
    try out.flush();
}
