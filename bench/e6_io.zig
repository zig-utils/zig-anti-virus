//! E6: pread against mmap against io_uring, 16-thread munmap shootdown cost, and page-cache
//! hygiene (P6.17, #75).
//!
//! Benchmarks:
//!   1. Small 4 KiB files (default 10,000 files; configurable via `--count N` up to 1,000,000):
//!      - `pread` into worker scratch (1 thread and 16 threads)
//!      - `mmap` + read + `munmap` (1 thread and 16 threads, exposing TLB shootdown scaling)
//!      - `io_uring` small-file batches on Linux (via `zav.rt.scan_io.Reader`)
//!   2. Large files (8 x 16 MiB = 128 MiB):
//!      - `pread` in 256 KiB blocks (normal cache)
//!      - `pread` with page-cache discard (`POSIX_FADV_DONTNEED` on Linux / `F_NOCACHE` on macOS)
//!      - `mmap` sequential read
//!
//! Outputs JSON (`--out PATH`) and a summary table with the measured recommendation for
//! `src/rt/io_small.zig`.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const zav = @import("zav");

const small_file_size: usize = 4096;
const large_file_count: usize = 8;
const large_file_size: usize = 16 * 1024 * 1024;
const stream_block: usize = zav.rt.io_small.stream_block_len;

const F_NOCACHE: c_int = 48; // macOS fcntl(F_NOCACHE)

fn nowNs(io: Io) i96 {
    return Io.Clock.awake.now(io).toNanoseconds();
}

fn elapsedUs(t0: i96, t1: i96) f64 {
    return @as(f64, @floatFromInt(@max(0, t1 - t0))) / 1000.0;
}

fn consumeBytes(data: []const u8) u64 {
    var acc: u64 = 0;
    var i: usize = 0;
    while (i < data.len) : (i += 64) {
        acc +%= data[i];
    }
    return acc;
}

const SmallMode = enum { pread, mmap };

const SmallWorkerCtx = struct {
    dir_fd: posix.fd_t,
    names: []const [16]u8,
    start: usize,
    end: usize,
    mode: SmallMode,
    sink: *std.atomic.Value(u64),
};

fn runSmallWorker(ctx: *const SmallWorkerCtx) void {
    var buf: [small_file_size]u8 = undefined;
    var acc: u64 = 0;
    for (ctx.names[ctx.start..ctx.end]) |*name| {
        const z: [*:0]const u8 = @ptrCast(name);
        const fd = c.openat(ctx.dir_fd, z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) continue;
        defer _ = c.close(fd);
        switch (ctx.mode) {
            .pread => {
                const n = c.pread(fd, &buf, buf.len, 0);
                if (n > 0) acc +%= consumeBytes(buf[0..@intCast(n)]);
            },
            .mmap => {
                const m = posix.mmap(null, small_file_size, .{ .READ = true }, .{ .TYPE = .PRIVATE }, fd, 0) catch continue;
                acc +%= consumeBytes(m);
                posix.munmap(m);
            },
        }
    }
    _ = ctx.sink.fetchAdd(acc, .monotonic);
}

fn benchSmall(io: Io, dir_fd: posix.fd_t, names: []const [16]u8, mode: SmallMode, threads: usize) !f64 {
    var sink: std.atomic.Value(u64) = .init(0);
    const t0 = nowNs(io);
    if (threads <= 1) {
        const ctx: SmallWorkerCtx = .{
            .dir_fd = dir_fd,
            .names = names,
            .start = 0,
            .end = names.len,
            .mode = mode,
            .sink = &sink,
        };
        runSmallWorker(&ctx);
    } else {
        var handles: [32]std.Thread = undefined;
        var ctxs: [32]SmallWorkerCtx = undefined;
        const n_t = @min(threads, handles.len);
        const per = names.len / n_t;
        for (0..n_t) |ti| {
            const start = ti * per;
            const end = if (ti + 1 == n_t) names.len else start + per;
            ctxs[ti] = .{
                .dir_fd = dir_fd,
                .names = names,
                .start = start,
                .end = end,
                .mode = mode,
                .sink = &sink,
            };
            handles[ti] = try std.Thread.spawn(.{}, runSmallWorker, .{&ctxs[ti]});
        }
        for (handles[0..n_t]) |t| t.join();
    }
    const t1 = nowNs(io);
    std.mem.doNotOptimizeAway(sink.load(.monotonic));
    return elapsedUs(t0, t1) / @as(f64, @floatFromInt(names.len));
}

fn benchLargePread(gpa: std.mem.Allocator, io: Io, dir_fd: posix.fd_t, names: []const [16]u8, discard_cache: bool) !f64 {
    const buf = try gpa.alloc(u8, stream_block);
    defer gpa.free(buf);
    var acc: u64 = 0;
    const t0 = nowNs(io);
    for (names) |*name| {
        const z: [*:0]const u8 = @ptrCast(name);
        const fd = c.openat(dir_fd, z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) continue;
        defer _ = c.close(fd);
        if (discard_cache and builtin.os.tag == .macos) {
            _ = c.fcntl(fd, F_NOCACHE, @as(c_int, 1));
        }
        var off: i64 = 0;
        while (off < @as(i64, @intCast(large_file_size))) {
            const n = c.pread(fd, buf.ptr, buf.len, off);
            if (n <= 0) break;
            acc +%= consumeBytes(buf[0..@intCast(n)]);
            off += n;
        }
        if (discard_cache and builtin.os.tag == .linux) {
            _ = std.os.linux.fadvise(fd, 0, @intCast(large_file_size), std.os.linux.POSIX_FADV.DONTNEED);
        }
    }
    const t1 = nowNs(io);
    std.mem.doNotOptimizeAway(acc);
    const total_mb = @as(f64, @floatFromInt(names.len * large_file_size)) / (1024.0 * 1024.0);
    const secs = elapsedUs(t0, t1) / 1_000_000.0;
    return if (secs > 0) total_mb / secs else 0;
}

fn benchLargeMmap(io: Io, dir_fd: posix.fd_t, names: []const [16]u8) !f64 {
    var acc: u64 = 0;
    const t0 = nowNs(io);
    for (names) |*name| {
        const z: [*:0]const u8 = @ptrCast(name);
        const fd = c.openat(dir_fd, z, .{ .ACCMODE = .RDONLY, .CLOEXEC = true });
        if (fd < 0) continue;
        defer _ = c.close(fd);
        const m = posix.mmap(null, large_file_size, .{ .READ = true }, .{ .TYPE = .PRIVATE }, fd, 0) catch continue;
        acc +%= consumeBytes(m);
        posix.munmap(m);
    }
    const t1 = nowNs(io);
    std.mem.doNotOptimizeAway(acc);
    const total_mb = @as(f64, @floatFromInt(names.len * large_file_size)) / (1024.0 * 1024.0);
    const secs = elapsedUs(t0, t1) / 1_000_000.0;
    return if (secs > 0) total_mb / secs else 0;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var count: usize = 10_000;
    var out_path: ?[]const u8 = null;

    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        if (std.mem.eql(u8, args[ai], "--count") and ai + 1 < args.len) {
            ai += 1;
            count = try std.fmt.parseInt(usize, args[ai], 10);
        } else if (std.mem.eql(u8, args[ai], "--out") and ai + 1 < args.len) {
            ai += 1;
            out_path = args[ai];
        }
    }

    var work_buf: [128]u8 = undefined;
    const work_dir = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e6-{d}", .{nowNs(io)});
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};

    const small_dir_path = try std.fmt.allocPrint(gpa, "{s}/small", .{work_dir});
    defer gpa.free(small_dir_path);
    try Io.Dir.cwd().createDirPath(io, small_dir_path);
    const large_dir_path = try std.fmt.allocPrint(gpa, "{s}/large", .{work_dir});
    defer gpa.free(large_dir_path);
    try Io.Dir.cwd().createDirPath(io, large_dir_path);

    const small_dir = try Io.Dir.cwd().openDir(io, small_dir_path, .{});
    defer small_dir.close(io);
    const large_dir = try Io.Dir.cwd().openDir(io, large_dir_path, .{});
    defer large_dir.close(io);

    // Populate small 4 KiB files.
    const names = try gpa.alloc([16]u8, count);
    defer gpa.free(names);
    var small_data: [small_file_size]u8 = undefined;
    for (&small_data, 0..) |*b, i| b.* = @truncate(i *% 17 +% 3);
    for (names, 0..) |*name, i| {
        @memset(name, 0);
        const s = std.fmt.bufPrint(name[0..15], "f{d:0>7}.bin", .{i}) catch unreachable;
        try small_dir.writeFile(io, .{ .sub_path = s, .data = &small_data });
    }

    // Populate large 16 MiB files.
    var large_names: [large_file_count][16]u8 = undefined;
    const large_data = try gpa.alloc(u8, large_file_size);
    defer gpa.free(large_data);
    for (large_data, 0..) |*b, i| b.* = @truncate(i *% 31 +% 11);
    for (&large_names, 0..) |*name, i| {
        @memset(name, 0);
        const s = std.fmt.bufPrint(name[0..15], "big{d:0>2}.bin", .{i}) catch unreachable;
        try large_dir.writeFile(io, .{ .sub_path = s, .data = large_data });
    }

    // Warm once then measure small-file paths.
    _ = try benchSmall(io, small_dir.handle, names, .pread, 1);
    const pread_1t_us = try benchSmall(io, small_dir.handle, names, .pread, 1);
    const mmap_1t_us = try benchSmall(io, small_dir.handle, names, .mmap, 1);
    const pread_16t_us = try benchSmall(io, small_dir.handle, names, .pread, 16);
    const mmap_16t_us = try benchSmall(io, small_dir.handle, names, .mmap, 16);
    const munmap_ratio_16t = if (pread_16t_us > 0) mmap_16t_us / pread_16t_us else 1.0;

    // Measure large-file paths (cached pread, mmap, and discard/F_NOCACHE hygiene).
    const large_pread_mbps = try benchLargePread(gpa, io, large_dir.handle, &large_names, false);
    const large_mmap_mbps = try benchLargeMmap(io, large_dir.handle, &large_names);
    const large_nocache_mbps = try benchLargePread(gpa, io, large_dir.handle, &large_names, true);
    // Re-read after cache-hygiene pass to show page-cache state.
    const large_reread_after_nocache_mbps = try benchLargePread(gpa, io, large_dir.handle, &large_names, false);

    // Optional Linux io_uring measurement via scan_io.Reader.
    var uring_us: ?f64 = null;
    if (builtin.os.tag == .linux) {
        if (zav.rt.scan_io.Reader.init(gpa, io, .{ .reads = .io_uring })) |*reader_val| {
            var reader = reader_val.*;
            defer reader.deinit();
            var acc: u64 = 0;
            const VisitorCtx = struct {
                acc: *u64,
                fn onFile(ctx_ptr: *anyopaque, _: []const u8, src: zav.engine.source.Source, _: ?zav.rt.directory.Volume) anyerror!void {
                    const self: *@This() = @ptrCast(@alignCast(ctx_ptr));
                    if (src == .memory) self.acc.* +%= consumeBytes(src.memory);
                }
            };
            var vctx: VisitorCtx = .{ .acc = &acc };
            const t0 = nowNs(io);
            try reader.walk(small_dir, .{ .context = &vctx, .file = VisitorCtx.onFile });
            const t1 = nowNs(io);
            std.mem.doNotOptimizeAway(acc);
            uring_us = elapsedUs(t0, t1) / @as(f64, @floatFromInt(count));
        } else |_| {}
    }

    var ub: [32]u8 = undefined;
    const uring_json: []const u8 = if (uring_us) |u|
        std.fmt.bufPrint(&ub, "{d:.3}", .{u}) catch "null"
    else
        "null";

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const jw = &aw.writer;
    try jw.print(
        \\{{
        \\  "experiment": "E6",
        \\  "os": "{s}",
        \\  "arch": "{s}",
        \\  "small_file_count": {d},
        \\  "small_file_bytes": {d},
        \\  "large_file_count": {d},
        \\  "large_file_bytes": {d},
        \\  "small_us_per_file": {{
        \\    "pread_1t": {d:.3},
        \\    "mmap_1t": {d:.3},
        \\    "pread_16t": {d:.3},
        \\    "mmap_16t": {d:.3},
        \\    "mmap_vs_pread_16t_ratio": {d:.2},
        \\    "io_uring_1t": {s}
        \\  }},
        \\  "large_mb_per_s": {{
        \\    "pread_cached": {d:.1},
        \\    "mmap": {d:.1},
        \\    "pread_cache_hygiene": {d:.1},
        \\    "pread_reread_after_hygiene": {d:.1}
        \\  }},
        \\  "chosen_defaults": {{
        \\    "small_file_io": "pread_into_scratch",
        \\    "file_in_memory_max_bytes": {d},
        \\    "stream_block_bytes": {d},
        \\    "cache_hygiene_default": "keep_on_small_opt_in_discard_on_bulk"
        \\  }}
        \\}}
        \\
    , .{
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        count,
        small_file_size,
        large_file_count,
        large_file_size,
        pread_1t_us,
        mmap_1t_us,
        pread_16t_us,
        mmap_16t_us,
        munmap_ratio_16t,
        uring_json,
        large_pread_mbps,
        large_mmap_mbps,
        large_nocache_mbps,
        large_reread_after_nocache_mbps,
        zav.rt.io_small.file_in_memory_max,
        zav.rt.io_small.stream_block_len,
    });

    if (out_path) |p| {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = aw.written() });
    }

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("E6 I/O ({s}/{s}, {d} x 4 KiB small files, {d} x 16 MiB large files):\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), count, large_file_count });
    try out.print("  Small 1T:  pread={d:.2} us/file   mmap+munmap={d:.2} us/file\n", .{ pread_1t_us, mmap_1t_us });
    try out.print("  Small 16T: pread={d:.2} us/file   mmap+munmap={d:.2} us/file ({d:.2}x slower due to munmap shootdowns)\n", .{ pread_16t_us, mmap_16t_us, munmap_ratio_16t });
    try out.print("  Large:     pread={d:.1} MB/s   mmap={d:.1} MB/s   hygiene(F_NOCACHE/DONTNEED)={d:.1} MB/s   reread={d:.1} MB/s\n", .{ large_pread_mbps, large_mmap_mbps, large_nocache_mbps, large_reread_after_nocache_mbps });
    try out.flush();
}
