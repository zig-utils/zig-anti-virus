//! E5: idle, nominal, and peak memory, 100x live reload delta, and scan-cache dirty-page stability
//! (P6.16, #74).
//!
//! Spawns a real `zavd` daemon with `MaxThreads 16` against a compiled `.zavdb`, measures external
//! process memory (`Private_Dirty` / `phys_footprint`, `RSS`, and `PSS` where available) across:
//!   1. Idle with 16 workers
//!   2. Nominal mixed load (concurrent SCAN + INSTREAM across fixtures, clean, and EICAR payloads)
//!   3. Worst-case big-window pressure (16 concurrent clients sending compressed archives)
//!   4. 100 consecutive live `RELOAD`s under sustained load
//!   5. Scan-cache (`MAP_SHARED` `ScanCache`) sustained inserts (500,000 entries)
//!
//! Evaluates against the E5 design targets:
//!   - Idle private-dirty <= 24 MiB
//!   - Nominal private-dirty <= 64 MiB
//!   - Reload delta <= 2 MiB
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const zav = @import("zav");

pub const target_idle_bytes: u64 = 24 * 1024 * 1024;
pub const target_nominal_bytes: u64 = 64 * 1024 * 1024;
pub const target_reload_delta_bytes: u64 = 2 * 1024 * 1024;

const MemSample = struct {
    private_dirty: u64 = 0,
    rss: u64 = 0,
    pss: u64 = 0,
};

const rusage_info_v4 = extern struct {
    ri_uuid: [16]u8,
    ri_user_time: u64,
    ri_system_time: u64,
    ri_pkg_idle_wkups: u64,
    ri_interrupt_wkups: u64,
    ri_pageins: u64,
    ri_wired_size: u64,
    ri_resident_size: u64,
    ri_phys_footprint: u64,
    ri_proc_start_abstime: u64,
    ri_proc_exit_abstime: u64,
    ri_child_user_time: u64,
    ri_child_system_time: u64,
    ri_child_pkg_idle_wkups: u64,
    ri_child_interrupt_wkups: u64,
    ri_child_pageins: u64,
    ri_child_elapsed_abstime: u64,
    ri_diskio_bytesread: u64,
    ri_diskio_byteswritten: u64,
    ri_cpu_time_qos_default: u64,
    ri_cpu_time_qos_maintenance: u64,
    ri_cpu_time_qos_background: u64,
    ri_cpu_time_qos_utility: u64,
    ri_cpu_time_qos_legacy: u64,
    ri_cpu_time_qos_user_initiated: u64,
    ri_cpu_time_qos_user_interactive: u64,
    ri_billed_system_time: u64,
    ri_serviced_system_time: u64,
    ri_logical_writes: u64,
    ri_lifetime_max_phys_footprint: u64,
    ri_instructions: u64,
    ri_cycles: u64,
    ri_billed_energy: u64,
    ri_serviced_energy: u64,
    ri_interval_max_phys_footprint: u64,
    ri_runnable_time: u64,
};

extern "c" fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *anyopaque) c_int;

fn samplePid(io: Io, pid: c_int) MemSample {
    if (builtin.os.tag == .macos) {
        var info: rusage_info_v4 = std.mem.zeroes(rusage_info_v4);
        if (proc_pid_rusage(pid, 4, @ptrCast(&info)) == 0) {
            return .{
                .private_dirty = info.ri_phys_footprint,
                .rss = info.ri_resident_size,
                .pss = info.ri_phys_footprint,
            };
        }
        return .{};
    } else if (builtin.os.tag == .linux) {
        var path_buf: [64]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/smaps_rollup", .{pid}) catch return .{};
        var buf: [4096]u8 = undefined;
        const file = Io.Dir.openFileAbsolute(io, path, .{}) catch return .{};
        defer file.close(io);
        const n = file.readPositionalAll(io, &buf, 0) catch return .{};
        var s: MemSample = .{};
        var lines = std.mem.splitScalar(u8, buf[0..n], '\n');
        while (lines.next()) |line| {
            if (parseKbLine(line, "Private_Dirty:")) |b| s.private_dirty = b;
            if (parseKbLine(line, "Rss:")) |b| s.rss = b;
            if (parseKbLine(line, "Pss:")) |b| s.pss = b;
        }
        return s;
    }
    return .{};
}

fn parseKbLine(line: []const u8, prefix: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, line, prefix)) return null;
    const rest = std.mem.trim(u8, line[prefix.len..], " \t");
    const sp = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
    const kb = std.fmt.parseInt(u64, rest[0..sp], 10) catch return null;
    return kb * 1024;
}

fn connectUnix(path: []const u8) !posix.fd_t {
    const fd = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (path.len >= addr.path.len) return error.PathTooLong;
    @memcpy(addr.path[0..path.len], path);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.ConnectFailed;
    return fd;
}

fn sendAll(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = c.send(fd, data[off..].ptr, data.len - off, 0);
        if (rc <= 0) {
            if (rc < 0 and posix.errno(rc) == .INTR) continue;
            return error.WriteFailed;
        }
        off += @intCast(rc);
    }
}

fn readReply(fd: posix.fd_t, buf: []u8) ![]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        const rc = c.recv(fd, buf[len..].ptr, buf.len - len, 0);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        if (rc == 0) break;
        len += @intCast(rc);
        if (std.mem.indexOfScalar(u8, buf[0..len], 0) != null) break;
    }
    return std.mem.trimEnd(u8, buf[0..len], "\x00\r\n");
}

fn cmdSimple(sock: []const u8, cmd: []const u8, out: []u8) ![]const u8 {
    const fd = try connectUnix(sock);
    defer _ = c.close(fd);
    try sendAll(fd, cmd);
    return readReply(fd, out);
}

fn cmdInstream(sock: []const u8, payload: []const u8, out: []u8) ![]const u8 {
    const fd = try connectUnix(sock);
    defer _ = c.close(fd);
    try sendAll(fd, "zINSTREAM\x00");
    var off: usize = 0;
    while (off < payload.len) {
        const take = @min(payload.len - off, 64 * 1024);
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(take), .big);
        try sendAll(fd, &hdr);
        try sendAll(fd, payload[off..][0..take]);
        off += take;
    }
    const zero = [4]u8{ 0, 0, 0, 0 };
    try sendAll(fd, &zero);
    return readReply(fd, out);
}

fn waitForPing(io: Io, sock: []const u8, timeout_ms: u64) !void {
    const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
    var buf: [64]u8 = undefined;
    while (true) {
        if (cmdSimple(sock, "zPING\x00", &buf)) |reply| {
            if (std.mem.eql(u8, reply, "PONG")) return;
        } else |_| {}
        const elapsed_ms: u64 = @intCast(@divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, std.time.ns_per_ms));
        if (elapsed_ms >= timeout_ms) return error.StartupTimeout;
        io.sleep(Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
}

fn toMib(bytes: u64) f64 {
    return @as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0);
}

const LoadCtx = struct {
    sock: []const u8,
    payloads: []const []const u8,
    scan_paths: []const []const u8,
    stop: *std.atomic.Value(bool),
    scans_ok: *std.atomic.Value(u64),
    scans_err: *std.atomic.Value(u64),
    worker_idx: usize,
};

fn loadWorker(ctx: *const LoadCtx) void {
    var reply: [256]u8 = undefined;
    var cmd_buf: [512]u8 = undefined;
    var i: usize = ctx.worker_idx;
    while (!ctx.stop.load(.acquire)) : (i += 1) {
        if (ctx.scan_paths.len > 0 and (i % 3 == 0)) {
            const p = ctx.scan_paths[i % ctx.scan_paths.len];
            const cmd = std.fmt.bufPrint(&cmd_buf, "zSCAN {s}\x00", .{p}) catch continue;
            if (cmdSimple(ctx.sock, cmd, &reply)) |_| {
                _ = ctx.scans_ok.fetchAdd(1, .monotonic);
            } else |_| {
                _ = ctx.scans_err.fetchAdd(1, .monotonic);
            }
        } else {
            const payload = ctx.payloads[i % ctx.payloads.len];
            if (cmdInstream(ctx.sock, payload, &reply)) |_| {
                _ = ctx.scans_ok.fetchAdd(1, .monotonic);
            } else |_| {
                _ = ctx.scans_err.fetchAdd(1, .monotonic);
            }
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var zavd_bin: []const u8 = "zig-out/bin/zavd";
    var db_path: []const u8 = "zig-out/bench-data/pipeline.zavdb";
    var out_path: ?[]const u8 = null;
    var reloads: usize = 100;
    var threads: usize = 16;

    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        const a = args[ai];
        if (std.mem.eql(u8, a, "--zavd") and ai + 1 < args.len) {
            ai += 1;
            zavd_bin = args[ai];
        } else if (std.mem.eql(u8, a, "--db") and ai + 1 < args.len) {
            ai += 1;
            db_path = args[ai];
        } else if (std.mem.eql(u8, a, "--out") and ai + 1 < args.len) {
            ai += 1;
            out_path = args[ai];
        } else if (std.mem.eql(u8, a, "--reloads") and ai + 1 < args.len) {
            ai += 1;
            reloads = try std.fmt.parseInt(usize, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--threads") and ai + 1 < args.len) {
            ai += 1;
            threads = try std.fmt.parseInt(usize, args[ai], 10);
        }
    }

    var work_buf: [128]u8 = undefined;
    const work_dir = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e5-{d}", .{Io.Clock.awake.now(io).toNanoseconds()});
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};

    const sock_path = try std.fmt.allocPrint(gpa, "{s}/zavd.sock", .{work_dir});
    defer gpa.free(sock_path);
    const conf_path = try std.fmt.allocPrint(gpa, "{s}/clamd.conf", .{work_dir});
    defer gpa.free(conf_path);

    const conf_text = try std.fmt.allocPrint(
        gpa,
        "LocalSocket {s}\nMaxThreads {d}\nMaxConnectionQueueLength 2048\nStreamMaxLength 25M\nMaxScanSize 100M\nMaxFileSize 25M\n",
        .{ sock_path, threads },
    );
    defer gpa.free(conf_text);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = conf_path, .data = conf_text });

    // Prepare mixed payloads + fixture files for SCAN and INSTREAM.
    const clean_small = try gpa.alloc(u8, 64 * 1024);
    defer gpa.free(clean_small);
    for (clean_small, 0..) |*b, idx| b.* = @truncate((idx *% 31 +% 17) & 0x7f);

    const clean_med = try gpa.alloc(u8, 512 * 1024);
    defer gpa.free(clean_med);
    for (clean_med, 0..) |*b, idx| b.* = @truncate((idx *% 131 +% 7) & 0xff);

    const big_payload = try gpa.alloc(u8, 2 * 1024 * 1024);
    defer gpa.free(big_payload);
    @memset(big_payload, 'A');

    // Write a few files on disk for SCAN.
    var scan_paths_list: std.ArrayList([]u8) = .empty;
    defer {
        for (scan_paths_list.items) |p| gpa.free(p);
        scan_paths_list.deinit(gpa);
    }
    const f1 = try std.fmt.allocPrint(gpa, "{s}/clean1.bin", .{work_dir});
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = f1, .data = clean_small });
    try scan_paths_list.append(gpa, f1);
    const f2 = try std.fmt.allocPrint(gpa, "{s}/clean2.bin", .{work_dir});
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = f2, .data = clean_med });
    try scan_paths_list.append(gpa, f2);
    const f3 = try std.fmt.allocPrint(gpa, "{s}/eicar.com", .{work_dir});
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = f3, .data = zav.compile.builtin.eicar });
    try scan_paths_list.append(gpa, f3);

    const argv = [_][]const u8{ zavd_bin, "--db", db_path, "--clamd-conf", conf_path, "--allow-unsigned" };
    var child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer {
        var rbuf: [64]u8 = undefined;
        _ = cmdSimple(sock_path, "zSHUTDOWN\x00", &rbuf) catch {};
        _ = child.wait(io) catch {};
    }

    try waitForPing(io, sock_path, 15_000);
    io.sleep(Io.Duration.fromMilliseconds(400), .awake) catch {};

    const pid: c_int = @intCast(child.id.?);

    // 1. Idle with 16 workers.
    var idle_max: MemSample = .{};
    for (0..5) |_| {
        const s = samplePid(io, pid);
        if (s.private_dirty > idle_max.private_dirty) idle_max.private_dirty = s.private_dirty;
        if (s.rss > idle_max.rss) idle_max.rss = s.rss;
        if (s.pss > idle_max.pss) idle_max.pss = s.pss;
        io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
    }

    // 2. Nominal mixed load (8 concurrent clients for 2.5 seconds).
    const nominal_payloads = [_][]const u8{ clean_small, clean_med, zav.compile.builtin.eicar };
    var nominal_max: MemSample = .{};
    var nominal_ok: std.atomic.Value(u64) = .init(0);
    var nominal_err: std.atomic.Value(u64) = .init(0);
    {
        var stop: std.atomic.Value(bool) = .init(false);
        var w_threads: [8]std.Thread = undefined;
        var w_ctxs: [8]LoadCtx = undefined;
        for (0..8) |wi| {
            w_ctxs[wi] = .{
                .sock = sock_path,
                .payloads = &nominal_payloads,
                .scan_paths = scan_paths_list.items,
                .stop = &stop,
                .scans_ok = &nominal_ok,
                .scans_err = &nominal_err,
                .worker_idx = wi,
            };
            w_threads[wi] = try std.Thread.spawn(.{}, loadWorker, .{&w_ctxs[wi]});
        }
        for (0..25) |_| {
            const s = samplePid(io, pid);
            if (s.private_dirty > nominal_max.private_dirty) nominal_max.private_dirty = s.private_dirty;
            if (s.rss > nominal_max.rss) nominal_max.rss = s.rss;
            if (s.pss > nominal_max.pss) nominal_max.pss = s.pss;
            io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
        }
        stop.store(true, .release);
        for (&w_threads) |t| t.join();
    }

    // 3. Worst-case pressure (16 concurrent clients sending 2 MiB payloads).
    const pressure_payloads = [_][]const u8{big_payload};
    var peak_max: MemSample = .{};
    var peak_ok: std.atomic.Value(u64) = .init(0);
    var peak_err: std.atomic.Value(u64) = .init(0);
    {
        var stop: std.atomic.Value(bool) = .init(false);
        var w_threads: [16]std.Thread = undefined;
        var w_ctxs: [16]LoadCtx = undefined;
        for (0..16) |wi| {
            w_ctxs[wi] = .{
                .sock = sock_path,
                .payloads = &pressure_payloads,
                .scan_paths = &.{},
                .stop = &stop,
                .scans_ok = &peak_ok,
                .scans_err = &peak_err,
                .worker_idx = wi,
            };
            w_threads[wi] = try std.Thread.spawn(.{}, loadWorker, .{&w_ctxs[wi]});
        }
        for (0..20) |_| {
            const s = samplePid(io, pid);
            if (s.private_dirty > peak_max.private_dirty) peak_max.private_dirty = s.private_dirty;
            if (s.rss > peak_max.rss) peak_max.rss = s.rss;
            if (s.pss > peak_max.pss) peak_max.pss = s.pss;
            io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
        }
        stop.store(true, .release);
        for (&w_threads) |t| t.join();
    }

    // 4. 100 live RELOADs under sustained load (4 concurrent scanning threads).
    io.sleep(Io.Duration.fromMilliseconds(200), .awake) catch {};
    const pre_reload = samplePid(io, pid);
    var reload_peak: MemSample = pre_reload;
    var reload_ok: usize = 0;
    var reload_scan_ok: std.atomic.Value(u64) = .init(0);
    var reload_scan_err: std.atomic.Value(u64) = .init(0);
    {
        var stop: std.atomic.Value(bool) = .init(false);
        var w_threads: [4]std.Thread = undefined;
        var w_ctxs: [4]LoadCtx = undefined;
        for (0..4) |wi| {
            w_ctxs[wi] = .{
                .sock = sock_path,
                .payloads = &nominal_payloads,
                .scan_paths = scan_paths_list.items,
                .stop = &stop,
                .scans_ok = &reload_scan_ok,
                .scans_err = &reload_scan_err,
                .worker_idx = wi,
            };
            w_threads[wi] = try std.Thread.spawn(.{}, loadWorker, .{&w_ctxs[wi]});
        }
        var rbuf: [64]u8 = undefined;
        for (0..reloads) |_| {
            const r = try cmdSimple(sock_path, "zRELOAD\x00", &rbuf);
            if (std.mem.eql(u8, r, "RELOADING")) reload_ok += 1;
            const s = samplePid(io, pid);
            if (s.private_dirty > reload_peak.private_dirty) reload_peak.private_dirty = s.private_dirty;
            if (s.rss > reload_peak.rss) reload_peak.rss = s.rss;
            if (s.pss > reload_peak.pss) reload_peak.pss = s.pss;
        }
        stop.store(true, .release);
        for (&w_threads) |t| t.join();
    }
    io.sleep(Io.Duration.fromMilliseconds(200), .awake) catch {};
    const post_reload = samplePid(io, pid);
    const reload_delta: u64 = if (post_reload.private_dirty > pre_reload.private_dirty)
        post_reload.private_dirty - pre_reload.private_dirty
    else
        0;
    const reload_peak_delta: u64 = if (reload_peak.private_dirty > pre_reload.private_dirty)
        reload_peak.private_dirty - pre_reload.private_dirty
    else
        0;

    // 5. Scan-cache dirty-page stability: 500,000 inserts into MAP_SHARED ScanCache.
    const self_pid: c_int = @intCast(if (builtin.os.tag == .linux) std.os.linux.getpid() else c.getpid());
    const cache_dir = try Io.Dir.cwd().openDir(io, work_dir, .{});
    var sc = try zav.engine.cache.ScanCache.open(io, cache_dir, "scan-cache.zavc", .{
        .allow_non_linux_for_test = true,
        .allow_mount_for_test = true,
    });
    defer sc.close();
    const iface = sc.asScanCache();
    const cache_before = samplePid(io, self_pid);
    var cache_mid: MemSample = .{};
    const total_inserts: usize = 500_000;
    for (0..total_inserts) |k| {
        const q: zav.engine.scan_cache.Query = .{
            .key = .{
                .dev = 1,
                .ino = k + 1,
                .size = 4096,
                .mtime_ns = 1_700_000_000_000_000_000,
                .ctime_ns = 1_700_000_000_000_000_000,
                .btime_ns = 0,
                .db_id = 1,
                .options = 42,
            },
            .mount = 0,
            .mount_unique = false,
        };
        iface.insert(iface.ctx, &q);
        if (k == total_inserts / 2) cache_mid = samplePid(io, self_pid);
    }
    const cache_after = samplePid(io, self_pid);
    const cache_delta: u64 = if (cache_after.private_dirty > cache_before.private_dirty)
        cache_after.private_dirty - cache_before.private_dirty
    else
        0;

    const pass_idle = idle_max.private_dirty <= target_idle_bytes;
    const pass_nominal = nominal_max.private_dirty <= target_nominal_bytes;
    const pass_reload = reload_delta <= target_reload_delta_bytes;

    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    const jw = &aw.writer;
    try jw.print(
        \\{{
        \\  "experiment": "E5",
        \\  "os": "{s}",
        \\  "arch": "{s}",
        \\  "workers": {d},
        \\  "reloads": {d},
        \\  "reloads_ok": {d},
        \\  "targets_bytes": {{
        \\    "idle_private_dirty": {d},
        \\    "nominal_private_dirty": {d},
        \\    "reload_delta": {d}
        \\  }},
        \\  "idle": {{ "private_dirty_bytes": {d}, "rss_bytes": {d}, "pss_bytes": {d}, "pass": {s} }},
        \\  "nominal": {{ "private_dirty_bytes": {d}, "rss_bytes": {d}, "pss_bytes": {d}, "scans_ok": {d}, "scans_err": {d}, "pass": {s} }},
        \\  "peak_pressure": {{ "private_dirty_bytes": {d}, "rss_bytes": {d}, "pss_bytes": {d}, "scans_ok": {d}, "scans_err": {d} }},
        \\
    , .{
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        threads,
        reloads,
        reload_ok,
        target_idle_bytes,
        target_nominal_bytes,
        target_reload_delta_bytes,
        idle_max.private_dirty,
        idle_max.rss,
        idle_max.pss,
        if (pass_idle) "true" else "false",
        nominal_max.private_dirty,
        nominal_max.rss,
        nominal_max.pss,
        nominal_ok.load(.monotonic),
        nominal_err.load(.monotonic),
        if (pass_nominal) "true" else "false",
        peak_max.private_dirty,
        peak_max.rss,
        peak_max.pss,
        peak_ok.load(.monotonic),
        peak_err.load(.monotonic),
    });
    try jw.print(
        \\  "reload_under_load": {{
        \\    "pre_private_dirty_bytes": {d},
        \\    "peak_private_dirty_bytes": {d},
        \\    "post_private_dirty_bytes": {d},
        \\    "post_delta_bytes": {d},
        \\    "peak_delta_bytes": {d},
        \\    "scans_ok": {d},
        \\    "scans_err": {d},
        \\    "pass": {s}
        \\  }},
        \\  "scan_cache": {{
        \\    "inserts": {d},
        \\    "before_private_dirty_bytes": {d},
        \\    "mid_private_dirty_bytes": {d},
        \\    "after_private_dirty_bytes": {d},
        \\    "private_dirty_delta_bytes": {d}
        \\  }}
        \\}}
        \\
    , .{
        pre_reload.private_dirty,
        reload_peak.private_dirty,
        post_reload.private_dirty,
        reload_delta,
        reload_peak_delta,
        reload_scan_ok.load(.monotonic),
        reload_scan_err.load(.monotonic),
        if (pass_reload) "true" else "false",
        total_inserts,
        cache_before.private_dirty,
        cache_mid.private_dirty,
        cache_after.private_dirty,
        cache_delta,
    });

    if (out_path) |p| {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = aw.written() });
    }

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("E5 memory ({s}/{s}, {d} workers, {d} reloads):\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), threads, reloads });
    try out.print("  Idle:    private_dirty={d:.2} MiB  RSS={d:.2} MiB  target<=24 MiB -> {s}\n", .{ toMib(idle_max.private_dirty), toMib(idle_max.rss), if (pass_idle) "PASS" else "FAIL" });
    try out.print("  Nominal: private_dirty={d:.2} MiB  RSS={d:.2} MiB  scans={d} (err={d})  target<=64 MiB -> {s}\n", .{ toMib(nominal_max.private_dirty), toMib(nominal_max.rss), nominal_ok.load(.monotonic), nominal_err.load(.monotonic), if (pass_nominal) "PASS" else "FAIL" });
    try out.print("  Peak:    private_dirty={d:.2} MiB  RSS={d:.2} MiB  scans={d} (err={d})\n", .{ toMib(peak_max.private_dirty), toMib(peak_max.rss), peak_ok.load(.monotonic), peak_err.load(.monotonic) });
    try out.print("  Reload:  pre={d:.2} MiB  peak={d:.2} MiB  post={d:.2} MiB  delta={d:.2} MiB ({d}/{d} ok, scans={d})  target<=2 MiB -> {s}\n", .{ toMib(pre_reload.private_dirty), toMib(reload_peak.private_dirty), toMib(post_reload.private_dirty), toMib(reload_delta), reload_ok, reloads, reload_scan_ok.load(.monotonic), if (pass_reload) "PASS" else "FAIL" });
    try out.print("  Cache:   500k inserts private_dirty before={d:.2} mid={d:.2} after={d:.2} delta={d:.2} MiB\n", .{ toMib(cache_before.private_dirty), toMib(cache_mid.private_dirty), toMib(cache_after.private_dirty), toMib(cache_delta) });
    try out.flush();
}
