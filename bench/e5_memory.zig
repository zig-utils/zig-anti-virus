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
    var pw: PwOptions = .{};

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
        } else if (std.mem.eql(u8, a, "--per-worker")) {
            pw.enabled = true;
        } else if (std.mem.eql(u8, a, "--probe")) {
            pw.probe = true;
        } else if (std.mem.eql(u8, a, "--clients") and ai + 1 < args.len) {
            ai += 1;
            pw.clients = try std.fmt.parseInt(usize, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--min-seconds") and ai + 1 < args.len) {
            ai += 1;
            pw.min_seconds = try std.fmt.parseInt(u64, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--max-seconds") and ai + 1 < args.len) {
            ai += 1;
            pw.max_seconds = try std.fmt.parseInt(u64, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--passes") and ai + 1 < args.len) {
            ai += 1;
            pw.passes = try std.fmt.parseInt(usize, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--idle-wait-ms") and ai + 1 < args.len) {
            ai += 1;
            pw.idle_wait_ms = try std.fmt.parseInt(u64, args[ai], 10);
        } else if (std.mem.eql(u8, a, "--snapshot") and ai + 1 < args.len) {
            ai += 1;
            pw.snapshot_cmd = args[ai];
        }
    }
    if (pw.enabled or pw.probe) {
        pw.zavd_bin = zavd_bin;
        pw.db_path = db_path;
        pw.out_path = out_path;
        pw.threads = threads;
        return if (pw.probe) probeMain(gpa, io, pw) else perWorkerMain(gpa, io, pw);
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

// Per-worker private-dirty (`--per-worker`) and the in-process scratch probe (`--probe`).
//
// `--per-worker --threads N` starts `zavd` with `MaxThreads N` and drives it with a nominal mix
// (the repository's own format fixtures plus generated HTML, JavaScript, mail, clean text and
// binary, a 3 MiB file and EICAR) from `--clients` concurrent clients (default 2N, at least 4),
// so the connection queue never drains and every worker scans. The load runs for at least
// `--min-seconds` and until N x `--passes` x the mix size scans are done (capped by
// `--max-seconds`). It samples external process memory before the load, every 100 ms during it,
// and again `--idle-wait-ms` after it stops. Fitting the plateau against N over several runs
// gives the per-worker cost (slope) and the shared part (intercept). `--snapshot CMD` runs
// `CMD <zavd pid> <label>` and waits for it at three points: after the idle sample (`idle`),
// halfway through the load's minimum time while the clients keep scanning (`load`), and after the
// post-load sample (`post`), so an external tool can split `zavd`'s memory by region.
//
// `--probe` opens the same database in process, builds one scan pipeline and scans every mix
// item with it, reporting the pipeline's fixed scratch carve, the regex scratch the database
// sizes, and each item's scratch high-water mark and regex program loads.

const PwOptions = struct {
    enabled: bool = false,
    probe: bool = false,
    zavd_bin: []const u8 = "",
    db_path: []const u8 = "",
    out_path: ?[]const u8 = null,
    threads: usize = 16,
    clients: usize = 0,
    min_seconds: u64 = 8,
    max_seconds: u64 = 90,
    passes: usize = 3,
    idle_wait_ms: u64 = 15_000,
    snapshot_cmd: ?[]const u8 = null,
};

/// Runs `--snapshot CMD <pid> <label>` and waits for it. A failure is reported and ignored.
fn runSnapshot(io: Io, o: PwOptions, pid: c_int, label: []const u8) void {
    const cmd = o.snapshot_cmd orelse return;
    var pid_buf: [16]u8 = undefined;
    const pid_text = std.fmt.bufPrint(&pid_buf, "{d}", .{pid}) catch return;
    const argv = [_][]const u8{ cmd, pid_text, label };
    var child = std.process.spawn(io, .{ .argv = &argv, .stdin = .ignore, .stdout = .ignore }) catch |e| {
        std.debug.print("snapshot {s}: {s}\n", .{ label, @errorName(e) });
        return;
    };
    _ = child.wait(io) catch {};
}

const MixItem = struct { name: []const u8, bytes: []const u8 };

/// Fixtures left out of the nominal mix: decompression bombs, recursion and quine cases, stacked
/// zstd windows and oversized-window vectors. Their memory is the big-window budget's and the
/// adversarial corpus's (P5.20), not a steady-state worker's.
fn excludedFromMix(name: []const u8) bool {
    const skip = [_][]const u8{ "bomb", "deep-40", "zip-in-zst", "quine", "dict-64m", "window-128m" };
    for (skip) |s| if (std.mem.indexOf(u8, name, s) != null) return true;
    return false;
}

fn genHtml(a: std.mem.Allocator, r: std.Random, target: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>E5 page</title>\n<style>body{font-family:sans-serif}.c{color:#333}</style>\n</head><body>\n");
    var raw: [96]u8 = undefined;
    var b64: [128]u8 = undefined;
    var i: usize = 0;
    while (out.items.len < target) : (i += 1) {
        switch (i % 5) {
            0 => try out.print(a, "<div class=\"c\" id=\"d{d}\" onclick=\"show({d})\">Item &amp; entry &#x41;&#66; {d}</div>\n", .{ i, i, i }),
            1 => try out.print(a, "<script>var v{d} = 'a' + \"b\" + '\\x41\\u0042' + {d}; document.title = v{d}.toUpperCase();</script>\n", .{ i, i, i }),
            2 => {
                r.bytes(&raw);
                try out.print(a, "<img alt=\"i{d}\" src=\"data:image/png;base64,{s}\">\n", .{ i, std.base64.standard.Encoder.encode(&b64, &raw) });
            },
            3 => try out.print(a, "<a href=\"/p{d}?q=1&amp;r=2\">link {d}</a>\n", .{ i, i }),
            else => try out.print(a, "<p>Paragraph {d} with ordinary words, numbers {d} and punctuation; nothing else.</p>\n", .{ i, r.int(u32) }),
        }
    }
    try out.appendSlice(a, "</body></html>\n");
    return out.items;
}

fn genJs(a: std.mem.Allocator, r: std.Random, target: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (out.items.len < target) : (i += 1) {
        switch (i % 4) {
            0 => try out.print(a, "function f{d}(x){{var s='k'+\"{d}\"+'\\x2f\\u0041';return s.split('').reverse().join('')+x;}}\n", .{ i, r.int(u32) }),
            1 => try out.print(a, "var a{d}=[{d},{d},{d}].map(function(v){{return String.fromCharCode(65+v%26);}}).join('');\n", .{ i, r.int(u8), r.int(u8), r.int(u8) }),
            2 => try out.print(a, "var o{d}={{name:\"n{d}\",value:unescape('%41%42'),list:[1,2,3]}};\n", .{ i, i }),
            else => try out.print(a, "/* block {d} */ if(typeof window!=='undefined'){{console.log(f{d}(a{d}));}}\n", .{ i, i -| 3, i -| 2 }),
        }
    }
    return out.items;
}

fn genMail(a: std.mem.Allocator, html: []const u8, zip: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, "From: sender@example.invalid\r\nTo: rcpt@example.invalid\r\nSubject: E5 mail\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"e5b\"\r\n\r\n--e5b\r\nContent-Type: text/plain\r\n\r\nPlain body.\r\n");
    for ([_]struct { []const u8, []const u8 }{ .{ "text/html", html }, .{ "application/zip; name=\"a.zip\"", zip } }) |part| {
        try out.print(a, "--e5b\r\nContent-Type: {s}\r\nContent-Transfer-Encoding: base64\r\n\r\n", .{part[0]});
        const enc = try a.alloc(u8, std.base64.standard.Encoder.calcSize(part[1].len));
        _ = std.base64.standard.Encoder.encode(enc, part[1]);
        var off: usize = 0;
        while (off < enc.len) : (off += 76) {
            try out.appendSlice(a, enc[off..@min(off + 76, enc.len)]);
            try out.appendSlice(a, "\r\n");
        }
    }
    try out.appendSlice(a, "--e5b--\r\n");
    return out.items;
}

fn buildMix(a: std.mem.Allocator) ![]MixItem {
    const F = zav.fmt.fixtures;
    var list: std.ArrayList(MixItem) = .empty;
    inline for (.{
        .{ "gzip", &F.gzip_vectors },
        .{ "bzip2", &F.bzip2_vectors },
        .{ "xz", &F.xz_vectors },
        .{ "lzma", &F.lzma_vectors },
        .{ "zstd", &F.zstd_vectors },
        .{ "lzfse", &F.lzfse_vectors },
    }) |kv| {
        for (kv[1]) |v| if (!excludedFromMix(v.name)) {
            try list.append(a, .{ .name = try std.fmt.allocPrint(a, "{s}-{s}", .{ kv[0], v.name }), .bytes = v.compressed });
        };
    }
    for (F.archives) |x| if (!excludedFromMix(x.name)) try list.append(a, .{ .name = x.name, .bytes = x.bytes });
    for (F.exes) |x| if (!excludedFromMix(x.name)) try list.append(a, .{ .name = x.name, .bytes = x.bytes });
    for (zav.fmt.docs.docs) |d| if (!excludedFromMix(d.name)) try list.append(a, .{ .name = d.name, .bytes = d.bytes });

    var prng = std.Random.DefaultPrng.init(0x65355f6d6978);
    const r = prng.random();
    const html = try genHtml(a, r, 48 * 1024);
    try list.append(a, .{ .name = "page.html", .bytes = html });
    try list.append(a, .{ .name = "small.html", .bytes = try genHtml(a, r, 4 * 1024) });
    try list.append(a, .{ .name = "app.js", .bytes = try genJs(a, r, 128 * 1024) });
    var zip: []const u8 = "";
    for (F.archives) |x| if (std.mem.eql(u8, x.name, "deflate.zip")) {
        zip = x.bytes;
    };
    try list.append(a, .{ .name = "message.eml", .bytes = try genMail(a, html, zip) });

    const clean_small = try a.alloc(u8, 64 * 1024);
    for (clean_small, 0..) |*b, idx| b.* = @truncate((idx *% 31 +% 17) & 0x7f);
    try list.append(a, .{ .name = "clean-64k.txt", .bytes = clean_small });
    const clean_med = try a.alloc(u8, 512 * 1024);
    for (clean_med, 0..) |*b, idx| b.* = @truncate((idx *% 131 +% 7) & 0xff);
    try list.append(a, .{ .name = "clean-512k.bin", .bytes = clean_med });
    const big = try a.alloc(u8, 3 * 1024 * 1024);
    r.bytes(big);
    try list.append(a, .{ .name = "clean-3m.bin", .bytes = big });
    try list.append(a, .{ .name = "eicar.com", .bytes = zav.compile.builtin.eicar });

    return list.items;
}

fn sampleMedian(io: Io, pid: c_int, n: usize, every_ms: i64) MemSample {
    var pd: [64]u64 = undefined;
    var rs: [64]u64 = undefined;
    const count = @min(n, pd.len);
    for (0..count) |k| {
        const s = samplePid(io, pid);
        pd[k] = s.private_dirty;
        rs[k] = s.rss;
        io.sleep(Io.Duration.fromMilliseconds(every_ms), .awake) catch {};
    }
    return .{ .private_dirty = medianU64(pd[0..count]), .rss = medianU64(rs[0..count]) };
}

fn medianU64(v: []u64) u64 {
    if (v.len == 0) return 0;
    std.mem.sort(u64, v, {}, std.sort.asc(u64));
    return if (v.len % 2 == 1) v[v.len / 2] else (v[v.len / 2 - 1] + v[v.len / 2]) / 2;
}

const PwCtx = struct {
    sock: []const u8,
    mix: []const MixItem,
    paths: []const []const u8,
    stop: *std.atomic.Value(bool),
    ok: *std.atomic.Value(u64),
    err: *std.atomic.Value(u64),
    found: *std.atomic.Value(u64),
    start: usize,
};

fn pwClient(ctx: *const PwCtx) void {
    var reply: [512]u8 = undefined;
    var cmd_buf: [512]u8 = undefined;
    var i: usize = ctx.start;
    while (!ctx.stop.load(.acquire)) : (i += 1) {
        const k = i % ctx.mix.len;
        // Every third request a SCAN of the item's file, the others an INSTREAM of its bytes.
        const res = if ((i / ctx.mix.len) % 3 == 0) blk: {
            const cmd = std.fmt.bufPrint(&cmd_buf, "zSCAN {s}\x00", .{ctx.paths[k]}) catch continue;
            break :blk cmdSimple(ctx.sock, cmd, &reply);
        } else cmdInstream(ctx.sock, ctx.mix[k].bytes, &reply);
        if (res) |text| {
            _ = ctx.ok.fetchAdd(1, .monotonic);
            if (std.mem.indexOf(u8, text, "FOUND") != null) _ = ctx.found.fetchAdd(1, .monotonic);
        } else |_| {
            _ = ctx.err.fetchAdd(1, .monotonic);
        }
    }
}

/// `THREADS: live N` from a STATS reply, or null.
fn statsLive(sock: []const u8) ?u64 {
    var buf: [1024]u8 = undefined;
    const reply = cmdSimple(sock, "zSTATS\x00", &buf) catch return null;
    const key = "THREADS: live ";
    const at = std.mem.indexOf(u8, reply, key) orelse return null;
    const rest = reply[at + key.len ..];
    const end = std.mem.indexOfAny(u8, rest, " \n") orelse rest.len;
    return std.fmt.parseInt(u64, rest[0..end], 10) catch null;
}

fn perWorkerMain(gpa: std.mem.Allocator, io: Io, o: PwOptions) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var work_buf: [128]u8 = undefined;
    const work_dir = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e5w-{d}", .{Io.Clock.awake.now(io).toNanoseconds()});
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};

    const sock_path = try std.fmt.allocPrint(a, "{s}/zavd.sock", .{work_dir});
    const conf_path = try std.fmt.allocPrint(a, "{s}/clamd.conf", .{work_dir});
    const conf_text = try std.fmt.allocPrint(
        a,
        "LocalSocket {s}\nMaxThreads {d}\nMaxConnectionQueueLength 2048\nStreamMaxLength 25M\nMaxScanSize 100M\nMaxFileSize 25M\n",
        .{ sock_path, o.threads },
    );
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = conf_path, .data = conf_text });

    const mix = try buildMix(a);
    const paths = try a.alloc([]const u8, mix.len);
    var mix_bytes: u64 = 0;
    for (mix, 0..) |m, k| {
        paths[k] = try std.fmt.allocPrint(a, "{s}/m{d}.bin", .{ work_dir, k });
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = paths[k], .data = m.bytes });
        mix_bytes += m.bytes.len;
    }

    const db_bytes: u64 = blk: {
        const f = Io.Dir.cwd().openFile(io, o.db_path, .{}) catch break :blk 0;
        defer f.close(io);
        break :blk (f.stat(io) catch break :blk 0).size;
    };

    const argv = [_][]const u8{ o.zavd_bin, "--db", o.db_path, "--clamd-conf", conf_path, "--allow-unsigned" };
    var child = try std.process.spawn(io, .{ .argv = &argv, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    defer {
        var rbuf: [64]u8 = undefined;
        _ = cmdSimple(sock_path, "zSHUTDOWN\x00", &rbuf) catch {};
        _ = child.wait(io) catch {};
    }
    try waitForPing(io, sock_path, 120_000);
    io.sleep(Io.Duration.fromMilliseconds(1000), .awake) catch {};
    const pid: c_int = @intCast(child.id.?);

    const idle_pre = sampleMedian(io, pid, 10, 100);
    runSnapshot(io, o, pid, "idle");

    const clients = if (o.clients > 0) o.clients else @max(2 * o.threads, 4);
    const target_scans: u64 = @intCast(o.threads * o.passes * mix.len);
    var stop: std.atomic.Value(bool) = .init(false);
    var ok: std.atomic.Value(u64) = .init(0);
    var errs: std.atomic.Value(u64) = .init(0);
    var found: std.atomic.Value(u64) = .init(0);
    const ctxs = try a.alloc(PwCtx, clients);
    const threads = try a.alloc(std.Thread, clients);
    for (ctxs, threads, 0..) |*ctx, *t, ci| {
        ctx.* = .{ .sock = sock_path, .mix = mix, .paths = paths, .stop = &stop, .ok = &ok, .err = &errs, .found = &found, .start = (ci * mix.len) / clients };
        t.* = try std.Thread.spawn(.{}, pwClient, .{ctx});
    }

    var pd_samples: std.ArrayList(u64) = .empty;
    var rss_samples: std.ArrayList(u64) = .empty;
    var load_max: MemSample = .{};
    var live_max: u64 = 0;
    var live_polls: u64 = 0;
    const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
    var elapsed_ms: u64 = 0;
    var tick: u64 = 0;
    var load_snapshot_done = o.snapshot_cmd == null;
    while (true) : (tick += 1) {
        io.sleep(Io.Duration.fromMilliseconds(100), .awake) catch {};
        const s = samplePid(io, pid);
        try pd_samples.append(a, s.private_dirty);
        try rss_samples.append(a, s.rss);
        load_max.private_dirty = @max(load_max.private_dirty, s.private_dirty);
        load_max.rss = @max(load_max.rss, s.rss);
        if (tick % 10 == 5) {
            if (statsLive(sock_path)) |live| {
                live_max = @max(live_max, live);
                live_polls += 1;
            }
        }
        elapsed_ms = @intCast(@divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, std.time.ns_per_ms));
        if (!load_snapshot_done and elapsed_ms >= o.min_seconds * 500) {
            load_snapshot_done = true;
            runSnapshot(io, o, pid, "load");
        }
        const done = ok.load(.monotonic) + errs.load(.monotonic);
        if (elapsed_ms >= o.min_seconds * 1000 and done >= target_scans) break;
        if (elapsed_ms >= o.max_seconds * 1000) break;
    }
    stop.store(true, .release);
    for (threads) |t| t.join();

    // Plateau: the median of the last quarter of the load's samples (at least the last 10).
    const n = pd_samples.items.len;
    const tail = @min(n, @max(n / 4, 10));
    const plateau: MemSample = .{
        .private_dirty = medianU64(pd_samples.items[n - tail ..]),
        .rss = medianU64(rss_samples.items[n - tail ..]),
    };

    io.sleep(Io.Duration.fromMilliseconds(@intCast(o.idle_wait_ms)), .awake) catch {};
    const idle_post = sampleMedian(io, pid, 10, 100);
    runSnapshot(io, o, pid, "post");

    const scans = ok.load(.monotonic) + errs.load(.monotonic);
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try aw.writer.print(
        "{{\"experiment\":\"E5-per-worker\",\"os\":\"{s}\",\"arch\":\"{s}\",\"db_bytes\":{d},\"workers\":{d},\"clients\":{d},\"mix_items\":{d},\"mix_bytes\":{d}," ++
            "\"idle_pre\":{{\"private_dirty_bytes\":{d},\"rss_bytes\":{d}}}," ++
            "\"load\":{{\"plateau_private_dirty_bytes\":{d},\"plateau_rss_bytes\":{d},\"max_private_dirty_bytes\":{d},\"max_rss_bytes\":{d},\"samples\":{d},\"elapsed_ms\":{d},\"scans_ok\":{d},\"scans_err\":{d},\"found\":{d},\"scans_per_worker\":{d},\"stats_live_max\":{d},\"stats_polls\":{d}}}," ++
            "\"idle_post\":{{\"wait_ms\":{d},\"private_dirty_bytes\":{d},\"rss_bytes\":{d}}}}}\n",
        .{
            @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), db_bytes,                o.threads,         clients,
            mix.len,                  mix_bytes,                  idle_pre.private_dirty,  idle_pre.rss,      plateau.private_dirty,
            plateau.rss,              load_max.private_dirty,     load_max.rss,            n,                 elapsed_ms,
            ok.load(.monotonic),      errs.load(.monotonic),      found.load(.monotonic),  scans / o.threads, live_max,
            live_polls,               o.idle_wait_ms,             idle_post.private_dirty, idle_post.rss,
        },
    );
    if (o.out_path) |p| try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = aw.written() });
    var out_buf: [2048]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    try stdout.interface.writeAll(aw.written());
    try stdout.interface.flush();
}

fn probeMain(gpa: std.mem.Allocator, io: Io, o: PwOptions) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const mix = try buildMix(a);

    var engine = try zav.engine.layerscan.Engine.open(gpa, io, Io.Dir.cwd(), o.db_path, .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const p = try zav.engine.scan.Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    // The limits zavd derives from the same clamd.conf the per-worker mode writes.
    var cfg: zav.daemon.clamd_conf.Config = .{};
    defer cfg.deinit(gpa);
    try zav.daemon.clamd_conf.parseClamdConf(gpa, "MaxScanSize 100M\nMaxFileSize 25M\nStreamMaxLength 25M\n", &cfg, null, null);
    p.limits = cfg.toLimits();

    var regex_programs: usize = 0;
    var regex_total: usize = 0;
    var regex_cache_slots: usize = 0;
    if (engine.body.regexes) |pool| {
        regex_programs = pool.count();
        regex_total = pool.scratchBytes(256);
        regex_cache_slots = zav.match.regex_pool.RegexPool.cacheSlots(pool.entries.len);
    }

    var out_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("{{\"experiment\":\"E5-probe\",\"os\":\"{s}\",\"arch\":\"{s}\",\"pipeline_struct_bytes\":{d},\"fixed_base_bytes\":{d},\"base_bytes\":{d},\"regex_programs\":{d},\"regex_scratch_bytes\":{d},\"regex_cache_slots\":{d},\"items\":[\n", .{
        @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), @sizeOf(zav.engine.scan.Pipeline), p.fixed_base, p.base, regex_programs, regex_total, regex_cache_slots,
    });
    const at_init = residentSplit(p);
    var max_hw: usize = 0;
    var total_loads: u64 = 0;
    for (mix, 0..) |m, k| {
        p.scratch.high_water = p.base;
        const loads0: u64 = if (p.regex) |rs| rs.loads else 0;
        const r = p.scanSource(.{ .memory = m.bytes }, m.name);
        const loads1: u64 = if (p.regex) |rs| rs.loads else 0;
        const hw = p.scratch.high_water;
        max_hw = @max(max_hw, hw);
        total_loads += loads1 - loads0;
        try out.print("  {{\"name\":\"{s}\",\"bytes\":{d},\"scratch_high_water\":{d},\"regex_loads\":{d},\"found\":{s}}}{s}\n", .{
            m.name, m.bytes.len, hw, loads1 - loads0, if (r.verdict == .found) "true" else "false", if (k + 1 < mix.len) "," else "",
        });
    }
    const after_scans = residentSplit(p);
    // Per-item marks above reset the high-water mark; trim needs the whole run's.
    p.scratch.high_water = max_hw;
    p.trim();
    const after_trim = residentSplit(p);
    try out.print("],\"max_scratch_high_water\":{d},\"regex_loads_total\":{d},\"page_bytes\":{d},\"resident\":{{", .{ max_hw, total_loads, std.heap.pageSize() });
    for ([_]struct { []const u8, [3]usize }{ .{ "at_init", at_init }, .{ "after_scans", after_scans }, .{ "after_trim", after_trim } }, 0..) |row, k| {
        try out.print("{s}\"{s}\":{{\"fixed\":{d},\"regex\":{d},\"scan\":{d}}}", .{ if (k > 0) "," else "", row[0], row[1][0], row[1][1], row[1][2] });
    }
    try out.writeAll("}}\n");
    try out.flush();
}

extern "c" fn mincore(addr: *const anyopaque, len: usize, vec: [*]u8) c_int;

/// Resident bytes of the pipeline's scratch reservation (pages touched and not given back), split
/// into the engine-independent fixed carve, the engine's regex carve, and the per-scan region.
fn residentSplit(p: *const zav.engine.scan.Pipeline) [3]usize {
    const page = std.heap.pageSize();
    const region = p.scratch.region;
    const pages = region.len / page;
    const vec = std.heap.page_allocator.alloc(u8, pages) catch return .{ 0, 0, 0 };
    defer std.heap.page_allocator.free(vec);
    if (mincore(region.ptr, pages * page, vec.ptr) != 0) return .{ 0, 0, 0 };
    var out: [3]usize = .{ 0, 0, 0 };
    for (vec, 0..) |v, i| {
        if (v & 1 == 0) continue;
        const off = i * page;
        const slot: usize = if (off < p.fixed_base) 0 else if (off < p.base) 1 else 2;
        out[slot] += page;
    }
    return out;
}
