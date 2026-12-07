//! E14: 1,000 concurrent 1 MiB INSTREAM connections and 256 concurrent mixed-size streams against
//! zavd (and optionally clamd) with bounded memory and latency (P6.20, #78).
//!
//! Uses a non-blocking `poll()` client multiplexer so all 256 / 1,000 TCP/Unix connections are
//! genuinely open and streaming concurrently without spawning 1,000 client OS threads.
//!
//! Measurements:
//!   1. Single-stream baseline (mixed sizes: 4 KiB, 64 KiB, 256 KiB, 1 MiB) -> p50/p95/p99
//!   2. 256 concurrent mixed-size INSTREAM connections -> p50/p95/p99, ratio vs baseline, failures, memory
//!   3. 1,000 concurrent 1 MiB INSTREAM connections -> p50/p95/p99, failures, dropped, peak memory
//!   4. Limit-hit verification: oversized stream returns clamd-compatible `INSTREAM size limit exceeded. ERROR`
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const zav = @import("zav");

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

const MemSample = struct { private_dirty: u64 = 0, rss: u64 = 0 };

fn samplePid(io: Io, pid: c_int) MemSample {
    if (builtin.os.tag == .macos) {
        var info: rusage_info_v4 = std.mem.zeroes(rusage_info_v4);
        if (proc_pid_rusage(pid, 4, @ptrCast(&info)) == 0) {
            return .{ .private_dirty = info.ri_phys_footprint, .rss = info.ri_resident_size };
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

fn nowNs(io: Io) i96 {
    return Io.Clock.awake.now(io).toNanoseconds();
}

fn setNonBlocking(fd: posix.fd_t) void {
    const flags = c.fcntl(fd, posix.F.GETFL, @as(c_int, 0));
    if (flags >= 0) {
        _ = c.fcntl(fd, posix.F.SETFL, flags | @as(c_int, @intCast(@as(u32, @bitCast(posix.O{ .NONBLOCK = true })))));
    }
}

fn connectUnixBlocking(path: []const u8) !posix.fd_t {
    const fd = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    @memcpy(addr.path[0..path.len], path);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.ConnectFailed;
    return fd;
}

fn sendAllBlocking(fd: posix.fd_t, data: []const u8) !void {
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

fn readReplyBlocking(fd: posix.fd_t, buf: []u8) ![]const u8 {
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

fn waitForPing(io: Io, sock: []const u8) !void {
    var buf: [64]u8 = undefined;
    for (0..300) |_| {
        if (connectUnixBlocking(sock)) |fd| {
            defer _ = c.close(fd);
            sendAllBlocking(fd, "zPING\x00") catch continue;
            const r = readReplyBlocking(fd, &buf) catch continue;
            if (std.mem.eql(u8, r, "PONG")) return;
        } else |_| {}
        io.sleep(Io.Duration.fromMilliseconds(20), .awake) catch {};
    }
    return error.StartupTimeout;
}

/// Build an INSTREAM wire frame (`zINSTREAM\x00` + chunked payload + 4 zero bytes) once so
/// concurrent connections can stream straight from a shared immutable slice.
fn buildInstreamFrame(gpa: std.mem.Allocator, payload: []const u8) ![]u8 {
    const chunk_sz: usize = 64 * 1024;
    const chunks = (payload.len + chunk_sz - 1) / chunk_sz;
    const total = "zINSTREAM\x00".len + chunks * 4 + payload.len + 4;
    const buf = try gpa.alloc(u8, total);
    var pos: usize = 0;
    @memcpy(buf[pos..][0.."zINSTREAM\x00".len], "zINSTREAM\x00");
    pos += "zINSTREAM\x00".len;
    var off: usize = 0;
    while (off < payload.len) {
        const take = @min(payload.len - off, chunk_sz);
        std.mem.writeInt(u32, buf[pos..][0..4], @intCast(take), .big);
        pos += 4;
        @memcpy(buf[pos..][0..take], payload[off..][0..take]);
        pos += take;
        off += take;
    }
    @memset(buf[pos..][0..4], 0);
    return buf;
}

const ConnState = struct {
    fd: posix.fd_t = -1,
    frame: []const u8 = &.{},
    sent: usize = 0,
    recv_buf: [128]u8 = undefined,
    recv_len: usize = 0,
    start_ns: i96 = 0,
    end_ns: i96 = 0,
    phase: enum { connecting, sending, reading, done, failed } = .connecting,
    expect_found: bool = false,
};

const RunResult = struct {
    total: usize = 0,
    ok: usize = 0,
    found: usize = 0,
    failed: usize = 0,
    p50_ms: f64 = 0,
    p95_ms: f64 = 0,
    p99_ms: f64 = 0,
    wall_ms: f64 = 0,
    peak_private_dirty: u64 = 0,
    peak_rss: u64 = 0,
};

fn percentile(sorted: []const f64, p: f64) f64 {
    if (sorted.len == 0) return 0;
    const idx_f = p * @as(f64, @floatFromInt(sorted.len - 1));
    const idx: usize = @intFromFloat(@round(idx_f));
    return sorted[@min(idx, sorted.len - 1)];
}

fn runConcurrent(
    gpa: std.mem.Allocator,
    io: Io,
    sock_path: []const u8,
    pid: c_int,
    frames: []const []const u8,
    expect_found: []const bool,
) !RunResult {
    const n = frames.len;
    const conns = try gpa.alloc(ConnState, n);
    defer {
        for (conns) |*cn| {
            if (cn.fd >= 0) _ = c.close(cn.fd);
        }
        gpa.free(conns);
    }
    const pfds = try gpa.alloc(posix.pollfd, n);
    defer gpa.free(pfds);

    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    @memcpy(addr.path[0..sock_path.len], sock_path);

    const wall_t0 = nowNs(io);
    var res: RunResult = .{ .total = n };

    // Connect all N sockets concurrently (retrying transiently if macOS somaxconn=128 momentarily
    // reports EAGAIN/ECONNREFUSED while the accept thread drains into the 2048-slot queue).
    for (conns, 0..) |*cn, i| {
        cn.* = .{
            .frame = frames[i],
            .expect_found = expect_found[i],
        };
        var connected = false;
        for (0..400) |_| {
            const fd = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
            if (fd < 0) {
                io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
                continue;
            }
            setNonBlocking(fd);
            cn.start_ns = nowNs(io);
            const rc = c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
            if (rc == 0) {
                cn.fd = fd;
                cn.phase = .sending;
                connected = true;
                break;
            }
            const err = posix.errno(rc);
            if (err == .INPROGRESS) {
                cn.fd = fd;
                cn.phase = .connecting;
                connected = true;
                break;
            }
            _ = c.close(fd);
            if (err == .AGAIN or err == .CONNREFUSED or err == .TIMEDOUT) {
                io.sleep(Io.Duration.fromMilliseconds(2), .awake) catch {};
                continue;
            }
            break;
        }
        if (!connected) {
            cn.phase = .failed;
            res.failed += 1;
        }
    }

    // Multiplex send + receive across all N live connections until every one completes.
    var active: usize = n - res.failed;
    var poll_iter: usize = 0;
    while (active > 0) : (poll_iter += 1) {
        if (poll_iter % 16 == 0) {
            const s = samplePid(io, pid);
            if (s.private_dirty > res.peak_private_dirty) res.peak_private_dirty = s.private_dirty;
            if (s.rss > res.peak_rss) res.peak_rss = s.rss;
        }

        var nfds: usize = 0;
        var map_idx: [1024]usize = undefined;
        for (conns, 0..) |*cn, i| {
            switch (cn.phase) {
                .connecting, .sending => {
                    pfds[nfds] = .{ .fd = cn.fd, .events = posix.POLL.OUT, .revents = 0 };
                    map_idx[nfds] = i;
                    nfds += 1;
                },
                .reading => {
                    pfds[nfds] = .{ .fd = cn.fd, .events = posix.POLL.IN, .revents = 0 };
                    map_idx[nfds] = i;
                    nfds += 1;
                },
                .done, .failed => {},
            }
        }
        if (nfds == 0) break;

        const prc = c.poll(pfds.ptr, @intCast(nfds), 5000);
        if (prc < 0) {
            if (posix.errno(prc) == .INTR) continue;
            break;
        }
        if (prc == 0) {
            // Timed out waiting for any progress: mark remaining failed.
            for (conns) |*cn| {
                if (cn.phase != .done and cn.phase != .failed) {
                    cn.phase = .failed;
                    res.failed += 1;
                    active -= 1;
                }
            }
            break;
        }

        for (0..nfds) |pi| {
            const rev = pfds[pi].revents;
            if (rev == 0) continue;
            const cn = &conns[map_idx[pi]];
            if ((rev & posix.POLL.ERR) != 0 and cn.phase != .reading) {
                _ = c.close(cn.fd);
                cn.fd = -1;
                cn.phase = .failed;
                res.failed += 1;
                active -= 1;
                continue;
            }
            if (cn.phase == .connecting) {
                cn.phase = .sending;
            }
            if (cn.phase == .sending and (rev & posix.POLL.OUT) != 0) {
                while (cn.sent < cn.frame.len) {
                    const rem = cn.frame[cn.sent..];
                    const rc = c.send(cn.fd, rem.ptr, rem.len, 0);
                    if (rc > 0) {
                        cn.sent += @intCast(rc);
                        continue;
                    }
                    if (rc < 0) {
                        const e = posix.errno(rc);
                        if (e == .AGAIN or e == .INTR) break;
                    }
                    _ = c.close(cn.fd);
                    cn.fd = -1;
                    cn.phase = .failed;
                    res.failed += 1;
                    active -= 1;
                    break;
                }
                if (cn.phase == .sending and cn.sent == cn.frame.len) {
                    cn.phase = .reading;
                }
            } else if (cn.phase == .reading and (rev & (posix.POLL.IN | posix.POLL.HUP)) != 0) {
                while (cn.recv_len < cn.recv_buf.len) {
                    const rc = c.recv(cn.fd, cn.recv_buf[cn.recv_len..].ptr, cn.recv_buf.len - cn.recv_len, 0);
                    if (rc > 0) {
                        cn.recv_len += @intCast(rc);
                        if (std.mem.indexOfScalar(u8, cn.recv_buf[0..cn.recv_len], 0) != null) break;
                        continue;
                    }
                    if (rc == 0) break;
                    const e = posix.errno(rc);
                    if (e == .AGAIN or e == .INTR) break;
                    break;
                }
                const has_nul = std.mem.indexOfScalar(u8, cn.recv_buf[0..cn.recv_len], 0) != null;
                if (has_nul or (rev & posix.POLL.HUP) != 0) {
                    cn.end_ns = nowNs(io);
                    _ = c.close(cn.fd);
                    cn.fd = -1;
                    const reply = std.mem.trimEnd(u8, cn.recv_buf[0..cn.recv_len], "\x00\r\n");
                    if (cn.expect_found and std.mem.endsWith(u8, reply, "FOUND")) {
                        cn.phase = .done;
                        res.found += 1;
                    } else if (!cn.expect_found and std.mem.endsWith(u8, reply, "OK")) {
                        cn.phase = .done;
                        res.ok += 1;
                    } else {
                        cn.phase = .failed;
                        res.failed += 1;
                    }
                    active -= 1;
                }
            }
        }
    }

    const wall_t1 = nowNs(io);
    res.wall_ms = @as(f64, @floatFromInt(@max(1, wall_t1 - wall_t0))) / 1_000_000.0;

    var lats: std.ArrayList(f64) = .empty;
    defer lats.deinit(gpa);
    for (conns) |*cn| {
        if (cn.phase == .done) {
            const ms = @as(f64, @floatFromInt(@max(0, cn.end_ns - cn.start_ns))) / 1_000_000.0;
            try lats.append(gpa, ms);
        }
    }
    std.mem.sort(f64, lats.items, {}, std.sort.asc(f64));
    res.p50_ms = percentile(lats.items, 0.50);
    res.p95_ms = percentile(lats.items, 0.95);
    res.p99_ms = percentile(lats.items, 0.99);
    return res;
}

fn toMib(b: u64) f64 {
    return @as(f64, @floatFromInt(b)) / (1024.0 * 1024.0);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var zavd_bin: []const u8 = "zig-out/bin/zavd";
    var db_path: []const u8 = "zig-out/bench-data/pipeline.zavdb";
    var out_path: ?[]const u8 = null;

    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        if (std.mem.eql(u8, args[ai], "--zavd") and ai + 1 < args.len) {
            ai += 1;
            zavd_bin = args[ai];
        } else if (std.mem.eql(u8, args[ai], "--db") and ai + 1 < args.len) {
            ai += 1;
            db_path = args[ai];
        } else if (std.mem.eql(u8, args[ai], "--out") and ai + 1 < args.len) {
            ai += 1;
            out_path = args[ai];
        }
    }

    var work_buf: [128]u8 = undefined;
    const work_dir = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e14-{d}", .{nowNs(io)});
    try Io.Dir.cwd().createDirPath(io, work_dir);
    defer Io.Dir.cwd().deleteTree(io, work_dir) catch {};

    const sock_path = try std.fmt.allocPrint(gpa, "{s}/zavd.sock", .{work_dir});
    defer gpa.free(sock_path);
    const conf_path = try std.fmt.allocPrint(gpa, "{s}/clamd.conf", .{work_dir});
    defer gpa.free(conf_path);
    const conf = try std.fmt.allocPrint(
        gpa,
        "LocalSocket {s}\nMaxThreads 16\nMaxConnectionQueueLength 2048\nStreamMaxLength 2M\nMaxScanSize 25M\nMaxFileSize 10M\n",
        .{sock_path},
    );
    defer gpa.free(conf);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = conf_path, .data = conf });

    const argv = [_][]const u8{ zavd_bin, "--db", db_path, "--clamd-conf", conf_path, "--allow-unsigned" };
    var child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer {
        if (connectUnixBlocking(sock_path)) |fd| {
            defer _ = c.close(fd);
            sendAllBlocking(fd, "zSHUTDOWN\x00") catch {};
        } else |_| {}
        _ = child.wait(io) catch {};
    }
    try waitForPing(io, sock_path);
    const pid: c_int = @intCast(child.id.?);

    // Pre-build shared wire frames for 4 KiB, 64 KiB, 256 KiB, 1 MiB, and EICAR.
    const sizes = [_]usize{ 4 * 1024, 64 * 1024, 256 * 1024, 1024 * 1024 };
    var payloads: [4][]u8 = undefined;
    var frames_by_sz: [4][]u8 = undefined;
    for (sizes, 0..) |sz, i| {
        payloads[i] = try gpa.alloc(u8, sz);
        for (payloads[i], 0..) |*b, idx| b.* = @truncate((idx *% 29 +% i +% 1) & 0x7f);
        frames_by_sz[i] = try buildInstreamFrame(gpa, payloads[i]);
    }
    defer for (0..4) |i| {
        gpa.free(payloads[i]);
        gpa.free(frames_by_sz[i]);
    };
    const eicar_frame = try buildInstreamFrame(gpa, zav.compile.builtin.eicar);
    defer gpa.free(eicar_frame);

    // 1. Single-stream baseline (64 sequential mixed-size scans).
    var single_lats: [64]f64 = undefined;
    for (0..64) |i| {
        const frame = frames_by_sz[i % 4];
        const t0 = nowNs(io);
        const fd = try connectUnixBlocking(sock_path);
        defer _ = c.close(fd);
        try sendAllBlocking(fd, frame);
        var rbuf: [128]u8 = undefined;
        _ = try readReplyBlocking(fd, &rbuf);
        const t1 = nowNs(io);
        single_lats[i] = @as(f64, @floatFromInt(@max(1, t1 - t0))) / 1_000_000.0;
    }
    std.mem.sort(f64, &single_lats, {}, std.sort.asc(f64));
    const single_p50 = percentile(&single_lats, 0.50);
    const single_p99 = percentile(&single_lats, 0.99);

    // 2. 256 concurrent mixed-size streams (every 16th stream carries EICAR).
    var mixed_frames: [256][]const u8 = undefined;
    var mixed_expect: [256]bool = undefined;
    for (0..256) |i| {
        if (i % 16 == 0) {
            mixed_frames[i] = eicar_frame;
            mixed_expect[i] = true;
        } else {
            mixed_frames[i] = frames_by_sz[i % 4];
            mixed_expect[i] = false;
        }
    }
    const res_256 = try runConcurrent(gpa, io, sock_path, pid, &mixed_frames, &mixed_expect);

    // 3. 1,000 concurrent 1 MiB streams.
    const frames_1000 = try gpa.alloc([]const u8, 1000);
    defer gpa.free(frames_1000);
    const expect_1000 = try gpa.alloc(bool, 1000);
    defer gpa.free(expect_1000);
    for (0..1000) |i| {
        frames_1000[i] = frames_by_sz[3]; // 1 MiB
        expect_1000[i] = false;
    }
    const res_1000 = try runConcurrent(gpa, io, sock_path, pid, frames_1000, expect_1000);

    // 4. Limit-hit verification: sending 3 MiB with StreamMaxLength=2M returns clamd-compatible error.
    var limit_ok = false;
    {
        const fd = try connectUnixBlocking(sock_path);
        defer _ = c.close(fd);
        try sendAllBlocking(fd, "zINSTREAM\x00");
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, 3 * 1024 * 1024, .big);
        try sendAllBlocking(fd, &hdr);
        var rbuf: [128]u8 = undefined;
        const reply = readReplyBlocking(fd, &rbuf) catch "";
        limit_ok = std.mem.indexOf(u8, reply, "INSTREAM size limit exceeded") != null;
    }

    const p99_ratio_256 = if (single_p99 > 0) res_256.p99_ms / single_p99 else 0;

    const json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "experiment": "E14",
        \\  "os": "{s}",
        \\  "arch": "{s}",
        \\  "workers": 16,
        \\  "single_stream_mixed": {{ "count": 64, "p50_ms": {d:.3}, "p99_ms": {d:.3} }},
        \\  "concurrent_256_mixed": {{
        \\    "total": {d},
        \\    "ok": {d},
        \\    "found": {d},
        \\    "failed": {d},
        \\    "p50_ms": {d:.3},
        \\    "p95_ms": {d:.3},
        \\    "p99_ms": {d:.3},
        \\    "p99_vs_single_ratio": {d:.2},
        \\    "wall_ms": {d:.1},
        \\    "peak_private_dirty_bytes": {d},
        \\    "peak_rss_bytes": {d}
        \\  }},
        \\  "concurrent_1000_1mib": {{
        \\    "total": {d},
        \\    "ok": {d},
        \\    "failed": {d},
        \\    "p50_ms": {d:.3},
        \\    "p95_ms": {d:.3},
        \\    "p99_ms": {d:.3},
        \\    "wall_ms": {d:.1},
        \\    "peak_private_dirty_bytes": {d},
        \\    "peak_rss_bytes": {d}
        \\  }},
        \\  "stream_limit_error_compat": {s}
        \\}}
        \\
    , .{
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        single_p50,
        single_p99,
        res_256.total,
        res_256.ok,
        res_256.found,
        res_256.failed,
        res_256.p50_ms,
        res_256.p95_ms,
        res_256.p99_ms,
        p99_ratio_256,
        res_256.wall_ms,
        res_256.peak_private_dirty,
        res_256.peak_rss,
        res_1000.total,
        res_1000.ok,
        res_1000.failed,
        res_1000.p50_ms,
        res_1000.p95_ms,
        res_1000.p99_ms,
        res_1000.wall_ms,
        res_1000.peak_private_dirty,
        res_1000.peak_rss,
        if (limit_ok) "true" else "false",
    });
    defer gpa.free(json);
    if (out_path) |p| {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = json });
    }

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("E14 concurrency ({s}/{s}, 16 workers):\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch) });
    try out.print("  Single mixed (64):   p50={d:.2} ms  p99={d:.2} ms\n", .{ single_p50, single_p99 });
    try out.print("  256 mixed:           ok={d} found={d} failed={d}  p50={d:.2} ms p95={d:.2} ms p99={d:.2} ms ({d:.2}x single)  wall={d:.1} ms  priv_dirty={d:.2} MiB\n", .{
        res_256.ok, res_256.found, res_256.failed, res_256.p50_ms, res_256.p95_ms, res_256.p99_ms, p99_ratio_256, res_256.wall_ms, toMib(res_256.peak_private_dirty),
    });
    try out.print("  1000 x 1 MiB:        ok={d} failed={d}  p50={d:.2} ms p95={d:.2} ms p99={d:.2} ms  wall={d:.1} ms  priv_dirty={d:.2} MiB  RSS={d:.2} MiB\n", .{
        res_1000.ok, res_1000.failed, res_1000.p50_ms, res_1000.p95_ms, res_1000.p99_ms, res_1000.wall_ms, toMib(res_1000.peak_private_dirty), toMib(res_1000.peak_rss),
    });
    try out.print("  Stream limit compat: {s}\n", .{if (limit_ok) "PASS" else "FAIL"});
    try out.flush();
}
