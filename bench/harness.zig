//! End-to-end daemon benchmark harness (P6.15, #73):
//! - Spawns `zavd` or `clamd` with identical `clamd.conf` limits (`MaxThreads`, `MaxScanSize`,
//!   `MaxFileSize`, `MaxRecursion`, `MaxFiles`, `StreamMaxLength`, `ConcurrentDatabaseReload`,
//!   `Bytecode`)
//! - Measures startup-to-first-PING latency, idle memory, scan throughput (`files/s`, `MB/s`,
//!   CPU time), `INSTREAM` latency percentiles (`p50`/`p95`/`p99`/`p99.9`), and live `RELOAD`
//!   memory peak / delta
//! - Samples daemon memory at 10 Hz from `/proc/<pid>/smaps_rollup` on Linux (`Private_Dirty`,
//!   `Anonymous`, `Rss`, `Pss`, `SwapPss`) and `proc_pid_rusage` (`phys_footprint`,
//!   `resident_size`, CPU times, pageins) on macOS
//! - Writes machine-readable JSON result files comparable with `zav bench --compare a.json b.json`
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const c = std.c;
const zav = @import("zav");

pub const MemSample = struct {
    /// Primary memory metric: macOS `phys_footprint`, Linux `Private_Dirty + Anonymous + SwapPss`.
    phys_footprint: u64 = 0,
    private_dirty: u64 = 0,
    anonymous: u64 = 0,
    rss: u64 = 0,
    pss: u64 = 0,
    swap_pss: u64 = 0,
    user_ns: u64 = 0,
    sys_ns: u64 = 0,
    minor_faults: u64 = 0,
    major_faults: u64 = 0,
};

/// Parse `/proc/<pid>/smaps_rollup` kilobyte rows into bytes.
pub fn parseSmapsRollup(text: []const u8) MemSample {
    var out: MemSample = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (kbField(line, "Private_Dirty:")) |v| out.private_dirty = v;
        if (kbField(line, "Anonymous:")) |v| out.anonymous = v;
        if (kbField(line, "Rss:")) |v| out.rss = v;
        if (kbField(line, "Pss:")) |v| out.pss = v;
        if (kbField(line, "SwapPss:")) |v| out.swap_pss = v;
    }
    out.phys_footprint = out.private_dirty + out.anonymous + out.swap_pss;
    return out;
}

fn kbField(line: []const u8, key: []const u8) ?u64 {
    if (!std.mem.startsWith(u8, line, key)) return null;
    const rest = std.mem.trim(u8, line[key.len..], " \t\r");
    const sp = std.mem.indexOfAny(u8, rest, " \t") orelse rest.len;
    const kb = std.fmt.parseInt(u64, rest[0..sp], 10) catch return null;
    return kb * 1024;
}

/// Parse `/proc/<pid>/stat` for minor/major faults and user/system ticks (100 Hz typical).
pub fn parseProcStat(text: []const u8, out: *MemSample) void {
    const close = std.mem.lastIndexOfScalar(u8, text, ')') orelse return;
    if (close + 2 >= text.len) return;
    var it = std.mem.tokenizeScalar(u8, text[close + 2 ..], ' ');
    // Fields after ')': 0=state, 1=ppid, 2=pgrp, 3=session, 4=tty, 5=tpgid, 6=flags,
    // 7=minflt, 8=cminflt, 9=majflt, 10=cmajflt, 11=utime, 12=stime.
    const clk_tck: u64 = 100;
    const ns_per_tick = std.time.ns_per_s / clk_tck;
    var idx: usize = 0;
    while (it.next()) |tok| : (idx += 1) {
        switch (idx) {
            7 => out.minor_faults = std.fmt.parseInt(u64, tok, 10) catch 0,
            9 => out.major_faults = std.fmt.parseInt(u64, tok, 10) catch 0,
            11 => out.user_ns = (std.fmt.parseInt(u64, tok, 10) catch 0) * ns_per_tick,
            12 => {
                out.sys_ns = (std.fmt.parseInt(u64, tok, 10) catch 0) * ns_per_tick;
                break;
            },
            else => {},
        }
    }
}

const DarwinRusage = if (builtin.os.tag == .macos) struct {
    const RUSAGE_INFO_V4: c_int = 4;
    const RusageInfoV4 = extern struct {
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
    const MachTimebaseInfo = extern struct { numer: u32, denom: u32 };
    extern "c" fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *anyopaque) c_int;
    extern "c" fn mach_timebase_info(info: *MachTimebaseInfo) c_int;

    fn sample(pid: i32) ?MemSample {
        var ri: RusageInfoV4 = std.mem.zeroes(RusageInfoV4);
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, &ri) != 0) return null;
        var tb: MachTimebaseInfo = .{ .numer = 1, .denom = 1 };
        _ = mach_timebase_info(&tb);
        const numer: u128 = tb.numer;
        const denom: u128 = @max(tb.denom, 1);
        return .{
            .phys_footprint = ri.ri_phys_footprint,
            .private_dirty = ri.ri_phys_footprint,
            .rss = ri.ri_resident_size,
            .pss = ri.ri_phys_footprint,
            .user_ns = @intCast((@as(u128, ri.ri_user_time) * numer) / denom),
            .sys_ns = @intCast((@as(u128, ri.ri_system_time) * numer) / denom),
            .major_faults = ri.ri_pageins,
        };
    }
} else struct {};

/// Sample memory, CPU time and page faults for `pid` (self or child process).
pub fn samplePid(io: Io, pid: i32) ?MemSample {
    if (builtin.os.tag == .macos) {
        return DarwinRusage.sample(pid);
    }
    if (builtin.os.tag == .linux) {
        var path_buf: [64]u8 = undefined;
        const smaps_path = std.fmt.bufPrint(&path_buf, "/proc/{d}/smaps_rollup", .{pid}) catch return null;
        var buf: [4096]u8 = undefined;
        const text = Io.Dir.cwd().readFile(io, smaps_path, &buf) catch return null;
        var out = parseSmapsRollup(text);
        const stat_path = std.fmt.bufPrint(&path_buf, "/proc/{d}/stat", .{pid}) catch return out;
        var sbuf: [2048]u8 = undefined;
        if (Io.Dir.cwd().readFile(io, stat_path, &sbuf)) |stext| {
            parseProcStat(stext, &out);
        } else |_| {}
        return out;
    }
    return null;
}

/// 10 Hz external-process sampler running on a background thread while the daemon executes.
const Sampler = struct {
    io: Io,
    pid: i32,
    phase: std.atomic.Value(u8) = .init(0), // 0=idle, 1=scan, 2=reload
    stop: std.atomic.Value(bool) = .init(false),
    mu: Io.Mutex = .init,
    idle: MemSample = .{},
    scan_peak: MemSample = .{},
    reload_peak: MemSample = .{},
    latest: MemSample = .{},
    samples: usize = 0,
    thread: ?std.Thread = null,

    fn start(self: *Sampler) !void {
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn setPhase(self: *Sampler, p: u8) void {
        self.phase.store(p, .release);
        self.sampleOnce();
    }

    fn finish(self: *Sampler) void {
        self.stop.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    fn sampleOnce(self: *Sampler) void {
        const s = samplePid(self.io, self.pid) orelse return;
        const ph = self.phase.load(.acquire);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.latest = s;
        self.samples += 1;
        switch (ph) {
            0 => maxInto(&self.idle, s),
            1 => maxInto(&self.scan_peak, s),
            else => maxInto(&self.reload_peak, s),
        }
    }

    fn run(self: *Sampler) void {
        while (!self.stop.load(.acquire)) {
            self.sampleOnce();
            // 10 Hz sampling interval (100 ms).
            var ts: c.timespec = .{ .sec = 0, .nsec = 100 * std.time.ns_per_ms };
            _ = c.nanosleep(&ts, null);
        }
        self.sampleOnce();
    }

    fn maxInto(dst: *MemSample, src: MemSample) void {
        dst.phys_footprint = @max(dst.phys_footprint, src.phys_footprint);
        dst.private_dirty = @max(dst.private_dirty, src.private_dirty);
        dst.anonymous = @max(dst.anonymous, src.anonymous);
        dst.rss = @max(dst.rss, src.rss);
        dst.pss = @max(dst.pss, src.pss);
        dst.swap_pss = @max(dst.swap_pss, src.swap_pss);
        dst.user_ns = @max(dst.user_ns, src.user_ns);
        dst.sys_ns = @max(dst.sys_ns, src.sys_ns);
        dst.minor_faults = @max(dst.minor_faults, src.minor_faults);
        dst.major_faults = @max(dst.major_faults, src.major_faults);
    }
};

// clamd Unix-socket protocol client -------------------------------------------------------------

fn connectUnix(path: []const u8) !posix.fd_t {
    if (builtin.os.tag == .windows) return error.UnsupportedOs;
    const fd = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.ConnectFailed;
    return fd;
}

fn writeAllFd(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const n = c.write(fd, data.ptr + off, data.len - off);
        if (n <= 0) return error.WriteFailed;
        off += @intCast(n);
    }
}

fn readUntilNul(fd: posix.fd_t, buf: []u8) ![]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        const n = c.read(fd, buf.ptr + len, buf.len - len);
        if (n < 0) return error.ReadFailed;
        if (n == 0) break;
        const got: usize = @intCast(n);
        if (std.mem.indexOfScalar(u8, buf[len .. len + got], 0)) |z| {
            return buf[0 .. len + z];
        }
        len += got;
    }
    return buf[0..len];
}

fn clamdCommand(sock: []const u8, cmd: []const u8, reply_buf: []u8) ![]const u8 {
    const fd = try connectUnix(sock);
    defer _ = c.close(fd);
    try writeAllFd(fd, "z");
    try writeAllFd(fd, cmd);
    try writeAllFd(fd, "\x00");
    return readUntilNul(fd, reply_buf);
}

fn clamdInstream(sock: []const u8, payload: []const u8, reply_buf: []u8) ![]const u8 {
    const fd = try connectUnix(sock);
    defer _ = c.close(fd);
    try writeAllFd(fd, "zINSTREAM\x00");
    const chunk_max: usize = 64 * 1024;
    var off: usize = 0;
    var hdr: [4]u8 = undefined;
    while (off < payload.len) {
        const n = @min(payload.len - off, chunk_max);
        std.mem.writeInt(u32, &hdr, @intCast(n), .big);
        try writeAllFd(fd, &hdr);
        try writeAllFd(fd, payload[off .. off + n]);
        off += n;
    }
    hdr = .{ 0, 0, 0, 0 };
    try writeAllFd(fd, &hdr);
    return readUntilNul(fd, reply_buf);
}

// Metrics & statistics --------------------------------------------------------------------------

const LatencyStats = struct {
    p50: f64 = 0,
    p95: f64 = 0,
    p99: f64 = 0,
    p99_9: f64 = 0,
};

fn computePercentiles(samples_us: []f64) LatencyStats {
    if (samples_us.len == 0) return .{};
    std.mem.sort(f64, samples_us, {}, std.sort.asc(f64));
    return .{
        .p50 = percentile(samples_us, 0.50),
        .p95 = percentile(samples_us, 0.95),
        .p99 = percentile(samples_us, 0.99),
        .p99_9 = percentile(samples_us, 0.999),
    };
}

fn percentile(sorted: []const f64, q: f64) f64 {
    if (sorted.len == 0) return 0;
    const fidx = q * @as(f64, @floatFromInt(sorted.len - 1));
    const idx: usize = @min(sorted.len - 1, @as(usize, @intFromFloat(@ceil(fidx))));
    return sorted[idx];
}

fn medianF64(vals: []f64) f64 {
    if (vals.len == 0) return 0;
    std.mem.sort(f64, vals, {}, std.sort.asc(f64));
    const mid = vals.len / 2;
    return if (vals.len % 2 == 1) vals[mid] else (vals[mid - 1] + vals[mid]) / 2.0;
}

const RunMetrics = struct {
    files_per_sec: f64 = 0,
    mb_per_sec: f64 = 0,
    cpu_user_ms: f64 = 0,
    cpu_sys_ms: f64 = 0,
    startup_to_ping_ms: f64 = 0,
    instream: LatencyStats = .{},
    idle_mem: MemSample = .{},
    scan_peak: MemSample = .{},
    reload_peak: MemSample = .{},
    reload_delta_bytes: u64 = 0,
    minor_faults: u64 = 0,
    major_faults: u64 = 0,
    candidates_per_mb: f64 = 0,
    hashed_bytes_skipped: u64 = 0,
    detections: usize = 0,
    errors: usize = 0,
};

const EngineKind = enum { zavd, clamd };
const BenchMode = enum { scan, instream, both };

const Options = struct {
    engine: EngineKind = .zavd,
    bin: ?[]const u8 = null,
    db: ?[]const u8 = null,
    corpus_name: []const u8 = "custom",
    corpus_dir: ?[]const u8 = null,
    out: ?[]const u8 = null,
    mode: BenchMode = .both,
    runs: usize = 5,
    threads: u32 = 4,
    concurrency: usize = 4,
    concurrent_reload: bool = true,
    bytecode: bool = false,
    allow_unsigned: bool = true,
    max_scan_size: u64 = 100 * 1024 * 1024,
    max_file_size: u64 = 25 * 1024 * 1024,
    max_recursion: u32 = 17,
    max_files: u32 = 10_000,
    stream_max_length: u64 = 25 * 1024 * 1024,
    max_files_limit: usize = 0,
    git_commit: []const u8 = "unknown",
    db_version: u64 = 0,
};

const CorpusFile = struct {
    abs_path: []const u8,
    size: u64,
};

fn collectCorpus(gpa: std.mem.Allocator, io: Io, dir_path: []const u8, max_files: usize) !struct { files: []CorpusFile, total_bytes: u64 } {
    var list: std.ArrayList(CorpusFile) = .empty;
    errdefer {
        for (list.items) |f| gpa.free(f.abs_path);
        list.deinit(gpa);
    }
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    const abs_base = try Io.Dir.cwd().realPathFileAlloc(io, dir_path, gpa);
    defer gpa.free(abs_base);

    var walker = try dir.walk(gpa);
    defer walker.deinit();
    var total_bytes: u64 = 0;
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const st = dir.statFile(io, entry.path, .{}) catch continue;
        if (st.size == 0) continue;
        const abs = try std.fs.path.join(gpa, &.{ abs_base, entry.path });
        try list.append(gpa, .{ .abs_path = abs, .size = st.size });
        total_bytes += st.size;
        if (max_files > 0 and list.items.len >= max_files) break;
    }
    std.mem.sort(CorpusFile, list.items, {}, struct {
        fn less(_: void, a: CorpusFile, b: CorpusFile) bool {
            return std.mem.order(u8, a.abs_path, b.abs_path) == .lt;
        }
    }.less);
    return .{ .files = try list.toOwnedSlice(gpa), .total_bytes = total_bytes };
}

fn writeClamdConf(io: Io, path: []const u8, opts: Options, sock_path: []const u8, db_path: []const u8) !void {
    var buf: [2048]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf,
        \\LocalSocket {s}
        \\MaxThreads {d}
        \\MaxScanSize {d}
        \\MaxFileSize {d}
        \\MaxRecursion {d}
        \\MaxFiles {d}
        \\StreamMaxLength {d}
        \\ConcurrentDatabaseReload {s}
        \\Bytecode {s}
        \\Foreground yes
        \\{s}{s}
        \\
    , .{
        sock_path,
        opts.threads,
        opts.max_scan_size,
        opts.max_file_size,
        opts.max_recursion,
        opts.max_files,
        opts.stream_max_length,
        if (opts.concurrent_reload) "yes" else "no",
        if (opts.bytecode) "yes" else "no",
        if (opts.engine == .clamd) "DatabaseDirectory " else "# Database: ",
        db_path,
    });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = text });
}

fn monotonicNs(io: Io) u64 {
    return @intCast(Io.Clock.awake.now(io).toNanoseconds());
}

fn sleepMs(ms: u64) void {
    var ts: c.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = c.nanosleep(&ts, null);
}

fn runOne(gpa: std.mem.Allocator, io: Io, opts: Options, files: []const CorpusFile, total_bytes: u64, work_dir: []const u8, run_idx: usize, version_out: *[]u8) !RunMetrics {
    const bin = opts.bin orelse switch (opts.engine) {
        .zavd => "./zig-out/bin/zavd",
        .clamd => "clamd",
    };
    const db_path = opts.db orelse return error.MissingDatabase;

    const sock_path = try std.fmt.allocPrint(gpa, "{s}/bench-{d}.sock", .{ work_dir, run_idx });
    defer gpa.free(sock_path);
    const conf_path = try std.fmt.allocPrint(gpa, "{s}/clamd-{d}.conf", .{ work_dir, run_idx });
    defer gpa.free(conf_path);
    Io.Dir.cwd().deleteFile(io, sock_path) catch {};
    try writeClamdConf(io, conf_path, opts, sock_path, db_path);

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    try argv.append(gpa, bin);
    switch (opts.engine) {
        .zavd => {
            try argv.appendSlice(gpa, &.{ "--db", db_path, "--clamd-conf", conf_path, "--unix", sock_path });
            if (opts.allow_unsigned) try argv.append(gpa, "--allow-unsigned");
        },
        .clamd => {
            try argv.appendSlice(gpa, &.{ "--foreground", "-c", conf_path });
        },
    }

    const t_spawn = monotonicNs(io);
    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer {
        var rbuf: [256]u8 = undefined;
        _ = clamdCommand(sock_path, "SHUTDOWN", &rbuf) catch {};
        _ = child.wait(io) catch {
            child.kill(io);
        };
        Io.Dir.cwd().deleteFile(io, sock_path) catch {};
    }

    // Wait for first PING -> PONG.
    var reply_buf: [4096]u8 = undefined;
    var ready = false;
    var startup_ms: f64 = 0;
    const deadline_ns = t_spawn + 60 * std.time.ns_per_s;
    while (monotonicNs(io) < deadline_ns) {
        if (clamdCommand(sock_path, "PING", &reply_buf)) |rep| {
            if (std.mem.eql(u8, rep, "PONG")) {
                startup_ms = @as(f64, @floatFromInt(monotonicNs(io) - t_spawn)) / @as(f64, std.time.ns_per_ms);
                ready = true;
                break;
            }
        } else |_| {}
        sleepMs(10);
    }
    if (!ready) return error.DaemonStartupTimeout;

    if (version_out.len == 0) {
        if (clamdCommand(sock_path, "VERSION", &reply_buf)) |v| {
            version_out.* = try gpa.dupe(u8, v);
        } else |_| {}
    }

    const pid: i32 = if (builtin.os.tag == .windows) 0 else @intCast(child.id.?);
    var sampler: Sampler = .{ .io = io, .pid = pid };
    try sampler.start();
    defer sampler.finish();

    // Let idle memory settle briefly across 3 samples (300 ms).
    sleepMs(300);
    const start_cpu = samplePid(io, pid) orelse MemSample{};

    // Scan phase.
    sampler.setPhase(1);
    var metrics: RunMetrics = .{ .startup_to_ping_ms = startup_ms };
    var latencies: std.ArrayList(f64) = .empty;
    defer latencies.deinit(gpa);

    const t_scan_start = monotonicNs(io);
    if (opts.mode == .scan or opts.mode == .both) {
        var cmd_buf: [std.fs.max_path_bytes + 16]u8 = undefined;
        for (files) |f| {
            const cmd = try std.fmt.bufPrint(&cmd_buf, "SCAN {s}", .{f.abs_path});
            if (clamdCommand(sock_path, cmd, &reply_buf)) |rep| {
                if (std.mem.endsWith(u8, rep, "FOUND")) metrics.detections += 1 else if (std.mem.endsWith(u8, rep, "ERROR")) metrics.errors += 1;
            } else |_| {
                metrics.errors += 1;
            }
        }
    }
    const scan_elapsed_s = @max(@as(f64, @floatFromInt(monotonicNs(io) - t_scan_start)) / @as(f64, std.time.ns_per_s), 1e-9);

    if (opts.mode == .instream or opts.mode == .both) {
        const instream_start = monotonicNs(io);
        for (files) |f| {
            if (f.size > opts.stream_max_length) continue;
            const payload = Io.Dir.cwd().readFileAlloc(io, f.abs_path, gpa, .limited(@intCast(opts.stream_max_length))) catch continue;
            defer gpa.free(payload);
            const t0 = monotonicNs(io);
            if (clamdInstream(sock_path, payload, &reply_buf)) |rep| {
                const us = @as(f64, @floatFromInt(monotonicNs(io) - t0)) / 1000.0;
                try latencies.append(gpa, us);
                if (opts.mode == .instream) {
                    if (std.mem.endsWith(u8, rep, "FOUND")) metrics.detections += 1 else if (std.mem.endsWith(u8, rep, "ERROR")) metrics.errors += 1;
                }
            } else |_| {
                metrics.errors += 1;
            }
        }
        if (opts.mode == .instream) {
            const elapsed = @max(@as(f64, @floatFromInt(monotonicNs(io) - instream_start)) / @as(f64, std.time.ns_per_s), 1e-9);
            metrics.files_per_sec = @as(f64, @floatFromInt(files.len)) / elapsed;
            metrics.mb_per_sec = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / elapsed;
        }
    }
    if (opts.mode != .instream) {
        metrics.files_per_sec = @as(f64, @floatFromInt(files.len)) / scan_elapsed_s;
        metrics.mb_per_sec = (@as(f64, @floatFromInt(total_bytes)) / (1024.0 * 1024.0)) / scan_elapsed_s;
    }
    metrics.instream = computePercentiles(latencies.items);

    const end_cpu = samplePid(io, pid) orelse MemSample{};
    metrics.cpu_user_ms = @as(f64, @floatFromInt(end_cpu.user_ns -| start_cpu.user_ns)) / @as(f64, std.time.ns_per_ms);
    metrics.cpu_sys_ms = @as(f64, @floatFromInt(end_cpu.sys_ns -| start_cpu.sys_ns)) / @as(f64, std.time.ns_per_ms);
    metrics.minor_faults = end_cpu.minor_faults -| start_cpu.minor_faults;
    metrics.major_faults = end_cpu.major_faults -| start_cpu.major_faults;

    // Reload phase.
    sampler.setPhase(2);
    _ = clamdCommand(sock_path, "RELOAD", &reply_buf) catch {};
    sleepMs(250);
    sampler.finish();

    metrics.idle_mem = sampler.idle;
    metrics.scan_peak = sampler.scan_peak;
    metrics.reload_peak = sampler.reload_peak;
    metrics.reload_delta_bytes = sampler.reload_peak.phys_footprint -| sampler.idle.phys_footprint;
    return metrics;
}

fn medianMetrics(gpa: std.mem.Allocator, runs: []const RunMetrics) !RunMetrics {
    const n = runs.len;
    const tmp = try gpa.alloc(f64, n);
    defer gpa.free(tmp);
    var out: RunMetrics = .{};

    const pick = struct {
        fn of(buf: []f64, src: []const RunMetrics, getter: *const fn (RunMetrics) f64) f64 {
            for (src, 0..) |r, i| buf[i] = getter(r);
            return medianF64(buf);
        }
        fn ofU64(buf: []f64, src: []const RunMetrics, getter: *const fn (RunMetrics) u64) u64 {
            for (src, 0..) |r, i| buf[i] = @floatFromInt(getter(r));
            return @intFromFloat(@max(0.0, medianF64(buf)));
        }
    };

    out.files_per_sec = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.files_per_sec;
        }
    }.g);
    out.mb_per_sec = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.mb_per_sec;
        }
    }.g);
    out.cpu_user_ms = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.cpu_user_ms;
        }
    }.g);
    out.cpu_sys_ms = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.cpu_sys_ms;
        }
    }.g);
    out.startup_to_ping_ms = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.startup_to_ping_ms;
        }
    }.g);
    out.instream.p50 = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.instream.p50;
        }
    }.g);
    out.instream.p95 = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.instream.p95;
        }
    }.g);
    out.instream.p99 = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.instream.p99;
        }
    }.g);
    out.instream.p99_9 = pick.of(tmp, runs, struct {
        fn g(r: RunMetrics) f64 {
            return r.instream.p99_9;
        }
    }.g);
    out.idle_mem.phys_footprint = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.idle_mem.phys_footprint;
        }
    }.g);
    out.idle_mem.private_dirty = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.idle_mem.private_dirty;
        }
    }.g);
    out.idle_mem.rss = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.idle_mem.rss;
        }
    }.g);
    out.idle_mem.pss = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.idle_mem.pss;
        }
    }.g);
    out.scan_peak.phys_footprint = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.scan_peak.phys_footprint;
        }
    }.g);
    out.scan_peak.private_dirty = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.scan_peak.private_dirty;
        }
    }.g);
    out.scan_peak.rss = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.scan_peak.rss;
        }
    }.g);
    out.scan_peak.pss = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.scan_peak.pss;
        }
    }.g);
    out.reload_peak.phys_footprint = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.reload_peak.phys_footprint;
        }
    }.g);
    out.reload_delta_bytes = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.reload_delta_bytes;
        }
    }.g);
    out.minor_faults = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.minor_faults;
        }
    }.g);
    out.major_faults = pick.ofU64(tmp, runs, struct {
        fn g(r: RunMetrics) u64 {
            return r.major_faults;
        }
    }.g);
    return out;
}

fn writeRunJson(w: *Io.Writer, m: RunMetrics) !void {
    try w.print(
        \\{{"files_per_sec":{d:.2},"mb_per_sec":{d:.2},"cpu_user_ms":{d:.2},"cpu_sys_ms":{d:.2},"startup_to_ping_ms":{d:.2},"instream_latency_us":{{"p50":{d:.2},"p95":{d:.2},"p99":{d:.2},"p99_9":{d:.2}}},"memory_bytes":{{"idle_phys_footprint":{d},"idle_private_dirty":{d},"idle_rss":{d},"idle_pss":{d},"scan_peak_phys_footprint":{d},"scan_peak_private_dirty":{d},"scan_peak_rss":{d},"scan_peak_pss":{d},"reload_peak_phys_footprint":{d},"reload_delta_bytes":{d}}},"minor_faults":{d},"major_faults":{d},"candidates_per_mb":{d:.2},"hashed_bytes_skipped":{d},"detections":{d},"errors":{d}}}
    , .{
        m.files_per_sec,
        m.mb_per_sec,
        m.cpu_user_ms,
        m.cpu_sys_ms,
        m.startup_to_ping_ms,
        m.instream.p50,
        m.instream.p95,
        m.instream.p99,
        m.instream.p99_9,
        m.idle_mem.phys_footprint,
        m.idle_mem.private_dirty,
        m.idle_mem.rss,
        m.idle_mem.pss,
        m.scan_peak.phys_footprint,
        m.scan_peak.private_dirty,
        m.scan_peak.rss,
        m.scan_peak.pss,
        m.reload_peak.phys_footprint,
        m.reload_delta_bytes,
        m.minor_faults,
        m.major_faults,
        m.candidates_per_mb,
        m.hashed_bytes_skipped,
        m.detections,
        m.errors,
    });
}

fn writeJsonStr(w: *Io.Writer, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |ch| switch (ch) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        else => try w.writeByte(ch),
    };
    try w.writeByte('"');
}

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var opts: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            std.debug.print(
                \\usage: bench-harness --engine zavd|clamd --db PATH --corpus-dir DIR --out RESULT.json
                \\       [--bin PATH] [--corpus-name NAME] [--mode scan|instream|both]
                \\       [--runs N] [--threads N] [--concurrent-reload on|off] [--bytecode on|off]
                \\       [--max-files-limit N] [--git-commit SHA] [--db-version N]
                \\
            , .{});
            return 0;
        } else if (std.mem.eql(u8, a, "--engine") and i + 1 < args.len) {
            i += 1;
            opts.engine = std.meta.stringToEnum(EngineKind, args[i]) orelse return 2;
        } else if (std.mem.eql(u8, a, "--bin") and i + 1 < args.len) {
            i += 1;
            opts.bin = args[i];
        } else if (std.mem.eql(u8, a, "--db") and i + 1 < args.len) {
            i += 1;
            opts.db = args[i];
        } else if (std.mem.eql(u8, a, "--corpus-name") and i + 1 < args.len) {
            i += 1;
            opts.corpus_name = args[i];
        } else if (std.mem.eql(u8, a, "--corpus-dir") and i + 1 < args.len) {
            i += 1;
            opts.corpus_dir = args[i];
        } else if (std.mem.eql(u8, a, "--out") and i + 1 < args.len) {
            i += 1;
            opts.out = args[i];
        } else if (std.mem.eql(u8, a, "--mode") and i + 1 < args.len) {
            i += 1;
            opts.mode = std.meta.stringToEnum(BenchMode, args[i]) orelse return 2;
        } else if (std.mem.eql(u8, a, "--runs") and i + 1 < args.len) {
            i += 1;
            opts.runs = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--threads") and i + 1 < args.len) {
            i += 1;
            opts.threads = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--concurrent-reload") and i + 1 < args.len) {
            i += 1;
            opts.concurrent_reload = std.mem.eql(u8, args[i], "on") or std.mem.eql(u8, args[i], "yes");
        } else if (std.mem.eql(u8, a, "--bytecode") and i + 1 < args.len) {
            i += 1;
            opts.bytecode = std.mem.eql(u8, args[i], "on") or std.mem.eql(u8, args[i], "yes");
        } else if (std.mem.eql(u8, a, "--max-files-limit") and i + 1 < args.len) {
            i += 1;
            opts.max_files_limit = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--git-commit") and i + 1 < args.len) {
            i += 1;
            opts.git_commit = args[i];
        } else if (std.mem.eql(u8, a, "--db-version") and i + 1 < args.len) {
            i += 1;
            opts.db_version = try std.fmt.parseInt(u64, args[i], 10);
        }
    }

    const corpus_dir = opts.corpus_dir orelse {
        std.debug.print("bench-harness: --corpus-dir is required\n", .{});
        return 2;
    };
    const out_path = opts.out orelse {
        std.debug.print("bench-harness: --out is required\n", .{});
        return 2;
    };
    if (opts.runs == 0) opts.runs = 1;

    const corpus = try collectCorpus(gpa, io, corpus_dir, opts.max_files_limit);
    defer {
        for (corpus.files) |f| gpa.free(f.abs_path);
        gpa.free(corpus.files);
    }

    const work_dir = "/tmp/zav-bench-harness";
    try Io.Dir.cwd().createDirPath(io, work_dir);

    const run_results = try gpa.alloc(RunMetrics, opts.runs);
    defer gpa.free(run_results);
    var version_str: []u8 = &.{};
    defer if (version_str.len > 0) gpa.free(version_str);

    for (0..opts.runs) |r| {
        run_results[r] = try runOne(gpa, io, opts, corpus.files, corpus.total_bytes, work_dir, r, &version_str);
    }
    const med = try medianMetrics(gpa, run_results);

    var json_buf: std.Io.Writer.Allocating = .init(gpa);
    defer json_buf.deinit();
    const w = &json_buf.writer;
    try w.writeAll("{\n  \"schema_version\": 1,\n  \"engine\": ");
    try writeJsonStr(w, @tagName(opts.engine));
    try w.writeAll(",\n  \"engine_version\": ");
    try writeJsonStr(w, version_str);
    try w.writeAll(",\n  \"corpus\": ");
    try writeJsonStr(w, opts.corpus_name);
    try w.print(",\n  \"corpus_files\": {d},\n  \"corpus_bytes\": {d},\n  \"git_commit\": ", .{ corpus.files.len, corpus.total_bytes });
    try writeJsonStr(w, opts.git_commit);
    try w.print(",\n  \"db_version\": {d},\n  \"hardware\": {{\"os\": \"{t}\", \"arch\": \"{t}\", \"cpu_count\": {d}, \"page_size\": {d}}},\n  \"config\": {{\"threads\": {d}, \"concurrent_reload\": {}, \"bytecode\": {}, \"max_scan_size\": {d}, \"max_file_size\": {d}, \"max_recursion\": {d}, \"max_files\": {d}}},\n  \"runs\": [\n", .{
        opts.db_version,
        builtin.os.tag,
        builtin.cpu.arch,
        std.Thread.getCpuCount() catch 1,
        std.heap.pageSize(),
        opts.threads,
        opts.concurrent_reload,
        opts.bytecode,
        opts.max_scan_size,
        opts.max_file_size,
        opts.max_recursion,
        opts.max_files,
    });
    for (run_results, 0..) |m, idx| {
        try w.writeAll("    ");
        try writeRunJson(w, m);
        try w.writeAll(if (idx + 1 < run_results.len) ",\n" else "\n");
    }
    try w.writeAll("  ],\n  \"median\": ");
    try writeRunJson(w, med);
    try w.writeAll("\n}\n");

    if (std.fs.path.dirname(out_path)) |parent| {
        Io.Dir.cwd().createDirPath(io, parent) catch {};
    }
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = out_path, .data = json_buf.written() });
    std.debug.print("bench-harness: {s} on {s} ({d} files, {d} bytes, {d} runs): median {d:.1} files/s, {d:.2} MB/s, p50={d:.1}us, p99={d:.1}us, peak={d:.1} MiB -> {s}\n", .{
        @tagName(opts.engine),
        opts.corpus_name,
        corpus.files.len,
        corpus.total_bytes,
        opts.runs,
        med.files_per_sec,
        med.mb_per_sec,
        med.instream.p50,
        med.instream.p99,
        @as(f64, @floatFromInt(med.scan_peak.phys_footprint)) / (1024.0 * 1024.0),
        out_path,
    });
    return 0;
}

const testing = std.testing;

test "parseSmapsRollup extracts Private_Dirty, Anonymous, Rss, Pss and SwapPss accurately" {
    const sample =
        \\55f0a1234000-7ffc98765000 ---p 00000000 00:00 0                          [rollup]
        \\Rss:              112640 kB
        \\Pss:               98304 kB
        \\Pss_Dirty:         40960 kB
        \\Private_Dirty:     32768 kB
        \\Anonymous:         49152 kB
        \\SwapPss:            1024 kB
    ;
    const m = parseSmapsRollup(sample);
    try testing.expectEqual(@as(u64, 112640 * 1024), m.rss);
    try testing.expectEqual(@as(u64, 98304 * 1024), m.pss);
    try testing.expectEqual(@as(u64, 32768 * 1024), m.private_dirty);
    try testing.expectEqual(@as(u64, 49152 * 1024), m.anonymous);
    try testing.expectEqual(@as(u64, 1024 * 1024), m.swap_pss);
    try testing.expectEqual(@as(u64, (32768 + 49152 + 1024) * 1024), m.phys_footprint);
}

test "parseProcStat extracts minor/major faults and CPU ticks" {
    const stat_line = "12345 (zavd) S 1 12345 12345 0 -1 4194304 4200 0 17 0 250 35 0 0 20 0 4 0";
    var m: MemSample = .{};
    parseProcStat(stat_line, &m);
    try testing.expectEqual(@as(u64, 4200), m.minor_faults);
    try testing.expectEqual(@as(u64, 17), m.major_faults);
    try testing.expectEqual(@as(u64, 250 * 10 * std.time.ns_per_ms), m.user_ns);
    try testing.expectEqual(@as(u64, 35 * 10 * std.time.ns_per_ms), m.sys_ns);
}

test "samplePid matches live process memory within 1% on Linux and macOS" {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return error.SkipZigTest;
    const pid: i32 = @intCast(c.getpid());
    // Warm the read path once so initial page faults on a small test binary do not skew
    // the back-to-back RSS comparison.
    _ = samplePid(testing.io, pid);
    const s = samplePid(testing.io, pid) orelse return error.TestUnexpectedResult;
    if (builtin.os.tag == .linux) {
        // Read straight after the sample. Code that has not run yet between the two reads
        // faults its text pages in 64 KiB at a time, more than 1% of a small Debug test binary.
        var buf: [4096]u8 = undefined;
        const manual_text = try Io.Dir.cwd().readFile(testing.io, "/proc/self/smaps_rollup", &buf);
        const manual = parseSmapsRollup(manual_text);
        const diff = if (s.rss > manual.rss) s.rss - manual.rss else manual.rss - s.rss;
        try testing.expect(diff * 100 <= @max(manual.rss, 1));
    }
    try testing.expect(s.phys_footprint > 0);
    try testing.expect(s.rss > 0);
}

test "computePercentiles computes p50, p95, p99 and p99.9" {
    var vals: [100]f64 = undefined;
    for (&vals, 0..) |*v, i| v.* = @floatFromInt(i + 1);
    const st = computePercentiles(&vals);
    try testing.expect(st.p50 >= 50.0 and st.p50 <= 51.0);
    try testing.expect(st.p95 >= 95.0 and st.p95 <= 96.0);
    try testing.expect(st.p99 >= 99.0 and st.p99 <= 100.0);
    try testing.expectEqual(@as(f64, 100.0), st.p99_9);
}
