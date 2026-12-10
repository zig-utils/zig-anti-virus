//! `zavd`: the scanning daemon (clamd-compatible protocol over Unix domain socket and TCP).
//!
//!   zavd --version
//!   zavd --db FILE [--unix PATH] [--tcp HOST:PORT] [--stream-max-length N] [--allow-unsigned]
const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const zav = @import("zav");
const clamd = zav.daemon.clamd_proto;
const clamd_conf = zav.daemon.clamd_conf;

pub const std_options: std.Options = .{
    // Drop std's 256 KiB per-thread sigaltstack in ReleaseFast/ReleaseSmall (saving ~256 KiB of
    // static TLS per worker thread on Linux/glibc; rt/fault.zig's SIGBUS handler falls back to
    // the current stack per POSIX when no altstack is installed). Keep a 64 KiB altstack in Debug
    // and ReleaseSafe so crashes and stack overflows still print stack traces safely above
    // MINSIGSTKSZ on both Linux and macOS.
    .signal_stack_size = switch (builtin.mode) {
        .Debug, .ReleaseSafe => 64 * 1024,
        .ReleaseFast, .ReleaseSmall => null,
    },
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    return runArgs(init, args);
}

pub fn runArgs(init: std.process.Init, args: []const [:0]const u8) !void {
    const gpa = init.gpa;
    const io = init.io;

    var buffer: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    const out = &stdout.interface;

    if (args.len <= 1) {
        try out.writeAll("usage: zavd --version | zavd --db FILE [--clamd-conf PATH] [--config PATH] [--unix PATH] [--tcp HOST:PORT] [--stream-max-length N] [--allow-unsigned]\n");
        try out.flush();
        return;
    }
    if (std.mem.eql(u8, args[1], "--version") or std.mem.eql(u8, args[1], "version")) {
        try out.print("zavd {f}\n", .{zav.version});
        try out.flush();
        return;
    }

    var db_path: ?[]const u8 = null;
    var clamd_conf_path: ?[]const u8 = null;
    var native_conf_path: ?[]const u8 = null;
    var unix_path: ?[]const u8 = null;
    var tcp_addr: ?[]const u8 = null;
    var stream_max_length_override: ?usize = null;
    var allow_unsigned_override = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--db") and i + 1 < args.len) {
            i += 1;
            db_path = args[i];
        } else if (std.mem.eql(u8, arg, "--clamd-conf") and i + 1 < args.len) {
            i += 1;
            clamd_conf_path = args[i];
        } else if (std.mem.eql(u8, arg, "--config") and i + 1 < args.len) {
            i += 1;
            native_conf_path = args[i];
        } else if (std.mem.eql(u8, arg, "--unix") and i + 1 < args.len) {
            i += 1;
            unix_path = args[i];
        } else if (std.mem.eql(u8, arg, "--tcp") and i + 1 < args.len) {
            i += 1;
            tcp_addr = args[i];
        } else if (std.mem.eql(u8, arg, "--stream-max-length") and i + 1 < args.len) {
            i += 1;
            stream_max_length_override = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, arg, "--allow-unsigned")) {
            allow_unsigned_override = true;
        } else {
            try out.print("zavd: unknown argument '{s}'\n", .{arg});
            try out.flush();
            return error.InvalidArguments;
        }
    }

    var cfg: clamd_conf.Config = .{};
    defer cfg.deinit(gpa);
    var diag: clamd_conf.ParseDiagnostic = .{};

    if (clamd_conf_path) |path| {
        const raw = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1024 * 1024));
        defer gpa.free(raw);
        var warnings: std.ArrayList([]u8) = .empty;
        defer {
            for (warnings.items) |w| gpa.free(w);
            warnings.deinit(gpa);
        }
        clamd_conf.parseClamdConf(gpa, raw, &cfg, &warnings, &diag) catch |err| {
            try out.print("zavd: {s}:{d}: invalid {s}: {s}\n", .{ path, diag.line, diag.key, diag.message });
            try out.flush();
            return err;
        };
    }
    if (native_conf_path) |path| {
        const raw = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1024 * 1024));
        defer gpa.free(raw);
        clamd_conf.parseNativeToml(gpa, raw, &cfg, &diag) catch |err| {
            try out.print("zavd: {s}:{d}: invalid {s}: {s}\n", .{ path, diag.line, diag.key, diag.message });
            try out.flush();
            return err;
        };
    }

    const EnvCtx = struct {
        map: *const std.process.Environ.Map,
        fn get(ctx: *const anyopaque, name: []const u8) ?[]const u8 {
            const self: *const @This() = @ptrCast(@alignCast(ctx));
            return self.map.get(name);
        }
    };
    const env_ctx: EnvCtx = .{ .map = init.environ_map };
    clamd_conf.applyEnvOverlay(gpa, &cfg, .{ .ctx = &env_ctx, .getFn = EnvCtx.get }, &diag) catch |err| {
        try out.print("zavd: env {s}: {s}\n", .{ diag.key, diag.message });
        try out.flush();
        return err;
    };

    const effective_unix = unix_path orelse cfg.local_socket;
    var tcp_buf: [128]u8 = undefined;
    const effective_tcp: ?[]const u8 = tcp_addr orelse if (cfg.tcp_socket) |port|
        std.fmt.bufPrint(&tcp_buf, "{s}:{d}", .{ cfg.tcp_addr orelse "127.0.0.1", port }) catch null
    else
        null;
    const stream_max_length: usize = stream_max_length_override orelse @intCast(cfg.stream_max_length);
    const allow_unsigned = allow_unsigned_override or cfg.allow_unsigned;

    const db_file = db_path orelse {
        try out.writeAll("zavd: --db FILE is required\n");
        try out.flush();
        return error.MissingDatabase;
    };
    if (effective_unix == null and effective_tcp == null) {
        try out.writeAll("zavd: at least one of --unix PATH or --tcp HOST:PORT (or clamd.conf LocalSocket/TCPSocket) is required\n");
        try out.flush();
        return error.MissingListener;
    }
    if (!clamd.is_posix) return error.UnsupportedPlatform;

    // Ignore SIGPIPE so abruptly closed client sockets return EPIPE instead of killing zavd.
    const ign_action: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.PIPE, &ign_action, null);

    const worker_count: usize = @max(1, @min(@as(usize, cfg.max_threads), 64));
    const queue_cap: usize = @max(@as(usize, cfg.max_connection_queue_length), 2048);

    const store = try zav.rt.epoch.EngineStore.open(
        gpa,
        io,
        std.Io.Dir.cwd(),
        db_file,
        .{ .allow_unsigned = allow_unsigned },
        false,
        worker_count,
    );
    defer store.deinit();

    var shared_budget = zav.engine.budget.Budget.init(cfg.big_window_budget_bytes);

    var version_buf: [32]u8 = undefined;
    const version_text = try std.fmt.bufPrint(&version_buf, "{f}", .{zav.version});

    var server: clamd.Server = .{
        .gpa = gpa,
        .io = io,
        .store = store,
        .db_dir = std.Io.Dir.cwd(),
        .db_path = db_file,
        .version_text = version_text,
        .stream_max_length = stream_max_length,
        .fail_closed = cfg.fail_closed,
        .pcre_limit_fail_closed = cfg.pcre_limit_fail_closed,
        .max_threads = @intCast(worker_count),
    };

    const listen_fd = if (effective_unix) |path|
        try openUnixListener(path, cfg.local_socket_mode)
    else
        try openTcpListener(effective_tcp.?);
    defer _ = c.close(listen_fd);

    var queue = try ConnQueue.init(gpa, queue_cap);
    defer queue.deinit(gpa);

    const limits = cfg.toLimits();

    if (worker_count == 1) {
        const g0 = store.enter(0);
        const pipeline = try zav.engine.scan.Pipeline.init(gpa, io, g0.engine);
        g0.leave();
        defer pipeline.deinit();
        pipeline.limits = limits;
        pipeline.budget = &shared_budget;

        while (!server.isShuttingDown()) {
            const client_fd = acceptWithShutdown(listen_fd, &server) orelse continue;
            if (client_fd < 0) break;
            defer _ = c.close(client_fd);
            _ = server.active_threads.fetchAdd(1, .acq_rel);
            defer _ = server.active_threads.fetchSub(1, .acq_rel);
            clamd.handleConnection(&server, client_fd, 0, pipeline) catch {};
        }
        return;
    }

    const threads = try gpa.alloc(std.Thread, worker_count);
    defer gpa.free(threads);
    const args_arr = try gpa.alloc(WorkerArgs, worker_count);
    defer gpa.free(args_arr);

    var spawned: usize = 0;
    errdefer {
        queue.close(io);
        for (threads[0..spawned]) |t| t.join();
    }
    for (0..worker_count) |wid| {
        args_arr[wid] = .{
            .gpa = gpa,
            .io = io,
            .server = &server,
            .queue = &queue,
            .shared_budget = &shared_budget,
            .limits = limits,
            .worker_id = wid,
        };
        threads[wid] = try std.Thread.spawn(.{ .stack_size = 2 * 1024 * 1024 }, workerMain, .{&args_arr[wid]});
        spawned += 1;
    }

    while (!server.isShuttingDown()) {
        const client_fd = acceptWithShutdown(listen_fd, &server) orelse continue;
        if (client_fd < 0) break;
        if (!queue.push(io, client_fd, &server)) {
            _ = c.close(client_fd);
            break;
        }
    }

    queue.close(io);
    for (threads[0..spawned]) |t| t.join();
}

const WorkerArgs = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    server: *clamd.Server,
    queue: *ConnQueue,
    shared_budget: *zav.engine.budget.Budget,
    limits: zav.engine.limits.Limits,
    worker_id: usize,
};

fn workerMain(a: *const WorkerArgs) void {
    const g0 = a.server.store.enter(a.worker_id);
    const pipeline = zav.engine.scan.Pipeline.init(a.gpa, a.io, g0.engine) catch {
        g0.leave();
        return;
    };
    g0.leave();
    defer pipeline.deinit();
    pipeline.limits = a.limits;
    pipeline.budget = a.shared_budget;

    while (a.queue.pop(a.io, a.server)) |client_fd| {
        defer _ = c.close(client_fd);
        _ = a.server.active_threads.fetchAdd(1, .acq_rel);
        defer _ = a.server.active_threads.fetchSub(1, .acq_rel);
        clamd.handleConnection(a.server, client_fd, a.worker_id, pipeline) catch {};
        if (a.server.isShuttingDown()) {
            a.queue.close(a.io);
            break;
        }
    }
}

const ConnQueue = struct {
    mu: std.Io.Mutex = .init,
    not_empty: std.Io.Condition = .init,
    not_full: std.Io.Condition = .init,
    ring: []posix.fd_t,
    head: usize = 0,
    tail: usize = 0,
    len: usize = 0,
    closed: bool = false,

    fn init(gpa: std.mem.Allocator, cap: usize) !ConnQueue {
        return .{ .ring = try gpa.alloc(posix.fd_t, @max(cap, 16)) };
    }

    fn deinit(q: *ConnQueue, gpa: std.mem.Allocator) void {
        while (q.len > 0) {
            const fd = q.ring[q.head];
            q.head = (q.head + 1) % q.ring.len;
            q.len -= 1;
            _ = c.close(fd);
        }
        gpa.free(q.ring);
    }

    fn push(q: *ConnQueue, io: std.Io, fd: posix.fd_t, server: *clamd.Server) bool {
        q.mu.lockUncancelable(io);
        defer q.mu.unlock(io);
        while (q.len == q.ring.len and !q.closed and !server.isShuttingDown()) {
            q.not_full.waitUncancelable(io, &q.mu);
        }
        if (q.closed or server.isShuttingDown()) return false;
        q.ring[q.tail] = fd;
        q.tail = (q.tail + 1) % q.ring.len;
        q.len += 1;
        server.queue_items.store(@intCast(q.len), .release);
        q.not_empty.signal(io);
        return true;
    }

    fn pop(q: *ConnQueue, io: std.Io, server: *clamd.Server) ?posix.fd_t {
        q.mu.lockUncancelable(io);
        defer q.mu.unlock(io);
        while (q.len == 0 and !q.closed and !server.isShuttingDown()) {
            q.not_empty.waitUncancelable(io, &q.mu);
        }
        if (q.len == 0) return null;
        const fd = q.ring[q.head];
        q.head = (q.head + 1) % q.ring.len;
        q.len -= 1;
        server.queue_items.store(@intCast(q.len), .release);
        q.not_full.signal(io);
        return fd;
    }

    fn close(q: *ConnQueue, io: std.Io) void {
        q.mu.lockUncancelable(io);
        q.closed = true;
        q.not_empty.broadcast(io);
        q.not_full.broadcast(io);
        q.mu.unlock(io);
    }
};

fn acceptWithShutdown(listen_fd: posix.fd_t, server: *clamd.Server) ?posix.fd_t {
    var pfd = [_]posix.pollfd{.{ .fd = listen_fd, .events = posix.POLL.IN, .revents = 0 }};
    const prc = c.poll(&pfd, 1, 50);
    if (prc == 0) return null;
    if (prc < 0) {
        if (posix.errno(prc) == .INTR) return null;
        return -1;
    }
    if (server.isShuttingDown()) return -1;
    const client_fd = c.accept(listen_fd, null, null);
    if (client_fd < 0) {
        const e = posix.errno(client_fd);
        if (e == .INTR or e == .AGAIN or e == .CONNABORTED) return null;
        return -1;
    }
    return client_fd;
}

fn openUnixListener(path: []const u8, socket_mode: ?u32) !posix.fd_t {
    if (path.len >= 104) return error.PathTooLong;
    var path_z: [108]u8 = @splat(0);
    @memcpy(path_z[0..path.len], path);
    _ = c.unlink(@ptrCast(&path_z));

    const fd = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);

    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    @memcpy(addr.path[0..path.len], path);
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.BindFailed;
    if (socket_mode) |mode| {
        _ = c.chmod(@ptrCast(&path_z), @intCast(mode & 0o0777));
    }
    if (c.listen(fd, 4096) != 0) return error.ListenFailed;
    return fd;
}

fn openTcpListener(spec: []const u8) !posix.fd_t {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidAddress;
    const host = spec[0..colon];
    const port = try std.fmt.parseInt(u16, spec[colon + 1 ..], 10);

    var octets: [4]u8 = .{ 127, 0, 0, 1 };
    if (host.len > 0 and !std.mem.eql(u8, host, "localhost")) {
        var it = std.mem.splitScalar(u8, host, '.');
        for (&octets) |*o| {
            const part = it.next() orelse return error.InvalidAddress;
            o.* = try std.fmt.parseInt(u8, part, 10);
        }
        if (it.next() != null) return error.InvalidAddress;
    }

    const fd = c.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);

    var one: c_int = 1;
    _ = c.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one), @sizeOf(c_int));

    var addr: posix.sockaddr.in = std.mem.zeroes(posix.sockaddr.in);
    addr.family = posix.AF.INET;
    addr.port = std.mem.nativeToBig(u16, port);
    addr.addr = @bitCast(octets);
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.in)) != 0) return error.BindFailed;
    if (c.listen(fd, 4096) != 0) return error.ListenFailed;
    return fd;
}
