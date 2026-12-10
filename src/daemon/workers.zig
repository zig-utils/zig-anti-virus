//! zavd's connection queue and scan workers.
//!
//! The accept thread pushes client descriptors into a bounded `ConnQueue`; each worker pops one,
//! serves the whole connection on its own scan pipeline, and pops the next. A worker that has
//! served a connection and then waits `idle_trim_after` with nothing queued trims its pipeline
//! (`Pipeline.trim`), returning the scratch pages that scan touched to the system. Under steady
//! load a worker never waits that long, so trimming costs nothing; an idle daemon gives the pages
//! back once, not after every connection.
//!
//! Trimming happens only between connections. A client that holds a connection open (an
//! IDSESSION idle between commands) keeps its worker's scratch until it disconnects. A trim keeps
//! the pipeline's fixed region (`Pipeline.base`, or `scratch.default_keep` when that is larger,
//! which with any database it is not), so the first scan after an idle period faults its working
//! set back in.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const clamd = @import("clamd_proto.zig");
const scan_mod = @import("../engine/scan.zig");

const is_posix = builtin.os.tag != .windows;

/// How long a worker that has served a connection waits for the next one before trimming.
pub const idle_trim_after: Io.Duration = .fromMilliseconds(1000);

/// What `ConnQueue.pop` returns.
pub const Pop = union(enum) {
    /// A client descriptor; the caller owns it.
    fd: posix.fd_t,
    /// Nothing arrived before the deadline.
    idle,
    /// The queue is closed and empty.
    closed,
};

pub const ConnQueue = struct {
    mu: Io.Mutex = .init,
    not_empty: Io.Condition = .init,
    not_full: Io.Condition = .init,
    ring: []posix.fd_t,
    head: usize = 0,
    tail: usize = 0,
    len: usize = 0,
    closed: bool = false,

    pub fn init(gpa: std.mem.Allocator, cap: usize) !ConnQueue {
        return .{ .ring = try gpa.alloc(posix.fd_t, @max(cap, 16)) };
    }

    pub fn deinit(q: *ConnQueue, gpa: std.mem.Allocator) void {
        while (q.len > 0) {
            const fd = q.ring[q.head];
            q.head = (q.head + 1) % q.ring.len;
            q.len -= 1;
            _ = c.close(fd);
        }
        gpa.free(q.ring);
    }

    pub fn push(q: *ConnQueue, io: Io, fd: posix.fd_t, server: *clamd.Server) bool {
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

    /// Wait for a descriptor. With a `deadline`, return `.idle` once it passes with the queue
    /// still empty; without one, wait until a descriptor arrives or the queue closes.
    pub fn pop(q: *ConnQueue, io: Io, server: *clamd.Server, deadline: ?Io.Clock.Timestamp) Pop {
        q.mu.lockUncancelable(io);
        defer q.mu.unlock(io);
        while (q.len == 0 and !q.closed and !server.isShuttingDown()) {
            const d = deadline orelse {
                q.not_empty.waitUncancelable(io, &q.mu);
                continue;
            };
            q.not_empty.waitTimeout(io, &q.mu, .{ .deadline = d }) catch |err| switch (err) {
                // Workers are plain threads and are never canceled; treat a cancel like the
                // deadline so the caller trims and waits again without one. A queue that closed
                // or a shutdown that began during the wait is reported as such, not as idle.
                error.Timeout, error.Canceled => if (q.len == 0) {
                    return if (q.closed or server.isShuttingDown()) .closed else .idle;
                },
            };
        }
        if (q.len == 0) return .closed;
        const fd = q.ring[q.head];
        q.head = (q.head + 1) % q.ring.len;
        q.len -= 1;
        server.queue_items.store(@intCast(q.len), .release);
        q.not_full.signal(io);
        return .{ .fd = fd };
    }

    pub fn close(q: *ConnQueue, io: Io) void {
        q.mu.lockUncancelable(io);
        q.closed = true;
        q.not_empty.broadcast(io);
        q.not_full.broadcast(io);
        q.mu.unlock(io);
    }
};

pub const ServeOptions = struct {
    /// How long to wait after a connection, with nothing queued, before trimming.
    trim_after: Io.Duration = idle_trim_after,
    /// Incremented after each trim, so tests can count them.
    trims: ?*std.atomic.Value(u32) = null,
};

/// Serve connections from `queue` on `pipeline` until the queue closes or the server shuts down.
/// After a connection, a wait of `opts.trim_after` with nothing queued trims the pipeline once.
pub fn serve(
    server: *clamd.Server,
    queue: *ConnQueue,
    pipeline: *scan_mod.Pipeline,
    worker_id: usize,
    opts: ServeOptions,
) void {
    const io = server.io;
    var deadline: ?Io.Clock.Timestamp = null;
    while (true) {
        switch (queue.pop(io, server, deadline)) {
            .fd => |client_fd| {
                defer _ = c.close(client_fd);
                _ = server.active_threads.fetchAdd(1, .acq_rel);
                defer _ = server.active_threads.fetchSub(1, .acq_rel);
                clamd.handleConnection(server, client_fd, worker_id, pipeline) catch {};
                if (server.isShuttingDown()) {
                    queue.close(io);
                    return;
                }
                deadline = .fromNow(io, .{ .raw = opts.trim_after, .clock = .awake });
            },
            .idle => {
                pipeline.trim();
                if (opts.trims) |n| _ = n.fetchAdd(1, .release);
                deadline = null;
            },
            .closed => return,
        }
    }
}

/// Idle trimming for the single-worker daemon, which serves connections on the accept thread:
/// call `served` after each connection and `tick` whenever accept times out.
pub const IdleTrim = struct {
    after: Io.Duration = idle_trim_after,
    /// When the last connection ended, until the pipeline is trimmed.
    since: ?Io.Clock.Timestamp = null,
    /// How many times `tick` has trimmed.
    trims: u32 = 0,

    pub fn served(t: *IdleTrim, io: Io) void {
        t.since = .now(io, .awake);
    }

    pub fn tick(t: *IdleTrim, io: Io, pipeline: *scan_mod.Pipeline) void {
        const since = t.since orelse return;
        if (since.untilNow(io).raw.nanoseconds < t.after.nanoseconds) return;
        pipeline.trim();
        t.trims += 1;
        t.since = null;
    }
};

// Tests

const Fixture = struct {
    tmp: std.testing.TmpDir,
    store: *@import("../rt/epoch.zig").EngineStore,
    server: clamd.Server,
    pipeline: *scan_mod.Pipeline,
    path: [:0]u8,

    /// A daemon on the built-in database, one pipeline, and a 768 KiB file to SCAN: files of
    /// 1 MiB or less are read into scratch, so serving it touches pages above the pipeline's base.
    fn init(f: *Fixture) !void {
        const gpa = std.testing.allocator;
        const io = std.testing.io;
        const Compiler = @import("../compile/compiler.zig").Compiler;
        const epoch = @import("../rt/epoch.zig");
        f.tmp = std.testing.tmpDir(.{});
        errdefer f.tmp.cleanup();
        {
            var comp = Compiler.init(gpa);
            defer comp.deinit();
            try comp.addBuiltin();
            _ = try comp.write(io, f.tmp.dir, "db.zavdb", .{ .db_version = 1 });
        }
        const body = try gpa.alloc(u8, 768 * 1024);
        defer gpa.free(body);
        for (body, 0..) |*b, i| b.* = @truncate(i *% 131 +% (i >> 9));
        try f.tmp.dir.writeFile(io, .{ .sub_path = "big.bin", .data = body });
        f.path = try f.tmp.dir.realPathFileAlloc(io, "big.bin", gpa);
        errdefer gpa.free(f.path);

        f.store = try epoch.EngineStore.open(gpa, io, f.tmp.dir, "db.zavdb", .{ .allow_unsigned = true }, false, 1);
        errdefer f.store.deinit();
        f.server = .{ .gpa = gpa, .io = io, .store = f.store, .db_dir = f.tmp.dir, .db_path = "db.zavdb" };
        const g0 = f.store.enter(0);
        defer g0.leave();
        f.pipeline = try scan_mod.Pipeline.init(gpa, io, g0.engine);
    }

    fn deinit(f: *Fixture) void {
        f.pipeline.deinit();
        f.store.deinit();
        std.testing.allocator.free(f.path);
        f.tmp.cleanup();
    }

    /// The scratch offset `Pipeline.trim` keeps pages below.
    fn trimFloor(f: *const Fixture) usize {
        const keep = @max(@import("../engine/scratch.zig").default_keep, f.pipeline.base);
        return std.mem.alignForward(usize, keep, std.heap.pageSize());
    }

    /// Open a connection, queue the server end, send `nSCAN path`, and return the reply.
    fn scanThroughQueue(f: *Fixture, queue: *ConnQueue) ![]u8 {
        const gpa = std.testing.allocator;
        var sv: [2]posix.fd_t = .{ -1, -1 };
        if (c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sv) != 0) return error.SocketPairFailed;
        defer _ = c.close(sv[0]);
        if (!queue.push(f.server.io, sv[1], &f.server)) {
            _ = c.close(sv[1]);
            return error.QueueClosed;
        }
        const cmd = try std.fmt.allocPrint(gpa, "nSCAN {s}\n", .{f.path});
        defer gpa.free(cmd);
        var off: usize = 0;
        while (off < cmd.len) {
            const rc = c.send(sv[0], cmd[off..].ptr, cmd.len - off, 0);
            if (rc < 0) return error.IoError;
            off += @intCast(rc);
        }
        _ = c.shutdown(sv[0], posix.SHUT.WR);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        var buf: [512]u8 = undefined;
        while (true) {
            const rc = c.recv(sv[0], &buf, buf.len, 0);
            if (rc < 0) {
                if (posix.errno(rc) == .INTR) continue;
                return error.IoError;
            }
            if (rc == 0) return out.toOwnedSlice(gpa);
            try out.appendSlice(gpa, buf[0..@intCast(rc)]);
        }
    }
};

const ServeThread = struct {
    fn run(server: *clamd.Server, queue: *ConnQueue, pipeline: *scan_mod.Pipeline, opts: ServeOptions) void {
        serve(server, queue, pipeline, 0, opts);
    }
};

test "a worker that goes idle after a scan trims its scratch, once" {
    if (!is_posix) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var queue = try ConnQueue.init(gpa, 16);
    defer queue.deinit(gpa);

    var trims: std.atomic.Value(u32) = .init(0);
    const opts: ServeOptions = .{ .trim_after = .fromMilliseconds(50), .trims = &trims };
    const t = try std.Thread.spawn(.{}, ServeThread.run, .{ &f.server, &queue, f.pipeline, opts });
    var joined = false;
    defer if (!joined) {
        queue.close(io);
        t.join();
    };

    const reply = try f.scanThroughQueue(&queue);
    defer gpa.free(reply);
    try std.testing.expect(std.mem.endsWith(u8, reply, ": OK\n"));

    // Wait for the trim (bounded, so a stalled worker fails here rather than hanging), then for
    // several more idle delays, which must not trim again.
    var waited: usize = 0;
    while (trims.load(.acquire) == 0 and waited < 1000) : (waited += 1) {
        try Io.sleep(io, .fromMilliseconds(10), .awake);
    }
    try Io.sleep(io, .fromMilliseconds(300), .awake);
    try std.testing.expectEqual(@as(u32, 1), trims.load(.acquire));

    queue.close(io);
    t.join();
    joined = true;
    try std.testing.expect(f.pipeline.scratch.high_water <= f.trimFloor());
}

test "a worker that keeps getting connections does not trim between them" {
    if (!is_posix) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var queue = try ConnQueue.init(gpa, 16);
    defer queue.deinit(gpa);

    // A delay no test run reaches: no connection may trim, and the scratch the scans touched
    // must still be there.
    var trims: std.atomic.Value(u32) = .init(0);
    const opts: ServeOptions = .{ .trim_after = .fromMilliseconds(60_000), .trims = &trims };
    const t = try std.Thread.spawn(.{}, ServeThread.run, .{ &f.server, &queue, f.pipeline, opts });
    var joined = false;
    defer if (!joined) {
        queue.close(io);
        t.join();
    };

    // A gap after each connection, far inside the delay, gives a worker that trimmed too early
    // the time to do it, so the count shows it.
    for (0..3) |_| {
        const reply = try f.scanThroughQueue(&queue);
        defer gpa.free(reply);
        try std.testing.expect(std.mem.endsWith(u8, reply, ": OK\n"));
        try Io.sleep(io, .fromMilliseconds(100), .awake);
    }
    queue.close(io);
    t.join();
    joined = true;
    try std.testing.expectEqual(@as(u32, 0), trims.load(.acquire));
    try std.testing.expect(f.pipeline.scratch.high_water > f.trimFloor());
}

test "pop waits for a descriptor, reports idle at its deadline, and reports a closed queue" {
    if (!is_posix) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var queue = try ConnQueue.init(gpa, 16);
    defer queue.deinit(gpa);

    const start: Io.Clock.Timestamp = .now(io, .awake);
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromMilliseconds(30), .clock = .awake });
    try std.testing.expectEqual(Pop.idle, queue.pop(io, &f.server, deadline));
    try std.testing.expect(start.untilNow(io).raw.nanoseconds >= 30 * std.time.ns_per_ms);

    var sv: [2]posix.fd_t = .{ -1, -1 };
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sv));
    defer _ = c.close(sv[0]);
    if (!queue.push(io, sv[1], &f.server)) {
        _ = c.close(sv[1]);
        return error.TestUnexpectedResult;
    }
    // The queue owns sv[1] until pop hands it back; a passed deadline does not hide it.
    const got = queue.pop(io, &f.server, deadline);
    defer if (got == .fd) {
        _ = c.close(got.fd);
    };
    try std.testing.expectEqual(Pop{ .fd = sv[1] }, got);

    queue.close(io);
    try std.testing.expectEqual(Pop.closed, queue.pop(io, &f.server, null));
}

test "pop waits with a deadline and reports a shutdown that arrives meanwhile as closed" {
    if (!is_posix) return;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var queue = try ConnQueue.init(gpa, 16);
    defer queue.deinit(gpa);

    const Popper = struct {
        fn run(q: *ConnQueue, server: *clamd.Server, out: *Pop) void {
            const d: Io.Clock.Timestamp = .fromNow(server.io, .{ .raw = .fromMilliseconds(200), .clock = .awake });
            out.* = q.pop(server.io, server, d);
        }
    };
    var got: Pop = .idle;
    const t = try std.Thread.spawn(.{}, Popper.run, .{ &queue, &f.server, &got });
    // The flag is set without waking the queue, so the wait ends at its deadline. If the popper
    // has not started waiting yet, it sees the flag first; either way the answer is `.closed`.
    try Io.sleep(io, .fromMilliseconds(50), .awake);
    f.server.shutdown_requested.store(true, .release);
    t.join();
    try std.testing.expectEqual(Pop.closed, got);
}

test "the single-worker idle trim waits for its delay, trims once, and rearms per connection" {
    if (!is_posix) return;
    const io = std.testing.io;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();

    // Touch scratch above the trim floor the way a scan does.
    const Touch = struct {
        fn scratch(fx: *Fixture) !void {
            const filler = try fx.pipeline.scratch.allocator().alloc(u8, 512 * 1024);
            @memset(filler, 0x5a);
            fx.pipeline.scratch.release(fx.pipeline.base);
            try std.testing.expect(fx.pipeline.scratch.high_water > fx.trimFloor());
        }
    };
    try Touch.scratch(&f);

    // A delay no test run reaches; the end of a connection is moved back past it instead of
    // sleeping, so nothing here depends on scheduling.
    var idle: IdleTrim = .{ .after = .fromSeconds(10) };
    const backdate: Io.Clock.Duration = .{ .raw = idle.after, .clock = .awake };
    idle.tick(io, f.pipeline); // nothing served yet
    try std.testing.expectEqual(@as(u32, 0), idle.trims);

    idle.served(io);
    idle.tick(io, f.pipeline); // too soon
    try std.testing.expectEqual(@as(u32, 0), idle.trims);
    try std.testing.expect(f.pipeline.scratch.high_water > f.trimFloor());

    idle.since = idle.since.?.subDuration(backdate);
    idle.tick(io, f.pipeline);
    try std.testing.expectEqual(@as(u32, 1), idle.trims);
    try std.testing.expect(f.pipeline.scratch.high_water <= f.trimFloor());
    try std.testing.expectEqual(@as(?Io.Clock.Timestamp, null), idle.since);

    idle.tick(io, f.pipeline); // still idle: no second trim
    try std.testing.expectEqual(@as(u32, 1), idle.trims);

    // The next connection rearms it.
    try Touch.scratch(&f);
    idle.served(io);
    idle.tick(io, f.pipeline);
    try std.testing.expectEqual(@as(u32, 1), idle.trims);
    idle.since = idle.since.?.subDuration(backdate);
    idle.tick(io, f.pipeline);
    try std.testing.expectEqual(@as(u32, 2), idle.trims);
    try std.testing.expect(f.pipeline.scratch.high_water <= f.trimFloor());
}
