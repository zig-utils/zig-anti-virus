//! Linux fanotify real-time protection with in-kernel ignore marks and a per-event deadline
//! policy (P7.15, #96).
//!
//! Design:
//! - Initialises fanotify with `FAN_CLASS_CONTENT` so `FAN_OPEN_EXEC_PERM` permission events
//!   block execution until a verdict (`FAN_ALLOW` or `FAN_DENY`) is written back, while
//!   `FAN_CLOSE_WRITE` events trigger asynchronous post-write scans.
//! - Marks target mounts with `FAN_MARK_FILESYSTEM` (falling back to `FAN_MARK_MOUNT` where
//!   needed).
//! - Scans directly through the open file descriptor delivered in `fanotify_event_metadata.fd`
//!   so there is no path reopen and no TOCTOU race.
//! - Clean verdicts install an inode ignore mark (`FAN_MARK_ADD | FAN_MARK_IGNORED_MASK |
//!   FAN_MARK_EVICTABLE`, falling back without `FAN_MARK_EVICTABLE` on pre-5.19 kernels) without
//!   `FAN_MARK_IGNORED_SURV_MODIFY`, so the kernel serves clean re-opens in O(1) and clears the
//!   ignore mark automatically on modification.
//! - Enforces a per-permission-event deadline (default 200 ms) with configurable fail-open
//!   (`FAN_ALLOW`) or fail-closed (`FAN_DENY`) policy, logging timeouts.
//! - Excludes zavd's own PID (and any configured helper PIDs) immediately to prevent verdict
//!   loops.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const scan_mod = @import("../engine/scan.zig");
const layerscan = @import("../engine/layerscan.zig");
const result_mod = @import("../engine/result.zig");

pub const supported = builtin.os.tag == .linux;

// Linux UAPI fanotify constants (include/uapi/linux/fanotify.h).
pub const FAN_ACCESS: u64 = 0x0000_0001;
pub const FAN_MODIFY: u64 = 0x0000_0002;
pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
pub const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;

pub const FAN_CLOEXEC: u32 = 0x0000_0001;
pub const FAN_NONBLOCK: u32 = 0x0000_0002;
pub const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
pub const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
pub const FAN_UNLIMITED_QUEUE: u32 = 0x0000_0010;
pub const FAN_UNLIMITED_MARKS: u32 = 0x0000_0020;

pub const FAN_MARK_ADD: u32 = 0x0000_0001;
pub const FAN_MARK_REMOVE: u32 = 0x0000_0002;
pub const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
pub const FAN_MARK_MOUNT: u32 = 0x0000_0010;
pub const FAN_MARK_IGNORED_MASK: u32 = 0x0000_0020;
pub const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;
pub const FAN_MARK_EVICTABLE: u32 = 0x0000_0200;

pub const FAN_ALLOW: u32 = 0x01;
pub const FAN_DENY: u32 = 0x02;
pub const FAN_NOFD: i32 = -1;
pub const FAN_EVENT_METADATA_LEN: u32 = @sizeOf(EventMetadata);

/// Linux `struct fanotify_event_metadata`.
pub const EventMetadata = extern struct {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64 align(8),
    fd: i32,
    pid: i32,
};

/// Linux `struct fanotify_response`.
pub const Response = extern struct {
    fd: i32,
    response: u32,
};

comptime {
    std.debug.assert(@sizeOf(EventMetadata) == 24);
    std.debug.assert(@sizeOf(Response) == 8);
}

pub const DeadlinePolicy = enum {
    /// Allow execution if the scan exceeds `deadline_ms` (availability-first default).
    fail_open,
    /// Deny execution if the scan exceeds `deadline_ms` (strict security mode).
    fail_closed,

    pub fn response(p: DeadlinePolicy) u32 {
        return switch (p) {
            .fail_open => FAN_ALLOW,
            .fail_closed => FAN_DENY,
        };
    }
};

pub const MarkScope = enum {
    filesystem,
    mount,
};

pub const EventLog = struct {
    pub const Verdict = enum { allowed, denied, excluded, timeout_allow, timeout_deny, async_clean, async_infected };
    pid: i32,
    mask: u64,
    verdict: Verdict,
    sig_name: []const u8 = "",
    elapsed_us: u64 = 0,
};

pub const LogFn = *const fn (ctx: ?*anyopaque, ev: EventLog) void;

pub const Options = struct {
    /// Mount/filesystem paths to watch.
    mounts: []const []const u8 = &.{"/"},
    /// Use `FAN_MARK_FILESYSTEM` (default) or per-mount `FAN_MARK_MOUNT`.
    mark_scope: MarkScope = .filesystem,
    /// Deadline per blocking permission event in milliseconds (default 200 ms, tuned from E11:
    /// uncached 4 KiB exec scan p99 is 15.50 us (+0.25 us wrapper overhead), leaving >10,000x
    /// headroom for normal binaries while capping pathological containers at 200 ms).
    deadline_ms: u32 = 200,
    /// Verdict written when a permission event exceeds `deadline_ms`.
    deadline_policy: DeadlinePolicy = .fail_open,
    /// Process IDs excluded from verdict loops (the watcher's own PID is always excluded).
    excluded_pids: []const i32 = &.{},
    /// Optional structured log callback (invoked on denials, timeouts and async detections).
    log_fn: ?LogFn = null,
    log_ctx: ?*anyopaque = null,
};

pub const Stats = struct {
    perm_events: std.atomic.Value(u64) = .init(0),
    perm_allowed: std.atomic.Value(u64) = .init(0),
    perm_denied: std.atomic.Value(u64) = .init(0),
    async_events: std.atomic.Value(u64) = .init(0),
    async_infected: std.atomic.Value(u64) = .init(0),
    excluded_self: std.atomic.Value(u64) = .init(0),
    ignore_marks_added: std.atomic.Value(u64) = .init(0),
    deadline_exceeded: std.atomic.Value(u64) = .init(0),
};

/// Abstract kernel operations so both live Linux fanotify and deterministic unit tests run
/// through the exact same event-handling, ignore-mark, and deadline logic.
pub const Backend = struct {
    ctx: *anyopaque,
    write_response: *const fn (ctx: *anyopaque, resp: Response) anyerror!void,
    add_ignore_mark: *const fn (ctx: *anyopaque, fd: i32, mask: u64) void,
    close_fd: *const fn (ctx: *anyopaque, fd: i32) void,
    scan_fd: *const fn (ctx: *anyopaque, fd: i32, deadline_ms: u32) ScanOutcome,
};

pub const ScanOutcome = union(enum) {
    clean,
    infected: []const u8,
    timed_out,
    err,
};

pub fn isExcludedPid(pid: i32, self_pid: i32, extra: []const i32) bool {
    if (pid == self_pid) return true;
    for (extra) |p| if (p == pid) return true;
    return false;
}

pub fn isPermissionMask(mask: u64) bool {
    return (mask & (FAN_OPEN_EXEC_PERM | FAN_OPEN_PERM)) != 0;
}

/// Core event processor shared by the live Linux watcher and deterministic unit tests.
pub const Processor = struct {
    opts: Options,
    self_pid: i32,
    backend: Backend,
    stats: Stats = .{},

    pub fn handleEvent(p: *Processor, io: Io, ev: EventMetadata) !void {
        if (ev.fd < 0) return;
        defer p.backend.close_fd(p.backend.ctx, ev.fd);

        const is_perm = isPermissionMask(ev.mask);
        if (isExcludedPid(ev.pid, p.self_pid, p.opts.excluded_pids)) {
            _ = p.stats.excluded_self.fetchAdd(1, .monotonic);
            if (is_perm) {
                try p.backend.write_response(p.backend.ctx, .{ .fd = ev.fd, .response = FAN_ALLOW });
            }
            p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .excluded });
            return;
        }

        const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
        if (is_perm) {
            _ = p.stats.perm_events.fetchAdd(1, .monotonic);
            const outcome = p.backend.scan_fd(p.backend.ctx, ev.fd, p.opts.deadline_ms);
            const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
            const timed_out = outcome == .timed_out or (p.opts.deadline_ms > 0 and elapsed_us >= @as(u64, p.opts.deadline_ms) * 1000 and outcome == .clean);

            if (timed_out) {
                _ = p.stats.deadline_exceeded.fetchAdd(1, .monotonic);
                const resp = p.opts.deadline_policy.response();
                try p.backend.write_response(p.backend.ctx, .{ .fd = ev.fd, .response = resp });
                if (resp == FAN_ALLOW) {
                    _ = p.stats.perm_allowed.fetchAdd(1, .monotonic);
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .timeout_allow, .elapsed_us = elapsed_us });
                } else {
                    _ = p.stats.perm_denied.fetchAdd(1, .monotonic);
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .timeout_deny, .elapsed_us = elapsed_us });
                }
                return;
            }

            switch (outcome) {
                .infected => |sig_name| {
                    _ = p.stats.perm_denied.fetchAdd(1, .monotonic);
                    try p.backend.write_response(p.backend.ctx, .{ .fd = ev.fd, .response = FAN_DENY });
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .denied, .sig_name = sig_name, .elapsed_us = elapsed_us });
                },
                .clean => {
                    _ = p.stats.perm_allowed.fetchAdd(1, .monotonic);
                    try p.backend.write_response(p.backend.ctx, .{ .fd = ev.fd, .response = FAN_ALLOW });
                    // Install an evictable inode ignore mark so subsequent opens/execs of this
                    // unmodified inode are fast-pathed inside the kernel.
                    p.backend.add_ignore_mark(p.backend.ctx, ev.fd, FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE);
                    _ = p.stats.ignore_marks_added.fetchAdd(1, .monotonic);
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .allowed, .elapsed_us = elapsed_us });
                },
                .err => {
                    const resp = p.opts.deadline_policy.response();
                    try p.backend.write_response(p.backend.ctx, .{ .fd = ev.fd, .response = resp });
                    if (resp == FAN_ALLOW) {
                        _ = p.stats.perm_allowed.fetchAdd(1, .monotonic);
                    } else {
                        _ = p.stats.perm_denied.fetchAdd(1, .monotonic);
                    }
                },
                .timed_out => unreachable,
            }
            return;
        }

        if ((ev.mask & FAN_CLOSE_WRITE) != 0) {
            _ = p.stats.async_events.fetchAdd(1, .monotonic);
            const outcome = p.backend.scan_fd(p.backend.ctx, ev.fd, 0);
            const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
            switch (outcome) {
                .infected => |sig_name| {
                    _ = p.stats.async_infected.fetchAdd(1, .monotonic);
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .async_infected, .sig_name = sig_name, .elapsed_us = elapsed_us });
                },
                .clean => {
                    p.backend.add_ignore_mark(p.backend.ctx, ev.fd, FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE);
                    _ = p.stats.ignore_marks_added.fetchAdd(1, .monotonic);
                    p.log(.{ .pid = ev.pid, .mask = ev.mask, .verdict = .async_clean, .elapsed_us = elapsed_us });
                },
                .timed_out, .err => {},
            }
        }
    }

    /// Process a raw kernel read buffer containing one or more `EventMetadata` records.
    pub fn processBuffer(p: *Processor, io: Io, buf: []const u8) !usize {
        var off: usize = 0;
        var count: usize = 0;
        while (off + @sizeOf(EventMetadata) <= buf.len) {
            const ev: EventMetadata = std.mem.bytesToValue(EventMetadata, buf[off..][0..@sizeOf(EventMetadata)]);
            if (ev.event_len < @sizeOf(EventMetadata) or off + ev.event_len > buf.len) break;
            try p.handleEvent(io, ev);
            off += ev.event_len;
            count += 1;
        }
        return count;
    }

    fn log(p: *const Processor, ev: EventLog) void {
        if (p.opts.log_fn) |f| f(p.opts.log_ctx, ev);
    }
};

/// Scan an already-open descriptor directly through `Pipeline.scanFile` with no reopen and no
/// path race, enforcing `deadline_ms` via `Pipeline.limits.max_scan_time_ms`.
pub fn scanDescriptor(io: Io, pipeline: *scan_mod.Pipeline, fd: Io.File.Handle, deadline_ms: u32, name_buf: *[128]u8) ScanOutcome {
    const file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    const stat = file.stat(io) catch return .err;
    if (stat.kind != .file) return .clean;
    const saved = pipeline.limits.max_scan_time_ms;
    defer pipeline.limits.max_scan_time_ms = saved;
    if (deadline_ms > 0) pipeline.limits.max_scan_time_ms = deadline_ms;
    const res = pipeline.scanFile(file, stat, "fanotify-fd");
    switch (res.verdict) {
        .clean => return .clean,
        .found => {
            const txt = res.nameText();
            const n = @min(txt.len, name_buf.len);
            @memcpy(name_buf[0..n], txt[0..n]);
            return .{ .infected = name_buf[0..n] };
        },
        .limited => {
            if (res.limitEvent() == .scan_time) return .timed_out;
            return .clean;
        },
    }
}

// Live Linux fanotify syscalls ------------------------------------------------------------------

pub const LinuxWatcher = if (supported) struct {
    const linux = std.os.linux;

    io: Io,
    fan_fd: i32,
    pipeline: *scan_mod.Pipeline,
    processor: Processor,
    evictable_supported: bool = true,
    sig_buf: [128]u8 = undefined,

    pub const Error = error{
        FanotifyInitFailed,
        FanotifyMarkFailed,
        WriteResponseFailed,
    };

    fn sysFanotifyInit(flags: u32, event_f_flags: u32) isize {
        return @bitCast(linux.syscall2(.fanotify_init, flags, event_f_flags));
    }

    fn sysFanotifyMark(fan_fd: i32, flags: u32, mask: u64, dirfd: i32, path: ?[*:0]const u8) isize {
        return @bitCast(linux.syscall5(
            .fanotify_mark,
            @as(usize, @bitCast(@as(isize, fan_fd))),
            flags,
            @truncate(mask),
            @as(usize, @bitCast(@as(isize, dirfd))),
            @intFromPtr(path),
        ));
    }

    pub fn init(gpa: std.mem.Allocator, io: Io, pipeline: *scan_mod.Pipeline, opts: Options) !*LinuxWatcher {
        const event_flags: u32 = blk: {
            var o: linux.O = .{ .ACCMODE = .RDONLY };
            if (@hasField(linux.O, "LARGEFILE")) o.LARGEFILE = true;
            break :blk @bitCast(o);
        };
        const init_rc = sysFanotifyInit(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK, event_flags);
        if (init_rc < 0) return error.FanotifyInitFailed;
        const fan_fd: i32 = @intCast(init_rc);
        errdefer _ = c.close(fan_fd);

        const scope_flag: u32 = switch (opts.mark_scope) {
            .filesystem => FAN_MARK_FILESYSTEM,
            .mount => FAN_MARK_MOUNT,
        };
        const watch_mask: u64 = FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE;

        for (opts.mounts) |mount_path| {
            const zpath = try gpa.dupeSentinel(u8, mount_path, 0);
            defer gpa.free(zpath);
            var rc = sysFanotifyMark(fan_fd, FAN_MARK_ADD | scope_flag, watch_mask, linux.AT.FDCWD, zpath.ptr);
            if (rc < 0 and opts.mark_scope == .filesystem) {
                // Fall back to per-mount marking when the filesystem does not support FAN_MARK_FILESYSTEM.
                rc = sysFanotifyMark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, watch_mask, linux.AT.FDCWD, zpath.ptr);
            }
            if (rc < 0) return error.FanotifyMarkFailed;
        }

        const w = try gpa.create(LinuxWatcher);
        w.* = .{
            .io = io,
            .fan_fd = fan_fd,
            .pipeline = pipeline,
            .processor = .{
                .opts = opts,
                .self_pid = @intCast(linux.getpid()),
                .backend = .{
                    .ctx = w,
                    .write_response = writeResp,
                    .add_ignore_mark = addIgnore,
                    .close_fd = closeFd,
                    .scan_fd = scanFd,
                },
            },
        };
        return w;
    }

    pub fn deinit(w: *LinuxWatcher, gpa: std.mem.Allocator) void {
        _ = c.close(w.fan_fd);
        gpa.destroy(w);
    }

    /// Read and process one batch of pending kernel events (non-blocking).
    pub fn pollOnce(w: *LinuxWatcher) !usize {
        var buf: [4096]u8 align(@alignOf(EventMetadata)) = undefined;
        const n = c.read(w.fan_fd, &buf, buf.len);
        if (n <= 0) return 0;
        return w.processor.processBuffer(w.io, buf[0..@intCast(n)]);
    }

    fn writeResp(ctx: *anyopaque, resp: Response) !void {
        const w: *LinuxWatcher = @ptrCast(@alignCast(ctx));
        const bytes = std.mem.asBytes(&resp);
        if (c.write(w.fan_fd, bytes.ptr, bytes.len) != @as(isize, @intCast(bytes.len))) {
            return error.WriteResponseFailed;
        }
    }

    fn addIgnore(ctx: *anyopaque, fd: i32, mask: u64) void {
        const w: *LinuxWatcher = @ptrCast(@alignCast(ctx));
        const base_flags = FAN_MARK_ADD | FAN_MARK_IGNORED_MASK;
        if (w.evictable_supported) {
            const rc = sysFanotifyMark(w.fan_fd, base_flags | FAN_MARK_EVICTABLE, mask, fd, null);
            if (rc == 0) return;
            w.evictable_supported = false;
        }
        _ = sysFanotifyMark(w.fan_fd, base_flags, mask, fd, null);
    }

    fn closeFd(_: *anyopaque, fd: i32) void {
        _ = c.close(fd);
    }

    fn scanFd(ctx: *anyopaque, fd: i32, deadline_ms: u32) ScanOutcome {
        const w: *LinuxWatcher = @ptrCast(@alignCast(ctx));
        return scanDescriptor(w.io, w.pipeline, fd, deadline_ms, &w.sig_buf);
    }
} else struct {
    pub const Error = error{UnsupportedOs};
};

// Tests -----------------------------------------------------------------------------------------

const testing = std.testing;
const Compiler = @import("../compile/compiler.zig").Compiler;
const builtin_rules = @import("../compile/builtin.zig");

const MockState = struct {
    io: Io,
    pipeline: *scan_mod.Pipeline,
    responses: std.ArrayList(Response) = .empty,
    ignore_fds: std.ArrayList(i32) = .empty,
    closed_fds: std.ArrayList(i32) = .empty,
    logs: std.ArrayList(EventLog) = .empty,
    force_timeout: bool = false,
    sig_buf: [128]u8 = undefined,
    gpa: std.mem.Allocator,

    fn deinit(m: *MockState) void {
        m.responses.deinit(m.gpa);
        m.ignore_fds.deinit(m.gpa);
        m.closed_fds.deinit(m.gpa);
        m.logs.deinit(m.gpa);
    }

    fn backend(m: *MockState) Backend {
        return .{
            .ctx = m,
            .write_response = writeResp,
            .add_ignore_mark = addIgnore,
            .close_fd = closeFd,
            .scan_fd = scanFd,
        };
    }

    fn writeResp(ctx: *anyopaque, resp: Response) !void {
        const m: *MockState = @ptrCast(@alignCast(ctx));
        try m.responses.append(m.gpa, resp);
    }

    fn addIgnore(ctx: *anyopaque, fd: i32, _: u64) void {
        const m: *MockState = @ptrCast(@alignCast(ctx));
        m.ignore_fds.append(m.gpa, fd) catch {};
    }

    fn closeFd(ctx: *anyopaque, fd: i32) void {
        const m: *MockState = @ptrCast(@alignCast(ctx));
        m.closed_fds.append(m.gpa, fd) catch {};
    }

    fn scanFd(ctx: *anyopaque, fd: i32, deadline_ms: u32) ScanOutcome {
        const m: *MockState = @ptrCast(@alignCast(ctx));
        if (m.force_timeout) return .timed_out;
        return scanDescriptor(m.io, m.pipeline, @intCast(fd), deadline_ms, &m.sig_buf);
    }

    fn logCb(ctx: ?*anyopaque, ev: EventLog) void {
        const m: *MockState = @ptrCast(@alignCast(ctx.?));
        m.logs.append(m.gpa, ev) catch {};
    }
};

test "fanotify LinuxWatcher decls compile cleanly on linux" {
    if (supported) {
        testing.refAllDecls(LinuxWatcher);
    }
}

test "fanotify denies EICAR execution, allows and caches clean binary, handles CLOSE_WRITE and excludes self" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "t.zavdb", .{ .db_version = 1 });

    var engine = try layerscan.Engine.open(gpa, io, tmp.dir, "t.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.bin", .data = builtin_rules.eicar });
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.bin", .data = "#!/bin/sh\necho hello world\n" });
    const f_eicar = try tmp.dir.openFile(io, "eicar.bin", .{});
    defer f_eicar.close(io);
    const f_clean = try tmp.dir.openFile(io, "clean.bin", .{});
    defer f_clean.close(io);

    var mock: MockState = .{ .io = io, .pipeline = pipeline, .gpa = gpa };
    defer mock.deinit();

    var proc: Processor = .{
        .opts = .{
            .deadline_ms = 200,
            .deadline_policy = .fail_open,
            .log_fn = MockState.logCb,
            .log_ctx = &mock,
        },
        .self_pid = 9999,
        .backend = mock.backend(),
    };

    // 1. Executing EICAR from a marked mount is denied (FAN_DENY), no ignore mark added.
    try proc.handleEvent(io, .{
        .event_len = FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(EventMetadata),
        .mask = FAN_OPEN_EXEC_PERM,
        .fd = f_eicar.handle,
        .pid = 4242,
    });
    try testing.expectEqual(@as(usize, 1), mock.responses.items.len);
    try testing.expectEqual(FAN_DENY, mock.responses.items[0].response);
    try testing.expectEqual(@as(usize, 0), mock.ignore_fds.items.len);
    try testing.expectEqual(@as(u64, 1), proc.stats.perm_denied.load(.monotonic));

    // 2. Executing a clean binary is allowed (FAN_ALLOW) and installs an ignore mark.
    try proc.handleEvent(io, .{
        .event_len = FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(EventMetadata),
        .mask = FAN_OPEN_EXEC_PERM,
        .fd = f_clean.handle,
        .pid = 4242,
    });
    try testing.expectEqual(@as(usize, 2), mock.responses.items.len);
    try testing.expectEqual(FAN_ALLOW, mock.responses.items[1].response);
    try testing.expectEqual(@as(usize, 1), mock.ignore_fds.items.len);
    try testing.expectEqual(@as(u64, 1), proc.stats.ignore_marks_added.load(.monotonic));

    // 3. Writing EICAR triggers an async FAN_CLOSE_WRITE scan (no perm response written).
    try proc.handleEvent(io, .{
        .event_len = FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(EventMetadata),
        .mask = FAN_CLOSE_WRITE,
        .fd = f_eicar.handle,
        .pid = 4242,
    });
    try testing.expectEqual(@as(usize, 2), mock.responses.items.len);
    try testing.expectEqual(@as(u64, 1), proc.stats.async_events.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), proc.stats.async_infected.load(.monotonic));

    // 4. Own PID is excluded immediately with FAN_ALLOW and never scanned.
    try proc.handleEvent(io, .{
        .event_len = FAN_EVENT_METADATA_LEN,
        .vers = 3,
        .reserved = 0,
        .metadata_len = @sizeOf(EventMetadata),
        .mask = FAN_OPEN_EXEC_PERM,
        .fd = f_eicar.handle,
        .pid = 9999,
    });
    try testing.expectEqual(@as(usize, 3), mock.responses.items.len);
    try testing.expectEqual(FAN_ALLOW, mock.responses.items[2].response);
    try testing.expectEqual(@as(u64, 1), proc.stats.excluded_self.load(.monotonic));
}

test "fanotify deadline expiry follows fail_open and fail_closed policies and logs timeouts" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "t.zavdb", .{ .db_version = 1 });

    var engine = try layerscan.Engine.open(gpa, io, tmp.dir, "t.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "slow.bin", .data = "hello slow file\n" });
    const f_slow = try tmp.dir.openFile(io, "slow.bin", .{});
    defer f_slow.close(io);

    // Fail-open policy -> FAN_ALLOW on deadline expiry.
    {
        var mock: MockState = .{ .io = io, .pipeline = pipeline, .gpa = gpa, .force_timeout = true };
        defer mock.deinit();
        var proc: Processor = .{
            .opts = .{ .deadline_ms = 200, .deadline_policy = .fail_open, .log_fn = MockState.logCb, .log_ctx = &mock },
            .self_pid = 1,
            .backend = mock.backend(),
        };
        const ev: EventMetadata = .{
            .event_len = FAN_EVENT_METADATA_LEN,
            .vers = 3,
            .reserved = 0,
            .metadata_len = @sizeOf(EventMetadata),
            .mask = FAN_OPEN_EXEC_PERM,
            .fd = f_slow.handle,
            .pid = 500,
        };
        _ = try proc.processBuffer(io, std.mem.asBytes(&ev));
        try testing.expectEqual(FAN_ALLOW, mock.responses.items[0].response);
        try testing.expectEqual(@as(u64, 1), proc.stats.deadline_exceeded.load(.monotonic));
        try testing.expectEqual(EventLog.Verdict.timeout_allow, mock.logs.items[0].verdict);
    }

    // Fail-closed policy -> FAN_DENY on deadline expiry.
    {
        var mock: MockState = .{ .io = io, .pipeline = pipeline, .gpa = gpa, .force_timeout = true };
        defer mock.deinit();
        var proc: Processor = .{
            .opts = .{ .deadline_ms = 200, .deadline_policy = .fail_closed, .log_fn = MockState.logCb, .log_ctx = &mock },
            .self_pid = 1,
            .backend = mock.backend(),
        };
        const ev: EventMetadata = .{
            .event_len = FAN_EVENT_METADATA_LEN,
            .vers = 3,
            .reserved = 0,
            .metadata_len = @sizeOf(EventMetadata),
            .mask = FAN_OPEN_EXEC_PERM,
            .fd = f_slow.handle,
            .pid = 500,
        };
        _ = try proc.processBuffer(io, std.mem.asBytes(&ev));
        try testing.expectEqual(FAN_DENY, mock.responses.items[0].response);
        try testing.expectEqual(@as(u64, 1), proc.stats.deadline_exceeded.load(.monotonic));
        try testing.expectEqual(EventLog.Verdict.timeout_deny, mock.logs.items[0].verdict);
    }
}
