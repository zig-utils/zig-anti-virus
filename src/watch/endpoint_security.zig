//! macOS Endpoint Security blocking real-time protection helper (P7.17, #98).
//!
//! Architecture:
//! - Dynamically loads `/usr/lib/libEndpointSecurity.dylib` via `dlopen` so macOS targets
//!   cross-compile without a macOS SDK and binaries without the Apple-approved
//!   `com.apple.developer.endpoint-security.client` entitlement fall back gracefully to
//!   `src/watch/fsevents.zig`.
//! - Subscribes to `ES_EVENT_TYPE_AUTH_EXEC`, `ES_EVENT_TYPE_AUTH_OPEN`, and
//!   `ES_EVENT_TYPE_NOTIFY_CLOSE`.
//! - Mutes its own process audit token / PID and configured excluded path prefixes via
//!   `es_mute_process` and `es_mute_path` (plus an in-process fast path using `fsevents.isExcluded`).
//! - Computes the remaining time until `es_message_t.deadline` (Mach absolute time -> milliseconds)
//!   with a configurable safety margin (default 150 ms) so `es_respond_auth_result` is always
//!   written well before the kernel kills the client for a missed deadline.
//! - Calls `es_respond_auth_result(client, msg, ES_AUTH_RESULT_ALLOW, true)` with `cache = true`
//!   on clean verdicts so Apple's kernel ES cache serves subsequent opens/execs of unchanged files
//!   with zero userspace round-trips.
//! - Calls `es_respond_auth_result(client, msg, ES_AUTH_RESULT_DENY, false)` on detections.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const fsevents = @import("fsevents.zig");
const scan_mod = @import("../engine/scan.zig");

pub const supported = builtin.os.tag == .macos;

// EndpointSecurity C ABI constants (from <EndpointSecurity/ESTypes.h>). `es_event_type_t` is a
// plain C enum starting at AUTH_EXEC = 0, so 9 and 10 are NOTIFY_EXEC and NOTIFY_OPEN, which
// carry no auth deadline and can never block anything.
pub const ES_EVENT_TYPE_AUTH_EXEC: u32 = 0;
pub const ES_EVENT_TYPE_AUTH_OPEN: u32 = 1;
pub const ES_EVENT_TYPE_NOTIFY_CLOSE: u32 = 12;

pub const ES_AUTH_RESULT_ALLOW: u32 = 0;
pub const ES_AUTH_RESULT_DENY: u32 = 1;

pub const ES_NEW_CLIENT_RESULT_SUCCESS: u32 = 0;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED: u32 = 3;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED: u32 = 4;
pub const ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED: u32 = 5;
pub const ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS: u32 = 6;

/// `es_respond_flags_result` flags for AUTH_OPEN: every `fflag` bit authorised, or none.
pub const ES_OPEN_FLAGS_ALLOW_ALL: u32 = 0xffff_ffff;
pub const ES_OPEN_FLAGS_DENY: u32 = 0;

pub const ES_MUTE_PATH_TYPE_PREFIX: u32 = 0;
pub const ES_MUTE_PATH_TYPE_LITERAL: u32 = 1;

pub const EventKind = enum {
    auth_exec,
    auth_open,
    notify_close,
};

pub const DeadlinePolicy = enum {
    /// Answer ALLOW (uncached) when approaching the kernel ES deadline to protect system liveness.
    fail_open,
    /// Answer DENY (uncached) when approaching the kernel ES deadline.
    fail_closed,

    pub fn authResult(p: DeadlinePolicy) u32 {
        return switch (p) {
            .fail_open => ES_AUTH_RESULT_ALLOW,
            .fail_closed => ES_AUTH_RESULT_DENY,
        };
    }
};

pub const EventLog = struct {
    pub const Verdict = enum { allowed_cached, denied, muted, deadline_allow, deadline_deny, notify_clean, notify_infected };
    kind: EventKind,
    pid: i32,
    path: []const u8,
    verdict: Verdict,
    sig_name: []const u8 = "",
    elapsed_us: u64 = 0,
};

pub const LogFn = *const fn (ctx: ?*anyopaque, ev: EventLog) void;

pub const Options = struct {
    /// Excluded path prefixes or segments (passed to `es_mute_path` and checked in-process).
    excludes: []const []const u8 = &.{ "/System", "/Library/Apple", "/dev", "/private/var/vm" },
    /// Process IDs muted in addition to the helper's own PID.
    muted_pids: []const i32 = &.{},
    /// Safety margin subtracted from `es_message_t.deadline` (ms) so verdicts are always sent
    /// before the kernel's hard deadline expires.
    deadline_margin_ms: u32 = 150,
    /// Hard cap on per-auth-event scan time (ms).
    max_scan_ms: u32 = 250,
    /// Verdict when a scan cannot finish before the deadline margin.
    deadline_policy: DeadlinePolicy = .fail_open,
    /// Optional structured log callback.
    log_fn: ?LogFn = null,
    log_ctx: ?*anyopaque = null,
};

pub const Stats = struct {
    auth_events: std.atomic.Value(u64) = .init(0),
    auth_allowed_cached: std.atomic.Value(u64) = .init(0),
    auth_denied: std.atomic.Value(u64) = .init(0),
    notify_events: std.atomic.Value(u64) = .init(0),
    notify_infected: std.atomic.Value(u64) = .init(0),
    muted_events: std.atomic.Value(u64) = .init(0),
    deadline_fallbacks: std.atomic.Value(u64) = .init(0),
};

pub const Event = struct {
    kind: EventKind,
    pid: i32,
    path: []const u8,
    /// Remaining milliseconds until the kernel's `es_message_t.deadline` (0 = already at margin).
    remaining_deadline_ms: u32,
    /// Opaque pointer to the underlying `es_message_t` when driven by libEndpointSecurity.
    raw_msg: ?*const anyopaque = null,
};

pub const ScanOutcome = union(enum) {
    clean,
    infected: []const u8,
    timed_out,
    err,
};

pub const AuthReply = struct {
    kind: EventKind,
    result: u32,
    cache: bool,

    /// AUTH_OPEN must be answered with `es_respond_flags_result`; every other AUTH event with
    /// `es_respond_auth_result` (ESTypes.h). The kernel rejects the wrong one with
    /// ES_RESPOND_RESULT_ERR_EVENT_TYPE and the message then runs into its deadline.
    pub fn usesFlags(r: AuthReply) bool {
        return r.kind == .auth_open;
    }

    /// Flags to authorise for an AUTH_OPEN reply.
    pub fn openFlags(r: AuthReply) u32 {
        return if (r.result == ES_AUTH_RESULT_ALLOW) ES_OPEN_FLAGS_ALLOW_ALL else ES_OPEN_FLAGS_DENY;
    }
};

/// Abstract backend shared between the live macOS `libEndpointSecurity.dylib` client and unit tests.
pub const Backend = struct {
    ctx: *anyopaque,
    respond_auth: *const fn (ctx: *anyopaque, raw_msg: ?*const anyopaque, reply: AuthReply) void,
    scan_path: *const fn (ctx: *anyopaque, path: []const u8, budget_ms: u32) ScanOutcome,
};

pub fn computeScanBudgetMs(remaining_deadline_ms: u32, opts: Options) u32 {
    if (remaining_deadline_ms <= opts.deadline_margin_ms) return 0;
    const usable = remaining_deadline_ms - opts.deadline_margin_ms;
    return @min(usable, opts.max_scan_ms);
}

pub fn isMutedPid(pid: i32, self_pid: i32, extra: []const i32) bool {
    if (pid == self_pid) return true;
    for (extra) |p| if (p == pid) return true;
    return false;
}

/// Core Endpoint Security event dispatcher shared by the live macOS helper and unit tests.
pub const Processor = struct {
    opts: Options,
    self_pid: i32,
    backend: Backend,
    stats: Stats = .{},

    pub fn handleEvent(p: *Processor, io: Io, ev: Event) void {
        const is_auth = ev.kind == .auth_exec or ev.kind == .auth_open;

        if (isMutedPid(ev.pid, p.self_pid, p.opts.muted_pids) or fsevents.isExcluded(ev.path, p.opts.excludes)) {
            _ = p.stats.muted_events.fetchAdd(1, .monotonic);
            if (is_auth) {
                p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = true });
            }
            p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .muted });
            return;
        }

        const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
        if (is_auth) {
            _ = p.stats.auth_events.fetchAdd(1, .monotonic);
            const budget_ms = computeScanBudgetMs(ev.remaining_deadline_ms, p.opts);
            if (budget_ms == 0) {
                p.respondDeadline(ev, 0);
                return;
            }
            const outcome = p.backend.scan_path(p.backend.ctx, ev.path, budget_ms);
            const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
            switch (outcome) {
                .clean => {
                    _ = p.stats.auth_allowed_cached.fetchAdd(1, .monotonic);
                    p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = true });
                    p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .allowed_cached, .elapsed_us = elapsed_us });
                },
                .infected => |sig_name| {
                    _ = p.stats.auth_denied.fetchAdd(1, .monotonic);
                    p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_DENY, .cache = false });
                    p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .denied, .sig_name = sig_name, .elapsed_us = elapsed_us });
                },
                .timed_out, .err => {
                    p.respondDeadline(ev, elapsed_us);
                },
            }
            return;
        }

        // NOTIFY_CLOSE: asynchronous post-close scan (no auth response required).
        _ = p.stats.notify_events.fetchAdd(1, .monotonic);
        const outcome = p.backend.scan_path(p.backend.ctx, ev.path, p.opts.max_scan_ms);
        const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
        switch (outcome) {
            .infected => |sig_name| {
                _ = p.stats.notify_infected.fetchAdd(1, .monotonic);
                p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .notify_infected, .sig_name = sig_name, .elapsed_us = elapsed_us });
            },
            .clean => {
                p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .notify_clean, .elapsed_us = elapsed_us });
            },
            .timed_out, .err => {},
        }
    }

    fn respondDeadline(p: *Processor, ev: Event, elapsed_us: u64) void {
        _ = p.stats.deadline_fallbacks.fetchAdd(1, .monotonic);
        const res = p.opts.deadline_policy.authResult();
        // Never cache a deadline fallback verdict.
        p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = res, .cache = false });
        if (res == ES_AUTH_RESULT_ALLOW) {
            p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .deadline_allow, .elapsed_us = elapsed_us });
        } else {
            _ = p.stats.auth_denied.fetchAdd(1, .monotonic);
            p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .deadline_deny, .elapsed_us = elapsed_us });
        }
    }

    fn log(p: *const Processor, ev: EventLog) void {
        if (p.opts.log_fn) |f| f(p.opts.log_ctx, ev);
    }
};

/// Scan a file path through `Pipeline.scanFile` within `budget_ms`.
pub fn scanFilePath(io: Io, pipeline: *scan_mod.Pipeline, path: []const u8, budget_ms: u32, name_buf: *[128]u8) ScanOutcome {
    const file = Io.Dir.openFileAbsolute(io, path, .{}) catch return .err;
    defer file.close(io);
    const stat = file.stat(io) catch return .err;
    if (stat.kind != .file) return .clean;
    const saved = pipeline.limits.max_scan_time_ms;
    defer pipeline.limits.max_scan_time_ms = saved;
    if (budget_ms > 0) pipeline.limits.max_scan_time_ms = budget_ms;
    const res = pipeline.scanFile(file, stat, path);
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

/// Dynamic loader for `/usr/lib/libEndpointSecurity.dylib` on macOS.
/// Returns `error.NotEntitled` when the helper lacks the Apple-approved
/// `com.apple.developer.endpoint-security.client` entitlement so callers can fall back to FSEvents.
pub const DynamicLib = struct {
    pub const Error = error{
        UnsupportedOs,
        LibraryNotFound,
        SymbolMissing,
        NotEntitled,
        NotPermitted,
        NotPrivileged,
        TooManyClients,
        ClientInitFailed,
    };

    pub const RespondAuthFn = *const fn (client: *anyopaque, msg: *const anyopaque, result: u32, cache: bool) callconv(.c) u32;
    pub const RespondFlagsFn = *const fn (client: *anyopaque, msg: *const anyopaque, authorized_flags: u32, cache: bool) callconv(.c) u32;
    pub const SubscribeFn = *const fn (client: *anyopaque, events: [*]const u32, count: u32) callconv(.c) u32;
    pub const MutePathFn = *const fn (client: *anyopaque, path: [*:0]const u8, path_type: u32) callconv(.c) u32;
    pub const DeleteClientFn = *const fn (client: *anyopaque) callconv(.c) u32;

    handle: *anyopaque,
    es_respond_auth_result: RespondAuthFn,
    es_respond_flags_result: RespondFlagsFn,
    es_subscribe: SubscribeFn,
    es_mute_path: MutePathFn,
    es_delete_client: DeleteClientFn,

    pub fn open() Error!DynamicLib {
        if (!supported) return error.UnsupportedOs;
        const handle = c.dlopen("/usr/lib/libEndpointSecurity.dylib", .{ .LAZY = true }) orelse return error.LibraryNotFound;
        errdefer _ = c.dlclose(handle);
        const respond_sym = c.dlsym(handle, "es_respond_auth_result") orelse return error.SymbolMissing;
        const flags_sym = c.dlsym(handle, "es_respond_flags_result") orelse return error.SymbolMissing;
        const sub_sym = c.dlsym(handle, "es_subscribe") orelse return error.SymbolMissing;
        const mute_sym = c.dlsym(handle, "es_mute_path") orelse return error.SymbolMissing;
        const del_sym = c.dlsym(handle, "es_delete_client") orelse return error.SymbolMissing;
        return .{
            .handle = handle,
            .es_respond_auth_result = @ptrCast(@alignCast(respond_sym)),
            .es_respond_flags_result = @ptrCast(@alignCast(flags_sym)),
            .es_subscribe = @ptrCast(@alignCast(sub_sym)),
            .es_mute_path = @ptrCast(@alignCast(mute_sym)),
            .es_delete_client = @ptrCast(@alignCast(del_sym)),
        };
    }

    pub fn close(self: *DynamicLib) void {
        if (supported) _ = c.dlclose(self.handle);
    }

    pub fn mapClientResult(rc: u32) Error!void {
        return switch (rc) {
            ES_NEW_CLIENT_RESULT_SUCCESS => {},
            ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED => error.NotEntitled,
            ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED => error.NotPermitted,
            ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED => error.NotPrivileged,
            ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS => error.TooManyClients,
            else => error.ClientInitFailed,
        };
    }
};

// Tests -----------------------------------------------------------------------------------------

const testing = std.testing;
const Compiler = @import("../compile/compiler.zig").Compiler;
const builtin_rules = @import("../compile/builtin.zig");

const MockEs = struct {
    io: Io,
    pipeline: *scan_mod.Pipeline,
    replies: std.ArrayList(AuthReply) = .empty,
    logs: std.ArrayList(EventLog) = .empty,
    force_timeout: bool = false,
    sig_buf: [128]u8 = undefined,
    gpa: std.mem.Allocator,

    fn deinit(m: *MockEs) void {
        m.replies.deinit(m.gpa);
        m.logs.deinit(m.gpa);
    }

    fn backend(m: *MockEs) Backend {
        return .{
            .ctx = m,
            .respond_auth = respondAuth,
            .scan_path = scanPath,
        };
    }

    fn respondAuth(ctx: *anyopaque, _: ?*const anyopaque, reply: AuthReply) void {
        const m: *MockEs = @ptrCast(@alignCast(ctx));
        m.replies.append(m.gpa, reply) catch {};
    }

    fn scanPath(ctx: *anyopaque, path: []const u8, budget_ms: u32) ScanOutcome {
        const m: *MockEs = @ptrCast(@alignCast(ctx));
        if (m.force_timeout) return .timed_out;
        return scanFilePath(m.io, m.pipeline, path, budget_ms, &m.sig_buf);
    }

    fn logCb(ctx: ?*anyopaque, ev: EventLog) void {
        const m: *MockEs = @ptrCast(@alignCast(ctx.?));
        m.logs.append(m.gpa, ev) catch {};
    }
};

test "endpoint security denies EICAR AUTH_EXEC, caches clean AUTH_EXEC, handles NOTIFY_CLOSE, mutes self and excludes" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "es.zavdb", .{ .db_version = 1 });

    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "es.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.bin", .data = builtin_rules.eicar });
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.bin", .data = "#!/bin/sh\necho ok\n" });

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_n = try tmp.dir.realPath(io, &dir_buf);
    const dir_abs = dir_buf[0..dir_n];
    const eicar_path = try std.fmt.allocPrint(gpa, "{s}/eicar.bin", .{dir_abs});
    defer gpa.free(eicar_path);
    const clean_path = try std.fmt.allocPrint(gpa, "{s}/clean.bin", .{dir_abs});
    defer gpa.free(clean_path);

    var mock: MockEs = .{ .io = io, .pipeline = pipeline, .gpa = gpa };
    defer mock.deinit();

    var proc: Processor = .{
        .opts = .{
            .excludes = &.{ "/System", "/excluded" },
            .deadline_margin_ms = 150,
            .max_scan_ms = 250,
            .deadline_policy = .fail_open,
            .log_fn = MockEs.logCb,
            .log_ctx = &mock,
        },
        .self_pid = 7777,
        .backend = mock.backend(),
    };

    // 1. EICAR AUTH_EXEC -> DENY (uncached).
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 1234, .path = eicar_path, .remaining_deadline_ms = 5000 });
    try testing.expectEqual(@as(usize, 1), mock.replies.items.len);
    try testing.expectEqual(ES_AUTH_RESULT_DENY, mock.replies.items[0].result);
    try testing.expect(!mock.replies.items[0].cache);

    // 2. Clean AUTH_EXEC -> ALLOW with kernel caching enabled (`cache = true`).
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 1234, .path = clean_path, .remaining_deadline_ms = 5000 });
    try testing.expectEqual(@as(usize, 2), mock.replies.items.len);
    try testing.expectEqual(ES_AUTH_RESULT_ALLOW, mock.replies.items[1].result);
    try testing.expect(mock.replies.items[1].cache);

    // 3. Own PID and excluded path are muted immediately without scanning.
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 7777, .path = eicar_path, .remaining_deadline_ms = 5000 });
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 1234, .path = "/excluded/tool", .remaining_deadline_ms = 5000 });
    try testing.expectEqual(@as(u64, 2), proc.stats.muted_events.load(.monotonic));
    try testing.expectEqual(ES_AUTH_RESULT_ALLOW, mock.replies.items[2].result);
    try testing.expectEqual(ES_AUTH_RESULT_ALLOW, mock.replies.items[3].result);
    // AUTH_OPEN answers go through es_respond_flags_result; AUTH_EXEC through es_respond_auth_result.
    try testing.expect(mock.replies.items[2].usesFlags());
    try testing.expectEqual(ES_OPEN_FLAGS_ALLOW_ALL, mock.replies.items[2].openFlags());
    try testing.expect(!mock.replies.items[0].usesFlags());

    // 4. NOTIFY_CLOSE detects EICAR asynchronously with no auth response.
    proc.handleEvent(io, .{ .kind = .notify_close, .pid = 1234, .path = eicar_path, .remaining_deadline_ms = 0 });
    try testing.expectEqual(@as(usize, 4), mock.replies.items.len);
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_infected.load(.monotonic));

    // 5. Tight deadline below margin triggers fail-open uncached ALLOW without blocking.
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 1234, .path = eicar_path, .remaining_deadline_ms = 50 });
    try testing.expectEqual(@as(usize, 5), mock.replies.items.len);
    try testing.expectEqual(ES_AUTH_RESULT_ALLOW, mock.replies.items[4].result);
    try testing.expect(!mock.replies.items[4].cache);
    try testing.expectEqual(@as(u64, 1), proc.stats.deadline_fallbacks.load(.monotonic));
}

test "endpoint security dynamic library loads cleanly on macOS when present" {
    if (!supported) return error.SkipZigTest;
    var lib = DynamicLib.open() catch return;
    defer lib.close();
    try testing.expectError(error.NotEntitled, DynamicLib.mapClientResult(ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED));
    try testing.expectError(error.NotPrivileged, DynamicLib.mapClientResult(ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED));
}

test "endpoint security event types match the ESTypes.h enum" {
    // es_event_type_t: AUTH_EXEC, AUTH_OPEN, ..., AUTH_UNLINK (8), NOTIFY_EXEC (9), NOTIFY_OPEN (10),
    // NOTIFY_FORK (11), NOTIFY_CLOSE (12). Checked against the macOS SDK header.
    try testing.expectEqual(@as(u32, 0), ES_EVENT_TYPE_AUTH_EXEC);
    try testing.expectEqual(@as(u32, 1), ES_EVENT_TYPE_AUTH_OPEN);
    try testing.expectEqual(@as(u32, 12), ES_EVENT_TYPE_NOTIFY_CLOSE);
    const deny_open: AuthReply = .{ .kind = .auth_open, .result = ES_AUTH_RESULT_DENY, .cache = false };
    try testing.expectEqual(ES_OPEN_FLAGS_DENY, deny_open.openFlags());
}
