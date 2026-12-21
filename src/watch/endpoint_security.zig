//! macOS Endpoint Security blocking real-time protection helper (P7.17, #98).
//!
//! Architecture:
//! - Dynamically loads `/usr/lib/libEndpointSecurity.dylib` via `dlopen` so macOS targets
//!   cross-compile without a macOS SDK and binaries without the Apple-approved
//!   `com.apple.developer.endpoint-security.client` entitlement fall back gracefully to
//!   `src/watch/fsevents.zig`.
//! - Subscribes to `ES_EVENT_TYPE_AUTH_EXEC`, `ES_EVENT_TYPE_AUTH_OPEN`, and
//!   `ES_EVENT_TYPE_NOTIFY_CLOSE`. Closes are queued to a `CloseWorker` thread so a slow scan never
//!   holds the serial handler queue that every AUTH reply goes through.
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
pub const ES_EVENT_TYPE_NOTIFY_MMAP: u32 = 20;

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

pub const ES_ACTION_TYPE_AUTH: u32 = 0;
pub const ES_ACTION_TYPE_NOTIFY: u32 = 1;

pub const ES_MUTE_PATH_TYPE_PREFIX: u32 = 0;
pub const ES_MUTE_PATH_TYPE_LITERAL: u32 = 1;
/// macOS 13+: match the path of the file an event is about, not the process's executable.
pub const ES_MUTE_PATH_TYPE_TARGET_PREFIX: u32 = 2;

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

/// Paths never scanned: the sealed system volume, Apple's own components, devices and swap.
pub const default_excludes = [_][]const u8{ "/System", "/Library/Apple", "/dev", "/private/var/vm" };

/// Executables whose every event is muted: Apple's framework daemons on the sealed system volume
/// (Spotlight's indexers, iCloud and the like), which read most new files and would otherwise be a
/// large share of all traffic. A decision about load, not trust in what they read: Finder, Safari,
/// Mail, Terminal and every other app that brings files in live elsewhere and stay checked, and an
/// exec always comes from launchd, xpcproxy or a shell, none of which are here.
pub const default_muted_process_prefixes = [_][]const u8{ "/System/Library/Frameworks/", "/System/Library/PrivateFrameworks/" };

pub const Options = struct {
    /// Excluded file path prefixes or segments: absolute prefixes are muted as event targets in
    /// the kernel (`ES_MUTE_PATH_TYPE_TARGET_PREFIX`), and all are checked in-process.
    excludes: []const []const u8 = &default_excludes,
    /// Executable path prefixes whose processes are muted for every event (`ES_MUTE_PATH_TYPE_PREFIX`).
    muted_process_prefixes: []const []const u8 = &default_muted_process_prefixes,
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
    /// AUTH events allowed uncached without a scan: file-provider placeholders whose contents are
    /// not on disk yet (see `openForScan`).
    auth_skipped: std.atomic.Value(u64) = .init(0),
    /// Modified-file closes not scanned because the close queue was full (see `CloseWorker`).
    notify_dropped: std.atomic.Value(u64) = .init(0),
    /// Modified-file closes merged into a close of the same path still waiting in the queue.
    notify_coalesced: std.atomic.Value(u64) = .init(0),
    /// Modified-file closes not scanned because the version they name was already cached clean,
    /// most often by an AUTH scan of a program that opened it inside the settle window.
    notify_cached: std.atomic.Value(u64) = .init(0),
    /// AUTH events answered from `VerdictCache` with no scan.
    verdict_cache_hits: std.atomic.Value(u64) = .init(0),
    /// AUTH scans of a regular file whose clean answer could not be kept: the bytes read were not
    /// the version the message named, the file is not on a local disk, or a limit depended on time.
    auth_uncached: std.atomic.Value(u64) = .init(0),
    /// AUTH opens of something other than a regular file, allowed from the message's own stat.
    auth_not_file: std.atomic.Value(u64) = .init(0),
    /// Write-only AUTH opens, allowed uncached with no scan: nothing is read through them, and
    /// the close after the write is scanned.
    auth_write_only: std.atomic.Value(u64) = .init(0),
    /// Clean versions `VerdictCache` let go of to keep another: a high rate next to few hits
    /// means the working set is larger than the table.
    verdict_cache_evictions: std.atomic.Value(u64) = .init(0),
    /// Microseconds spent scanning for AUTH answers, for closes, and in the ES handler as a
    /// whole: where the helper's CPU goes.
    auth_scan_us: std.atomic.Value(u64) = .init(0),
    close_scan_us: std.atomic.Value(u64) = .init(0),
    handler_us: std.atomic.Value(u64) = .init(0),
};

pub const Event = struct {
    kind: EventKind,
    pid: i32,
    path: []const u8,
    /// Remaining milliseconds until the kernel's `es_message_t.deadline` (0 = already at margin).
    remaining_deadline_ms: u32,
    /// Opaque pointer to the underlying `es_message_t` when driven by libEndpointSecurity.
    raw_msg: ?*const anyopaque = null,
    /// The version of the regular file the message names, from its own `es_file_t` stat.
    key: ?FileKey = null,
    /// The message's own stat says this is not a regular file (a directory, FIFO, socket or
    /// device): it has no contents to scan, and its type never changes.
    not_file: bool = false,
    /// For AUTH_OPEN: the open can read the file (`FREAD` in `fflag`). A write-only open, such
    /// as an append to a log or a truncate before a rewrite, cannot see what is there.
    reads: bool = true,
};

/// `FREAD` in an `es_event_open_t.fflag` (kernel `fflag` bits, as in <sys/fcntl.h>).
pub const FREAD: i32 = 0x1;

/// One version of one regular file: its device and inode, size, and modification and change
/// times. A write through a descriptor moves the change time, which no caller can set back, so a
/// later version never has the key of an earlier one. Writes through a shared mapping move it
/// only when the pages are written back; `VerdictCache` hears of those mappings instead.
pub const FileKey = struct {
    dev: i64,
    ino: u64,
    size: i64,
    mtime: [2]i64,
    ctime: [2]i64,

    pub fn eql(a: FileKey, b: FileKey) bool {
        return std.meta.eql(a, b);
    }

    /// The key of a regular file's stat, or null for anything else.
    pub fn of(st: *const c.Stat) ?FileKey {
        if (comptime !supported) return null;
        if (st.mode & c.S.IFMT != c.S.IFREG) return null;
        return .{
            .dev = st.dev,
            .ino = st.ino,
            .size = st.size,
            .mtime = .{ st.mtimespec.sec, st.mtimespec.nsec },
            .ctime = .{ st.ctimespec.sec, st.ctimespec.nsec },
        };
    }
};

/// Clean verdicts the helper keeps itself, by file version (`FileKey`).
///
/// The kernel's own AUTH cache holds an answer per executable and file, so every new program that
/// opens a file asks again, and a scan per ask was most of the helper's CPU. This cache answers
/// those in place. It is in memory only, set-associative, and evicts round-robin within a set.
///
/// An entry is a file version the helper read itself: inserted only when the descriptor it
/// scanned had the message's key before and after the read, on a local filesystem. A modified
/// close forgets the file. A shared writable mapping (`NOTIFY_MMAP`) can change the bytes before
/// the change time moves, so a mapped file is forgotten and held uncacheable while it stays in
/// the uncacheable table. The ES handler queue and the close lanes (which insert the versions
/// they scanned clean) share it under a spin lock held for a few compares.
pub const VerdictCache = struct {
    /// 512Ki entries of 16 bytes, 8 MiB: a soak of a busy developer machine pushed a version out
    /// for nearly every one kept in a 64Ki-entry table, so most files were read again at their
    /// next open.
    pub const sets = 131072;
    pub const ways = 4;
    const volatile_sets = 1024;

    /// A file (`id`, from device and inode) and one version of it (`version`, from the whole
    /// key), both SipHash under a key drawn at `init`. Nobody outside the helper knows the key,
    /// so nobody can pick a version that hashes like a cached one. An `id` of 0 is an empty way.
    const Entry = extern struct { id: u64, version: u64 };

    busy: std.atomic.Value(bool),
    key: [16]u8,
    entries: [sets][ways]Entry,
    next_way: [sets]u8,
    uncacheable: [volatile_sets][ways]u64,
    next_uncacheable: [volatile_sets]u8,

    /// An empty cache under a fresh random key. `vc` is large: allocate it, never build it on
    /// a stack.
    pub fn init(vc: *VerdictCache, io: Io) void {
        vc.busy = .init(false);
        io.random(&vc.key);
        vc.reset();
    }

    fn reset(vc: *VerdictCache) void {
        @memset(std.mem.asBytes(&vc.entries), 0);
        @memset(&vc.next_way, 0);
        @memset(std.mem.asBytes(&vc.uncacheable), 0);
        @memset(&vc.next_uncacheable, 0);
    }

    fn acquire(vc: *VerdictCache) void {
        while (vc.busy.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }

    fn release(vc: *VerdictCache) void {
        vc.busy.store(false, .release);
    }

    const Sip = std.crypto.auth.siphash.SipHash64(2, 4);

    fn idOf(vc: *const VerdictCache, k: FileKey) u64 {
        var buf: [17]u8 = undefined;
        buf[0] = 'i';
        std.mem.writeInt(i64, buf[1..9], k.dev, .little);
        std.mem.writeInt(u64, buf[9..17], k.ino, .little);
        return Sip.toInt(&buf, &vc.key) | 1;
    }

    fn versionOf(vc: *const VerdictCache, k: FileKey) u64 {
        var buf: [57]u8 = undefined;
        buf[0] = 'v';
        const fields = [_]i64{ k.dev, @bitCast(k.ino), k.size, k.mtime[0], k.mtime[1], k.ctime[0], k.ctime[1] };
        for (fields, 0..) |f, i| std.mem.writeInt(i64, buf[1 + 8 * i ..][0..8], f, .little);
        return Sip.toInt(&buf, &vc.key);
    }

    /// The set a file's versions live in.
    pub fn setOf(vc: *const VerdictCache, k: FileKey) usize {
        return @intCast(vc.idOf(k) % sets);
    }

    pub fn contains(vc: *VerdictCache, k: FileKey) bool {
        const id = vc.idOf(k);
        const version = vc.versionOf(k);
        vc.acquire();
        defer vc.release();
        for (vc.entries[id % sets]) |e| if (e.id == id and e.version == version) return true;
        return false;
    }

    /// Keep a clean version. True when that pushed out another file's clean version.
    pub fn insert(vc: *VerdictCache, k: FileKey) bool {
        const id = vc.idOf(k);
        const version = vc.versionOf(k);
        vc.acquire();
        defer vc.release();
        if (vc.isUncacheable(id)) return false;
        const set = id % sets;
        for (&vc.entries[set]) |*e| if (e.id == 0 or e.id == id) {
            e.* = .{ .id = id, .version = version };
            return false;
        };
        vc.entries[set][vc.next_way[set]] = .{ .id = id, .version = version };
        vc.next_way[set] = (vc.next_way[set] + 1) % ways;
        return true;
    }

    /// Drop every version of the file.
    pub fn forget(vc: *VerdictCache, k: FileKey) void {
        const id = vc.idOf(k);
        vc.acquire();
        defer vc.release();
        vc.forgetLocked(id);
    }

    fn forgetLocked(vc: *VerdictCache, id: u64) void {
        for (&vc.entries[id % sets]) |*e| if (e.id == id) {
            e.* = .{ .id = 0, .version = 0 };
        };
    }

    /// Forget the file and keep it out until the table needs its slot for another.
    pub fn markUncacheable(vc: *VerdictCache, k: FileKey) void {
        const id = vc.idOf(k);
        vc.acquire();
        defer vc.release();
        vc.forgetLocked(id);
        if (vc.isUncacheable(id)) return;
        const set = id % volatile_sets;
        vc.uncacheable[set][vc.next_uncacheable[set]] = id;
        vc.next_uncacheable[set] = (vc.next_uncacheable[set] + 1) % ways;
    }

    fn isUncacheable(vc: *const VerdictCache, id: u64) bool {
        for (vc.uncacheable[id % volatile_sets]) |x| if (x == id) return true;
        return false;
    }

    /// Drop every entry, keeping the key.
    pub fn clear(vc: *VerdictCache) void {
        vc.acquire();
        defer vc.release();
        vc.reset();
    }
};

pub const ScanOutcome = union(enum) {
    /// Clean. The key is the version read, when it can be cached: a regular file on a local
    /// filesystem whose descriptor kept one version through the scan.
    clean: ?FileKey,
    infected: []const u8,
    timed_out,
    err,
    /// Not scanned yet: a file-provider placeholder whose contents are not on disk.
    skipped,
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
    /// Clean verdicts by file version; null scans every AUTH event the kernel asks about.
    cache: ?*VerdictCache = null,

    /// The event comes from a muted process or names an excluded path: answered without a scan.
    pub fn ignores(p: *const Processor, ev: Event) bool {
        return isMutedPid(ev.pid, p.self_pid, p.opts.muted_pids) or fsevents.isExcluded(ev.path, p.opts.excludes);
    }

    pub fn handleEvent(p: *Processor, io: Io, ev: Event) void {
        const is_auth = ev.kind == .auth_exec or ev.kind == .auth_open;

        if (p.ignores(ev)) {
            _ = p.stats.muted_events.fetchAdd(1, .monotonic);
            if (is_auth) {
                p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = true });
            }
            p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .muted });
            return;
        }

        if (is_auth) {
            const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
            _ = p.stats.auth_events.fetchAdd(1, .monotonic);
            if (ev.not_file) {
                _ = p.stats.auth_not_file.fetchAdd(1, .monotonic);
                p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = true });
                return;
            }
            // Uncached, so the kernel asks again when this program opens it to read.
            if (ev.kind == .auth_open and !ev.reads) {
                _ = p.stats.auth_write_only.fetchAdd(1, .monotonic);
                p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = false });
                return;
            }
            if (p.cache) |vc| if (ev.key) |k| if (vc.contains(k)) {
                _ = p.stats.verdict_cache_hits.fetchAdd(1, .monotonic);
                p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = true });
                return;
            };
            const budget_ms = computeScanBudgetMs(ev.remaining_deadline_ms, p.opts);
            if (budget_ms == 0) {
                p.respondDeadline(ev, 0);
                return;
            }
            const outcome = p.backend.scan_path(p.backend.ctx, ev.path, budget_ms);
            const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
            _ = p.stats.auth_scan_us.fetchAdd(elapsed_us, .monotonic);
            switch (outcome) {
                .clean => |read| {
                    // Kept only when the bytes read are the version the message names.
                    if (p.cache) |vc| if (ev.key) |k| {
                        if (read != null and read.?.eql(k)) p.keep(vc, k) else _ = p.stats.auth_uncached.fetchAdd(1, .monotonic);
                    };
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
                // Allowed, never cached: a placeholder's contents can arrive later.
                .skipped => {
                    _ = p.stats.auth_skipped.fetchAdd(1, .monotonic);
                    p.backend.respond_auth(p.backend.ctx, ev.raw_msg, .{ .kind = ev.kind, .result = ES_AUTH_RESULT_ALLOW, .cache = false });
                },
            }
            return;
        }

        p.handleClose(io, ev, p.backend);
    }

    /// NOTIFY_CLOSE of a modified file: a scan after the fact, with no reply. `scanner` is the
    /// backend that reads it, a `CloseWorker` lane's own when closes run off the handler queue.
    /// A clean version is cached like an AUTH scan's, so the next open of a file just written
    /// (a build's output, a download) is not read a second time.
    pub fn handleClose(p: *Processor, io: Io, ev: Event, scanner: Backend) void {
        const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
        _ = p.stats.notify_events.fetchAdd(1, .monotonic);
        if (p.cache) |vc| if (ev.key) |k| if (vc.contains(k)) {
            _ = p.stats.notify_cached.fetchAdd(1, .monotonic);
            return;
        };
        const outcome = scanner.scan_path(scanner.ctx, ev.path, p.opts.max_scan_ms);
        const elapsed_us: u64 = @intCast(@max(0, @divFloor(Io.Clock.awake.now(io).toNanoseconds() - t0, 1000)));
        _ = p.stats.close_scan_us.fetchAdd(elapsed_us, .monotonic);
        switch (outcome) {
            .infected => |sig_name| {
                _ = p.stats.notify_infected.fetchAdd(1, .monotonic);
                p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .notify_infected, .sig_name = sig_name, .elapsed_us = elapsed_us });
            },
            .clean => |read| {
                if (p.cache) |vc| if (ev.key) |k| if (read) |r| if (r.eql(k)) p.keep(vc, k);
                p.log(.{ .kind = ev.kind, .pid = ev.pid, .path = ev.path, .verdict = .notify_clean, .elapsed_us = elapsed_us });
            },
            .timed_out, .err, .skipped => {},
        }
    }

    fn keep(p: *Processor, vc: *VerdictCache, k: FileKey) void {
        if (vc.insert(k)) _ = p.stats.verdict_cache_evictions.fetchAdd(1, .monotonic);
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

/// `SF_DATALESS` (<sys/stat.h>): the file's contents live with a file provider (iCloud Drive and
/// the like), and reading it first downloads them, which can take any amount of time.
pub const SF_DATALESS: u32 = 0x40000000;

const OpenForScan = union(enum) {
    /// The open descriptor and its own stat.
    file: struct { file: Io.File, st: c.Stat },
    /// Not a regular file (a directory, FIFO, socket or device): no contents to scan.
    not_file,
    /// A file-provider placeholder: its contents are not on disk yet.
    placeholder,
    err,
};

/// Open `path` for a scan without ever blocking the ES handler queue. Every AUTH message queued
/// behind a blocked open misses its deadline, and the kernel then kills the whole client. A plain
/// open blocks on a FIFO with no writer (the writer is the process waiting for this very reply),
/// can block on a device, and downloads a file-provider placeholder. So only a regular file whose
/// contents are on disk is opened, checked before the open and again on the descriptor, and the
/// open itself is O_NONBLOCK in case a FIFO is swapped in between the two.
fn openForScan(io: Io, path: []const u8) OpenForScan {
    if (comptime builtin.os.tag == .windows) {
        return .{ .file = .{ .file = Io.Dir.openFileAbsolute(io, path, .{}) catch return .err, .st = undefined } };
    }
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len >= buf.len) return .err;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    const z: [*:0]const u8 = buf[0..path.len :0];
    var st: c.Stat = undefined;
    if (c.stat(z, &st) != 0) return .err;
    if (classify(st)) |not_scannable| return not_scannable;
    const fd = c.open(z, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true });
    if (fd < 0) return .err;
    const swapped: ?OpenForScan = if (c.fstat(fd, &st) != 0) .err else classify(st);
    if (swapped) |not_scannable| {
        _ = c.close(fd);
        return not_scannable;
    }
    return .{ .file = .{ .file = .{ .handle = fd, .flags = .{ .nonblocking = false } }, .st = st } };
}

/// `struct statfs` (<sys/mount.h>, 64-bit inode layout), for its `f_flags`.
const StatFs = extern struct {
    bsize: u32,
    iosize: i32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    owner: u32,
    fs_type: u32,
    flags: u32,
    fssubtype: u32,
    fstypename: [16]u8,
    mntonname: [1024]u8,
    mntfromname: [1024]u8,
    flags_ext: u32,
    reserved: [7]u32,
};
const MNT_LOCAL: u32 = 0x00001000;
extern "c" fn fstatfs(fd: c.fd_t, buf: *StatFs) c_int;
extern "c" fn @"fstatfs$INODE64"(fd: c.fd_t, buf: *StatFs) c_int;

/// The descriptor is on a local filesystem, where every write to the file goes through this
/// kernel and moves its change time. A network filesystem can serve another machine's write
/// under the old attributes for a while.
fn onLocalFs(fd: c.fd_t) bool {
    if (comptime !supported) return false;
    var sfs: StatFs = undefined;
    const rc = if (comptime builtin.cpu.arch == .x86_64) @"fstatfs$INODE64"(fd, &sfs) else fstatfs(fd, &sfs);
    return rc == 0 and sfs.flags & MNT_LOCAL != 0;
}

/// The key a clean scan may be cached under: the descriptor's version before the read, if it was
/// still that version after it and the file is on a local filesystem.
fn readKey(fd: c.fd_t, before: *const c.Stat) ?FileKey {
    if (comptime !supported) return null;
    const k = FileKey.of(before) orelse return null;
    var after: c.Stat = undefined;
    if (c.fstat(fd, &after) != 0) return null;
    const k2 = FileKey.of(&after) orelse return null;
    if (!k.eql(k2) or !onLocalFs(fd)) return null;
    return k;
}

/// Null for a regular file whose contents are on disk; otherwise why it is not scanned.
fn classify(st: c.Stat) ?OpenForScan {
    if (st.mode & c.S.IFMT != c.S.IFREG) return .not_file;
    if (@hasField(c.Stat, "flags") and st.flags & SF_DATALESS != 0) return .placeholder;
    return null;
}

/// Scan a file path through `Pipeline.scanFile` within `budget_ms`.
pub fn scanFilePath(io: Io, pipeline: *scan_mod.Pipeline, path: []const u8, budget_ms: u32, name_buf: *[128]u8) ScanOutcome {
    const opened = switch (openForScan(io, path)) {
        .file => |f| f,
        // Clean, so cached: the kernel drops the entry if it changes, and opens of directories
        // are a large share of all AUTH_OPEN traffic.
        .not_file => return .{ .clean = null },
        .placeholder => return .skipped,
        .err => return .err,
    };
    const file = opened.file;
    defer file.close(io);
    const stat = file.stat(io) catch return .err;
    if (stat.kind != .file) return .{ .clean = null };
    const saved = pipeline.limits.max_scan_time_ms;
    defer pipeline.limits.max_scan_time_ms = saved;
    if (budget_ms > 0) pipeline.limits.max_scan_time_ms = budget_ms;
    const res = pipeline.scanFile(file, stat, path);
    switch (res.verdict) {
        .clean => return .{ .clean = if (comptime supported) readKey(file.handle, &opened.st) else null },
        .found => {
            const txt = res.nameText();
            const n = @min(txt.len, name_buf.len);
            @memcpy(name_buf[0..n], txt[0..n]);
            return .{ .infected = name_buf[0..n] };
        },
        .limited => {
            const ev = res.limitEvent();
            if (ev == .scan_time) return .timed_out;
            // A fixed limit (file size, archive depth or count) stops a scan of the same bytes at
            // the same place every time, so that answer is kept like a clean one and a large file
            // or archive is not read again on each open. A limit that depended on time, memory or
            // the file changing under the read says nothing about the next read.
            if (res.flags.environmental or ev == .memory) return .{ .clean = null };
            return .{ .clean = if (comptime supported) readKey(file.handle, &opened.st) else null };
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
    pub const NewClientFn = *const fn (client: *?*anyopaque, handler: *const anyopaque) callconv(.c) u32;
    pub const MuteProcessFn = *const fn (client: *anyopaque, audit_token: *const AuditToken) callconv(.c) u32;

    handle: *anyopaque,
    es_respond_auth_result: RespondAuthFn,
    es_respond_flags_result: RespondFlagsFn,
    es_subscribe: SubscribeFn,
    es_mute_path: MutePathFn,
    es_delete_client: DeleteClientFn,
    es_new_client: NewClientFn,
    es_mute_process: MuteProcessFn,

    pub fn open() Error!DynamicLib {
        if (!supported) return error.UnsupportedOs;
        const handle = c.dlopen("/usr/lib/libEndpointSecurity.dylib", .{ .LAZY = true }) orelse return error.LibraryNotFound;
        errdefer _ = c.dlclose(handle);
        const respond_sym = c.dlsym(handle, "es_respond_auth_result") orelse return error.SymbolMissing;
        const flags_sym = c.dlsym(handle, "es_respond_flags_result") orelse return error.SymbolMissing;
        const sub_sym = c.dlsym(handle, "es_subscribe") orelse return error.SymbolMissing;
        const mute_sym = c.dlsym(handle, "es_mute_path") orelse return error.SymbolMissing;
        const del_sym = c.dlsym(handle, "es_delete_client") orelse return error.SymbolMissing;
        const new_sym = c.dlsym(handle, "es_new_client") orelse return error.SymbolMissing;
        const mute_proc_sym = c.dlsym(handle, "es_mute_process") orelse return error.SymbolMissing;
        return .{
            .handle = handle,
            .es_respond_auth_result = @ptrCast(@alignCast(respond_sym)),
            .es_respond_flags_result = @ptrCast(@alignCast(flags_sym)),
            .es_subscribe = @ptrCast(@alignCast(sub_sym)),
            .es_mute_path = @ptrCast(@alignCast(mute_sym)),
            .es_delete_client = @ptrCast(@alignCast(del_sym)),
            .es_new_client = @ptrCast(@alignCast(new_sym)),
            .es_mute_process = @ptrCast(@alignCast(mute_proc_sym)),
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

// Live client -----------------------------------------------------------------------------------

/// `audit_token_t`: eight 32-bit words; the PID is word 5 (`audit_token_to_pid`).
pub const AuditToken = extern struct {
    val: [8]u32,

    pub fn pid(t: AuditToken) i32 {
        return @bitCast(t.val[5]);
    }
};

/// Leading fields of the ESMessageCore.h / ESMessage.h structs the helper reads. Only prefixes are
/// mirrored, and only through pointers the kernel hands us, so trailing fields added by later
/// message versions never matter. Offsets are pinned against the macOS SDK in the tests below.
pub const EsStringToken = extern struct {
    length: usize,
    data: ?[*]const u8,

    pub fn slice(t: EsStringToken) ?[]const u8 {
        const d = t.data orelse return null;
        return d[0..t.length];
    }
};

pub const EsFile = extern struct {
    path: EsStringToken,
    path_truncated: bool,
    stat: EsStat = std.mem.zeroes(EsStat),
};

/// `struct stat` inside `es_file_t`.
pub const EsStat = if (supported) c.Stat else extern struct { bytes: [144]u8 };

const PROT_WRITE: i32 = 0x02;
const MAP_SHARED: i32 = 0x0001;

pub const EsProcess = extern struct {
    audit_token: AuditToken,
    ppid: i32,
    original_ppid: i32,
    group_id: i32,
    session_id: i32,
    codesigning_flags: u32,
    is_platform_binary: bool,
    is_es_client: bool,
    cdhash: [20]u8,
    signing_id: EsStringToken,
    team_id: EsStringToken,
    executable: *const EsFile,
};

pub const EsMessage = extern struct {
    version: u32,
    time: extern struct { sec: i64, nsec: i64 },
    mach_time: u64,
    deadline: u64,
    process: *const EsProcess,
    seq_num: u64,
    action_type: u32,
    action: extern union {
        auth: [32]u8,
        notify: extern struct { result_type: u32, result: [32]u8 },
    },
    event_type: u32,
    event: extern union {
        exec: extern struct { target: *const EsProcess },
        open: extern struct { fflag: i32, file: *const EsFile },
        close: extern struct { modified: bool, target: *const EsFile },
        mmap: extern struct { protection: i32, max_protection: i32, flags: i32, file_pos: u64, source: *const EsFile },
    },
};

/// `mach_timebase_info_data_t`: Mach absolute ticks * numer / denom = nanoseconds.
pub const Timebase = extern struct {
    numer: u32 = 1,
    denom: u32 = 1,
};

/// Milliseconds left before `deadline` (Mach absolute time), 0 when it has already passed.
pub fn remainingDeadlineMs(deadline: u64, now: u64, tb: Timebase) u32 {
    if (deadline <= now or tb.denom == 0) return 0;
    const ns: u128 = @as(u128, deadline - now) * tb.numer / tb.denom;
    return @intCast(@min(ns / std.time.ns_per_ms, std.math.maxInt(u32)));
}

/// Map a kernel message onto a processor `Event`. Returns null for events the processor does not
/// handle: other event types, a missing path, and closes of files that were not modified (a
/// read-only close cannot have introduced anything new, and scanning every close on the system
/// would cost far more than it finds).
pub fn eventFromMessage(msg: *const EsMessage, now_mach: u64, tb: Timebase) ?Event {
    const kind: EventKind, const file: *const EsFile = switch (msg.event_type) {
        ES_EVENT_TYPE_AUTH_EXEC => .{ .auth_exec, msg.event.exec.target.executable },
        ES_EVENT_TYPE_AUTH_OPEN => .{ .auth_open, msg.event.open.file },
        ES_EVENT_TYPE_NOTIFY_CLOSE => blk: {
            if (!msg.event.close.modified) return null;
            break :blk .{ .notify_close, msg.event.close.target };
        },
        else => return null,
    };
    const path = file.path.slice() orelse return null;
    if (path.len == 0) return null;
    return .{
        .kind = kind,
        .pid = msg.process.audit_token.pid(),
        .path = path,
        .remaining_deadline_ms = if (kind == .notify_close) 0 else remainingDeadlineMs(msg.deadline, now_mach, tb),
        .raw_msg = msg,
        .key = if (comptime supported) FileKey.of(&file.stat) else null,
        .not_file = if (comptime supported) notFile(&file.stat) else false,
        .reads = kind != .auth_open or msg.event.open.fflag & FREAD != 0,
    };
}

/// The stat names a type other than a regular file. A stat with no type at all names nothing.
fn notFile(st: *const c.Stat) bool {
    const t = st.mode & c.S.IFMT;
    return t != 0 and t != c.S.IFREG;
}

/// A `NOTIFY_MMAP` that can write the file through shared pages: its key, else null.
pub fn writableMapping(msg: *const EsMessage) ?FileKey {
    if (comptime !supported) return null;
    if (msg.event_type != ES_EVENT_TYPE_NOTIFY_MMAP) return null;
    const m = msg.event.mmap;
    if (m.max_protection & PROT_WRITE == 0 or m.flags & MAP_SHARED == 0) return null;
    return FileKey.of(&m.source.stat);
}

/// libSystem pieces the live client needs, resolved at run time like libEndpointSecurity.
const SystemApi = struct {
    handle: *anyopaque,
    mach_absolute_time: *const fn () callconv(.c) u64,
    mach_timebase_info: *const fn (*Timebase) callconv(.c) c_int,
    task_info: *const fn (task: u32, flavor: c_int, info: *AuditToken, count: *u32) callconv(.c) c_int,
    mach_task_self: *const u32,
    global_block_isa: *const anyopaque,

    const TASK_AUDIT_TOKEN: c_int = 15;

    fn load() DynamicLib.Error!SystemApi {
        if (!supported) return error.UnsupportedOs;
        const handle = c.dlopen("/usr/lib/libSystem.B.dylib", .{ .LAZY = true }) orelse return error.LibraryNotFound;
        errdefer _ = c.dlclose(handle);
        return .{
            .handle = handle,
            .mach_absolute_time = @ptrCast(@alignCast(c.dlsym(handle, "mach_absolute_time") orelse return error.SymbolMissing)),
            .mach_timebase_info = @ptrCast(@alignCast(c.dlsym(handle, "mach_timebase_info") orelse return error.SymbolMissing)),
            .task_info = @ptrCast(@alignCast(c.dlsym(handle, "task_info") orelse return error.SymbolMissing)),
            .mach_task_self = @ptrCast(@alignCast(c.dlsym(handle, "mach_task_self_") orelse return error.SymbolMissing)),
            .global_block_isa = c.dlsym(handle, "_NSConcreteGlobalBlock") orelse return error.SymbolMissing,
        };
    }

    fn selfAuditToken(api: SystemApi) ?AuditToken {
        var token: AuditToken = .{ .val = @splat(0) };
        var count: u32 = 8;
        if (api.task_info(api.mach_task_self.*, TASK_AUDIT_TOKEN, &token, &count) != 0) return null;
        return token;
    }
};

/// A global (non-capturing) Clang block literal for `es_handler_block_t`. es_new_client takes a
/// block; Block_copy of a BLOCK_IS_GLOBAL literal returns it unchanged, so a static literal whose
/// `invoke` reads `live_instance` is a complete handler without an Objective-C compiler.
const HandlerBlock = extern struct {
    isa: ?*const anyopaque,
    flags: c_int,
    reserved: c_int = 0,
    invoke: *const fn (block: *const HandlerBlock, client: *anyopaque, msg: *const EsMessage) callconv(.c) void,
    descriptor: *const BlockDescriptor,
};
const BlockDescriptor = extern struct { reserved: c_ulong = 0, size: c_ulong };
const BLOCK_IS_GLOBAL: c_int = 1 << 28;
const handler_descriptor: BlockDescriptor = .{ .size = @sizeOf(HandlerBlock) };
var handler_block: HandlerBlock = .{ .isa = null, .flags = BLOCK_IS_GLOBAL, .invoke = handlerInvoke, .descriptor = &handler_descriptor };
/// One ES client per process: the handler block has no captures, so it finds the client here.
var live_instance: ?*LiveClient = null;

fn handlerInvoke(_: *const HandlerBlock, _: *anyopaque, msg: *const EsMessage) callconv(.c) void {
    const live = live_instance orelse return;
    live.dispatch(msg);
}

/// Scans of modified files after they close, on threads and pipelines of their own.
///
/// The ES handler queue is serial. A close scan done on it (up to `max_scan_ms` each) holds every
/// AUTH message queued behind it, and a busy build or download pushes one of them past its kernel
/// deadline, which gets the whole client killed. The handler only copies the path into this
/// bounded queue, which `max_lanes` threads drain, each scanning through a pipeline of its own.
///
/// A close of a path still waiting in the queue is merged into it (`notify_coalesced`): the scan
/// reads the file as it is when it starts, so one scan covers both. When the queue is full the
/// close is dropped and counted (`notify_dropped`), never waited for: a close needs no reply, and
/// the file is still scanned at its next open or exec.
///
/// A queued close waits `settle_ms` after the first close of its path before it is scanned. A
/// database, log or cache rewritten many times a second is then scanned once per window, not
/// once per close, and a temporary file removed within the window costs a failed open. The
/// window delays detection at write time only; AUTH answers are unaffected.
pub const CloseWorker = struct {
    pub const capacity = 4096;
    pub const max_lanes = 4;
    /// Past this many queued closes the lanes stop waiting out the settle window, so a burst of
    /// new files (a checkout, a build) is scanned as it comes rather than overflowing the queue.
    pub const pressure = capacity / 2;
    /// A large file waits longer: one more millisecond per `settle_bytes_per_ms` bytes (a second
    /// per MiB), up to `max_settle_ms`. Logs and databases of tens of megabytes rewritten every
    /// few seconds were otherwise most of the close lanes' work. Only the scan after the fact
    /// waits: an open that reads a version not yet scanned is still scanned before it is answered.
    pub const settle_bytes_per_ms = 1024;
    pub const max_settle_ms = 300_000;

    pub const Push = enum { queued, coalesced, dropped };

    const Slot = struct {
        hash: u64,
        pid: i32,
        /// The version the newest close named, which a clean scan of it may be cached under.
        key: ?FileKey,
        len: usize,
        path: [std.fs.max_path_bytes]u8,
    };

    /// One draining thread and the pipeline it scans with.
    const Lane = struct {
        worker: *CloseWorker,
        pipeline: *scan_mod.Pipeline,
        sig_buf: [128]u8 = undefined,
        thread: ?std.Thread = null,

        fn backend(lane: *Lane) Backend {
            return .{ .ctx = lane, .respond_auth = noReply, .scan_path = scan };
        }
    };

    io: Io,
    settle_ns: i96 = 0,
    processor: ?*Processor = null,
    lanes: [max_lanes]Lane = undefined,
    lane_count: usize = 0,
    lock: Io.Mutex = .init,
    ready: Io.Condition = .init,
    slots: [capacity]Slot = undefined,
    /// When the lanes may scan each slot (awake clock, nanoseconds): its first close plus its
    /// window. Apart from `slots` so finding the next one due reads 64 KiB, not 4 MiB.
    due: [capacity]i96 = undefined,
    head: usize = 0,
    queued: usize = 0,
    closing: bool = false,

    /// A worker that scans with one lane per pipeline (at most `max_lanes`), each close at least
    /// `settle_ms` after its path's first queued close.
    pub fn init(w: *CloseWorker, io: Io, pipelines: []const *scan_mod.Pipeline, settle_ms: u32) void {
        w.* = .{ .io = io, .settle_ns = @as(i96, settle_ms) * std.time.ns_per_ms };
        for (pipelines[0..@min(pipelines.len, max_lanes)]) |pl| {
            w.lanes[w.lane_count] = .{ .worker = w, .pipeline = pl };
            w.lane_count += 1;
        }
    }

    pub fn start(w: *CloseWorker, processor: *Processor) std.Thread.SpawnError!void {
        w.processor = processor;
        errdefer w.stop();
        for (w.lanes[0..w.lane_count]) |*lane| lane.thread = try std.Thread.spawn(.{}, run, .{lane});
    }

    /// Finish the scans in hand, drop what is still queued, and join the threads.
    pub fn stop(w: *CloseWorker) void {
        w.lock.lockUncancelable(w.io);
        w.closing = true;
        w.lock.unlock(w.io);
        w.ready.broadcast(w.io);
        for (w.lanes[0..w.lane_count]) |*lane| if (lane.thread) |t| {
            t.join();
            lane.thread = null;
        };
    }

    /// Queue a close for scanning, or merge it into a queued close of the same path. Dropped when
    /// the queue is full, the worker is stopping, or the path cannot be held.
    pub fn push(w: *CloseWorker, pid: i32, path: []const u8, key: ?FileKey) Push {
        if (path.len > std.fs.max_path_bytes) return .dropped;
        const hash = std.hash.Wyhash.hash(0, path);
        w.lock.lockUncancelable(w.io);
        if (w.closing) {
            w.lock.unlock(w.io);
            return .dropped;
        }
        for (0..w.queued) |i| {
            const slot = &w.slots[(w.head + i) % capacity];
            if (slot.hash == hash and std.mem.eql(u8, slot.path[0..slot.len], path)) {
                slot.pid = pid;
                slot.key = key;
                w.lock.unlock(w.io);
                return .coalesced;
            }
        }
        if (w.queued == capacity) {
            w.lock.unlock(w.io);
            return .dropped;
        }
        const slot = &w.slots[(w.head + w.queued) % capacity];
        slot.hash = hash;
        slot.pid = pid;
        w.due[(w.head + w.queued) % capacity] = Io.Clock.awake.now(w.io).toNanoseconds() + w.settleFor(key);
        slot.key = key;
        slot.len = path.len;
        @memcpy(slot.path[0..path.len], path);
        w.queued += 1;
        w.lock.unlock(w.io);
        w.ready.signal(w.io);
        return .queued;
    }

    fn run(lane: *Lane) void {
        const w = lane.worker;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        while (true) {
            w.lock.lockUncancelable(w.io);
            while (w.queued == 0 and !w.closing) w.ready.waitUncancelable(w.io, &w.lock);
            if (w.closing) {
                w.lock.unlock(w.io);
                return;
            }
            // Under pressure the oldest goes first, due or not. Otherwise the first one due; a
            // merge keeps a slot's first due time, so no close waits past its own window.
            const at = if (w.queued >= pressure) w.head else w.nextDue() orelse {
                w.ready.waitTimeout(w.io, &w.lock, .{ .deadline = .{ .raw = .fromNanoseconds(w.earliestDue()), .clock = .awake } }) catch {};
                w.lock.unlock(w.io);
                continue;
            };
            const slot = &w.slots[at];
            const pid = slot.pid;
            const key = slot.key;
            const len = slot.len;
            @memcpy(path_buf[0..len], slot.path[0..len]);
            // The head fills the hole, so the queue stays one run from `head`.
            if (at != w.head) {
                w.slots[at] = w.slots[w.head];
                w.due[at] = w.due[w.head];
            }
            w.head = (w.head + 1) % capacity;
            w.queued -= 1;
            w.lock.unlock(w.io);
            const proc = w.processor orelse continue;
            proc.handleClose(w.io, .{ .kind = .notify_close, .pid = pid, .path = path_buf[0..len], .remaining_deadline_ms = 0, .key = key }, lane.backend());
        }
    }

    /// The window for a close naming `key`: the base window, longer for a large file.
    fn settleFor(w: *const CloseWorker, key: ?FileKey) i96 {
        if (w.settle_ns == 0) return 0;
        const size: u64 = if (key) |k| @intCast(@max(0, k.size)) else 0;
        const by_size: i96 = @as(i96, @min(size / settle_bytes_per_ms, max_settle_ms)) * std.time.ns_per_ms;
        return @max(w.settle_ns, by_size);
    }

    /// The oldest queued slot that is due now, under `lock`.
    fn nextDue(w: *const CloseWorker) ?usize {
        const now = Io.Clock.awake.now(w.io).toNanoseconds();
        for (0..w.queued) |i| {
            const at = (w.head + i) % capacity;
            if (w.due[at] <= now) return at;
        }
        return null;
    }

    fn earliestDue(w: *const CloseWorker) i96 {
        var min: i96 = std.math.maxInt(i96);
        for (0..w.queued) |i| min = @min(min, w.due[(w.head + i) % capacity]);
        return min;
    }

    fn scan(ctx: *anyopaque, path: []const u8, budget_ms: u32) ScanOutcome {
        const lane: *Lane = @ptrCast(@alignCast(ctx));
        return scanFilePath(lane.worker.io, lane.pipeline, path, budget_ms, &lane.sig_buf);
    }

    fn noReply(_: *anyopaque, _: ?*const anyopaque, _: AuthReply) void {}
};

/// The live libEndpointSecurity client: subscribes to AUTH_EXEC, AUTH_OPEN and NOTIFY_CLOSE,
/// answers each AUTH message through `Processor`, and mutes its own process so its own scan reads
/// never come back to its serial handler queue (which would deadlock it into a missed deadline).
/// With a `close_worker`, closes are only queued here and scanned on the worker's thread.
pub const LiveClient = struct {
    lib: DynamicLib,
    sys: SystemApi,
    io: Io,
    pipeline: *scan_mod.Pipeline,
    timebase: Timebase = .{},
    client: ?*anyopaque = null,
    processor: ?*Processor = null,
    close_worker: ?*CloseWorker = null,
    sig_buf: [128]u8 = undefined,

    pub const events = [_]u32{ ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_MMAP };

    pub fn init(io: Io, pipeline: *scan_mod.Pipeline) DynamicLib.Error!LiveClient {
        var lib = try DynamicLib.open();
        errdefer lib.close();
        const sys = try SystemApi.load();
        var tb: Timebase = .{};
        if (sys.mach_timebase_info(&tb) != 0) tb = .{};
        return .{ .lib = lib, .sys = sys, .io = io, .pipeline = pipeline, .timebase = tb };
    }

    pub fn deinit(self: *LiveClient) void {
        self.stop();
        _ = c.dlclose(self.sys.handle);
        self.lib.close();
    }

    /// The backend a `Processor` uses to reply and scan through this client.
    pub fn backend(self: *LiveClient) Backend {
        return .{ .ctx = self, .respond_auth = respond, .scan_path = scan };
    }

    /// Create the ES client and subscribe. Fails with `error.NotEntitled` without Apple's
    /// entitlement and `error.NotPrivileged` when not running as root; callers fall back to FSEvents.
    pub fn start(self: *LiveClient, processor: *Processor) DynamicLib.Error!void {
        if (live_instance != null) return error.TooManyClients;
        self.processor = processor;
        handler_block.isa = self.sys.global_block_isa;
        live_instance = self;
        errdefer live_instance = null;

        var client: ?*anyopaque = null;
        try DynamicLib.mapClientResult(self.lib.es_new_client(&client, &handler_block));
        const cl = client orelse return error.ClientInitFailed;
        errdefer _ = self.lib.es_delete_client(cl);
        // Messages arrive on the handler queue as soon as es_subscribe takes effect, before it
        // returns, and `respond` needs the client to answer them. Set after subscribing, a message
        // in that window went unanswered and the kernel killed the client at its deadline.
        self.client = cl;
        errdefer self.client = null;

        if (self.sys.selfAuditToken()) |token| _ = self.lib.es_mute_process(cl, &token);
        // A PREFIX mute matches the process's executable, and a TARGET_PREFIX mute the file the
        // event names. Excludes are files: muted as processes, they silenced every program under
        // them and still let the files' own events through. Before macOS 13 the target mute is
        // refused and the in-process check in `Processor.ignores` drops those events instead.
        for (processor.opts.muted_process_prefixes) |prefix| self.mutePath(cl, prefix, ES_MUTE_PATH_TYPE_PREFIX);
        for (processor.opts.excludes) |prefix| self.mutePath(cl, prefix, ES_MUTE_PATH_TYPE_TARGET_PREFIX);
        if (self.lib.es_subscribe(cl, &events, events.len) != 0) return error.ClientInitFailed;
    }

    fn mutePath(self: *LiveClient, cl: *anyopaque, prefix: []const u8, path_type: u32) void {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        if (prefix.len == 0 or prefix[0] != '/' or prefix.len >= buf.len) return;
        @memcpy(buf[0..prefix.len], prefix);
        buf[prefix.len] = 0;
        _ = self.lib.es_mute_path(cl, buf[0..prefix.len :0], path_type);
    }

    pub fn stop(self: *LiveClient) void {
        if (self.client) |cl| _ = self.lib.es_delete_client(cl);
        self.client = null;
        if (live_instance == self) live_instance = null;
    }

    fn dispatch(self: *LiveClient, msg: *const EsMessage) void {
        const proc = self.processor orelse return;
        const t0: i96 = Io.Clock.awake.now(self.io).toNanoseconds();
        defer _ = proc.stats.handler_us.fetchAdd(@intCast(@max(0, @divFloor(Io.Clock.awake.now(self.io).toNanoseconds() - t0, 1000))), .monotonic);
        if (msg.event_type == ES_EVENT_TYPE_NOTIFY_MMAP) {
            if (proc.cache) |vc| if (writableMapping(msg)) |k| vc.markUncacheable(k);
            return;
        }
        if (eventFromMessage(msg, self.sys.mach_absolute_time(), self.timebase)) |ev| {
            // A modified file's cached verdict is for a version it no longer is.
            if (ev.kind == .notify_close) if (proc.cache) |vc| if (ev.key) |k| vc.forget(k);
            if (ev.kind == .notify_close) if (self.close_worker) |worker| {
                // Filtered here, so closes that would never be scanned take no queue slot.
                if (proc.ignores(ev)) {
                    _ = proc.stats.muted_events.fetchAdd(1, .monotonic);
                    return;
                }
                switch (worker.push(ev.pid, ev.path, ev.key)) {
                    .queued => {},
                    .coalesced => _ = proc.stats.notify_coalesced.fetchAdd(1, .monotonic),
                    .dropped => _ = proc.stats.notify_dropped.fetchAdd(1, .monotonic),
                }
                return;
            };
            proc.handleEvent(self.io, ev);
            return;
        }
        // An AUTH message the processor cannot use (no path) still needs an answer, never cached.
        if (msg.action_type == ES_ACTION_TYPE_AUTH) {
            const kind: EventKind = if (msg.event_type == ES_EVENT_TYPE_AUTH_OPEN) .auth_open else .auth_exec;
            respond(self, msg, .{ .kind = kind, .result = ES_AUTH_RESULT_ALLOW, .cache = false });
        }
    }

    fn respond(ctx: *anyopaque, raw_msg: ?*const anyopaque, reply: AuthReply) void {
        const self: *LiveClient = @ptrCast(@alignCast(ctx));
        const cl = self.client orelse return;
        const msg = raw_msg orelse return;
        if (reply.usesFlags()) {
            _ = self.lib.es_respond_flags_result(cl, msg, reply.openFlags(), reply.cache);
        } else {
            _ = self.lib.es_respond_auth_result(cl, msg, reply.result, reply.cache);
        }
    }

    fn scan(ctx: *anyopaque, path: []const u8, budget_ms: u32) ScanOutcome {
        const self: *LiveClient = @ptrCast(@alignCast(ctx));
        return scanFilePath(self.io, self.pipeline, path, budget_ms, &self.sig_buf);
    }
};

// Records -----------------------------------------------------------------------------------------

/// One JSON line per handled event, the format `zav-es-helper` appends to its event log. Deadline
/// fallbacks (`deadline_allow`, `deadline_deny`) are the missed-deadline record Guardian surfaces.
pub fn writeEventJson(w: *Io.Writer, ev: EventLog, unix_ms: i64) Io.Writer.Error!void {
    try std.json.Stringify.value(.{
        .ts = unix_ms,
        .kind = ev.kind,
        .pid = ev.pid,
        .path = ev.path,
        .verdict = ev.verdict,
        .signature = if (ev.sig_name.len > 0) ev.sig_name else null,
        .elapsed_us = ev.elapsed_us,
    }, .{}, w);
    try w.writeByte('\n');
}

pub const HelperState = enum { running, not_entitled, not_privileged, not_permitted, unsupported, failed };

pub fn stateForError(err: DynamicLib.Error) HelperState {
    return switch (err) {
        error.NotEntitled => .not_entitled,
        error.NotPrivileged => .not_privileged,
        error.NotPermitted => .not_permitted,
        error.UnsupportedOs, error.LibraryNotFound => .unsupported,
        else => .failed,
    };
}

/// The helper's status document: its state and the processor counters, rewritten periodically.
pub fn writeStatusJson(w: *Io.Writer, state: HelperState, detail: ?[]const u8, pid: i32, started_ms: i64, now_ms: i64, stats: *const Stats) Io.Writer.Error!void {
    try std.json.Stringify.value(.{
        .state = state,
        .detail = detail,
        .pid = pid,
        .started_at = started_ms,
        .updated_at = now_ms,
        .auth_events = stats.auth_events.load(.monotonic),
        .allowed_cached = stats.auth_allowed_cached.load(.monotonic),
        .denied = stats.auth_denied.load(.monotonic),
        .deadline_fallbacks = stats.deadline_fallbacks.load(.monotonic),
        .muted = stats.muted_events.load(.monotonic),
        .notify_events = stats.notify_events.load(.monotonic),
        .notify_infected = stats.notify_infected.load(.monotonic),
        .skipped = stats.auth_skipped.load(.monotonic),
        .notify_dropped = stats.notify_dropped.load(.monotonic),
        .notify_coalesced = stats.notify_coalesced.load(.monotonic),
        .notify_cached = stats.notify_cached.load(.monotonic),
        .verdict_cache_hits = stats.verdict_cache_hits.load(.monotonic),
        .auth_uncached = stats.auth_uncached.load(.monotonic),
        .auth_not_file = stats.auth_not_file.load(.monotonic),
        .auth_write_only = stats.auth_write_only.load(.monotonic),
        .verdict_cache_evictions = stats.verdict_cache_evictions.load(.monotonic),
        .auth_scan_us = stats.auth_scan_us.load(.monotonic),
        .close_scan_us = stats.close_scan_us.load(.monotonic),
        .handler_us = stats.handler_us.load(.monotonic),
    }, .{}, w);
    try w.writeByte('\n');
}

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
    force_skip: bool = false,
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
        if (m.force_skip) return .skipped;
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

test "endpoint security message mirrors match the macOS SDK offsets" {
    // From offsetof() in a C program built against <EndpointSecurity/EndpointSecurity.h>.
    try testing.expectEqual(@as(usize, 32), @offsetOf(EsMessage, "deadline"));
    try testing.expectEqual(@as(usize, 40), @offsetOf(EsMessage, "process"));
    try testing.expectEqual(@as(usize, 56), @offsetOf(EsMessage, "action_type"));
    try testing.expectEqual(@as(usize, 96), @offsetOf(EsMessage, "event_type"));
    try testing.expectEqual(@as(usize, 104), @offsetOf(EsMessage, "event"));
    try testing.expectEqual(@as(usize, 80), @offsetOf(EsProcess, "signing_id"));
    try testing.expectEqual(@as(usize, 112), @offsetOf(EsProcess, "executable"));
    try testing.expectEqual(@as(usize, 0), @offsetOf(EsFile, "path"));
    const Ev = @FieldType(EsMessage, "event");
    try testing.expectEqual(@as(usize, 8), @offsetOf(@FieldType(Ev, "open"), "file"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(@FieldType(Ev, "close"), "target"));
    try testing.expectEqual(@as(usize, 32), @sizeOf(HandlerBlock));
}

test "endpoint security translates kernel messages into processor events" {
    const exe_path = "/tmp/payload";
    const file: EsFile = .{ .path = .{ .length = exe_path.len, .data = exe_path.ptr }, .path_truncated = false };
    var token: AuditToken = .{ .val = @splat(0) };
    token.val[5] = 4242;
    const proc: EsProcess = .{
        .audit_token = token,
        .ppid = 1,
        .original_ppid = 1,
        .group_id = 0,
        .session_id = 0,
        .codesigning_flags = 0,
        .is_platform_binary = false,
        .is_es_client = false,
        .cdhash = @splat(0),
        .signing_id = .{ .length = 0, .data = null },
        .team_id = .{ .length = 0, .data = null },
        .executable = &file,
    };
    // Mach ticks of 125/3 ns (Apple silicon): 3_000_000 ticks = 125 ms.
    const tb: Timebase = .{ .numer = 125, .denom = 3 };
    var msg = std.mem.zeroes(EsMessage);
    msg.process = &proc;
    msg.deadline = 10_000_000;
    msg.action_type = ES_ACTION_TYPE_AUTH;

    msg.event_type = ES_EVENT_TYPE_AUTH_EXEC;
    msg.event = .{ .exec = .{ .target = &proc } };
    const exec_ev = eventFromMessage(&msg, 7_000_000, tb).?;
    try testing.expectEqual(EventKind.auth_exec, exec_ev.kind);
    try testing.expectEqual(@as(i32, 4242), exec_ev.pid);
    try testing.expectEqualStrings(exe_path, exec_ev.path);
    try testing.expectEqual(@as(u32, 125), exec_ev.remaining_deadline_ms);

    msg.event_type = ES_EVENT_TYPE_AUTH_OPEN;
    msg.event = .{ .open = .{ .fflag = 1, .file = &file } };
    try testing.expectEqual(EventKind.auth_open, eventFromMessage(&msg, 7_000_000, tb).?.kind);
    try testing.expectEqual(@as(u32, 0), eventFromMessage(&msg, 11_000_000, tb).?.remaining_deadline_ms);
    try testing.expect(!eventFromMessage(&msg, 7_000_000, tb).?.not_file);
    try testing.expect(eventFromMessage(&msg, 7_000_000, tb).?.reads);
    msg.event = .{ .open = .{ .fflag = 0x2 | 0x8, .file = &file } }; // FWRITE | FAPPEND
    try testing.expect(!eventFromMessage(&msg, 7_000_000, tb).?.reads);
    msg.event = .{ .open = .{ .fflag = 0x3, .file = &file } }; // FREAD | FWRITE
    try testing.expect(eventFromMessage(&msg, 7_000_000, tb).?.reads);
    msg.event = .{ .open = .{ .fflag = 1, .file = &file } };
    if (supported) {
        var dir = file;
        dir.stat.mode = c.S.IFDIR | 0o755;
        msg.event = .{ .open = .{ .fflag = 1, .file = &dir } };
        const dir_ev = eventFromMessage(&msg, 7_000_000, tb).?;
        try testing.expect(dir_ev.not_file and dir_ev.key == null);
        var reg = file;
        reg.stat.mode = c.S.IFREG | 0o644;
        msg.event = .{ .open = .{ .fflag = 1, .file = &reg } };
        const reg_ev = eventFromMessage(&msg, 7_000_000, tb).?;
        try testing.expect(!reg_ev.not_file and reg_ev.key != null);
        msg.event = .{ .open = .{ .fflag = 1, .file = &file } };
    }

    msg.action_type = ES_ACTION_TYPE_NOTIFY;
    msg.event_type = ES_EVENT_TYPE_NOTIFY_CLOSE;
    msg.event = .{ .close = .{ .modified = false, .target = &file } };
    try testing.expect(eventFromMessage(&msg, 0, tb) == null);
    msg.event = .{ .close = .{ .modified = true, .target = &file } };
    try testing.expectEqual(EventKind.notify_close, eventFromMessage(&msg, 0, tb).?.kind);

    msg.event_type = 9; // NOTIFY_EXEC: not handled.
    try testing.expect(eventFromMessage(&msg, 0, tb) == null);
}

test "endpoint security live client refuses cleanly without the entitlement" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "live.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "live.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    var live = LiveClient.init(io, pipeline) catch return error.SkipZigTest;
    defer live.deinit();
    try testing.expect(live.timebase.denom != 0);
    var proc: Processor = .{ .opts = .{}, .self_pid = 0, .backend = live.backend() };
    // A test binary is never signed with the ES entitlement; es_new_client must refuse through
    // the hand-built handler block without crashing, and the error must name why.
    if (live.start(&proc)) |_| {
        live.stop();
    } else |err| switch (err) {
        error.NotEntitled, error.NotPrivileged, error.NotPermitted => {},
        else => return err,
    }
    try testing.expect(live_instance == null);
}

test "endpoint security event and status records are one JSON document each" {
    var buf: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeEventJson(&w, .{ .kind = .auth_exec, .pid = 9, .path = "/tmp/a \"b\"", .verdict = .denied, .sig_name = "Eicar-Test-Signature", .elapsed_us = 812 }, 1_700_000_000_000);
    try testing.expectEqualStrings(
        "{\"ts\":1700000000000,\"kind\":\"auth_exec\",\"pid\":9,\"path\":\"/tmp/a \\\"b\\\"\",\"verdict\":\"denied\",\"signature\":\"Eicar-Test-Signature\",\"elapsed_us\":812}\n",
        w.buffered(),
    );

    w = .fixed(&buf);
    try writeEventJson(&w, .{ .kind = .auth_open, .pid = 9, .path = "/x", .verdict = .deadline_allow }, 1);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "\"verdict\":\"deadline_allow\",\"signature\":null") != null);

    var stats: Stats = .{};
    _ = stats.deadline_fallbacks.fetchAdd(2, .monotonic);
    w = .fixed(&buf);
    try writeStatusJson(&w, stateForError(error.NotEntitled), "es_new_client", 77, 10, 20, &stats);
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "{\"state\":\"not_entitled\",\"detail\":\"es_new_client\",\"pid\":77,"));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "\"deadline_fallbacks\":2,") != null);
    try testing.expect(std.mem.endsWith(u8, w.buffered(), "\"auth_uncached\":0,\"auth_not_file\":0,\"auth_write_only\":0,\"verdict_cache_evictions\":0,\"auth_scan_us\":0,\"close_scan_us\":0,\"handler_us\":0}\n"));
}

const FakeEs = struct {
    var auth_calls: u32 = 0;
    var flags_calls: u32 = 0;
    var last_result: u32 = 99;
    var last_flags: u32 = 99;
    var last_cache: bool = false;

    fn respondAuth(_: *anyopaque, _: *const anyopaque, result: u32, cache: bool) callconv(.c) u32 {
        auth_calls += 1;
        last_result = result;
        last_cache = cache;
        return 0;
    }
    fn respondFlags(_: *anyopaque, _: *const anyopaque, flags: u32, cache: bool) callconv(.c) u32 {
        flags_calls += 1;
        last_flags = flags;
        last_cache = cache;
        return 0;
    }
    fn unused4(_: *anyopaque, _: [*]const u32, _: u32) callconv(.c) u32 {
        return 0;
    }
    fn unusedMute(_: *anyopaque, _: [*:0]const u8, _: u32) callconv(.c) u32 {
        return 0;
    }
    fn unusedDelete(_: *anyopaque) callconv(.c) u32 {
        return 0;
    }
    fn unusedNew(_: *?*anyopaque, _: *const anyopaque) callconv(.c) u32 {
        return ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED;
    }
    fn unusedMuteProcess(_: *anyopaque, _: *const AuditToken) callconv(.c) u32 {
        return 0;
    }
    var now: u64 = 0;
    fn machNow() callconv(.c) u64 {
        return now;
    }
    fn timebase(tb: *Timebase) callconv(.c) c_int {
        tb.* = .{ .numer = 1, .denom = 1 };
        return 0;
    }
    fn taskInfo(_: u32, _: c_int, _: *AuditToken, _: *u32) callconv(.c) c_int {
        return 1;
    }
    var task_self: u32 = 0;
    var isa_word: usize = 0;
};

test "endpoint security live dispatch denies an EICAR executable and answers clean files in time" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "dispatch.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "dispatch.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.command", .data = builtin_rules.eicar });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const eicar_path = try std.fmt.allocPrint(gpa, "{s}/eicar.command", .{dir_abs});
    defer gpa.free(eicar_path);

    // The live client with libEndpointSecurity and libSystem replaced by recording fakes: every
    // step after the kernel hands over a message is the production path, block invoke included.
    var dummy: u8 = 0;
    var live: LiveClient = .{
        .lib = .{
            .handle = &dummy,
            .es_respond_auth_result = FakeEs.respondAuth,
            .es_respond_flags_result = FakeEs.respondFlags,
            .es_subscribe = FakeEs.unused4,
            .es_mute_path = FakeEs.unusedMute,
            .es_delete_client = FakeEs.unusedDelete,
            .es_new_client = FakeEs.unusedNew,
            .es_mute_process = FakeEs.unusedMuteProcess,
        },
        .sys = .{
            .handle = &dummy,
            .mach_absolute_time = FakeEs.machNow,
            .mach_timebase_info = FakeEs.timebase,
            .task_info = FakeEs.taskInfo,
            .mach_task_self = &FakeEs.task_self,
            .global_block_isa = &FakeEs.isa_word,
        },
        .io = io,
        .pipeline = pipeline,
        .client = &dummy,
    };
    var proc: Processor = .{ .opts = .{ .excludes = &.{"/System"} }, .self_pid = 1, .backend = live.backend() };
    live.processor = &proc;
    live_instance = &live;
    defer live_instance = null;

    const file_of = struct {
        fn make(p: []const u8) EsFile {
            return .{ .path = .{ .length = p.len, .data = p.ptr }, .path_truncated = false };
        }
    }.make;
    var token: AuditToken = .{ .val = @splat(0) };
    token.val[5] = 500;
    var exe_file = file_of(eicar_path);
    var target: EsProcess = std.mem.zeroes(EsProcess);
    target.audit_token = token;
    target.executable = &exe_file;
    var msg = std.mem.zeroes(EsMessage);
    msg.process = &target;
    msg.action_type = ES_ACTION_TYPE_AUTH;
    msg.event_type = ES_EVENT_TYPE_AUTH_EXEC;
    msg.event = .{ .exec = .{ .target = &target } };
    // A real-looking deadline: 30 s of Mach time ahead (timebase 1:1, so ticks are nanoseconds).
    FakeEs.now = 1_000_000_000;
    msg.deadline = FakeEs.now + 30 * std.time.ns_per_s;

    handler_block.invoke(&handler_block, &dummy, &msg);
    try testing.expectEqual(@as(u32, 1), FakeEs.auth_calls);
    try testing.expectEqual(ES_AUTH_RESULT_DENY, FakeEs.last_result);
    try testing.expect(!FakeEs.last_cache);
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_denied.load(.monotonic));

    // Many opens of ordinary files, each answered through es_respond_flags_result, allowed and
    // cached, with no deadline fallback: the workload a soak would exercise, in miniature.
    var names: [64][]u8 = undefined;
    for (&names, 0..) |*n, i| {
        n.* = try std.fmt.allocPrint(gpa, "{s}/doc{d}.txt", .{ dir_abs, i });
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = n.*, .data = "ordinary text file\n" });
    }
    defer for (names) |n| gpa.free(n);
    msg.event_type = ES_EVENT_TYPE_AUTH_OPEN;
    for (0..8) |_| for (names) |n| {
        var f = file_of(n);
        msg.event = .{ .open = .{ .fflag = 1, .file = &f } };
        handler_block.invoke(&handler_block, &dummy, &msg);
        try testing.expectEqual(ES_OPEN_FLAGS_ALLOW_ALL, FakeEs.last_flags);
        try testing.expect(FakeEs.last_cache);
    };
    try testing.expectEqual(@as(u32, 512), FakeEs.flags_calls);
    try testing.expectEqual(@as(u32, 1), FakeEs.auth_calls);
    try testing.expectEqual(@as(u64, 0), proc.stats.deadline_fallbacks.load(.monotonic));
    try testing.expectEqual(@as(u64, 512), proc.stats.auth_allowed_cached.load(.monotonic));

    // Past its deadline, a message is still answered at once (uncached allow), never left waiting.
    FakeEs.now = msg.deadline + 1;
    handler_block.invoke(&handler_block, &dummy, &msg);
    try testing.expectEqual(@as(u32, 513), FakeEs.flags_calls);
    try testing.expect(!FakeEs.last_cache);
    try testing.expectEqual(@as(u64, 1), proc.stats.deadline_fallbacks.load(.monotonic));
}

test "endpoint security scans never open a FIFO or a device, and allow a placeholder uncached" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "fifo.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "fifo.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const fifo_path = try std.fmt.allocPrintSentinel(gpa, "{s}/pipe", .{dir_abs}, 0);
    defer gpa.free(fifo_path);
    const libc = struct {
        extern "c" fn mkfifo(path: [*:0]const u8, mode: c.mode_t) c_int;
    };
    try testing.expectEqual(@as(c_int, 0), libc.mkfifo(fifo_path, 0o600));

    // A FIFO nobody writes to: a plain open would wait here forever. Neither it nor a device has
    // contents to scan, so both are clean (and so cached), as directories are.
    var name: [128]u8 = undefined;
    try testing.expectEqual(ScanOutcome{ .clean = null }, scanFilePath(io, pipeline, fifo_path, 250, &name));
    try testing.expectEqual(ScanOutcome{ .clean = null }, scanFilePath(io, pipeline, "/dev/null", 250, &name));
    try testing.expectEqual(ScanOutcome{ .clean = null }, scanFilePath(io, pipeline, dir_abs, 250, &name));
    const missing = try std.fmt.allocPrint(gpa, "{s}/missing", .{dir_abs});
    defer gpa.free(missing);
    try testing.expectEqual(ScanOutcome.err, scanFilePath(io, pipeline, missing, 250, &name));

    // Through the processor, a skipped placeholder is allowed, uncached, and is no deadline
    // fallback. (A real placeholder needs a file provider, so the outcome is forced here.)
    var mock: MockEs = .{ .io = io, .pipeline = pipeline, .gpa = gpa, .force_skip = true };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 500, .path = fifo_path, .remaining_deadline_ms = 30_000 });
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_skipped.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), proc.stats.deadline_fallbacks.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), mock.replies.items.len);
    try testing.expectEqual(ES_AUTH_RESULT_ALLOW, mock.replies.items[0].result);
    try testing.expect(!mock.replies.items[0].cache);
}

test "endpoint security queues closes to worker lanes, merges repeats, filters excludes and drops overflow" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "close.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "close.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const auth_pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer auth_pipeline.deinit();
    const lane_a = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer lane_a.deinit();
    const lane_b = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer lane_b.deinit();

    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    // One more file than the queue holds, each a distinct path to the test signature.
    var paths: [CloseWorker.capacity + 1][]u8 = undefined;
    for (&paths, 0..) |*path, i| {
        var name_buf: [32]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buf, "d{d}.com", .{i});
        try tmp.dir.writeFile(io, .{ .sub_path = name, .data = builtin_rules.eicar });
        path.* = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir_abs, name });
    }
    defer for (paths) |path| gpa.free(path);
    const excluded = try std.fmt.allocPrint(gpa, "{s}/skip", .{dir_abs});
    defer gpa.free(excluded);
    const excluded_file = try std.fmt.allocPrint(gpa, "{s}/skip/x.com", .{dir_abs});
    defer gpa.free(excluded_file);

    var dummy: u8 = 0;
    var live: LiveClient = .{
        .lib = .{
            .handle = &dummy,
            .es_respond_auth_result = FakeEs.respondAuth,
            .es_respond_flags_result = FakeEs.respondFlags,
            .es_subscribe = FakeEs.unused4,
            .es_mute_path = FakeEs.unusedMute,
            .es_delete_client = FakeEs.unusedDelete,
            .es_new_client = FakeEs.unusedNew,
            .es_mute_process = FakeEs.unusedMuteProcess,
        },
        .sys = .{
            .handle = &dummy,
            .mach_absolute_time = FakeEs.machNow,
            .mach_timebase_info = FakeEs.timebase,
            .task_info = FakeEs.taskInfo,
            .mach_task_self = &FakeEs.task_self,
            .global_block_isa = &FakeEs.isa_word,
        },
        .io = io,
        .pipeline = auth_pipeline,
        .client = &dummy,
    };
    const worker = try gpa.create(CloseWorker);
    defer gpa.destroy(worker);
    worker.init(io, &.{ lane_a, lane_b }, 0);
    try testing.expectEqual(@as(usize, 2), worker.lane_count);
    var proc: Processor = .{
        .opts = .{ .excludes = &.{excluded} },
        .self_pid = 1,
        .backend = live.backend(),
    };
    live.processor = &proc;
    live.close_worker = worker;
    live_instance = &live;
    defer live_instance = null;

    var file: EsFile = .{ .path = .{ .length = paths[0].len, .data = paths[0].ptr }, .path_truncated = false };
    var writer: EsProcess = std.mem.zeroes(EsProcess);
    writer.audit_token.val[5] = 500;
    var msg = std.mem.zeroes(EsMessage);
    msg.process = &writer;
    msg.action_type = ES_ACTION_TYPE_NOTIFY;
    msg.event_type = ES_EVENT_TYPE_NOTIFY_CLOSE;
    msg.event = .{ .close = .{ .modified = true, .target = &file } };

    const close = struct {
        fn of(client: *anyopaque, f: *EsFile, m: *EsMessage, path: []const u8) void {
            f.path = .{ .length = path.len, .data = path.ptr };
            handler_block.invoke(&handler_block, client, m);
        }
    };

    // With the lanes not yet running, the handler only queues: nothing is scanned on its
    // thread, a full queue takes no more, and the overflow is counted rather than waited for.
    for (paths) |path| close.of(&dummy, &file, &msg, path);
    try testing.expectEqual(@as(usize, CloseWorker.capacity), worker.queued);
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_dropped.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), proc.stats.notify_events.load(.monotonic));

    // A path already waiting is merged even into a full queue, and an excluded path never
    // takes a slot.
    close.of(&dummy, &file, &msg, paths[0]);
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_coalesced.load(.monotonic));
    close.of(&dummy, &file, &msg, excluded_file);
    try testing.expectEqual(@as(u64, 1), proc.stats.muted_events.load(.monotonic));
    try testing.expectEqual(@as(usize, CloseWorker.capacity), worker.queued);
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_dropped.load(.monotonic));

    // The lanes scan every queued close on their own threads and find each one.
    try worker.start(&proc);
    var waited_ms: u32 = 0;
    while (proc.stats.notify_infected.load(.monotonic) < CloseWorker.capacity and waited_ms < 20_000) : (waited_ms += 5) {
        io.sleep(.fromMilliseconds(5), .awake) catch {};
    }
    worker.stop();
    try testing.expectEqual(@as(u64, CloseWorker.capacity), proc.stats.notify_infected.load(.monotonic));
    try testing.expectEqual(CloseWorker.Push.dropped, worker.push(500, paths[0], null));
}

test "endpoint security answers a message delivered before es_subscribe returns" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "race.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "race.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.txt", .data = "ordinary text file\n" });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const clean_path = try std.fmt.allocPrint(gpa, "{s}/clean.txt", .{dir_abs});
    defer gpa.free(clean_path);

    const Race = struct {
        var client_word: u8 = 0;
        var answered: u32 = 0;
        var msg: EsMessage = undefined;
        fn newClient(out: *?*anyopaque, _: *const anyopaque) callconv(.c) u32 {
            out.* = &client_word;
            return ES_NEW_CLIENT_RESULT_SUCCESS;
        }
        // The kernel may deliver as soon as the subscription takes effect, before this returns.
        fn subscribe(cl: *anyopaque, _: [*]const u32, _: u32) callconv(.c) u32 {
            handler_block.invoke(&handler_block, cl, &msg);
            return 0;
        }
        fn respondFlags(_: *anyopaque, _: *const anyopaque, _: u32, _: bool) callconv(.c) u32 {
            answered += 1;
            return 0;
        }
        fn respondAuth(_: *anyopaque, _: *const anyopaque, _: u32, _: bool) callconv(.c) u32 {
            answered += 1;
            return 0;
        }
        var mutes: [8]struct { path: [64]u8, len: usize, path_type: u32 } = undefined;
        var mute_count: usize = 0;
        fn mutePath(_: *anyopaque, path: [*:0]const u8, path_type: u32) callconv(.c) u32 {
            const text = std.mem.span(path);
            mutes[mute_count] = .{ .path = undefined, .len = text.len, .path_type = path_type };
            @memcpy(mutes[mute_count].path[0..text.len], text);
            mute_count += 1;
            return 0;
        }
        fn muted(path: []const u8, path_type: u32) bool {
            for (mutes[0..mute_count]) |*m| if (m.path_type == path_type and std.mem.eql(u8, m.path[0..m.len], path)) return true;
            return false;
        }
    };

    var file: EsFile = .{ .path = .{ .length = clean_path.len, .data = clean_path.ptr }, .path_truncated = false };
    var opener: EsProcess = std.mem.zeroes(EsProcess);
    opener.audit_token.val[5] = 500;
    Race.msg = std.mem.zeroes(EsMessage);
    Race.msg.process = &opener;
    Race.msg.action_type = ES_ACTION_TYPE_AUTH;
    Race.msg.event_type = ES_EVENT_TYPE_AUTH_OPEN;
    Race.msg.event = .{ .open = .{ .fflag = 1, .file = &file } };
    FakeEs.now = 1_000_000_000;
    Race.msg.deadline = FakeEs.now + 30 * std.time.ns_per_s;

    var dummy: u8 = 0;
    var live: LiveClient = .{
        .lib = .{
            .handle = &dummy,
            .es_respond_auth_result = Race.respondAuth,
            .es_respond_flags_result = Race.respondFlags,
            .es_subscribe = Race.subscribe,
            .es_mute_path = Race.mutePath,
            .es_delete_client = FakeEs.unusedDelete,
            .es_new_client = Race.newClient,
            .es_mute_process = FakeEs.unusedMuteProcess,
        },
        .sys = .{
            .handle = &dummy,
            .mach_absolute_time = FakeEs.machNow,
            .mach_timebase_info = FakeEs.timebase,
            .task_info = FakeEs.taskInfo,
            .mach_task_self = &FakeEs.task_self,
            .global_block_isa = &FakeEs.isa_word,
        },
        .io = io,
        .pipeline = pipeline,
    };
    var proc: Processor = .{
        .opts = .{ .excludes = &.{ "/private/var/vm", "node_modules" }, .muted_process_prefixes = &.{"/System/Library/Frameworks/"} },
        .self_pid = 1,
        .backend = live.backend(),
    };
    try live.start(&proc);
    defer live.stop();
    try testing.expectEqual(@as(u32, 1), Race.answered);
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_allowed_cached.load(.monotonic));

    // Excluded files are muted as event targets and muted executables as processes; a segment
    // exclude has no kernel form and is left to the in-process check.
    try testing.expectEqual(@as(usize, 2), Race.mute_count);
    try testing.expect(Race.muted("/private/var/vm", ES_MUTE_PATH_TYPE_TARGET_PREFIX));
    try testing.expect(Race.muted("/System/Library/Frameworks/", ES_MUTE_PATH_TYPE_PREFIX));
}

fn testKey(path: []const u8) !?FileKey {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    var st: c.Stat = undefined;
    if (c.stat(buf[0..path.len :0], &st) != 0) return error.StatFailed;
    return FileKey.of(&st);
}

test "endpoint security verdict cache answers repeat opens and never outlives the version it read" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "vc.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "vc.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "tool", .data = "#!/bin/sh\necho ok\n" });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const path = try std.fmt.allocPrint(gpa, "{s}/tool", .{dir_abs});
    defer gpa.free(path);

    var mock: MockEs = .{ .io = io, .pipeline = pipeline, .gpa = gpa };
    defer mock.deinit();
    const vc = try gpa.create(VerdictCache);
    defer gpa.destroy(vc);
    vc.init(io);
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend(), .cache = vc };

    // First open scans and keeps the version it read; the next is answered without a scan.
    const v1 = (try testKey(path)).?;
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 9, .path = path, .remaining_deadline_ms = 5000, .key = v1 });
    try testing.expect(vc.contains(v1));
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 10, .path = path, .remaining_deadline_ms = 5000, .key = v1 });
    try testing.expectEqual(@as(u64, 1), proc.stats.verdict_cache_hits.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_allowed_cached.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), mock.replies.items.len);
    try testing.expect(mock.replies.items[1].cache and mock.replies.items[1].result == ES_AUTH_RESULT_ALLOW);

    // Rewritten in place, it is a new version: scanned again and denied.
    try tmp.dir.writeFile(io, .{ .sub_path = "tool", .data = builtin_rules.eicar });
    const v2 = (try testKey(path)).?;
    try testing.expect(!v1.eql(v2));
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 11, .path = path, .remaining_deadline_ms = 5000, .key = v2 });
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_denied.load(.monotonic));
    try testing.expect(!vc.contains(v2));

    // A message naming one version while the path now holds another is scanned, never cached:
    // the clean bytes read are not the version the message names.
    try tmp.dir.writeFile(io, .{ .sub_path = "tool", .data = "plain text again, longer than before\n" });
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 12, .path = path, .remaining_deadline_ms = 5000, .key = v2 });
    try testing.expect(!vc.contains(v2));
    try testing.expectEqual(@as(u64, 1), proc.stats.verdict_cache_hits.load(.monotonic));

    // A modified close forgets the file, and a writable shared mapping keeps it out.
    const v3 = (try testKey(path)).?;
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 13, .path = path, .remaining_deadline_ms = 5000, .key = v3 });
    try testing.expect(vc.contains(v3));
    vc.forget(v3);
    try testing.expect(!vc.contains(v3));

    // A clean scan after a modified close caches the version written, so its next open is a hit;
    // a close naming another version caches nothing.
    proc.handleClose(io, .{ .kind = .notify_close, .pid = 15, .path = path, .remaining_deadline_ms = 0, .key = v2 }, mock.backend());
    try testing.expect(!vc.contains(v2) and !vc.contains(v3));
    proc.handleClose(io, .{ .kind = .notify_close, .pid = 15, .path = path, .remaining_deadline_ms = 0, .key = v3 }, mock.backend());
    try testing.expect(vc.contains(v3));
    // Another close naming a version already cached clean is not read again.
    const logged = mock.logs.items.len;
    proc.handleClose(io, .{ .kind = .notify_close, .pid = 16, .path = path, .remaining_deadline_ms = 0, .key = v3 }, mock.backend());
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_cached.load(.monotonic));
    try testing.expectEqual(logged, mock.logs.items.len);

    var file: EsFile = .{ .path = .{ .length = path.len, .data = path.ptr }, .path_truncated = false };
    file.stat = blk: {
        var st: c.Stat = undefined;
        var zbuf: [std.fs.max_path_bytes]u8 = undefined;
        @memcpy(zbuf[0..path.len], path);
        zbuf[path.len] = 0;
        try testing.expectEqual(@as(c_int, 0), c.stat(zbuf[0..path.len :0], &st));
        break :blk st;
    };
    var msg = std.mem.zeroes(EsMessage);
    msg.event_type = ES_EVENT_TYPE_NOTIFY_MMAP;
    msg.event = .{ .mmap = .{ .protection = 0x1, .max_protection = 0x1 | PROT_WRITE, .flags = 0x2, .file_pos = 0, .source = &file } };
    try testing.expect(writableMapping(&msg) == null); // private: writes never reach the file
    msg.event.mmap.flags = MAP_SHARED;
    const mapped = writableMapping(&msg).?;
    try testing.expect(mapped.eql(v3));
    vc.markUncacheable(mapped);
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 14, .path = path, .remaining_deadline_ms = 5000, .key = v3 });
    try testing.expect(!vc.contains(v3));
    try testing.expectEqual(@as(u64, 1), proc.stats.verdict_cache_hits.load(.monotonic));
}

test "endpoint security verdict cache evicts within a set and keeps one version per file" {
    const io = testing.io;
    const vc = try testing.allocator.create(VerdictCache);
    defer testing.allocator.destroy(vc);
    vc.init(io);
    const base: FileKey = .{ .dev = 1, .ino = 1, .size = 10, .mtime = .{ 1, 0 }, .ctime = .{ 1, 0 } };
    try testing.expect(!vc.insert(base));
    var newer = base;
    newer.ctime = .{ 2, 0 };
    try testing.expect(!vc.insert(newer));
    try testing.expect(vc.contains(newer) and !vc.contains(base));

    // Fill one set past its ways: the oldest goes, the rest stay.
    var same_set: [VerdictCache.ways + 1]FileKey = undefined;
    var found: usize = 0;
    var ino: u64 = 2;
    while (found < same_set.len) : (ino += 1) {
        var k = base;
        k.ino = ino;
        if (vc.setOf(k) == vc.setOf(base)) {
            same_set[found] = k;
            found += 1;
        }
    }
    var evicted: usize = 0;
    for (same_set) |k| evicted += @intFromBool(vc.insert(k));
    // `newer` already held one way, so five more push out two.
    try testing.expectEqual(@as(usize, 2), evicted);
    var kept: usize = 0;
    for (same_set) |k| kept += @intFromBool(vc.contains(k));
    try testing.expectEqual(@as(usize, VerdictCache.ways), kept);
    vc.clear();
    try testing.expect(!vc.contains(same_set[VerdictCache.ways]));
}

test "endpoint security verdict cache keys its hashes per instance" {
    const gpa = testing.allocator;
    const io = testing.io;
    const a = try gpa.create(VerdictCache);
    defer gpa.destroy(a);
    const b = try gpa.create(VerdictCache);
    defer gpa.destroy(b);
    a.init(io);
    b.init(io);
    const k: FileKey = .{ .dev = 3, .ino = 99, .size = 1, .mtime = .{ 1, 0 }, .ctime = .{ 1, 0 } };
    try testing.expect(a.idOf(k) != b.idOf(k) or a.versionOf(k) != b.versionOf(k));
    try testing.expect(!a.insert(k) and a.contains(k) and !b.contains(k));
    var other = k;
    other.size = 2;
    try testing.expect(!a.contains(other));
}

test "endpoint security keeps a scan stopped by a fixed limit under the version it read" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "lim.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "lim.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    const big: [256]u8 = @splat('x');
    try tmp.dir.writeFile(io, .{ .sub_path = "big.bin", .data = &big });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const path = try std.fmt.allocPrint(gpa, "{s}/big.bin", .{dir_abs});
    defer gpa.free(path);

    // Over the size limit: stopped at the same place on every read, so the answer is kept.
    pipeline.limits.max_file_size = 64;
    var name_buf: [128]u8 = undefined;
    const outcome = scanFilePath(io, pipeline, path, 5000, &name_buf);
    try testing.expect(outcome == .clean);
    try testing.expect(outcome.clean.?.eql((try testKey(path)).?));
}

test "endpoint security close worker waits out the settle window and merges closes inside it" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "settle.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "settle.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const lane = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer lane.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "db.sqlite", .data = builtin_rules.eicar });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const path = try std.fmt.allocPrint(gpa, "{s}/db.sqlite", .{dir_abs});
    defer gpa.free(path);

    var mock: MockEs = .{ .io = io, .pipeline = lane, .gpa = gpa };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    const worker = try gpa.create(CloseWorker);
    defer gpa.destroy(worker);
    worker.init(io, &.{lane}, 300);
    try worker.start(&proc);
    defer worker.stop();

    // Closes inside the window merge into one scan, which waits for the window to pass.
    try testing.expectEqual(CloseWorker.Push.queued, worker.push(7, path, null));
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    try testing.expectEqual(CloseWorker.Push.coalesced, worker.push(7, path, null));
    try testing.expectEqual(@as(u64, 0), proc.stats.notify_events.load(.monotonic));
    var waited_ms: u32 = 0;
    while (proc.stats.notify_infected.load(.monotonic) == 0 and waited_ms < 5_000) : (waited_ms += 10) {
        io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expect(waited_ms >= 100);
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_events.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_infected.load(.monotonic));
}

test "endpoint security allows an open of something that is not a file without reading it" {
    const gpa = testing.allocator;
    const io = testing.io;
    // A scan would time out, so an answer here proves none ran.
    var mock: MockEs = .{ .io = io, .pipeline = undefined, .gpa = gpa, .force_timeout = true };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 9, .path = "/no/such/dir", .remaining_deadline_ms = 5000, .not_file = true });
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_not_file.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), proc.stats.deadline_fallbacks.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), mock.replies.items.len);
    try testing.expect(mock.replies.items[0].cache and mock.replies.items[0].result == ES_AUTH_RESULT_ALLOW);
}

test "endpoint security close worker stops waiting out the settle window when the queue fills" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "burst.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "burst.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const lane = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer lane.deinit();

    var mock: MockEs = .{ .io = io, .pipeline = lane, .gpa = gpa };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    const worker = try gpa.create(CloseWorker);
    defer gpa.destroy(worker);
    worker.init(io, &.{lane}, 60_000);
    try worker.start(&proc);
    defer worker.stop();

    // Below the pressure mark the window holds every close back.
    var name_buf: [64]u8 = undefined;
    for (0..CloseWorker.pressure - 1) |i| {
        const name = try std.fmt.bufPrint(&name_buf, "/nonexistent/burst/{d}", .{i});
        try testing.expectEqual(CloseWorker.Push.queued, worker.push(7, name, null));
    }
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    try testing.expectEqual(@as(u64, 0), proc.stats.notify_events.load(.monotonic));

    // At the mark the lanes drain without waiting for a 60-second window.
    const name = try std.fmt.bufPrint(&name_buf, "/nonexistent/burst/last", .{});
    try testing.expectEqual(CloseWorker.Push.queued, worker.push(7, name, null));
    var waited_ms: u32 = 0;
    while (proc.stats.notify_events.load(.monotonic) == 0 and waited_ms < 5_000) : (waited_ms += 10) {
        io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expect(proc.stats.notify_events.load(.monotonic) > 0);
}

test "endpoint security close worker holds a large file longer than a small one" {
    if (!supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "size.zavdb", .{ .db_version = 1 });
    var engine = try @import("../engine/layerscan.zig").Engine.open(gpa, io, tmp.dir, "size.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const lane = try scan_mod.Pipeline.init(gpa, io, &engine);
    defer lane.deinit();

    try tmp.dir.writeFile(io, .{ .sub_path = "small", .data = builtin_rules.eicar });
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir_abs = dir_buf[0..try tmp.dir.realPath(io, &dir_buf)];
    const small = try std.fmt.allocPrint(gpa, "{s}/small", .{dir_abs});
    defer gpa.free(small);

    var mock: MockEs = .{ .io = io, .pipeline = lane, .gpa = gpa };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    const worker = try gpa.create(CloseWorker);
    defer gpa.destroy(worker);
    worker.init(io, &.{lane}, 100);

    const s1 = 77 * 1000 * 1000;
    const big: FileKey = .{ .dev = 1, .ino = 2, .size = s1, .mtime = .{ 1, 0 }, .ctime = .{ 1, 0 } };
    try testing.expectEqual(@as(i96, 100 * std.time.ns_per_ms), worker.settleFor(null));
    try testing.expectEqual(@as(i96, s1 / CloseWorker.settle_bytes_per_ms) * std.time.ns_per_ms, worker.settleFor(big));
    var huge = big;
    huge.size = 1 << 40;
    try testing.expectEqual(@as(i96, CloseWorker.max_settle_ms) * std.time.ns_per_ms, worker.settleFor(huge));

    try worker.start(&proc);
    defer worker.stop();
    // The large file queued first still waits while the small one behind it is scanned.
    try testing.expectEqual(CloseWorker.Push.queued, worker.push(7, "/nonexistent/big.sqlite", big));
    try testing.expectEqual(CloseWorker.Push.queued, worker.push(7, small, null));
    var waited_ms: u32 = 0;
    while (proc.stats.notify_infected.load(.monotonic) == 0 and waited_ms < 5_000) : (waited_ms += 10) {
        io.sleep(.fromMilliseconds(10), .awake) catch {};
    }
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_infected.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), proc.stats.notify_events.load(.monotonic));
}

test "endpoint security allows a write-only open uncached without reading the file" {
    const gpa = testing.allocator;
    const io = testing.io;
    // A scan would time out, so an answer here proves none ran.
    var mock: MockEs = .{ .io = io, .pipeline = undefined, .gpa = gpa, .force_timeout = true };
    defer mock.deinit();
    var proc: Processor = .{ .opts = .{ .excludes = &.{} }, .self_pid = 1, .backend = mock.backend() };
    proc.handleEvent(io, .{ .kind = .auth_open, .pid = 9, .path = "/var/log/app.log", .remaining_deadline_ms = 5000, .reads = false });
    try testing.expectEqual(@as(u64, 1), proc.stats.auth_write_only.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), proc.stats.deadline_fallbacks.load(.monotonic));
    try testing.expect(!mock.replies.items[0].cache and mock.replies.items[0].result == ES_AUTH_RESULT_ALLOW);
    // An exec is never write-only, whatever the field says.
    proc.handleEvent(io, .{ .kind = .auth_exec, .pid = 9, .path = "/tmp/tool", .remaining_deadline_ms = 5000, .reads = false });
    try testing.expectEqual(@as(u64, 1), proc.stats.deadline_fallbacks.load(.monotonic));
}
