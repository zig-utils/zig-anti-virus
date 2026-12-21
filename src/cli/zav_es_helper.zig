//! `zav-es-helper`: the Endpoint Security system extension that blocks known malware on macOS.
//!
//!   zav-es-helper [--db FILE] [--log FILE] [--status FILE] [--exclude PREFIX]...
//!                 [--fail-closed] [--allow-unsigned] [--check]
//!
//! Runs as root inside a system extension signed with Apple's
//! `com.apple.developer.endpoint-security.client` entitlement. Each AUTH_EXEC and AUTH_OPEN is
//! scanned within its deadline and answered (clean answers cached in the kernel); modified files
//! are scanned on close. Every handled event is appended to `--log` as one JSON line, and
//! `--status` is rewritten every few seconds with the helper's state and counters, so the
//! Guardian app can show blocking state and deadline fallbacks without an IPC channel.
//!
//! Without `--db`, the database is the system copy at `/Library/Application Support/Guardian/zav/`
//! when it exists (an updater running as root keeps it current), and otherwise the copy shipped in
//! the extension bundle at `Contents/Resources/guardian.zavdb`. sysextd launches the extension with
//! no arguments, so these defaults are what a shipped extension uses. The bundled copy is opened
//! even when the database itself is unsigned: it is sealed by the extension's code signature, which
//! sysextd verifies (notarization included) before staging the bundle into SIP-protected
//! `/Library/SystemExtensions`. The system copy, and any `--db`, still need a trusted signature
//! unless `--allow-unsigned` is given.
//!
//! Until the user grants the extension Full Disk Access, the helper keeps retrying with its status
//! at `not_permitted`. `--check` creates the client, writes the status and exits. Exit codes: 0 running (or check
//! passed), 2 a usage or database error, 77 not root or not permitted, 78 not entitled,
//! 69 unsupported platform. Without the entitlement, Guardian stays on FSEvents.
const std = @import("std");
const zav = @import("zav");
const es = zav.watch.endpoint_security;
const Io = std.Io;

const default_db = "/Library/Application Support/Guardian/zav/guardian.zavdb";
const default_log = "/Library/Logs/Guardian/endpoint-security.jsonl";
const default_status = "/Library/Logs/Guardian/endpoint-security-status.json";
const status_interval_ms = 5_000;
/// How often to retry es_new_client while Full Disk Access has not been granted.
const permission_retry_ms = 5_000;
/// A modified file waits this long after its first close before its scan, so repeated closes
/// of one file in the window cost one scan (see `es.CloseWorker`).
const close_settle_ms = 2_000;
/// A clean scan that took at least this long is logged, so the files that cost the most CPU can
/// be found. Faster clean answers are the common case and are not logged.
const slow_scan_us: u64 = 50_000;
/// The event log is rolled to `<log>.1` past this size so it never grows without bound.
const max_log_bytes: u64 = 8 * 1024 * 1024;

const Config = struct {
    db: ?[]const u8 = null,
    log: []const u8 = default_log,
    status: []const u8 = default_status,
    excludes: std.ArrayList([]const u8) = .empty,
    fail_closed: bool = false,
    allow_unsigned: bool = false,
    check: bool = false,
};

/// Event log sink. Two threads write here, the ES handler queue (AUTH verdicts) and the close
/// worker (close scans), so each record is written under `lock`.
const EventSink = struct {
    io: Io,
    path: []const u8,
    file: ?Io.File = null,
    written: u64 = 0,
    buf: [4096]u8 = undefined,
    lock: Io.Mutex = .init,

    fn open(sink: *EventSink) void {
        const dir = std.fs.path.dirname(sink.path) orelse "/";
        Io.Dir.cwd().createDirPath(sink.io, dir) catch {};
        sink.file = Io.Dir.createFileAbsolute(sink.io, sink.path, .{ .truncate = false }) catch null;
        if (sink.file) |f| sink.written = (f.stat(sink.io) catch return).size;
    }

    fn roll(sink: *EventSink) void {
        if (sink.file) |f| f.close(sink.io);
        sink.file = null;
        var old_buf: [std.fs.max_path_bytes]u8 = undefined;
        const old = std.fmt.bufPrint(&old_buf, "{s}.1", .{sink.path}) catch return;
        Io.Dir.renameAbsolute(sink.path, old, sink.io) catch {};
        sink.file = Io.Dir.createFileAbsolute(sink.io, sink.path, .{}) catch null;
        sink.written = 0;
    }

    fn record(ctx: ?*anyopaque, ev: es.EventLog) void {
        const sink: *EventSink = @ptrCast(@alignCast(ctx.?));
        // Clean answers are the common case and carry no information worth a log line, unless
        // the scan was slow enough to matter for CPU use.
        if (ev.verdict == .muted) return;
        if ((ev.verdict == .allowed_cached or ev.verdict == .notify_clean) and ev.elapsed_us < slow_scan_us) return;
        sink.lock.lockUncancelable(sink.io);
        defer sink.lock.unlock(sink.io);
        if (sink.written >= max_log_bytes) sink.roll();
        const file = sink.file orelse return;
        var w = file.writerStreaming(sink.io, &sink.buf);
        w.seekTo(sink.written) catch {};
        es.writeEventJson(&w.interface, ev, nowMs(sink.io)) catch return;
        const n = w.interface.end;
        w.interface.flush() catch return;
        sink.written += n;
    }
};

fn nowMs(io: Io) i64 {
    return @intCast(@divFloor(Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
}

fn writeStatus(io: Io, path: []const u8, state: es.HelperState, detail: ?[]const u8, started_ms: i64, stats: *const es.Stats) void {
    const dir = std.fs.path.dirname(path) orelse "/";
    Io.Dir.cwd().createDirPath(io, dir) catch {};
    var tmp_buf: [std.fs.max_path_bytes]u8 = undefined;
    const tmp = std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{path}) catch return;
    const file = Io.Dir.createFileAbsolute(io, tmp, .{}) catch return;
    var buf: [1024]u8 = undefined;
    var w = file.writerStreaming(io, &buf);
    const ok = blk: {
        es.writeStatusJson(&w.interface, state, detail, std.c.getpid(), started_ms, nowMs(io), stats) catch break :blk false;
        w.interface.flush() catch break :blk false;
        break :blk true;
    };
    file.close(io);
    if (ok) Io.Dir.renameAbsolute(tmp, path, io) catch {};
}

fn exitCode(state: es.HelperState) u8 {
    return switch (state) {
        .running => 0,
        .not_entitled => 78,
        .not_privileged, .not_permitted => 77,
        .unsupported => 69,
        .failed => 2,
    };
}

fn parseArgs(gpa: std.mem.Allocator, args: []const [:0]const u8, cfg: *Config, err: *Io.Writer) !bool {
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a: []const u8 = args[i];
        const value = struct {
            fn next(list: []const [:0]const u8, idx: *usize, name: []const u8, e: *Io.Writer) ?[]const u8 {
                idx.* += 1;
                if (idx.* >= list.len) {
                    e.print("zav-es-helper: {s} needs a value\n", .{name}) catch {};
                    return null;
                }
                return list[idx.*];
            }
        }.next;
        if (std.mem.eql(u8, a, "--db")) {
            cfg.db = value(args, &i, a, err) orelse return false;
        } else if (std.mem.eql(u8, a, "--log")) {
            cfg.log = value(args, &i, a, err) orelse return false;
        } else if (std.mem.eql(u8, a, "--status")) {
            cfg.status = value(args, &i, a, err) orelse return false;
        } else if (std.mem.eql(u8, a, "--exclude")) {
            try cfg.excludes.append(gpa, value(args, &i, a, err) orelse return false);
        } else if (std.mem.eql(u8, a, "--fail-closed")) {
            cfg.fail_closed = true;
        } else if (std.mem.eql(u8, a, "--allow-unsigned")) {
            cfg.allow_unsigned = true;
        } else if (std.mem.eql(u8, a, "--check")) {
            cfg.check = true;
        } else {
            try err.print("zav-es-helper: unknown argument {s}\n", .{a});
            return false;
        }
    }
    for ([_][]const u8{ cfg.log, cfg.status }) |p| if (!std.fs.path.isAbsolute(p)) {
        try err.print("zav-es-helper: {s} must be an absolute path\n", .{p});
        return false;
    };
    return true;
}

/// `--db`, else the system copy when present, else the copy bundled beside the executable
/// (`<bundle>/Contents/MacOS/zav-es-helper` -> `<bundle>/Contents/Resources/guardian.zavdb`).
const DbSource = struct {
    path: []const u8,
    /// Inside the extension bundle, so covered by its code signature (see the file comment).
    sealed: bool,
};

fn resolveDb(io: Io, explicit: ?[]const u8, buf: []u8) DbSource {
    if (explicit) |p| return .{ .path = p, .sealed = false };
    if (Io.Dir.accessAbsolute(io, default_db, .{})) |_| return .{ .path = default_db, .sealed = false } else |_| {}
    var dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = std.process.executableDirPath(io, &dir_buf) catch return .{ .path = default_db, .sealed = false };
    return bundledDb(dir_buf[0..n], buf) orelse .{ .path = default_db, .sealed = false };
}

/// The database shipped beside the executable in its bundle (`Contents/MacOS/../Resources`).
fn bundledDb(exe_dir: []const u8, buf: []u8) ?DbSource {
    const path = std.fmt.bufPrint(buf, "{s}/../Resources/guardian.zavdb", .{exe_dir}) catch return null;
    return .{ .path = path, .sealed = std.mem.endsWith(u8, exe_dir, "/Contents/MacOS") };
}

test "a database inside the extension bundle counts as sealed" {
    var buf: [256]u8 = undefined;
    const inside = bundledDb("/Library/SystemExtensions/X/com.stacksjs.guardian.endpoint-security.systemextension/Contents/MacOS", &buf).?;
    try std.testing.expect(inside.sealed);
    try std.testing.expect(std.mem.endsWith(u8, inside.path, "/Contents/MacOS/../Resources/guardian.zavdb"));
    var buf2: [256]u8 = undefined;
    try std.testing.expect(!bundledDb("/usr/local/bin", &buf2).?.sealed);
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var err_buf: [1024]u8 = undefined;
    var err_w = Io.File.stderr().writerStreaming(io, &err_buf);
    const err = &err_w.interface;
    defer err.flush() catch {};

    var cfg: Config = .{};
    defer cfg.excludes.deinit(gpa);
    if (!try parseArgs(gpa, args, &cfg, err)) return 2;

    const started_ms = nowMs(io);
    var stats_placeholder: es.Stats = .{};
    if (!es.supported) {
        try err.writeAll("zav-es-helper: Endpoint Security is only available on macOS\n");
        return exitCode(.unsupported);
    }

    var db_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db = resolveDb(io, cfg.db, &db_buf);
    const db_path = db.path;
    var engine = zav.engine.scan.Engine.open(gpa, io, Io.Dir.cwd(), db_path, .{ .allow_unsigned = cfg.allow_unsigned or db.sealed }) catch |e| {
        try err.print("zav-es-helper: cannot open {s}: {t}\n", .{ db_path, e });
        writeStatus(io, cfg.status, .failed, "database", started_ms, &stats_placeholder);
        return 2;
    };
    defer engine.close(gpa);
    const pipeline = try zav.engine.scan.Pipeline.init(gpa, io, &engine);
    defer pipeline.deinit();

    var live = es.LiveClient.init(io, pipeline) catch |e| {
        const state = es.stateForError(e);
        try err.print("zav-es-helper: {t}\n", .{e});
        writeStatus(io, cfg.status, state, @errorName(e), started_ms, &stats_placeholder);
        return exitCode(state);
    };
    defer live.deinit();

    var sink: EventSink = .{ .io = io, .path = cfg.log };
    sink.open();
    defer if (sink.file) |f| f.close(io);

    var excludes: std.ArrayList([]const u8) = .empty;
    defer excludes.deinit(gpa);
    try excludes.appendSlice(gpa, &es.default_excludes);
    try excludes.appendSlice(gpa, cfg.excludes.items);
    // Never scan our own log and status files on close.
    try excludes.append(gpa, std.fs.path.dirname(cfg.log) orelse cfg.log);

    // Clean verdicts by file version (8 MiB), so a file the kernel asks about again for
    // another program is answered without a second scan (see `es.VerdictCache`).
    const verdicts = try gpa.create(es.VerdictCache);
    defer gpa.destroy(verdicts);
    verdicts.init(io);

    var proc: es.Processor = .{
        .opts = .{
            .excludes = excludes.items,
            .deadline_policy = if (cfg.fail_closed) .fail_closed else .fail_open,
            .log_fn = EventSink.record,
            .log_ctx = &sink,
        },
        .self_pid = std.c.getpid(),
        .backend = live.backend(),
        .cache = verdicts,
    };

    // Closes are scanned on worker threads, each with a pipeline of its own, so a slow scan never
    // holds the serial queue every AUTH reply goes through (see `es.CloseWorker`). Two lanes keep
    // up with build and install bursts for about 3 MiB more than one.
    const close_a = try zav.engine.scan.Pipeline.init(gpa, io, &engine);
    defer close_a.deinit();
    const close_b = try zav.engine.scan.Pipeline.init(gpa, io, &engine);
    defer close_b.deinit();
    const closer = try gpa.create(es.CloseWorker);
    defer gpa.destroy(closer);
    closer.init(io, &.{ close_a, close_b }, close_settle_ms);
    if (!cfg.check) {
        try closer.start(&proc);
        live.close_worker = closer;
    }
    // The ES client goes first, so nothing is queued to the worker once it has stopped.
    defer {
        live.stop();
        closer.stop();
    }

    // Without Full Disk Access, es_new_client answers NOT_PERMITTED. macOS lists the extension under
    // Full Disk Access only after it has run, so a shipped extension waits here, reporting
    // not_permitted, and starts blocking as soon as the user grants it, with no relaunch.
    var waited = false;
    while (true) {
        live.start(&proc) catch |e| {
            const state = es.stateForError(e);
            if (state == .not_permitted and !cfg.check) {
                if (!waited) try err.print("zav-es-helper: waiting for Full Disk Access ({t})\n", .{e});
                err.flush() catch {};
                waited = true;
                writeStatus(io, cfg.status, state, @errorName(e), started_ms, &proc.stats);
                io.sleep(.fromMilliseconds(permission_retry_ms), .awake) catch {};
                continue;
            }
            try err.print("zav-es-helper: es_new_client refused: {t}\n", .{e});
            writeStatus(io, cfg.status, state, @errorName(e), started_ms, &proc.stats);
            return exitCode(state);
        };
        break;
    }
    writeStatus(io, cfg.status, .running, null, started_ms, &proc.stats);
    if (cfg.check) {
        live.stop();
        return 0;
    }

    // The ES queue answers AUTH messages and the close worker scans closes; this thread only
    // refreshes the status document.
    while (true) {
        io.sleep(.fromMilliseconds(status_interval_ms), .awake) catch {};
        writeStatus(io, cfg.status, .running, null, started_ms, &proc.stats);
    }
}
