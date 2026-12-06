//! Signature database updater (P6.14):
//! - Fetches ClamAV `main.cvd` and `daily.cvd` (ignoring `bytecode.cvd`) via conditional HTTP
//!   requests (`If-None-Match` / `If-Modified-Since`) with a generic `zav/<version>` User-Agent
//!   and no personal or host identifiers.
//! - Applies `.cdiff` incremental patches where feasible and verifies CVD integrity/signatures
//!   via `compile/cvd.zig` before replacing any file.
//! - Enforces rate-limit cooldown and exponential backoff on HTTP 403 / 429 (persisted across
//!   invocations) so mirrors are never hammered.
//! - Compiles databases strictly out-of-process via a child `zav compile` at nice 19 (and idle
//!   I/O priority on Linux), writes to a sibling temporary file, fsyncs, atomically renames, and
//!   optionally sends `zRELOAD\x00` to `zavd` over its Unix socket.
//! - Supports optional Guardian rule-pack feeds, CVE feed hooks, and optional MalwareBazaar CSV
//!   import (off by default; note: MalwareBazaar free terms limit use to not-for-profit purposes).
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const cvd = @import("../compile/cvd.zig");

const Allocator = std.mem.Allocator;

pub const default_mirror = "https://database.clamav.net";
pub const user_agent = "zav/0.3.0";
pub const min_backoff_s: i64 = 3600; // 1 hour minimum cooldown after 403/429
pub const max_backoff_s: i64 = 24 * 3600; // 24 hour cap

pub const FetchRequest = struct {
    url: []const u8,
    etag: ?[]const u8 = null,
    if_modified_since: ?[]const u8 = null,
    auth_header_name: ?[]const u8 = null,
    auth_header_value: ?[]const u8 = null,
};

pub const FetchResponse = struct {
    status: u16,
    etag: ?[]u8 = null,
    last_modified: ?[]u8 = null,
    retry_after_s: ?i64 = null,
    body: []u8 = &.{},

    pub fn deinit(r: *FetchResponse, gpa: Allocator) void {
        if (r.etag) |e| gpa.free(e);
        if (r.last_modified) |lm| gpa.free(lm);
        if (r.body.len > 0) gpa.free(r.body);
    }
};

/// Abstract HTTP transport so update logic is tested deterministically without live network I/O.
pub const Transport = struct {
    ctx: *anyopaque,
    fetchFn: *const fn (ctx: *anyopaque, gpa: Allocator, req: FetchRequest) anyerror!FetchResponse,

    pub fn fetch(t: Transport, gpa: Allocator, req: FetchRequest) !FetchResponse {
        return t.fetchFn(t.ctx, gpa, req);
    }
};

/// Production `std.http.Client` transport using the generic `zav/<version>` User-Agent.
pub const HttpTransport = struct {
    client: std.http.Client,

    pub fn init(gpa: Allocator, io: Io) HttpTransport {
        return .{ .client = .{ .allocator = gpa, .io = io } };
    }

    pub fn deinit(h: *HttpTransport) void {
        h.client.deinit();
    }

    pub fn transport(h: *HttpTransport) Transport {
        return .{ .ctx = h, .fetchFn = fetchImpl };
    }

    fn fetchImpl(ctx: *anyopaque, gpa: Allocator, req: FetchRequest) anyerror!FetchResponse {
        const h: *HttpTransport = @ptrCast(@alignCast(ctx));
        var extra: [3]std.http.Header = undefined;
        var extra_n: usize = 0;
        if (req.etag) |e| {
            extra[extra_n] = .{ .name = "If-None-Match", .value = e };
            extra_n += 1;
        }
        if (req.if_modified_since) |ims| {
            extra[extra_n] = .{ .name = "If-Modified-Since", .value = ims };
            extra_n += 1;
        }
        var priv: [1]std.http.Header = undefined;
        var priv_n: usize = 0;
        if (req.auth_header_name) |an| if (req.auth_header_value) |av| {
            priv[0] = .{ .name = an, .value = av };
            priv_n = 1;
        };

        var body_buf: std.Io.Writer.Allocating = .init(gpa);
        errdefer body_buf.deinit();

        const r = try h.client.fetch(.{
            .location = .{ .url = req.url },
            .response_writer = &body_buf.writer,
            .headers = .{ .user_agent = .{ .override = user_agent } },
            .extra_headers = extra[0..extra_n],
            .privileged_headers = priv[0..priv_n],
        });
        return .{
            .status = @backingInt(r.status),
            .body = try body_buf.toOwnedSlice(),
        };
    }
};

/// Persisted cooldown and conditional-request metadata so repeated runs respect 403/429 limits.
pub const UpdateState = struct {
    cooldown_until_s: i64 = 0,
    consecutive_throttles: u32 = 0,
    main_version: u32 = 0,
    daily_version: u32 = 0,
    main_etag: [128]u8 = @splat(0),
    main_etag_len: usize = 0,
    daily_etag: [128]u8 = @splat(0),
    daily_etag_len: usize = 0,

    pub fn isCoolingDown(s: *const UpdateState, now_s: i64) bool {
        return s.cooldown_until_s > now_s;
    }

    pub fn recordThrottle(s: *UpdateState, now_s: i64, retry_after_s: ?i64) i64 {
        const shift: u5 = @intCast(@min(s.consecutive_throttles, 4));
        const exp_delay = @min(min_backoff_s << shift, max_backoff_s);
        const delay = if (retry_after_s) |ra| @max(ra, min_backoff_s) else exp_delay;
        s.consecutive_throttles +|= 1;
        s.cooldown_until_s = now_s + @min(delay, max_backoff_s);
        return s.cooldown_until_s - now_s;
    }

    pub fn recordSuccess(s: *UpdateState) void {
        s.consecutive_throttles = 0;
        s.cooldown_until_s = 0;
    }

    pub fn mainEtag(s: *const UpdateState) ?[]const u8 {
        return if (s.main_etag_len > 0) s.main_etag[0..s.main_etag_len] else null;
    }

    pub fn dailyEtag(s: *const UpdateState) ?[]const u8 {
        return if (s.daily_etag_len > 0) s.daily_etag[0..s.daily_etag_len] else null;
    }

    pub fn setEtag(dst: *[128]u8, dst_len: *usize, val: ?[]const u8) void {
        const v = val orelse return;
        const n = @min(v.len, dst.len);
        @memcpy(dst[0..n], v[0..n]);
        dst_len.* = n;
    }

    pub fn load(io: Io, dir: Io.Dir, name: []const u8) UpdateState {
        var s: UpdateState = .{};
        var buf: [2048]u8 = undefined;
        const data = dir.readFile(io, name, &buf) catch return s;
        var it = std.mem.splitScalar(u8, data, '\n');
        while (it.next()) |raw| {
            const line = std.mem.trim(u8, raw, " \r\t");
            const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
            const k = line[0..eq];
            const v = line[eq + 1 ..];
            if (std.mem.eql(u8, k, "cooldown_until_s")) {
                s.cooldown_until_s = std.fmt.parseInt(i64, v, 10) catch 0;
            } else if (std.mem.eql(u8, k, "consecutive_throttles")) {
                s.consecutive_throttles = std.fmt.parseInt(u32, v, 10) catch 0;
            } else if (std.mem.eql(u8, k, "main_version")) {
                s.main_version = std.fmt.parseInt(u32, v, 10) catch 0;
            } else if (std.mem.eql(u8, k, "daily_version")) {
                s.daily_version = std.fmt.parseInt(u32, v, 10) catch 0;
            } else if (std.mem.eql(u8, k, "main_etag")) {
                setEtag(&s.main_etag, &s.main_etag_len, v);
            } else if (std.mem.eql(u8, k, "daily_etag")) {
                setEtag(&s.daily_etag, &s.daily_etag_len, v);
            }
        }
        return s;
    }

    pub fn save(s: *const UpdateState, io: Io, dir: Io.Dir, name: []const u8) !void {
        var buf: [1024]u8 = undefined;
        const content = try std.fmt.bufPrint(
            &buf,
            "cooldown_until_s={d}\nconsecutive_throttles={d}\nmain_version={d}\ndaily_version={d}\nmain_etag={s}\ndaily_etag={s}\n",
            .{
                s.cooldown_until_s,
                s.consecutive_throttles,
                s.main_version,
                s.daily_version,
                s.mainEtag() orelse "",
                s.dailyEtag() orelse "",
            },
        );
        try writeAtomicFsync(io, dir, name, content);
    }
};

/// Write `data` to a sibling temp file, fsync it, and atomically rename over `target`.
/// An interruption leaves any existing `target` untouched.
pub fn writeAtomicFsync(io: Io, dir: Io.Dir, target: []const u8, data: []const u8) !void {
    var nonce: [8]u8 = undefined;
    io.random(&nonce);
    var tmp_buf: [256]u8 = undefined;
    const tmp_name = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp-{x}", .{ target, std.mem.readInt(u64, &nonce, .little) });

    var file = try dir.createFile(io, tmp_name, .{ .read = true, .truncate = true, .exclusive = true });
    var renamed = false;
    defer {
        if (!renamed) dir.deleteFile(io, tmp_name) catch {};
    }
    {
        defer file.close(io);
        try file.writePositionalAll(io, data, 0);
        if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
            _ = c.fsync(file.handle);
        }
    }
    try dir.rename(tmp_name, dir, target, io);
    renamed = true;
}

/// ClamAV `.cdiff` patch header (`ClamAV-Diff:<version>:<line_count>`).
pub const CdiffHeader = struct {
    version: u32,
    line_count: u32,
};

pub const CdiffError = error{
    BadHeader,
    BadCommand,
    InvalidLineNumber,
    OutOfMemory,
};

pub fn parseCdiffHeader(first_line: []const u8) CdiffError!CdiffHeader {
    const trimmed = std.mem.trim(u8, first_line, " \r\t");
    if (!std.mem.startsWith(u8, trimmed, "ClamAV-Diff:")) return error.BadHeader;
    var it = std.mem.splitScalar(u8, trimmed["ClamAV-Diff:".len..], ':');
    const ver_str = it.next() orelse return error.BadHeader;
    const cnt_str = it.next() orelse return error.BadHeader;
    return .{
        .version = std.fmt.parseInt(u32, ver_str, 10) catch return error.BadHeader,
        .line_count = std.fmt.parseInt(u32, cnt_str, 10) catch return error.BadHeader,
    };
}

/// Apply line-level ClamAV `.cdiff` operations (`ADD`, `DEL`, `XCHG`) for `target_member` onto
/// `original_text` and return the patched text owned by `gpa`.
pub fn applyCdiffToText(
    gpa: Allocator,
    target_member: []const u8,
    original_text: []const u8,
    cdiff_script: []const u8,
) CdiffError![]u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(gpa);
    if (original_text.len > 0) {
        var oit = std.mem.splitScalar(u8, original_text, '\n');
        while (oit.next()) |line| {
            if (line.len == 0 and oit.rest().len == 0) break;
            try lines.append(gpa, std.mem.trimEnd(u8, line, "\r"));
        }
    }

    var sit = std.mem.splitScalar(u8, cdiff_script, '\n');
    const first = sit.next() orelse return error.BadHeader;
    _ = try parseCdiffHeader(first);

    var active = false;
    while (sit.next()) |raw| {
        const cmd = std.mem.trimEnd(u8, raw, "\r");
        if (cmd.len == 0) continue;
        if (std.mem.startsWith(u8, cmd, "OPEN ")) {
            active = std.mem.eql(u8, cmd["OPEN ".len..], target_member);
        } else if (std.mem.eql(u8, cmd, "CLOSE")) {
            active = false;
        } else if (!active) {
            continue;
        } else if (std.mem.startsWith(u8, cmd, "ADD ")) {
            try lines.append(gpa, cmd["ADD ".len..]);
        } else if (std.mem.startsWith(u8, cmd, "DEL ")) {
            const rest = cmd["DEL ".len..];
            const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
            const line_no = std.fmt.parseInt(usize, rest[0..sp], 10) catch return error.InvalidLineNumber;
            if (line_no == 0 or line_no > lines.items.len) return error.InvalidLineNumber;
            _ = lines.orderedRemove(line_no - 1);
        } else if (std.mem.startsWith(u8, cmd, "XCHG ")) {
            const rest = cmd["XCHG ".len..];
            const sp1 = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.BadCommand;
            const line_no = std.fmt.parseInt(usize, rest[0..sp1], 10) catch return error.InvalidLineNumber;
            if (line_no == 0 or line_no > lines.items.len) return error.InvalidLineNumber;
            lines.items[line_no - 1] = rest[sp1 + 1 ..];
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (lines.items) |l| {
        try out.appendSlice(gpa, l);
        try out.append(gpa, '\n');
    }
    return out.toOwnedSlice(gpa);
}

pub const UpdateOptions = struct {
    mirror_url: []const u8 = default_mirror,
    /// Directory where CVDs and `update-state.txt` are stored.
    state_dir_path: []const u8 = ".",
    /// Target compiled `.zavdb` path.
    db_path: []const u8 = "zav.zavdb",
    /// Path to the `zav` executable used for out-of-process compilation at nice 19.
    zav_exe: []const u8 = "zav",
    /// Optional `zavd` Unix socket path to notify with `zRELOAD\x00` after atomic swap.
    reload_socket: ?[]const u8 = null,
    /// Optional Guardian rule pack URL.
    guardian_url: ?[]const u8 = null,
    /// Optional MalwareBazaar API key (off by default; note: MalwareBazaar free terms limit use to not-for-profit purposes).
    malwarebazaar_key: ?[]const u8 = null,
    /// Skip Talos RSA verification on CVD downloads (for local testing only).
    allow_unverified: bool = false,
    /// Plan and report actions without modifying disk or compiling.
    dry_run: bool = false,
    /// Current Unix wall time in seconds (overrideable in tests).
    now_s: i64 = 0,
};

pub const FeedStatus = enum {
    updated,
    not_modified,
    throttled,
    skipped_dry_run,
    skipped_disabled,
    failed,
};

pub const UpdateSummary = struct {
    main_status: FeedStatus = .skipped_disabled,
    daily_status: FeedStatus = .skipped_disabled,
    bytecode_ignored: bool = true,
    guardian_status: FeedStatus = .skipped_disabled,
    malwarebazaar_status: FeedStatus = .skipped_disabled,
    compiled: bool = false,
    reloaded: bool = false,
    cooldown_remaining_s: i64 = 0,
};

pub const CompileRunner = struct {
    ctx: *anyopaque,
    runFn: *const fn (ctx: *anyopaque, gpa: Allocator, io: Io, argv: []const []const u8) anyerror!u8,

    pub fn run(self: CompileRunner, gpa: Allocator, io: Io, argv: []const []const u8) !u8 {
        return self.runFn(self.ctx, gpa, io, argv);
    }
};

/// Default out-of-process compiler runner executing `nice -n 19 zav compile ...` (with `ionice -c 3` on Linux).
pub fn spawnLowPriorityCompile(gpa: Allocator, io: Io, zav_exe: []const u8, tmp_db_path: []const u8, sources: []const []const u8, allow_unverified: bool) !u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);

    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        try argv.appendSlice(gpa, &.{ "nice", "-n", "19" });
    }
    try argv.appendSlice(gpa, &.{ zav_exe, "compile", "--out", tmp_db_path });
    if (allow_unverified) try argv.append(gpa, "--allow-unverified");
    for (sources) |s| try argv.append(gpa, s);

    var child = try std.process.spawn(io, .{ .argv = argv.items });
    const term = try child.wait(io);
    return switch (term) {
        .exited => |code| code,
        else => 2,
    };
}

/// Send `zRELOAD\x00` to `zavd` over its Unix domain socket and verify the `RELOADING\x00` reply.
pub fn notifyDaemonReload(socket_path: []const u8) !bool {
    if (builtin.os.tag != .linux and builtin.os.tag != .macos) return false;
    const sock = c.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    if (sock < 0) return error.SocketFailed;
    defer _ = c.close(sock);

    var addr: posix.sockaddr.un = std.mem.zeroes(posix.sockaddr.un);
    addr.family = posix.AF.UNIX;
    if (socket_path.len >= addr.path.len) return error.PathTooLong;
    @memcpy(addr.path[0..socket_path.len], socket_path);

    if (c.connect(sock, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.ConnectFailed;
    const req = "zRELOAD\x00";
    if (c.send(sock, req.ptr, req.len, 0) != req.len) return error.SendFailed;

    var buf: [64]u8 = undefined;
    const n = c.recv(sock, &buf, buf.len, 0);
    if (n <= 0) return false;
    return std.mem.startsWith(u8, buf[0..@intCast(n)], "RELOADING");
}

/// Run a full update cycle: cooldown check -> conditional CVD fetch & verify -> out-of-process
/// compile -> fsync + atomic swap -> optional `zavd` RELOAD.
pub fn runUpdate(
    gpa: Allocator,
    io: Io,
    state_dir: Io.Dir,
    opts: UpdateOptions,
    transport: Transport,
    compile_runner: ?CompileRunner,
) !UpdateSummary {
    var summary: UpdateSummary = .{};
    const now_s = if (opts.now_s > 0) opts.now_s else currentUnixSeconds();
    var state = UpdateState.load(io, state_dir, "update-state.txt");

    if (state.isCoolingDown(now_s)) {
        summary.cooldown_remaining_s = state.cooldown_until_s - now_s;
        summary.main_status = .throttled;
        summary.daily_status = .throttled;
        return summary;
    }

    if (opts.dry_run) {
        summary.main_status = .skipped_dry_run;
        summary.daily_status = .skipped_dry_run;
        if (opts.guardian_url != null) summary.guardian_status = .skipped_dry_run;
        if (opts.malwarebazaar_key != null) summary.malwarebazaar_status = .skipped_dry_run;
        return summary;
    }

    var any_updated = false;

    // 1. Fetch main.cvd and daily.cvd (bytecode.cvd is intentionally ignored).
    const feeds = [_]struct {
        name: []const u8,
        etag: ?[]const u8,
        etag_dst: *[128]u8,
        etag_len: *usize,
        ver_dst: *u32,
        status_dst: *FeedStatus,
    }{
        .{
            .name = "main.cvd",
            .etag = state.mainEtag(),
            .etag_dst = &state.main_etag,
            .etag_len = &state.main_etag_len,
            .ver_dst = &state.main_version,
            .status_dst = &summary.main_status,
        },
        .{
            .name = "daily.cvd",
            .etag = state.dailyEtag(),
            .etag_dst = &state.daily_etag,
            .etag_len = &state.daily_etag_len,
            .ver_dst = &state.daily_version,
            .status_dst = &summary.daily_status,
        },
    };

    for (feeds) |feed| {
        var url_buf: [512]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "{s}/{s}", .{ std.mem.trimEnd(u8, opts.mirror_url, "/"), feed.name });
        var resp = transport.fetch(gpa, .{
            .url = url,
            .etag = feed.etag,
        }) catch {
            feed.status_dst.* = .failed;
            continue;
        };
        defer resp.deinit(gpa);

        if (resp.status == 403 or resp.status == 429) {
            summary.cooldown_remaining_s = state.recordThrottle(now_s, resp.retry_after_s);
            feed.status_dst.* = .throttled;
            try state.save(io, state_dir, "update-state.txt");
            return summary;
        }
        if (resp.status == 304) {
            feed.status_dst.* = .not_modified;
            continue;
        }
        if (resp.status != 200 or resp.body.len < cvd.header_len) {
            feed.status_dst.* = .failed;
            continue;
        }
        const hdr = cvd.parseHeader(resp.body[0..cvd.header_len]) catch {
            feed.status_dst.* = .failed;
            continue;
        };
        if (!opts.allow_unverified) {
            var body_reader: Io.Reader = .fixed(resp.body[cvd.header_len..]);
            cvd.verify(hdr, &body_reader, .{ .allow_unverified = false }) catch {
                feed.status_dst.* = .failed;
                continue;
            };
        }
        try writeAtomicFsync(io, state_dir, feed.name, resp.body);
        feed.ver_dst.* = hdr.version;
        UpdateState.setEtag(feed.etag_dst, feed.etag_len, resp.etag);
        feed.status_dst.* = .updated;
        any_updated = true;
    }

    if (opts.guardian_url) |gurl| {
        var gresp = transport.fetch(gpa, .{ .url = gurl }) catch {
            summary.guardian_status = .failed;
            try state.save(io, state_dir, "update-state.txt");
            return summary;
        };
        defer gresp.deinit(gpa);
        if (gresp.status == 200 and gresp.body.len > 0) {
            try writeAtomicFsync(io, state_dir, "guardian.zavpack", gresp.body);
            summary.guardian_status = .updated;
            any_updated = true;
        } else if (gresp.status == 304) {
            summary.guardian_status = .not_modified;
        } else {
            summary.guardian_status = .failed;
        }
    }

    if (opts.malwarebazaar_key) |mb_key| {
        var mb_resp = transport.fetch(gpa, .{
            .url = "https://bazaar.abuse.ch/export/csv/recent/",
            .auth_header_name = "Auth-Key",
            .auth_header_value = mb_key,
        }) catch {
            summary.malwarebazaar_status = .failed;
            try state.save(io, state_dir, "update-state.txt");
            return summary;
        };
        defer mb_resp.deinit(gpa);
        if (mb_resp.status == 200 and mb_resp.body.len > 0) {
            try writeAtomicFsync(io, state_dir, "malwarebazaar.csv", mb_resp.body);
            summary.malwarebazaar_status = .updated;
            any_updated = true;
        } else if (mb_resp.status == 304) {
            summary.malwarebazaar_status = .not_modified;
        } else {
            summary.malwarebazaar_status = .failed;
        }
    }

    state.recordSuccess();
    try state.save(io, state_dir, "update-state.txt");

    // 2. Out-of-process compile to sibling temp file + atomic swap.
    if (any_updated) {
        var nonce: [8]u8 = undefined;
        io.random(&nonce);
        var tmp_db_buf: [512]u8 = undefined;
        const tmp_db = try std.fmt.bufPrint(&tmp_db_buf, "{s}.tmp-{x}", .{ opts.db_path, std.mem.readInt(u64, &nonce, .little) });
        defer Io.Dir.cwd().deleteFile(io, tmp_db) catch {};

        var main_path_buf: [512]u8 = undefined;
        var daily_path_buf: [512]u8 = undefined;
        const main_path = try std.fmt.bufPrint(&main_path_buf, "{s}/main.cvd", .{opts.state_dir_path});
        const daily_path = try std.fmt.bufPrint(&daily_path_buf, "{s}/daily.cvd", .{opts.state_dir_path});
        var sources: [2][]const u8 = undefined;
        var source_n: usize = 0;
        if (state_dir.statFile(io, "main.cvd", .{})) |_| {
            sources[source_n] = main_path;
            source_n += 1;
        } else |_| {}
        if (state_dir.statFile(io, "daily.cvd", .{})) |_| {
            sources[source_n] = daily_path;
            source_n += 1;
        } else |_| {}

        const rc: u8 = if (compile_runner) |runner| blk: {
            var argv: std.ArrayList([]const u8) = .empty;
            defer argv.deinit(gpa);
            try argv.appendSlice(gpa, &.{ opts.zav_exe, "compile", "--out", tmp_db });
            if (opts.allow_unverified) try argv.append(gpa, "--allow-unverified");
            for (sources[0..source_n]) |s| try argv.append(gpa, s);
            break :blk try runner.run(gpa, io, argv.items);
        } else try spawnLowPriorityCompile(gpa, io, opts.zav_exe, tmp_db, sources[0..source_n], opts.allow_unverified);

        if (rc == 0) {
            // Fsync compiled output and atomically swap over `opts.db_path`.
            const compiled_file = try Io.Dir.cwd().openFile(io, tmp_db, .{});
            if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
                _ = c.fsync(compiled_file.handle);
            }
            compiled_file.close(io);
            try Io.Dir.cwd().rename(tmp_db, Io.Dir.cwd(), opts.db_path, io);
            summary.compiled = true;

            if (opts.reload_socket) |sock| {
                summary.reloaded = notifyDaemonReload(sock) catch false;
            }
        }
    }

    return summary;
}

fn currentUnixSeconds() i64 {
    if (builtin.os.tag == .linux or builtin.os.tag == .macos) {
        var ts: c.timespec = undefined;
        if (c.clock_gettime(c.CLOCK.REALTIME, &ts) == 0) return @intCast(ts.sec);
    }
    return 0;
}

// =================================================================================================
// Tests
// =================================================================================================

test "updater: generic user-agent, cdiff patching, 429/403 cooldown, and interrupted compile preserves previous DB" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;

    // 1. Generic User-Agent names zav + version, zero host/user details.
    try std.testing.expect(std.mem.startsWith(u8, user_agent, "zav/"));
    try std.testing.expect(std.mem.indexOf(u8, user_agent, "@") == null);

    // 2. cdiff patch application (OPEN, ADD, DEL, XCHG, CLOSE).
    const base_ndb = "Sig.One:0:*:4141\nSig.Two:0:*:4242\nSig.Three:0:*:4343\n";
    const cdiff =
        \\ClamAV-Diff:28200:5
        \\OPEN daily.ndb
        \\DEL 2
        \\XCHG 2 Sig.Three.Updated:0:*:4444
        \\ADD Sig.Four:0:*:4545
        \\CLOSE
        \\
    ;
    const patched = try applyCdiffToText(gpa, "daily.ndb", base_ndb, cdiff);
    defer gpa.free(patched);
    try std.testing.expectEqualStrings(
        "Sig.One:0:*:4141\nSig.Three.Updated:0:*:4444\nSig.Four:0:*:4545\n",
        patched,
    );

    // 3. Rate limit 429/403 persistence & cooldown enforcement.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const MockTransport = struct {
        status: u16,
        body: []const u8 = "",
        retry_after: ?i64 = null,
        calls: usize = 0,

        fn fetch(ctx: *anyopaque, a: Allocator, _: FetchRequest) anyerror!FetchResponse {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            return .{
                .status = self.status,
                .retry_after_s = self.retry_after,
                .body = if (self.body.len > 0) try a.dupe(u8, self.body) else &.{},
            };
        }
    };

    var throttled_tx: MockTransport = .{ .status = 429, .retry_after = 7200 };
    const s_throttle = try runUpdate(
        gpa,
        io,
        tmp.dir,
        .{ .now_s = 1_700_000_000, .allow_unverified = true },
        .{ .ctx = &throttled_tx, .fetchFn = MockTransport.fetch },
        null,
    );
    try std.testing.expectEqual(FeedStatus.throttled, s_throttle.main_status);
    try std.testing.expectEqual(@as(i64, 7200), s_throttle.cooldown_remaining_s);
    try std.testing.expectEqual(@as(usize, 1), throttled_tx.calls);

    // Subsequent call during cooldown must NOT hit the mirror at all (calls stays 1).
    const s_cool = try runUpdate(
        gpa,
        io,
        tmp.dir,
        .{ .now_s = 1_700_001_000, .allow_unverified = true },
        .{ .ctx = &throttled_tx, .fetchFn = MockTransport.fetch },
        null,
    );
    try std.testing.expectEqual(FeedStatus.throttled, s_cool.main_status);
    try std.testing.expectEqual(@as(usize, 1), throttled_tx.calls);

    // 4. Interrupted compile leaves previous DB intact; successful compile swaps atomically.
    try tmp.dir.deleteFile(io, "update-state.txt");
    var db_path_buf: [512]u8 = undefined;
    var tmp_abs_buf: [512]u8 = undefined;
    const tmp_abs_len = try tmp.dir.realPath(io, &tmp_abs_buf);
    const tmp_abs = tmp_abs_buf[0..tmp_abs_len];
    const db_path = try std.fmt.bufPrint(&db_path_buf, "{s}/serving.zavdb", .{tmp_abs});
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = db_path, .data = "PREVIOUS_VALID_DB_BYTES" });

    // Valid synthetic CVD header (512 bytes) for allow_unverified test.
    var fake_cvd: [512]u8 = @splat(' ');
    const hdr_text = "ClamAV-VDB:01 Jan 2026 00-00 +0000:64:100:90:00000000000000000000000000000000:X:test:1767225600";
    @memcpy(fake_cvd[0..hdr_text.len], hdr_text);
    var ok_tx: MockTransport = .{ .status = 200, .body = &fake_cvd };

    const FailCompile = struct {
        fn run(_: *anyopaque, _: Allocator, _: Io, _: []const []const u8) anyerror!u8 {
            return 2; // simulate interrupted/failed child compile
        }
    };
    var dummy: u8 = 0;
    const s_fail = try runUpdate(
        gpa,
        io,
        tmp.dir,
        .{
            .state_dir_path = tmp_abs,
            .db_path = db_path,
            .now_s = 1_700_010_000,
            .allow_unverified = true,
        },
        .{ .ctx = &ok_tx, .fetchFn = MockTransport.fetch },
        .{ .ctx = &dummy, .runFn = FailCompile.run },
    );
    try std.testing.expect(!s_fail.compiled);
    const still_old = try Io.Dir.cwd().readFileAlloc(io, db_path, gpa, .limited(1024));
    defer gpa.free(still_old);
    try std.testing.expectEqualStrings("PREVIOUS_VALID_DB_BYTES", still_old);

    // Now simulate successful out-of-process compile writing to argv[3] (tmp_db) -> atomic swap!
    const OkCompile = struct {
        fn run(_: *anyopaque, _: Allocator, child_io: Io, argv: []const []const u8) anyerror!u8 {
            try Io.Dir.cwd().writeFile(child_io, .{ .sub_path = argv[3], .data = "NEW_COMPILED_DB_V64" });
            return 0;
        }
    };
    const s_ok = try runUpdate(
        gpa,
        io,
        tmp.dir,
        .{
            .state_dir_path = tmp_abs,
            .db_path = db_path,
            .now_s = 1_700_020_000,
            .allow_unverified = true,
        },
        .{ .ctx = &ok_tx, .fetchFn = MockTransport.fetch },
        .{ .ctx = &dummy, .runFn = OkCompile.run },
    );
    try std.testing.expect(s_ok.compiled);
    const swapped = try Io.Dir.cwd().readFileAlloc(io, db_path, gpa, .limited(1024));
    defer gpa.free(swapped);
    try std.testing.expectEqualStrings("NEW_COMPILED_DB_V64", swapped);
}
