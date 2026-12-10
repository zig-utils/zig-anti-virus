//! clamd-compatible wire protocol (docs/DESIGN.md section 9, P6.08).
//!
//! Speaks every clamd command in `z` (NUL-terminated), `n` (newline-terminated), and bare legacy
//! forms:
//!   PING, VERSION, VERSIONCOMMANDS, RELOAD, SHUTDOWN, STATS,
//!   SCAN, CONTSCAN, MULTISCAN, ALLMATCHSCAN,
//!   INSTREAM, FILDES (SCM_RIGHTS), IDSESSION and END.
//!
//! Wire compatibility:
//! - Replies use `\x00` for `z`-prefixed commands and `\n` for `n`-prefixed and bare commands.
//! - Inside `IDSESSION`, every reply is prefixed with `<id>: ` using the session's terminator.
//! - `INSTREAM` reads repeated 4-byte big-endian chunk lengths followed by chunk bytes until a
//!   zero-length chunk, enforcing `stream_max_length` with `INSTREAM size limit exceeded. ERROR`.
//! - `FILDES` receives a file descriptor over a Unix domain socket via `SCM_RIGHTS` for zero-copy
//!   scanning via `Pipeline.scanFile`.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const epoch = @import("../rt/epoch.zig");
const bodyscan = @import("../engine/bodyscan.zig");
const hashscan = @import("../engine/hashscan.zig");
const layerscan = @import("../engine/layerscan.zig");
const limits_mod = @import("../engine/limits.zig");
const result_mod = @import("../engine/result.zig");
const scan_mod = @import("../engine/scan.zig");
const stream_scan = @import("stream_scan.zig");
const vm_match = @import("../match/verify_vm.zig");

const Allocator = std.mem.Allocator;

pub const is_posix = builtin.os.tag == .linux or builtin.os.tag == .macos;
pub const default_stream_max_length: usize = 25 * 1024 * 1024;
pub const max_command_len: usize = 8192;
pub const version_commands_suffix =
    "| COMMANDS: SCAN QUIT RELOAD PING CONTSCAN VERSIONCOMMANDS VERSION END SHUTDOWN MULTISCAN FILDES STATS IDSESSION INSTREAM ALLMATCHSCAN";

pub const Prefix = enum {
    z,
    n,
    bare,

    pub fn replyTerm(p: Prefix) u8 {
        return if (p == .z) 0 else '\n';
    }
};

pub const Command = union(enum) {
    ping,
    version,
    versioncommands,
    reload,
    shutdown,
    stats,
    idsession,
    end,
    instream,
    fildes,
    scan: []const u8,
    contscan: []const u8,
    multiscan: []const u8,
    allmatchscan: []const u8,
    unknown,
};

pub const ParsedCommand = struct {
    prefix: Prefix,
    command: Command,
    /// Total bytes consumed from the input buffer, including the command terminator.
    consumed: usize,
};

pub const ParseError = error{LineTooLong};

/// Parse one clamd command frame from `buf`.
/// Returns `null` when more bytes are needed to reach the command terminator.
pub fn parseCommand(buf: []const u8) ParseError!?ParsedCommand {
    if (buf.len == 0) return null;

    var prefix: Prefix = .bare;
    var body_start: usize = 0;
    if (buf[0] == 'z') {
        prefix = .z;
        body_start = 1;
    } else if (buf[0] == 'n') {
        prefix = .n;
        body_start = 1;
    }

    const term_pos: usize = switch (prefix) {
        .z => std.mem.indexOfScalarPos(u8, buf, body_start, 0) orelse {
            if (buf.len > max_command_len) return error.LineTooLong;
            return null;
        },
        .n => std.mem.indexOfScalarPos(u8, buf, body_start, '\n') orelse {
            if (buf.len > max_command_len) return error.LineTooLong;
            return null;
        },
        .bare => std.mem.indexOfAnyPos(u8, buf, body_start, "\n\x00") orelse {
            if (buf.len > max_command_len) return error.LineTooLong;
            return null;
        },
    };
    if (term_pos > max_command_len) return error.LineTooLong;

    var raw = buf[body_start..term_pos];
    if (prefix != .z and raw.len > 0 and raw[raw.len - 1] == '\r') {
        raw = raw[0 .. raw.len - 1];
    }

    const cmd = classifyCommand(raw);
    return .{
        .prefix = prefix,
        .command = cmd,
        .consumed = term_pos + 1,
    };
}

fn classifyCommand(raw: []const u8) Command {
    if (std.mem.eql(u8, raw, "PING")) return .ping;
    if (std.mem.eql(u8, raw, "VERSION")) return .version;
    if (std.mem.eql(u8, raw, "VERSIONCOMMANDS")) return .versioncommands;
    if (std.mem.eql(u8, raw, "RELOAD")) return .reload;
    if (std.mem.eql(u8, raw, "SHUTDOWN")) return .shutdown;
    if (std.mem.eql(u8, raw, "STATS")) return .stats;
    if (std.mem.eql(u8, raw, "IDSESSION")) return .idsession;
    if (std.mem.eql(u8, raw, "END")) return .end;
    if (std.mem.eql(u8, raw, "INSTREAM")) return .instream;
    if (std.mem.eql(u8, raw, "FILDES")) return .fildes;

    if (std.mem.startsWith(u8, raw, "SCAN ") and raw.len > 5) return .{ .scan = raw[5..] };
    if (std.mem.startsWith(u8, raw, "CONTSCAN ") and raw.len > 9) return .{ .contscan = raw[9..] };
    if (std.mem.startsWith(u8, raw, "MULTISCAN ") and raw.len > 10) return .{ .multiscan = raw[10..] };
    if (std.mem.startsWith(u8, raw, "ALLMATCHSCAN ") and raw.len > 13) return .{ .allmatchscan = raw[13..] };
    return .unknown;
}

pub const InstreamFrame = struct {
    payload: []const u8,
    consumed: usize,
};

pub const InstreamError = error{
    StreamLimitExceeded,
    OutOfMemory,
};

/// Parse a complete in-memory `INSTREAM` chunk sequence (`[u32 be len][bytes]...[0]`) into `out`.
/// Returns `null` if the buffer does not yet contain the terminating zero-length chunk.
pub fn parseInstreamBuffer(
    buf: []const u8,
    max_len: usize,
    gpa: Allocator,
    out: *std.ArrayList(u8),
) InstreamError!?InstreamFrame {
    out.clearRetainingCapacity();
    var pos: usize = 0;
    var total: usize = 0;
    while (true) {
        if (pos + 4 > buf.len) return null;
        const chunk_len: usize = std.mem.readInt(u32, buf[pos..][0..4], .big);
        pos += 4;
        if (chunk_len == 0) {
            return .{ .payload = out.items, .consumed = pos };
        }
        if (chunk_len > max_len or total + chunk_len > max_len) {
            return error.StreamLimitExceeded;
        }
        if (pos + chunk_len > buf.len) return null;
        try out.appendSlice(gpa, buf[pos..][0..chunk_len]);
        pos += chunk_len;
        total += chunk_len;
    }
}

/// Shared daemon state used by clamd connections.
pub const Server = struct {
    gpa: Allocator,
    io: Io,
    store: *epoch.EngineStore,
    db_dir: Io.Dir,
    db_path: []const u8,
    version_text: []const u8 = "0.1.1",
    stream_max_length: usize = default_stream_max_length,
    stream_deadline_ns: u64 = 0,
    spill_dir: ?Io.Dir = null,
    fail_closed: bool = true,
    pcre_limit_fail_closed: bool = false,
    max_threads: u32 = 8,
    active_threads: std.atomic.Value(u32) = .init(0),
    queue_items: std.atomic.Value(u32) = .init(0),
    total_scans: std.atomic.Value(u64) = .init(0),
    shutdown_requested: std.atomic.Value(bool) = .init(false),

    pub fn isShuttingDown(s: *const Server) bool {
        return s.shutdown_requested.load(.acquire);
    }
};

/// A descriptor received with stream data, waiting for the `FILDES` command it belongs to.
const PendingFd = struct {
    fd: posix.fd_t,
    /// Stream offsets of the read that delivered the descriptor, `[read_start, read_end)`.
    read_start: u64,
    read_end: u64,

    /// Stream offset of the one byte certain to belong to the message that carried the
    /// descriptor. Linux ends a read with that message; macOS starts a new read at it. The
    /// message may also span other bytes of the read.
    fn carrier(p: PendingFd) u64 {
        return if (builtin.os.tag == .linux) p.read_end - 1 else p.read_start;
    }
};

/// Buffered connection reader/writer over a POSIX socket descriptor (`AF_UNIX` or `AF_INET`).
///
/// Every read goes through `recvmsg` with room for `SCM_RIGHTS`: a plain read that reaches the
/// byte carrying a `FILDES` descriptor makes the kernel discard the descriptor. Received
/// descriptors wait in `pending` until a `FILDES` command takes them; call `deinit` to close
/// any left over.
pub const SocketConn = struct {
    fd: posix.fd_t,
    buf: [16 * 1024]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    /// Stream offset of `buf[start]`.
    consumed_total: u64 = 0,
    /// Stream offset where the most recent command began.
    command_start: u64 = 0,
    pending: [max_pending_fds]PendingFd = undefined,
    pending_len: usize = 0,

    const max_pending_fds = 4;
    /// A read carries at most one descriptor message (see `PendingFd.carrier`), and a message
    /// carries at most 253 descriptors on Linux and 254 on macOS. Sizing the control buffer
    /// for all of them keeps it from being truncated: macOS still installs the descriptors
    /// that did not fit, where nothing can see them to close them.
    const max_fds_per_read = 256;

    pub fn init(fd: posix.fd_t) SocketConn {
        return .{ .fd = fd };
    }

    /// Close descriptors that arrived but were never taken by a `FILDES` command.
    pub fn deinit(conn: *SocketConn) void {
        for (conn.pending[0..conn.pending_len]) |p| _ = c.close(p.fd);
        conn.pending_len = 0;
    }

    fn buffered(conn: *const SocketConn) []const u8 {
        return conn.buf[conn.start..conn.end];
    }

    fn consume(conn: *SocketConn, n: usize) void {
        conn.start += n;
        conn.consumed_total += n;
        if (conn.start == conn.end) {
            conn.start = 0;
            conn.end = 0;
        }
    }

    /// Consume a parsed command frame, remembering where it began for `takeFildes`.
    pub fn consumeCommand(conn: *SocketConn, n: usize) void {
        conn.command_start = conn.consumed_total;
        conn.consume(n);
    }

    fn pushPending(conn: *SocketConn, fd: posix.fd_t, read_start: u64, read_end: u64) void {
        if (conn.pending_len == conn.pending.len) {
            _ = c.close(fd);
            return;
        }
        conn.pending[conn.pending_len] = .{ .fd = fd, .read_start = read_start, .read_end = read_end };
        conn.pending_len += 1;
    }

    fn popPending(conn: *SocketConn) PendingFd {
        std.debug.assert(conn.pending_len > 0);
        const first = conn.pending[0];
        std.mem.copyForwards(PendingFd, conn.pending[0 .. conn.pending_len - 1], conn.pending[1..conn.pending_len]);
        conn.pending_len -= 1;
        return first;
    }

    /// Take the descriptor for the `FILDES` command just consumed by `consumeCommand`, reading
    /// until it arrives. The descriptor's message may hold the command, the one byte that
    /// follows it, or both, along with neighbouring bytes. A descriptor whose carrier byte lies
    /// on the command or that following byte wins over one whose read merely overlaps them.
    /// The following byte is consumed when it is the carrier, or when it is a NUL from the
    /// descriptor's read (an empty command is never valid). Descriptors that arrived with
    /// earlier commands are closed. A byte after the command that carries no descriptor is
    /// consumed and reported as `error.NoFileDescriptor`.
    pub fn takeFildes(conn: *SocketConn) !posix.fd_t {
        if (!is_posix) return error.Unsupported;
        const cmd_start = conn.command_start;
        const cmd_end = conn.consumed_total;
        while (true) {
            while (conn.pending_len > 0 and conn.pending[0].read_end <= cmd_start) {
                _ = c.close(conn.popPending().fd);
            }
            // Carriers ascend in arrival order.
            for (conn.pending[0..conn.pending_len], 0..) |p, i| {
                if (p.carrier() < cmd_start) continue;
                if (p.carrier() > cmd_end) break;
                for (0..i) |_| _ = c.close(conn.popPending().fd);
                return conn.takePending(cmd_end);
            }
            const overlaps = conn.pending_len > 0 and conn.pending[0].read_start <= cmd_end;
            if (conn.buffered().len > 0) {
                // Byte `cmd_end` has been read, so every descriptor that could carry it has too.
                if (overlaps) return conn.takePending(cmd_end);
                conn.consume(1);
                return error.NoFileDescriptor;
            }
            if (overlaps) {
                // Check for a carrier on the following byte without waiting: a client that
                // sent the descriptor with the command may be waiting for the reply.
                const got = conn.fill(posix.MSG.DONTWAIT) catch |err| switch (err) {
                    error.WouldBlock => return conn.takePending(cmd_end),
                    else => return err,
                };
                if (got == 0) return conn.takePending(cmd_end);
                continue;
            }
            if (try conn.fill(0) == 0) return error.UnexpectedEof;
        }
    }

    /// Pop the first pending descriptor for a `FILDES` command that ended at `cmd_end`.
    fn takePending(conn: *SocketConn, cmd_end: u64) posix.fd_t {
        const p = conn.popPending();
        const next = conn.buffered();
        if (next.len > 0 and cmd_end >= p.read_start and cmd_end < p.read_end and
            (cmd_end == p.carrier() or next[0] == 0)) conn.consume(1);
        return p.fd;
    }

    fn compact(conn: *SocketConn) void {
        if (conn.start == 0) return;
        const len = conn.end - conn.start;
        if (len > 0) std.mem.copyForwards(u8, conn.buf[0..len], conn.buf[conn.start..conn.end]);
        conn.start = 0;
        conn.end = len;
    }

    fn fill(conn: *SocketConn, flags: u32) !usize {
        conn.compact();
        if (conn.end == conn.buf.len) return error.BufferFull;
        if (!is_posix) {
            std.debug.assert(flags == 0);
            while (true) {
                const rc = c.recv(conn.fd, conn.buf[conn.end..].ptr, conn.buf.len - conn.end, 0);
                if (rc >= 0) {
                    const n: usize = @intCast(rc);
                    conn.end += n;
                    return n;
                }
                if (posix.errno(rc) == .INTR) continue;
                return error.IoError;
            }
        }
        var iov = [_]posix.iovec{.{ .base = conn.buf[conn.end..].ptr, .len = conn.buf.len - conn.end }};
        var ctrl: [cmsgSpace(max_fds_per_read * @sizeOf(c_int))]u8 align(@alignOf(c.cmsghdr)) = @splat(0);
        var msg: c.msghdr = .{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &ctrl,
            .controllen = @intCast(ctrl.len),
            .flags = 0,
        };
        const n: usize = while (true) {
            const rc = c.recvmsg(conn.fd, &msg, flags);
            if (rc >= 0) break @intCast(rc);
            switch (posix.errno(rc)) {
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                else => return error.IoError,
            }
        };
        const read_start = conn.consumed_total + (conn.end - conn.start);
        conn.end += n;
        var it = RightsIterator.init(ctrl[0..@min(@as(usize, @intCast(msg.controllen)), ctrl.len)]);
        if (msg.flags & posix.MSG.CTRUNC != 0) {
            // Descriptors past the buffer may be open with no way to find them; drop the client.
            while (it.next()) |fd| _ = c.close(fd);
            return error.ControlTruncated;
        }
        if (n == 0) {
            // Descriptors cannot ride on end-of-stream; close any the kernel handed over anyway.
            while (it.next()) |fd| _ = c.close(fd);
            return 0;
        }
        while (it.next()) |fd| conn.pushPending(fd, read_start, read_start + n);
        return n;
    }

    fn readExact(conn: *SocketConn, dst: []u8) !void {
        var off: usize = 0;
        while (off < dst.len) {
            const avail = conn.buffered();
            if (avail.len > 0) {
                const take = @min(avail.len, dst.len - off);
                @memcpy(dst[off..][0..take], avail[0..take]);
                conn.consume(take);
                off += take;
                continue;
            }
            const got = try conn.fill(0);
            if (got == 0) return error.UnexpectedEof;
        }
    }

    pub fn writeAll(conn: *SocketConn, data: []const u8) !void {
        var off: usize = 0;
        while (off < data.len) {
            const rc = c.send(conn.fd, data[off..].ptr, data.len - off, 0);
            if (rc >= 0) {
                const n: usize = @intCast(rc);
                if (n == 0) return error.BrokenPipe;
                off += n;
                continue;
            }
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
    }

    /// Read one clamd command frame from the socket. Returns `null` on clean EOF before a command.
    pub fn readCommand(conn: *SocketConn) !?ParsedCommand {
        while (true) {
            if (conn.buffered().len > 0) {
                if (try parseCommand(conn.buffered())) |parsed| {
                    return parsed;
                }
            }
            const got = try conn.fill(0);
            if (got == 0) {
                if (conn.buffered().len == 0) return null;
                return error.UnexpectedEof;
            }
        }
    }

    /// Stream an `INSTREAM` payload directly into a resumable `StreamScan` job in bounded pieces,
    /// enforcing `stream.max_bytes` and `stream.deadline_ns` without buffering the whole payload in memory.
    pub fn readInstreamInto(conn: *SocketConn, stream: *stream_scan.StreamScan) !void {
        var len_buf: [4]u8 = undefined;
        var chunk_buf: [16 * 1024]u8 = undefined;
        while (true) {
            try conn.readExact(&len_buf);
            const chunk_len: usize = std.mem.readInt(u32, &len_buf, .big);
            if (chunk_len == 0) return;
            if (chunk_len > stream.max_bytes or stream.total_bytes > stream.max_bytes - chunk_len) {
                return error.StreamLimitExceeded;
            }
            var rem = chunk_len;
            while (rem > 0) {
                const take = @min(rem, chunk_buf.len);
                try conn.readExact(chunk_buf[0..take]);
                try stream.feed(chunk_buf[0..take]);
                rem -= take;
            }
        }
    }
};

const cmsg_align: usize = if (builtin.os.tag == .linux) @sizeOf(usize) else @sizeOf(u32);

fn cmsgAlign(n: usize) usize {
    return std.mem.alignForward(usize, n, cmsg_align);
}

fn cmsgSpace(data_len: usize) usize {
    return cmsgAlign(@sizeOf(c.cmsghdr)) + cmsgAlign(data_len);
}

fn cmsgLen(data_len: usize) usize {
    return cmsgAlign(@sizeOf(c.cmsghdr)) + data_len;
}

/// Walks the `SCM_RIGHTS` descriptors in a received control buffer.
const RightsIterator = struct {
    ctrl: []const u8,
    /// Offset of the next control message header.
    off: usize = 0,
    /// Unread descriptor bytes of the current `SCM_RIGHTS` message.
    data_off: usize = 0,
    data_end: usize = 0,

    fn init(ctrl: []const u8) RightsIterator {
        return .{ .ctrl = ctrl };
    }

    fn next(it: *RightsIterator) ?posix.fd_t {
        const hdr_size = cmsgAlign(@sizeOf(c.cmsghdr));
        while (true) {
            if (it.data_off + @sizeOf(c_int) <= it.data_end) {
                var fd: c_int = -1;
                @memcpy(std.mem.asBytes(&fd), it.ctrl[it.data_off..][0..@sizeOf(c_int)]);
                it.data_off += @sizeOf(c_int);
                if (fd < 0) continue;
                return @intCast(fd);
            }
            if (it.off + hdr_size > it.ctrl.len) return null;
            var hdr: c.cmsghdr = undefined;
            @memcpy(std.mem.asBytes(&hdr), it.ctrl[it.off..][0..@sizeOf(c.cmsghdr)]);
            const len: usize = @intCast(hdr.len);
            if (len < hdr_size) return null;
            // A truncated message keeps its full length; walk the descriptors that were received.
            const avail = @min(len, it.ctrl.len - it.off);
            if (hdr.level == posix.SOL.SOCKET and hdr.type == posix.SCM.RIGHTS) {
                it.data_off = it.off + hdr_size;
                it.data_end = it.off + avail;
            }
            it.off = @min(it.ctrl.len, it.off + cmsgAlign(len));
        }
    }
};

/// Receive a single file descriptor over a Unix domain socket via `SCM_RIGHTS` (`FILDES`).
pub fn recvFildes(sock_fd: posix.fd_t) !posix.fd_t {
    if (!is_posix) return error.Unsupported;
    var dummy: [1]u8 = .{0};
    var iov = [_]posix.iovec{.{ .base = &dummy, .len = dummy.len }};
    var ctrl: [64]u8 align(@alignOf(c.cmsghdr)) = @splat(0);
    var msg: c.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &ctrl,
        .controllen = @intCast(ctrl.len),
        .flags = 0,
    };
    while (true) {
        const rc = c.recvmsg(sock_fd, &msg, 0);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
        if (rc == 0) return error.UnexpectedEof;
        break;
    }
    if (msg.controllen < cmsgLen(@sizeOf(c_int))) return error.NoFileDescriptor;
    const hdr: *const c.cmsghdr = @ptrCast(@alignCast(&ctrl));
    if (hdr.level != posix.SOL.SOCKET or hdr.type != posix.SCM.RIGHTS) return error.NoFileDescriptor;
    if (hdr.len < cmsgLen(@sizeOf(c_int))) return error.NoFileDescriptor;
    const data_off = cmsgAlign(@sizeOf(c.cmsghdr));
    var passed_fd: c_int = -1;
    @memcpy(std.mem.asBytes(&passed_fd), ctrl[data_off..][0..@sizeOf(c_int)]);
    if (passed_fd < 0) return error.NoFileDescriptor;
    return @intCast(passed_fd);
}

/// Send a single file descriptor over a Unix domain socket via `SCM_RIGHTS` (client / test helper).
pub fn sendFildes(sock_fd: posix.fd_t, fd_to_send: posix.fd_t) !void {
    return sendWithFds(sock_fd, &.{0}, &.{fd_to_send});
}

/// Send `data` in one message with `fds` attached via `SCM_RIGHTS`.
fn sendWithFds(sock_fd: posix.fd_t, data: []const u8, fds: []const posix.fd_t) !void {
    if (!is_posix) return error.Unsupported;
    std.debug.assert(data.len > 0);
    std.debug.assert(fds.len > 0 and fds.len <= SocketConn.max_fds_per_read);
    var iov = [_]posix.iovec_const{.{ .base = data.ptr, .len = data.len }};
    const space = cmsgSpace(fds.len * @sizeOf(c_int));
    var ctrl: [cmsgSpace(SocketConn.max_fds_per_read * @sizeOf(c_int))]u8 align(@alignOf(c.cmsghdr)) = @splat(0);
    const hdr: *c.cmsghdr = @ptrCast(@alignCast(&ctrl));
    hdr.* = .{
        .len = @intCast(cmsgLen(fds.len * @sizeOf(c_int))),
        .level = posix.SOL.SOCKET,
        .type = posix.SCM.RIGHTS,
    };
    const data_off = cmsgAlign(@sizeOf(c.cmsghdr));
    for (fds, 0..) |fd, i| {
        const fd_c: c_int = @intCast(fd);
        @memcpy(ctrl[data_off + i * @sizeOf(c_int) ..][0..@sizeOf(c_int)], std.mem.asBytes(&fd_c));
    }
    var msg: c.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &ctrl,
        .controllen = @intCast(space),
        .flags = 0,
    };
    while (true) {
        const rc = c.sendmsg(sock_fd, &msg, 0);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
        return;
    }
}

/// Serve a single client connection (one-shot command or `IDSESSION` pipeline) using `pipeline`.
pub fn handleConnection(
    server: *Server,
    fd: posix.fd_t,
    worker_id: usize,
    pipeline: *scan_mod.Pipeline,
) !void {
    _ = server.active_threads.fetchAdd(1, .monotonic);
    defer _ = server.active_threads.fetchSub(1, .monotonic);

    var conn = SocketConn.init(fd);
    defer conn.deinit();
    var stream_buf: std.ArrayList(u8) = .empty;
    defer stream_buf.deinit(server.gpa);
    var reply_buf: std.ArrayList(u8) = .empty;
    defer reply_buf.deinit(server.gpa);
    var stream_job: ?*stream_scan.StreamScan = null;
    defer if (stream_job) |sj| server.gpa.destroy(sj);

    var in_session = false;
    var session_term: u8 = '\n';
    var next_id: u64 = 1;

    while (true) {
        const parsed = (try conn.readCommand()) orelse return;
        var path_copy: [max_command_len]u8 = undefined;
        var path_len: usize = 0;
        const cmd: Command = switch (parsed.command) {
            .scan => |p| blk: {
                @memcpy(path_copy[0..p.len], p);
                path_len = p.len;
                break :blk .{ .scan = path_copy[0..path_len] };
            },
            .contscan => |p| blk: {
                @memcpy(path_copy[0..p.len], p);
                path_len = p.len;
                break :blk .{ .contscan = path_copy[0..path_len] };
            },
            .multiscan => |p| blk: {
                @memcpy(path_copy[0..p.len], p);
                path_len = p.len;
                break :blk .{ .multiscan = path_copy[0..path_len] };
            },
            .allmatchscan => |p| blk: {
                @memcpy(path_copy[0..p.len], p);
                path_len = p.len;
                break :blk .{ .allmatchscan = path_copy[0..path_len] };
            },
            else => parsed.command,
        };
        conn.consumeCommand(parsed.consumed);

        const term = if (in_session) session_term else parsed.prefix.replyTerm();

        if (!in_session and cmd == .idsession) {
            in_session = true;
            session_term = parsed.prefix.replyTerm();
            next_id = 1;
            continue;
        }
        if (cmd == .end) {
            return;
        }
        if (cmd == .shutdown) {
            server.shutdown_requested.store(true, .release);
            return;
        }

        const req_id: ?u64 = if (in_session) blk: {
            const id = next_id;
            next_id += 1;
            break :blk id;
        } else null;

        reply_buf.clearRetainingCapacity();
        const should_close = try executeCommand(
            server,
            &conn,
            worker_id,
            pipeline,
            cmd,
            req_id,
            term,
            &stream_buf,
            &stream_job,
            &reply_buf,
        );
        if (reply_buf.items.len > 0) {
            try conn.writeAll(reply_buf.items);
        }
        if (should_close or !in_session) return;
    }
}

fn appendReplyLine(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    req_id: ?u64,
    term: u8,
    text: []const u8,
) !void {
    if (req_id) |id| {
        var prefix_buf: [32]u8 = undefined;
        const pfx = std.fmt.bufPrint(&prefix_buf, "{d}: ", .{id}) catch unreachable;
        try out.appendSlice(gpa, pfx);
    }
    try out.appendSlice(gpa, text);
    try out.append(gpa, term);
}

fn executeCommand(
    server: *Server,
    conn: *SocketConn,
    worker_id: usize,
    pipeline: *scan_mod.Pipeline,
    cmd: Command,
    req_id: ?u64,
    term: u8,
    stream_buf: *std.ArrayList(u8),
    stream_job: *?*stream_scan.StreamScan,
    out: *std.ArrayList(u8),
) !bool {
    const gpa = server.gpa;
    switch (cmd) {
        .ping => {
            try appendReplyLine(gpa, out, req_id, term, "PONG");
            return false;
        },
        .version => {
            const g = server.store.enter(worker_id);
            defer g.leave();
            const ver = g.engine.database.header().db_version;
            var buf: [128]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "zav {s}/{d}", .{ server.version_text, ver }) catch "zav";
            try appendReplyLine(gpa, out, req_id, term, line);
            return false;
        },
        .versioncommands => {
            const g = server.store.enter(worker_id);
            defer g.leave();
            const ver = g.engine.database.header().db_version;
            var buf: [384]u8 = undefined;
            const line = std.fmt.bufPrint(&buf, "zav {s}/{d}{s}", .{
                server.version_text,
                ver,
                version_commands_suffix,
            }) catch "zav" ++ version_commands_suffix;
            try appendReplyLine(gpa, out, req_id, term, line);
            return false;
        },
        .reload => {
            _ = server.store.reload(server.db_dir, server.db_path) catch {
                try appendReplyLine(gpa, out, req_id, term, "RELOAD FAILED. ERROR");
                return false;
            };
            try appendReplyLine(gpa, out, req_id, term, "RELOADING");
            return false;
        },
        .stats => {
            const live = server.active_threads.load(.acquire);
            const idle = if (server.max_threads > live) server.max_threads - live else 0;
            const q = server.queue_items.load(.acquire);
            var buf: [512]u8 = undefined;
            const text = std.fmt.bufPrint(
                &buf,
                "POOLS: 1\n\nSTATE: VALID PRIMARY\nTHREADS: live {d}  idle {d} max {d} idle-timeout 30\nQUEUE: {d} items\n\tSTATS 0.000000 \n\nMEMSTATS: heap N/A mmap N/A used N/A free N/A releasable N/A pools 1 pools_used N/A pools_total N/A\nEND",
                .{ live, idle, server.max_threads, q },
            ) catch "POOLS: 1\nEND";
            try appendReplyLine(gpa, out, req_id, term, text);
            return false;
        },
        .instream => {
            const g = server.store.enter(worker_id);
            defer g.leave();
            if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);

            const job = stream_job.* orelse blk: {
                const created = try gpa.create(stream_scan.StreamScan);
                stream_job.* = created;
                break :blk created;
            };
            job.initInPlace(server.io, g.engine, .{
                .max_bytes = server.stream_max_length,
                .deadline_ns = server.stream_deadline_ns,
                .spill_dir = server.spill_dir,
            });
            defer job.deinit();

            conn.readInstreamInto(job) catch |err| switch (err) {
                error.StreamLimitExceeded => {
                    try appendReplyLine(gpa, out, req_id, term, "INSTREAM size limit exceeded. ERROR");
                    return true;
                },
                error.DeadlineExceeded => {
                    try appendReplyLine(gpa, out, req_id, term, "stream: Deadline exceeded. ERROR");
                    return true;
                },
                else => {
                    try appendReplyLine(gpa, out, req_id, term, "stream: Read error. ERROR");
                    return true;
                },
            };
            _ = server.total_scans.fetchAdd(1, .monotonic);
            const r = job.finish(pipeline, "stream") catch |err| switch (err) {
                error.DeadlineExceeded => {
                    try appendReplyLine(gpa, out, req_id, term, "stream: Deadline exceeded. ERROR");
                    return true;
                },
                else => {
                    try appendReplyLine(gpa, out, req_id, term, "stream: Scan error. ERROR");
                    return true;
                },
            };
            try formatVerdictLine(server, gpa, out, req_id, term, "stream", &r);
            return false;
        },
        .fildes => {
            const passed_fd = conn.takeFildes() catch {
                try appendReplyLine(gpa, out, req_id, term, "FILDES: No file descriptor received. ERROR");
                return false;
            };
            defer _ = c.close(passed_fd);
            var label_buf: [32]u8 = undefined;
            const label = std.fmt.bufPrint(&label_buf, "fd[{d}]", .{passed_fd}) catch "fd";
            const file: Io.File = .{ .handle = passed_fd, .flags = .{ .nonblocking = false } };

            const g = server.store.enter(worker_id);
            defer g.leave();
            if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);
            _ = server.total_scans.fetchAdd(1, .monotonic);

            const st = file.stat(server.io) catch {
                // Non-seekable fd (pipe/socket): drain into stream_buf up to stream_max_length.
                readFdAll(passed_fd, gpa, server.stream_max_length, stream_buf) catch {
                    var ebuf: [96]u8 = undefined;
                    const msg = std.fmt.bufPrint(&ebuf, "{s}: Read error. ERROR", .{label}) catch "fd: Read error. ERROR";
                    try appendReplyLine(gpa, out, req_id, term, msg);
                    return false;
                };
                const r = pipeline.scanSource(.{ .memory = stream_buf.items }, label);
                try formatVerdictLine(server, gpa, out, req_id, term, label, &r);
                return false;
            };
            const r = pipeline.scanFile(file, st, label);
            try formatVerdictLine(server, gpa, out, req_id, term, label, &r);
            return false;
        },
        .scan => |path| {
            try scanPath(server, worker_id, pipeline, path, .stop_on_first, req_id, term, out);
            return false;
        },
        .contscan, .multiscan => |path| {
            try scanPath(server, worker_id, pipeline, path, .continue_all, req_id, term, out);
            return false;
        },
        .allmatchscan => |path| {
            try scanPathAllMatch(server, worker_id, pipeline, path, req_id, term, out);
            return false;
        },
        .idsession => {
            try appendReplyLine(gpa, out, req_id, term, "UNKNOWN COMMAND");
            return false;
        },
        .end, .shutdown => return true,
        .unknown => {
            try appendReplyLine(gpa, out, req_id, term, "UNKNOWN COMMAND");
            return false;
        },
    }
}

const ScanMode = enum { stop_on_first, continue_all };

fn scanPath(
    server: *Server,
    worker_id: usize,
    pipeline: *scan_mod.Pipeline,
    path: []const u8,
    mode: ScanMode,
    req_id: ?u64,
    term: u8,
    out: *std.ArrayList(u8),
) !void {
    const gpa = server.gpa;
    const io = server.io;

    const g = server.store.enter(worker_id);
    defer g.leave();
    if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);

    const st = Io.Dir.cwd().statFile(io, path, .{}) catch {
        const msg = try std.fmt.allocPrint(gpa, "{s}: lstat() failed: No such file or directory. ERROR", .{path});
        defer gpa.free(msg);
        try appendReplyLine(gpa, out, req_id, term, msg);
        return;
    };

    if (st.kind == .file) {
        const file = Io.Dir.cwd().openFile(io, path, .{}) catch {
            const msg = try std.fmt.allocPrint(gpa, "{s}: Access denied. ERROR", .{path});
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
            return;
        };
        defer file.close(io);
        _ = server.total_scans.fetchAdd(1, .monotonic);
        const r = pipeline.scanFile(file, st, path);
        try formatVerdictLine(server, gpa, out, req_id, term, path, &r);
        return;
    }

    if (st.kind == .directory) {
        var dir = Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch {
            const msg = try std.fmt.allocPrint(gpa, "{s}: Access denied. ERROR", .{path});
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
            return;
        };
        defer dir.close(io);

        var hits: usize = 0;
        var walker = try dir.walk(gpa);
        defer walker.deinit();
        while (try walker.next(io)) |entry| {
            if (entry.kind != .file) continue;
            const full_path = try std.fs.path.join(gpa, &.{ path, entry.path });
            defer gpa.free(full_path);
            const f = entry.dir.openFile(io, entry.basename, .{}) catch continue;
            defer f.close(io);
            const fst = f.stat(io) catch continue;
            _ = server.total_scans.fetchAdd(1, .monotonic);
            const r = pipeline.scanFile(f, fst, full_path);
            if (r.verdict == .found) {
                hits += 1;
                try formatVerdictLine(server, gpa, out, req_id, term, full_path, &r);
                if (mode == .stop_on_first) return;
            }
        }
        if (hits == 0) {
            const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{path});
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
        }
        return;
    }

    const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{path});
    defer gpa.free(msg);
    try appendReplyLine(gpa, out, req_id, term, msg);
}

fn scanPathAllMatch(
    server: *Server,
    worker_id: usize,
    pipeline: *scan_mod.Pipeline,
    path: []const u8,
    req_id: ?u64,
    term: u8,
    out: *std.ArrayList(u8),
) !void {
    const gpa = server.gpa;
    const io = server.io;

    const g = server.store.enter(worker_id);
    defer g.leave();
    if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);
    const eng = g.engine;

    const data = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(server.stream_max_length)) catch {
        const msg = try std.fmt.allocPrint(gpa, "{s}: lstat() failed: No such file or directory. ERROR", .{path});
        defer gpa.free(msg);
        try appendReplyLine(gpa, out, req_id, term, msg);
        return;
    };
    defer gpa.free(data);

    _ = server.total_scans.fetchAdd(1, .monotonic);
    var hits: [128]bodyscan.Detection = undefined;
    var count: usize = 0;

    if (hashscan.FileHashes.init(&eng.hashes, data.len)) |fh_init| {
        var fh = fh_init;
        fh.update(data);
        switch (fh.finish(&eng.hashes)) {
            .infected => |sig| {
                hits[count] = .{ .sig = sig, .start = 0, .end = data.len };
                count += 1;
            },
            .allowed => {
                const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{path});
                defer gpa.free(msg);
                try appendReplyLine(gpa, out, req_id, term, msg);
                return;
            },
            else => {},
        }
    }

    if (data.len >= limits_mod.min_scan_size and count < hits.len) {
        pipeline.state.reset();
        pipeline.state.regex_scratch = if (pipeline.regex) |*rs| rs else null;
        var budget: vm_match.Budget = .{};
        var tracker: limits_mod.Tracker = .init(pipeline.limits);
        const t = if (eng.classify(data)) |k| k.type else layerscan.fallbackType(data);
        const target = layerscan.targetOf(t);
        const file: bodyscan.File = .{ .info = .{ .size = data.len }, .target = target };
        const av = bodyscan.scanBufferAll(
            &eng.body,
            data,
            file,
            &budget,
            &tracker,
            &pipeline.state,
            pipeline.body_scratch,
            hits[count..],
        ) catch bodyscan.AllVerdict{};
        count += av.count;
    }

    if (count == 0) {
        const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{path});
        defer gpa.free(msg);
        try appendReplyLine(gpa, out, req_id, term, msg);
        return;
    }

    var name_buf: [512]u8 = undefined;
    for (hits[0..count]) |d| {
        const sig_name = formatSigName(eng, d.sig, &name_buf);
        const msg = try std.fmt.allocPrint(gpa, "{s}: {s} FOUND", .{ path, sig_name });
        defer gpa.free(msg);
        try appendReplyLine(gpa, out, req_id, term, msg);
    }
}

fn formatSigName(eng: *const layerscan.Engine, sig: u32, buf: []u8) []const u8 {
    if (eng.hashes.meta) |m| {
        if (m.name(sig, buf)) |n| return n else |_| {}
    }
    if (eng.body.meta) |m| {
        if (m.name(sig, buf)) |n| return n else |_| {}
    }
    return "unknown";
}

/// Whether `r`'s limited verdict comes solely from a PCRE step-budget exhaustion (`regex_steps`)
/// without any coverage-limit event (such as MaxScanSize, MaxFileSize, MaxFiles, MaxRecursion,
/// MaxScanTime, ratio, memory, or verifier budget). Matches libclamav's PCRE2_ERROR_MATCHLIMIT
/// semantics, where a single pathological backtracking PCRE subsig hitting its match limit does
/// not turn an otherwise clean scan into a file-level limit error.
fn isOnlyRegexStepsLimit(r: *const result_mod.Result) bool {
    if (r.limitEvent() != .regex_steps) return false;
    const non_coverage_mask: u32 =
        result_mod.eventBit(.regex_steps) |
        result_mod.eventBit(.byte_compare_bounds) |
        result_mod.eventBit(.html_normalize) |
        result_mod.eventBit(.html_notags) |
        result_mod.eventBit(.script_normalize) |
        result_mod.eventBit(.hash_incomplete) |
        result_mod.eventBit(.import_cap);
    return (r.events & ~non_coverage_mask) == 0;
}

fn formatVerdictLine(
    server: *const Server,
    gpa: Allocator,
    out: *std.ArrayList(u8),
    req_id: ?u64,
    term: u8,
    label: []const u8,
    r: *const result_mod.Result,
) !void {
    switch (r.verdict) {
        .clean => {
            const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{label});
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
        },
        .found => {
            const msg = try std.fmt.allocPrint(gpa, "{s}: {s} FOUND", .{ label, r.nameText() });
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
        },
        .limited => {
            if (!server.fail_closed or (!server.pcre_limit_fail_closed and isOnlyRegexStepsLimit(r))) {
                const msg = try std.fmt.allocPrint(gpa, "{s}: OK", .{label});
                defer gpa.free(msg);
                try appendReplyLine(gpa, out, req_id, term, msg);
                return;
            }
            const msg = try std.fmt.allocPrint(gpa, "{s}: Limit exceeded. ERROR", .{label});
            defer gpa.free(msg);
            try appendReplyLine(gpa, out, req_id, term, msg);
        },
    }
}

fn readFdAll(fd: posix.fd_t, gpa: Allocator, max_len: usize, out: *std.ArrayList(u8)) !void {
    out.clearRetainingCapacity();
    var tmp: [8192]u8 = undefined;
    while (true) {
        const rc = c.read(fd, &tmp, tmp.len);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
        if (rc == 0) return;
        const n: usize = @intCast(rc);
        if (out.items.len + n > max_len) return error.StreamLimitExceeded;
        try out.appendSlice(gpa, tmp[0..n]);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn writeAllFd(fd: posix.fd_t, bytes: []const u8) !void {
    var off: usize = 0;
    while (off < bytes.len) {
        const rc = c.send(fd, bytes[off..].ptr, bytes.len - off, 0);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
        off += @intCast(rc);
    }
}

fn readAllFd(fd: posix.fd_t, gpa: Allocator) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var tmp: [4096]u8 = undefined;
    while (true) {
        const rc = c.recv(fd, &tmp, tmp.len, 0);
        if (rc < 0) {
            if (posix.errno(rc) == .INTR) continue;
            return error.IoError;
        }
        if (rc == 0) return out.toOwnedSlice(gpa);
        try out.appendSlice(gpa, tmp[0..@intCast(rc)]);
    }
}

fn sendInstreamChunks(fd: posix.fd_t, payload: []const u8, chunk_size: usize) !void {
    var pos: usize = 0;
    var hdr: [4]u8 = undefined;
    while (pos < payload.len) {
        const n = @min(chunk_size, payload.len - pos);
        std.mem.writeInt(u32, &hdr, @intCast(n), .big);
        try writeAllFd(fd, &hdr);
        try writeAllFd(fd, payload[pos..][0..n]);
        pos += n;
    }
    std.mem.writeInt(u32, &hdr, 0, .big);
    try writeAllFd(fd, &hdr);
}

fn runExchange(server: *Server, pipeline: *scan_mod.Pipeline, request: []const u8) ![]u8 {
    var sv: [2]posix.fd_t = .{ -1, -1 };
    if (c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sv) != 0) return error.SocketPairFailed;
    defer _ = c.close(sv[0]);

    const ThreadCtx = struct {
        server: *Server,
        fd: posix.fd_t,
        pipeline: *scan_mod.Pipeline,
        fn run(ctx: @This()) void {
            defer _ = c.close(ctx.fd);
            handleConnection(ctx.server, ctx.fd, 0, ctx.pipeline) catch {};
        }
    };
    const t = try std.Thread.spawn(.{}, ThreadCtx.run, .{ThreadCtx{
        .server = server,
        .fd = sv[1],
        .pipeline = pipeline,
    }});
    try writeAllFd(sv[0], request);
    _ = c.shutdown(sv[0], posix.SHUT.WR);
    const resp = try readAllFd(sv[0], server.gpa);
    t.join();
    return resp;
}

/// Count the descriptors open in this process below 4096.
fn countOpenFds() usize {
    var n: usize = 0;
    var fd: posix.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (c.fcntl(fd, posix.F.GETFD) != -1) n += 1;
    }
    return n;
}

const QueuedPart = struct {
    bytes: []const u8,
    fds: []const posix.fd_t = &.{},
};

/// Queue every part, and end-of-stream, before the handler starts, so the server's first read
/// sees commands and passed descriptors together however the threads are scheduled.
fn runQueuedExchange(server: *Server, pipeline: *scan_mod.Pipeline, parts: []const QueuedPart) ![]u8 {
    var sv: [2]posix.fd_t = .{ -1, -1 };
    if (c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sv) != 0) return error.SocketPairFailed;
    defer _ = c.close(sv[0]);
    var server_fd_owned = true;
    defer if (server_fd_owned) {
        _ = c.close(sv[1]);
    };

    for (parts) |part| {
        if (part.fds.len > 0) try sendWithFds(sv[0], part.bytes, part.fds) else try writeAllFd(sv[0], part.bytes);
    }
    _ = c.shutdown(sv[0], posix.SHUT.WR);

    const ThreadCtx = struct {
        server: *Server,
        fd: posix.fd_t,
        pipeline: *scan_mod.Pipeline,
        fn run(ctx: @This()) void {
            defer _ = c.close(ctx.fd);
            handleConnection(ctx.server, ctx.fd, 0, ctx.pipeline) catch {};
        }
    };
    const t = try std.Thread.spawn(.{}, ThreadCtx.run, .{ThreadCtx{
        .server = server,
        .fd = sv[1],
        .pipeline = pipeline,
    }});
    server_fd_owned = false;
    const resp = try readAllFd(sv[0], server.gpa);
    t.join();
    return resp;
}

test "clamd command parser covers z, n, and bare prefixes for every command" {
    const Case = struct { wire: []const u8, prefix: Prefix, tag: std.meta.Tag(Command) };
    const cases = [_]Case{
        .{ .wire = "zPING\x00", .prefix = .z, .tag = .ping },
        .{ .wire = "nPING\n", .prefix = .n, .tag = .ping },
        .{ .wire = "PING\n", .prefix = .bare, .tag = .ping },
        .{ .wire = "PING\r\n", .prefix = .bare, .tag = .ping },
        .{ .wire = "zVERSION\x00", .prefix = .z, .tag = .version },
        .{ .wire = "nVERSIONCOMMANDS\n", .prefix = .n, .tag = .versioncommands },
        .{ .wire = "RELOAD\n", .prefix = .bare, .tag = .reload },
        .{ .wire = "zSHUTDOWN\x00", .prefix = .z, .tag = .shutdown },
        .{ .wire = "nSTATS\n", .prefix = .n, .tag = .stats },
        .{ .wire = "zINSTREAM\x00", .prefix = .z, .tag = .instream },
        .{ .wire = "nFILDES\n", .prefix = .n, .tag = .fildes },
        .{ .wire = "zIDSESSION\x00", .prefix = .z, .tag = .idsession },
        .{ .wire = "zEND\x00", .prefix = .z, .tag = .end },
        .{ .wire = "zSCAN /tmp/a\x00", .prefix = .z, .tag = .scan },
        .{ .wire = "nCONTSCAN /tmp/a\n", .prefix = .n, .tag = .contscan },
        .{ .wire = "MULTISCAN /tmp/a\n", .prefix = .bare, .tag = .multiscan },
        .{ .wire = "zALLMATCHSCAN /tmp/a\x00", .prefix = .z, .tag = .allmatchscan },
        .{ .wire = "zNOPE\x00", .prefix = .z, .tag = .unknown },
    };
    for (cases) |tc| {
        const parsed = (try parseCommand(tc.wire)).?;
        try std.testing.expectEqual(tc.prefix, parsed.prefix);
        try std.testing.expectEqual(tc.tag, std.meta.activeTag(parsed.command));
        try std.testing.expectEqual(tc.wire.len, parsed.consumed);
    }
    try std.testing.expect((try parseCommand("zPIN")) == null);
    try std.testing.expect((try parseCommand("nPING")) == null);
}

test "clamd golden transcripts, INSTREAM 2048-byte chunks, StreamMaxLength, IDSESSION, FILDES, SCAN variants, and RELOAD" {
    if (!is_posix) return;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const eicar = @import("../compile/builtin.zig").eicar;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Compile DB v1 (built-in EICAR + two multi-match body rules) and DB v2 (adds Reload.Test).
    {
        var c1 = Compiler.init(gpa);
        defer c1.deinit();
        try c1.addBuiltin();
        try c1.addFile("multi.ndb",
            \\Test.Multi.One:0:*:4d554c5449484954414141
            \\Test.Multi.Two:0:*:4d554c5449484954424242
            \\
        );
        _ = try c1.write(io, tmp.dir, "db.zavdb", .{ .db_version = 1 });
    }
    {
        var c2 = Compiler.init(gpa);
        defer c2.deinit();
        try c2.addBuiltin();
        try c2.addFile("v2.ndb", "Test.Reloaded.V2:0:*:52454c4f414450524f424532\n");
        _ = try c2.write(io, tmp.dir, "db_v2.zavdb", .{ .db_version = 2 });
    }

    const store = try epoch.EngineStore.open(gpa, io, tmp.dir, "db.zavdb", .{ .allow_unsigned = true }, false, 2);
    defer store.deinit();

    var server: Server = .{
        .gpa = gpa,
        .io = io,
        .store = store,
        .db_dir = tmp.dir,
        .db_path = "db.zavdb",
        .stream_max_length = 4096,
    };

    const g0 = store.enter(0);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, g0.engine);
    g0.leave();
    defer pipeline.deinit();

    // 1. PING, VERSION, VERSIONCOMMANDS, STATS, UNKNOWN in z, n, and bare forms.
    {
        const r_z = try runExchange(&server, pipeline, "zPING\x00");
        defer gpa.free(r_z);
        try std.testing.expectEqualStrings("PONG\x00", r_z);

        const r_n = try runExchange(&server, pipeline, "nPING\n");
        defer gpa.free(r_n);
        try std.testing.expectEqualStrings("PONG\n", r_n);

        const r_b = try runExchange(&server, pipeline, "PING\r\n");
        defer gpa.free(r_b);
        try std.testing.expectEqualStrings("PONG\n", r_b);

        const r_v = try runExchange(&server, pipeline, "zVERSION\x00");
        defer gpa.free(r_v);
        try std.testing.expectEqualStrings("zav 0.1.1/1\x00", r_v);

        const r_vc = try runExchange(&server, pipeline, "nVERSIONCOMMANDS\n");
        defer gpa.free(r_vc);
        try std.testing.expect(std.mem.indexOf(u8, r_vc, "INSTREAM") != null);
        try std.testing.expect(std.mem.indexOf(u8, r_vc, "FILDES") != null);
        try std.testing.expect(std.mem.endsWith(u8, r_vc, "\n"));

        const r_st = try runExchange(&server, pipeline, "STATS\n");
        defer gpa.free(r_st);
        try std.testing.expect(std.mem.startsWith(u8, r_st, "POOLS: 1\n"));
        try std.testing.expect(std.mem.endsWith(u8, r_st, "END\n"));

        const r_unk = try runExchange(&server, pipeline, "zBOGUS\x00");
        defer gpa.free(r_unk);
        try std.testing.expectEqualStrings("UNKNOWN COMMAND\x00", r_unk);
    }

    // 2. INSTREAM (clean, EICAR in 16-byte chunks, mail-style 2048-byte chunks, and StreamMaxLength).
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(gpa);
        try req.appendSlice(gpa, "zINSTREAM\x00");
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(eicar.len), .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, eicar);
        std.mem.writeInt(u32, &hdr, 0, .big);
        try req.appendSlice(gpa, &hdr);

        const r_inf = try runExchange(&server, pipeline, req.items);
        defer gpa.free(r_inf);
        try std.testing.expect(std.mem.startsWith(u8, r_inf, "stream: "));
        try std.testing.expect(std.mem.endsWith(u8, r_inf, " FOUND\x00"));

        // Clean 2500-byte payload split into 2048 + 452 byte chunks (mail-os style).
        req.clearRetainingCapacity();
        try req.appendSlice(gpa, "nINSTREAM\n");
        const clean_payload: [2520]u8 = @splat('a');
        std.mem.writeInt(u32, &hdr, 2048, .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, clean_payload[0..2048]);
        std.mem.writeInt(u32, &hdr, @intCast(clean_payload.len - 2048), .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, clean_payload[2048..]);
        std.mem.writeInt(u32, &hdr, 0, .big);
        try req.appendSlice(gpa, &hdr);

        const r_clean = try runExchange(&server, pipeline, req.items);
        defer gpa.free(r_clean);
        try std.testing.expectEqualStrings("stream: OK\n", r_clean);

        // StreamMaxLength exceeded (4096 limit, send 5000-byte chunk header).
        req.clearRetainingCapacity();
        try req.appendSlice(gpa, "zINSTREAM\x00");
        std.mem.writeInt(u32, &hdr, 5000, .big);
        try req.appendSlice(gpa, &hdr);
        const r_lim = try runExchange(&server, pipeline, req.items);
        defer gpa.free(r_lim);
        try std.testing.expectEqualStrings("INSTREAM size limit exceeded. ERROR\x00", r_lim);
    }

    // 3. IDSESSION pipelining with `<id>: ` replies.
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(gpa);
        try req.appendSlice(gpa, "zIDSESSION\x00");
        try req.appendSlice(gpa, "zPING\x00");
        try req.appendSlice(gpa, "zINSTREAM\x00");
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, 12, .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, "clean buffer");
        std.mem.writeInt(u32, &hdr, 0, .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, "zINSTREAM\x00");
        std.mem.writeInt(u32, &hdr, @intCast(eicar.len), .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, eicar);
        std.mem.writeInt(u32, &hdr, 0, .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, "zEND\x00");

        const r_sess = try runExchange(&server, pipeline, req.items);
        defer gpa.free(r_sess);
        try std.testing.expect(std.mem.startsWith(u8, r_sess, "1: PONG\x002: stream: OK\x003: stream: "));
        try std.testing.expect(std.mem.endsWith(u8, r_sess, " FOUND\x00"));
    }

    // 4. FILDES via real AF_UNIX SCM_RIGHTS fd passing (both infected and clean).
    {
        try tmp.dir.writeFile(io, .{ .sub_path = "eicar.com", .data = eicar });
        try tmp.dir.writeFile(io, .{ .sub_path = "clean.txt", .data = "just normal text\n" });

        for ([_]struct { name: []const u8, expect_found: bool }{
            .{ .name = "eicar.com", .expect_found = true },
            .{ .name = "clean.txt", .expect_found = false },
        }) |tc| {
            var sv: [2]posix.fd_t = .{ -1, -1 };
            try std.testing.expectEqual(@as(c_int, 0), c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &sv));
            defer _ = c.close(sv[0]);

            const ThreadCtx = struct {
                server: *Server,
                fd: posix.fd_t,
                pipeline: *scan_mod.Pipeline,
                fn run(ctx: @This()) void {
                    defer _ = c.close(ctx.fd);
                    handleConnection(ctx.server, ctx.fd, 0, ctx.pipeline) catch {};
                }
            };
            const t = try std.Thread.spawn(.{}, ThreadCtx.run, .{ThreadCtx{
                .server = &server,
                .fd = sv[1],
                .pipeline = pipeline,
            }});

            const file = try tmp.dir.openFile(io, tc.name, .{});
            defer file.close(io);
            try writeAllFd(sv[0], "zFILDES\x00");
            try sendFildes(sv[0], file.handle);
            const resp = try readAllFd(sv[0], gpa);
            defer gpa.free(resp);
            t.join();

            try std.testing.expect(std.mem.startsWith(u8, resp, "fd["));
            if (tc.expect_found) {
                try std.testing.expect(std.mem.endsWith(u8, resp, " FOUND\x00"));
            } else {
                try std.testing.expect(std.mem.endsWith(u8, resp, "]: OK\x00"));
            }
        }
    }

    // 4b. FILDES with the command and the descriptor already queued when the server first reads.
    // A plain read here discards the descriptor on Linux (with the carrier byte) and on macOS
    // (when the descriptor rides on the command itself).
    {
        const infected = try tmp.dir.openFile(io, "eicar.com", .{});
        defer infected.close(io);
        const clean = try tmp.dir.openFile(io, "clean.txt", .{});
        defer clean.close(io);

        // Command, then a one-byte carrier with the descriptor.
        const r_carrier = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "zFILDES\x00" },
            .{ .bytes = "\x00", .fds = &.{infected.handle} },
        });
        defer gpa.free(r_carrier);
        try std.testing.expect(std.mem.startsWith(u8, r_carrier, "fd["));
        try std.testing.expect(std.mem.endsWith(u8, r_carrier, " FOUND\x00"));

        // The descriptor rides on the command bytes, with no separate carrier byte.
        const r_on_cmd = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "nFILDES\n", .fds = &.{clean.handle} },
        });
        defer gpa.free(r_on_cmd);
        try std.testing.expect(std.mem.startsWith(u8, r_on_cmd, "fd["));
        try std.testing.expect(std.mem.endsWith(u8, r_on_cmd, "]: OK\n"));

        // Two FILDES in one session, each descriptor matched to its own command.
        const r_sess = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "zIDSESSION\x00zFILDES\x00" },
            .{ .bytes = "\x00", .fds = &.{infected.handle} },
            .{ .bytes = "zFILDES\x00" },
            .{ .bytes = "\x00", .fds = &.{clean.handle} },
            .{ .bytes = "zPING\x00zEND\x00" },
        });
        defer gpa.free(r_sess);
        try std.testing.expect(std.mem.startsWith(u8, r_sess, "1: fd["));
        const second = std.mem.indexOf(u8, r_sess, " FOUND\x002: fd[") orelse return error.TestUnexpectedResult;
        try std.testing.expect(std.mem.endsWith(u8, r_sess[second..], "]: OK\x003: PONG\x00"));

        // The descriptor's message holds more than the FILDES command: earlier commands, the
        // dummy byte, or the next command. Each must reach the FILDES, and a NUL dummy byte
        // sent with it must not become an extra numbered reply.
        const neighbours = [_][]const QueuedPart{
            &.{
                .{ .bytes = "zIDSESSION\x00zFILDES\x00", .fds = &.{clean.handle} },
                .{ .bytes = "zPING\x00zEND\x00" },
            },
            &.{
                .{ .bytes = "zIDSESSION\x00" },
                .{ .bytes = "zFILDES\x00zPING\x00", .fds = &.{clean.handle} },
                .{ .bytes = "zEND\x00" },
            },
            &.{
                .{ .bytes = "zIDSESSION\x00zFILDES\x00" },
                .{ .bytes = "\x00zPING\x00", .fds = &.{clean.handle} },
                .{ .bytes = "zEND\x00" },
            },
            &.{
                .{ .bytes = "zIDSESSION\x00" },
                .{ .bytes = "zFILDES\x00\x00", .fds = &.{clean.handle} },
                .{ .bytes = "zPING\x00zEND\x00" },
            },
        };
        for (neighbours) |parts| {
            const r = try runQueuedExchange(&server, pipeline, parts);
            defer gpa.free(r);
            try std.testing.expect(std.mem.startsWith(u8, r, "1: fd["));
            try std.testing.expect(std.mem.endsWith(u8, r, "]: OK\x002: PONG\x00"));
        }

        // A descriptor sent with an earlier command is not handed to a later FILDES that gets
        // its own.
        const r_stale = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "zIDSESSION\x00" },
            .{ .bytes = "zPING\x00", .fds = &.{infected.handle} },
            .{ .bytes = "zFILDES\x00" },
            .{ .bytes = "\x00", .fds = &.{clean.handle} },
            .{ .bytes = "zEND\x00" },
        });
        defer gpa.free(r_stale);
        try std.testing.expect(std.mem.startsWith(u8, r_stale, "1: PONG\x002: fd["));
        try std.testing.expect(std.mem.endsWith(u8, r_stale, "]: OK\x00"));

        // A FILDES with no descriptor at all.
        const r_none = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "zIDSESSION\x00zFILDES\x00x" },
            .{ .bytes = "zEND\x00" },
        });
        defer gpa.free(r_none);
        try std.testing.expectEqualStrings("1: FILDES: No file descriptor received. ERROR\x00", r_none);

        // More descriptors in one message than the connection keeps: none may stay open.
        var extra: [16]posix.fd_t = undefined;
        for (&extra) |*fd| fd.* = c.dup(clean.handle);
        defer for (extra) |fd| {
            _ = c.close(fd);
        };
        const fds_before = countOpenFds();
        const r_many = try runQueuedExchange(&server, pipeline, &.{
            .{ .bytes = "zIDSESSION\x00" },
            .{ .bytes = "zPING\x00", .fds = &extra },
            .{ .bytes = "zEND\x00" },
        });
        defer gpa.free(r_many);
        try std.testing.expectEqualStrings("1: PONG\x00", r_many);
        try std.testing.expectEqual(fds_before, countOpenFds());
    }

    // 5. SCAN, CONTSCAN, MULTISCAN, and ALLMATCHSCAN on files & directories.
    {
        try tmp.dir.createDirPath(io, "scandir");
        try tmp.dir.writeFile(io, .{ .sub_path = "scandir/a_eicar.com", .data = eicar });
        try tmp.dir.writeFile(io, .{ .sub_path = "scandir/b_eicar.com", .data = eicar });
        try tmp.dir.writeFile(io, .{ .sub_path = "scandir/multi.bin", .data = "xxMULTIHITAAAyyMULTIHITBBBzz" });

        const dir_path = try tmp.dir.realPathFileAlloc(io, "scandir", gpa);
        defer gpa.free(dir_path);
        const multi_path = try tmp.dir.realPathFileAlloc(io, "scandir/multi.bin", gpa);
        defer gpa.free(multi_path);

        const cont_cmd = try std.fmt.allocPrint(gpa, "nCONTSCAN {s}\n", .{dir_path});
        defer gpa.free(cont_cmd);
        const r_cont = try runExchange(&server, pipeline, cont_cmd);
        defer gpa.free(r_cont);
        // Should report all 3 infected files in scandir.
        var found_lines: usize = 0;
        var it = std.mem.splitScalar(u8, r_cont, '\n');
        while (it.next()) |line| {
            if (std.mem.endsWith(u8, line, " FOUND")) found_lines += 1;
        }
        try std.testing.expectEqual(@as(usize, 3), found_lines);

        const scan_cmd = try std.fmt.allocPrint(gpa, "nSCAN {s}\n", .{dir_path});
        defer gpa.free(scan_cmd);
        const r_scan = try runExchange(&server, pipeline, scan_cmd);
        defer gpa.free(r_scan);
        var scan_lines: usize = 0;
        var it2 = std.mem.splitScalar(u8, r_scan, '\n');
        while (it2.next()) |line| {
            if (std.mem.endsWith(u8, line, " FOUND")) scan_lines += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), scan_lines);

        const all_cmd = try std.fmt.allocPrint(gpa, "nALLMATCHSCAN {s}\n", .{multi_path});
        defer gpa.free(all_cmd);
        const r_all = try runExchange(&server, pipeline, all_cmd);
        defer gpa.free(r_all);
        try std.testing.expect(std.mem.indexOf(u8, r_all, "Test.Multi.One FOUND") != null);
        try std.testing.expect(std.mem.indexOf(u8, r_all, "Test.Multi.Two FOUND") != null);
    }

    // 6. Live RELOAD command swaps database via epoch.EngineStore and SHUTDOWN flags exit.
    {
        server.db_path = "db_v2.zavdb";
        const r_rel = try runExchange(&server, pipeline, "zRELOAD\x00");
        defer gpa.free(r_rel);
        try std.testing.expectEqualStrings("RELOADING\x00", r_rel);

        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(gpa);
        try req.appendSlice(gpa, "zINSTREAM\x00");
        const probe = "xxRELOADPROBE2yy";
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(probe.len), .big);
        try req.appendSlice(gpa, &hdr);
        try req.appendSlice(gpa, probe);
        std.mem.writeInt(u32, &hdr, 0, .big);
        try req.appendSlice(gpa, &hdr);

        const r_v2 = try runExchange(&server, pipeline, req.items);
        defer gpa.free(r_v2);
        try std.testing.expectEqualStrings("stream: Test.Reloaded.V2 FOUND\x00", r_v2);

        const r_shut = try runExchange(&server, pipeline, "zSHUTDOWN\x00");
        defer gpa.free(r_shut);
        try std.testing.expect(server.isShuttingDown());
    }
}

test "clamd verdict formatting treats regex_steps like libclamav while failing closed on coverage limits" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var server: Server = .{
        .gpa = gpa,
        .io = io,
        .store = undefined,
        .db_dir = std.Io.Dir.cwd(),
        .db_path = "",
    };

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // 1. Pure regex_steps limit -> OK by default (matches libclamav PCRE2_ERROR_MATCHLIMIT).
    const r_regex_only: result_mod.Result = .{
        .verdict = .limited,
        .limit = @backingInt(limits_mod.Event.regex_steps),
        .events = result_mod.eventBit(.regex_steps) | result_mod.eventBit(.html_normalize),
    };
    try formatVerdictLine(&server, gpa, &out, null, 0, "stream", &r_regex_only);
    try std.testing.expectEqualStrings("stream: OK\x00", out.items);

    // 2. When pcre_limit_fail_closed = true, regex_steps reports Limit exceeded. ERROR.
    out.clearRetainingCapacity();
    server.pcre_limit_fail_closed = true;
    try formatVerdictLine(&server, gpa, &out, null, 0, "stream", &r_regex_only);
    try std.testing.expectEqualStrings("stream: Limit exceeded. ERROR\x00", out.items);
    server.pcre_limit_fail_closed = false;

    // 3. regex_steps combined with a real coverage limit (scan_size) still fails closed.
    out.clearRetainingCapacity();
    const r_regex_and_scan_size: result_mod.Result = .{
        .verdict = .limited,
        .limit = @backingInt(limits_mod.Event.regex_steps),
        .events = result_mod.eventBit(.regex_steps) | result_mod.eventBit(.scan_size),
    };
    try formatVerdictLine(&server, gpa, &out, null, 0, "stream", &r_regex_and_scan_size);
    try std.testing.expectEqualStrings("stream: Limit exceeded. ERROR\x00", out.items);

    // 4. Coverage limit (files / scan_size) fails closed when fail_closed = true, OK when false.
    out.clearRetainingCapacity();
    const r_files: result_mod.Result = .{
        .verdict = .limited,
        .limit = @backingInt(limits_mod.Event.files),
        .events = result_mod.eventBit(.files),
    };
    try formatVerdictLine(&server, gpa, &out, null, 0, "stream", &r_files);
    try std.testing.expectEqualStrings("stream: Limit exceeded. ERROR\x00", out.items);

    out.clearRetainingCapacity();
    server.fail_closed = false;
    try formatVerdictLine(&server, gpa, &out, null, 0, "stream", &r_files);
    try std.testing.expectEqualStrings("stream: OK\x00", out.items);
}
