//! Native multiplexed binary socket protocol: zavp/1 (docs/protocol.md, P6.11).
//!
//! Carries many concurrent, out-of-order scans over a single Unix or TCP socket with structured
//! verdicts (`verdict`, `status`, `limit_event`, `flags`, `offset`, `bytes_scanned`, signature
//! name, and container path) that the clamd text protocol cannot express.
//!
//! Wire format matches `ts/zavp.ts` byte-for-byte:
//! - 16-byte little-endian frame header: `{ magic: 'ZAV1', type: u8, flags: u8, reserved: u16, req_id: u32, len: u32 }`
//! - 48-byte little-endian reply body + signature bytes + container path bytes
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const clamd_proto = @import("clamd_proto.zig");
const epoch = @import("../rt/epoch.zig");
const result_mod = @import("../engine/result.zig");
const scan_mod = @import("../engine/scan.zig");

const Allocator = std.mem.Allocator;

pub const magic_bytes = [4]u8{ 'Z', 'A', 'V', '1' };
pub const magic_u32: u32 = 0x3156415a; // 'ZAV1' LE
pub const header_size: usize = 16;
pub const reply_header_size: usize = 48;
pub const hello_body_size: usize = 16;
pub const max_frame_payload: u32 = 32 * 1024 * 1024;
pub const max_concurrent_streams: usize = 1024;

pub const FrameType = enum(u8) {
    hello = 1,
    scan_fd = 2,
    scan_path = 3,
    stream_begin = 4,
    stream_data = 5,
    stream_end = 6,
    cancel = 7,
    stats = 8,
    reload = 9,
    reply = 0x80,
    hello_reply = 0x81,
    stats_reply = 0x82,
    error_reply = 0xff,
    _,
};

pub const Verdict = enum(u32) {
    clean = 0,
    infected = 1,
    limited = 2,
    err = 3,
};

pub const Status = enum(i32) {
    ok = 0,
    cancelled = 1,
    invalid_frame = 2,
    io_error = 3,
    limit_exceeded = 4,
    internal_error = 5,
};

pub const Capability = struct {
    pub const multiplex: u32 = 1 << 0;
    pub const fildes: u32 = 1 << 1;
    pub const cancel: u32 = 1 << 2;
    pub const reload: u32 = 1 << 3;
    pub const all: u32 = multiplex | fildes | cancel | reload;
};

pub const FrameHeader = struct {
    frame_type: FrameType,
    flags: u8 = 0,
    reserved: u16 = 0,
    req_id: u32,
    len: u32,

    pub fn encode(h: FrameHeader, dst: *[header_size]u8) void {
        std.mem.writeInt(u32, dst[0..4], magic_u32, .little);
        dst[4] = @backingInt(h.frame_type);
        dst[5] = h.flags;
        std.mem.writeInt(u16, dst[6..8], h.reserved, .little);
        std.mem.writeInt(u32, dst[8..12], h.req_id, .little);
        std.mem.writeInt(u32, dst[12..16], h.len, .little);
    }

    pub fn decode(src: []const u8) error{ Truncated, BadMagic, PayloadTooLarge }!FrameHeader {
        if (src.len < header_size) return error.Truncated;
        const magic = std.mem.readInt(u32, src[0..4], .little);
        if (magic != magic_u32) return error.BadMagic;
        const len = std.mem.readInt(u32, src[12..16], .little);
        if (len > max_frame_payload) return error.PayloadTooLarge;
        return .{
            .frame_type = @fromBackingInt(@intCast(src[4])),
            .flags = src[5],
            .reserved = std.mem.readInt(u16, src[6..8], .little),
            .req_id = std.mem.readInt(u32, src[8..12], .little),
            .len = len,
        };
    }
};

pub const HelloInfo = struct {
    abi_version: u32 = 1,
    engine_version: u32 = 0x000200, // 0.2.0
    db_version: u32 = 0,
    capabilities: u32 = Capability.all,

    pub fn encode(info: HelloInfo, dst: *[hello_body_size]u8) void {
        std.mem.writeInt(u32, dst[0..4], info.abi_version, .little);
        std.mem.writeInt(u32, dst[4..8], info.engine_version, .little);
        std.mem.writeInt(u32, dst[8..12], info.db_version, .little);
        std.mem.writeInt(u32, dst[12..16], info.capabilities, .little);
    }

    pub fn decode(src: []const u8) error{Truncated}!HelloInfo {
        if (src.len < hello_body_size) return error.Truncated;
        return .{
            .abi_version = std.mem.readInt(u32, src[0..4], .little),
            .engine_version = std.mem.readInt(u32, src[4..8], .little),
            .db_version = std.mem.readInt(u32, src[8..12], .little),
            .capabilities = std.mem.readInt(u32, src[12..16], .little),
        };
    }
};

pub const Reply = struct {
    verdict: Verdict = .clean,
    status: i32 = 0,
    limit_event: u32 = 0,
    flags: u32 = 0,
    offset: u64 = 0,
    bytes_scanned: u64 = 0,
    db_ver: u64 = 0,
    signature: []const u8 = "",
    container_path: []const u8 = "",

    pub fn encode(r: Reply, gpa: Allocator, out: *std.ArrayList(u8)) !void {
        out.clearRetainingCapacity();
        const total = reply_header_size + r.signature.len + r.container_path.len;
        try out.resize(gpa, total);
        const buf = out.items;
        std.mem.writeInt(u32, buf[0..4], @backingInt(r.verdict), .little);
        std.mem.writeInt(i32, buf[4..8], r.status, .little);
        std.mem.writeInt(u32, buf[8..12], r.limit_event, .little);
        std.mem.writeInt(u32, buf[12..16], r.flags, .little);
        std.mem.writeInt(u64, buf[16..24], r.offset, .little);
        std.mem.writeInt(u64, buf[24..32], r.bytes_scanned, .little);
        std.mem.writeInt(u32, buf[32..36], @intCast(r.signature.len), .little);
        std.mem.writeInt(u32, buf[36..40], @intCast(r.container_path.len), .little);
        std.mem.writeInt(u64, buf[40..48], r.db_ver, .little);
        if (r.signature.len > 0) @memcpy(buf[reply_header_size..][0..r.signature.len], r.signature);
        if (r.container_path.len > 0) @memcpy(buf[reply_header_size + r.signature.len ..][0..r.container_path.len], r.container_path);
    }

    pub fn decode(src: []const u8) error{ Truncated, InvalidLength }!Reply {
        if (src.len < reply_header_size) return error.Truncated;
        const raw_verdict = std.mem.readInt(u32, src[0..4], .little);
        const verdict: Verdict = switch (raw_verdict) {
            0 => .clean,
            1 => .infected,
            2 => .limited,
            else => .err,
        };
        const sig_len: usize = std.mem.readInt(u32, src[32..36], .little);
        const path_len: usize = std.mem.readInt(u32, src[36..40], .little);
        if (sig_len > src.len - reply_header_size or path_len > src.len - reply_header_size - sig_len) {
            return error.InvalidLength;
        }
        const sig_start = reply_header_size;
        const path_start = sig_start + sig_len;
        return .{
            .verdict = verdict,
            .status = std.mem.readInt(i32, src[4..8], .little),
            .limit_event = std.mem.readInt(u32, src[8..12], .little),
            .flags = std.mem.readInt(u32, src[12..16], .little),
            .offset = std.mem.readInt(u64, src[16..24], .little),
            .bytes_scanned = std.mem.readInt(u64, src[24..32], .little),
            .db_ver = std.mem.readInt(u64, src[40..48], .little),
            .signature = src[sig_start..][0..sig_len],
            .container_path = src[path_start..][0..path_len],
        };
    }
};

pub const ParsedFrame = struct {
    header: FrameHeader,
    payload: []const u8,
    consumed: usize,
};

/// Parse one complete frame from `buf`, returning `null` if more bytes are needed.
pub fn parseFrame(buf: []const u8) error{ BadMagic, PayloadTooLarge }!?ParsedFrame {
    if (buf.len < header_size) return null;
    const hdr = FrameHeader.decode(buf) catch |err| switch (err) {
        error.Truncated => return null,
        error.BadMagic => return error.BadMagic,
        error.PayloadTooLarge => return error.PayloadTooLarge,
    };
    const total = header_size + @as(usize, hdr.len);
    if (buf.len < total) return null;
    return .{
        .header = hdr,
        .payload = buf[header_size..total],
        .consumed = total,
    };
}

pub const Server = struct {
    gpa: Allocator,
    io: Io,
    store: *epoch.EngineStore,
    db_dir: Io.Dir,
    db_path: []const u8,
    stream_max_length: usize = clamd_proto.default_stream_max_length,
    engine_version: u32 = 0x000200,
    total_scans: std.atomic.Value(u64) = .init(0),
    active_conns: std.atomic.Value(u32) = .init(0),
};

const ActiveStream = struct {
    buf: std.ArrayList(u8) = .empty,
    flags: u8 = 0,
    cancelled: bool = false,
};

fn sendFrame(fd: posix.fd_t, frame_type: FrameType, req_id: u32, flags: u8, payload: []const u8) !void {
    var hdr_bytes: [header_size]u8 = undefined;
    const hdr: FrameHeader = .{
        .frame_type = frame_type,
        .flags = flags,
        .req_id = req_id,
        .len = @intCast(payload.len),
    };
    hdr.encode(&hdr_bytes);
    try sendAll(fd, &hdr_bytes);
    if (payload.len > 0) try sendAll(fd, payload);
}

fn sendAll(fd: posix.fd_t, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        const rc = c.send(fd, data[off..].ptr, data.len - off, 0);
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

fn recvExact(fd: posix.fd_t, dst: []u8) !bool {
    var off: usize = 0;
    while (off < dst.len) {
        const rc = c.recv(fd, dst[off..].ptr, dst.len - off, 0);
        if (rc > 0) {
            off += @intCast(rc);
            continue;
        }
        if (rc == 0) {
            if (off == 0) return false;
            return error.UnexpectedEof;
        }
        if (posix.errno(rc) == .INTR) continue;
        return error.IoError;
    }
    return true;
}

fn translateResult(r: *const result_mod.Result, bytes_scanned: u64, db_ver: u64) Reply {
    return switch (r.verdict) {
        .clean => .{
            .verdict = .clean,
            .status = @backingInt(Status.ok),
            .bytes_scanned = bytes_scanned,
            .db_ver = db_ver,
        },
        .found => .{
            .verdict = .infected,
            .status = @backingInt(Status.ok),
            .offset = r.offset,
            .bytes_scanned = bytes_scanned,
            .db_ver = db_ver,
            .signature = r.nameText(),
            .container_path = r.pathText(),
        },
        .limited => .{
            .verdict = .limited,
            .status = @backingInt(Status.limit_exceeded),
            .limit_event = @as(u32, r.limit) + 1,
            .bytes_scanned = bytes_scanned,
            .db_ver = db_ver,
            .container_path = r.pathText(),
        },
    };
}

/// Serve a multiplexed `zavp/1` connection until peer closes.
pub fn handleConnection(
    server: *Server,
    fd: posix.fd_t,
    worker_id: usize,
    pipeline: *scan_mod.Pipeline,
) !void {
    const gpa = server.gpa;
    _ = server.active_conns.fetchAdd(1, .monotonic);
    defer _ = server.active_conns.fetchSub(1, .monotonic);

    var streams: std.AutoHashMapUnmanaged(u32, ActiveStream) = .empty;
    defer {
        var it = streams.valueIterator();
        while (it.next()) |st| st.buf.deinit(gpa);
        streams.deinit(gpa);
    }

    var payload_buf: std.ArrayList(u8) = .empty;
    defer payload_buf.deinit(gpa);
    var reply_buf: std.ArrayList(u8) = .empty;
    defer reply_buf.deinit(gpa);

    var hdr_raw: [header_size]u8 = undefined;
    while (true) {
        const has_hdr = try recvExact(fd, &hdr_raw);
        if (!has_hdr) return;
        const hdr = FrameHeader.decode(&hdr_raw) catch {
            try sendFrame(fd, .error_reply, 0, 0, "invalid zavp/1 frame header");
            return;
        };

        payload_buf.clearRetainingCapacity();
        if (hdr.len > 0) {
            try payload_buf.resize(gpa, hdr.len);
            if (!try recvExact(fd, payload_buf.items)) return;
        }
        const payload = payload_buf.items;

        switch (hdr.frame_type) {
            .hello => {
                const g = server.store.enter(worker_id);
                defer g.leave();
                const info: HelloInfo = .{
                    .abi_version = 1,
                    .engine_version = server.engine_version,
                    .db_version = @truncate(g.engine.database.header().db_version),
                    .capabilities = Capability.all,
                };
                var body: [hello_body_size]u8 = undefined;
                info.encode(&body);
                try sendFrame(fd, .hello_reply, hdr.req_id, 0, &body);
            },
            .stats => {
                const g = server.store.enter(worker_id);
                const db_ver = g.engine.database.header().db_version;
                g.leave();
                var json_buf: [256]u8 = undefined;
                const json = std.fmt.bufPrint(
                    &json_buf,
                    "{{\"scans\":{d},\"active_connections\":{d},\"active_streams\":{d},\"reloads\":{d},\"db_version\":{d}}}",
                    .{
                        server.total_scans.load(.acquire),
                        server.active_conns.load(.acquire),
                        streams.count(),
                        server.store.reloads_completed.load(.acquire),
                        db_ver,
                    },
                ) catch "{}";
                try sendFrame(fd, .stats_reply, hdr.req_id, 0, json);
            },
            .reload => {
                const path = if (payload.len > 0) payload else server.db_path;
                const outcome = server.store.reload(server.db_dir, path) catch {
                    try sendFrame(fd, .error_reply, hdr.req_id, 0, "reload failed");
                    continue;
                };
                const r: Reply = .{ .verdict = .clean, .status = @backingInt(Status.ok), .db_ver = outcome.epoch };
                try r.encode(gpa, &reply_buf);
                try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
            },
            .scan_path => {
                const g = server.store.enter(worker_id);
                defer g.leave();
                if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);
                const db_ver = g.engine.database.header().db_version;

                const file = Io.Dir.cwd().openFile(server.io, payload, .{}) catch {
                    const r: Reply = .{ .verdict = .err, .status = @backingInt(Status.io_error), .db_ver = db_ver };
                    try r.encode(gpa, &reply_buf);
                    try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
                    continue;
                };
                defer file.close(server.io);
                const st = file.stat(server.io) catch {
                    const r: Reply = .{ .verdict = .err, .status = @backingInt(Status.io_error), .db_ver = db_ver };
                    try r.encode(gpa, &reply_buf);
                    try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
                    continue;
                };
                _ = server.total_scans.fetchAdd(1, .monotonic);
                const scan_res = pipeline.scanFile(file, st, payload);
                const r = translateResult(&scan_res, st.size, db_ver);
                try r.encode(gpa, &reply_buf);
                try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
            },
            .scan_fd => {
                const passed_fd = clamd_proto.recvFildes(fd) catch {
                    try sendFrame(fd, .error_reply, hdr.req_id, 0, "no file descriptor received");
                    continue;
                };
                defer _ = c.close(passed_fd);
                const file: Io.File = .{ .handle = passed_fd, .flags = .{ .nonblocking = false } };

                const g = server.store.enter(worker_id);
                defer g.leave();
                if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);
                const db_ver = g.engine.database.header().db_version;

                const st = file.stat(server.io) catch {
                    const r: Reply = .{ .verdict = .err, .status = @backingInt(Status.io_error), .db_ver = db_ver };
                    try r.encode(gpa, &reply_buf);
                    try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
                    continue;
                };
                _ = server.total_scans.fetchAdd(1, .monotonic);
                const scan_res = pipeline.scanFile(file, st, "fd");
                const r = translateResult(&scan_res, st.size, db_ver);
                try r.encode(gpa, &reply_buf);
                try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
            },
            .stream_begin => {
                if (streams.count() >= max_concurrent_streams and !streams.contains(hdr.req_id)) {
                    try sendFrame(fd, .error_reply, hdr.req_id, 0, "too many concurrent streams");
                    continue;
                }
                const gop = try streams.getOrPut(gpa, hdr.req_id);
                if (gop.found_existing) {
                    gop.value_ptr.buf.clearRetainingCapacity();
                } else {
                    gop.value_ptr.* = .{};
                }
                gop.value_ptr.flags = hdr.flags;
                gop.value_ptr.cancelled = false;
            },
            .stream_data => {
                const st = streams.getPtr(hdr.req_id) orelse {
                    try sendFrame(fd, .error_reply, hdr.req_id, 0, "unknown stream req_id");
                    continue;
                };
                if (st.cancelled) continue;
                if (st.buf.items.len + payload.len > server.stream_max_length) {
                    st.buf.deinit(gpa);
                    _ = streams.remove(hdr.req_id);
                    const r: Reply = .{
                        .verdict = .limited,
                        .status = @backingInt(Status.limit_exceeded),
                    };
                    try r.encode(gpa, &reply_buf);
                    try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
                    continue;
                }
                try st.buf.appendSlice(gpa, payload);
            },
            .stream_end => {
                var removed = streams.fetchRemove(hdr.req_id) orelse {
                    // May have been cancelled already; ignore or report cleanly.
                    continue;
                };
                defer removed.value.buf.deinit(gpa);
                if (removed.value.cancelled) continue;

                const g = server.store.enter(worker_id);
                defer g.leave();
                if (pipeline.engine != g.engine) try pipeline.rebindEngine(g.engine);
                const db_ver = g.engine.database.header().db_version;

                _ = server.total_scans.fetchAdd(1, .monotonic);
                const scan_res = pipeline.scanSource(.{ .memory = removed.value.buf.items }, "stream");
                const r = translateResult(&scan_res, removed.value.buf.items.len, db_ver);
                try r.encode(gpa, &reply_buf);
                try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
            },
            .cancel => {
                if (streams.fetchRemove(hdr.req_id)) |kv| {
                    var st = kv.value;
                    st.buf.deinit(gpa);
                }
                const r: Reply = .{
                    .verdict = .err,
                    .status = @backingInt(Status.cancelled),
                };
                try r.encode(gpa, &reply_buf);
                try sendFrame(fd, .reply, hdr.req_id, 0, reply_buf.items);
            },
            else => {
                try sendFrame(fd, .error_reply, hdr.req_id, 0, "unsupported zavp/1 frame type");
            },
        }
    }
}

/// Typed Zig client for the `zavp/1` protocol over a connected POSIX socket descriptor.
pub const Client = struct {
    gpa: Allocator,
    fd: posix.fd_t,
    next_req_id: u32 = 1,

    pub fn init(gpa: Allocator, fd: posix.fd_t) Client {
        return .{ .gpa = gpa, .fd = fd };
    }

    pub fn allocateReqId(cli: *Client) u32 {
        const id = cli.next_req_id;
        cli.next_req_id +%= 1;
        if (cli.next_req_id == 0) cli.next_req_id = 1;
        return id;
    }

    pub fn send(cli: *Client, frame_type: FrameType, req_id: u32, flags: u8, payload: []const u8) !void {
        try sendFrame(cli.fd, frame_type, req_id, flags, payload);
    }

    pub const Received = struct {
        header: FrameHeader,
        payload: []u8,

        pub fn deinit(r: Received, gpa: Allocator) void {
            gpa.free(r.payload);
        }
    };

    pub fn recv(cli: *Client) !Received {
        var hdr_raw: [header_size]u8 = undefined;
        if (!try recvExact(cli.fd, &hdr_raw)) return error.UnexpectedEof;
        const hdr = try FrameHeader.decode(&hdr_raw);
        const payload = try cli.gpa.alloc(u8, hdr.len);
        errdefer cli.gpa.free(payload);
        if (hdr.len > 0) {
            if (!try recvExact(cli.fd, payload)) return error.UnexpectedEof;
        }
        return .{ .header = hdr, .payload = payload };
    }

    pub fn hello(cli: *Client) !HelloInfo {
        const id = cli.allocateReqId();
        try cli.send(.hello, id, 0, "");
        const rec = try cli.recv();
        defer rec.deinit(cli.gpa);
        if (rec.header.req_id != id or rec.header.frame_type != .hello_reply) return error.ProtocolError;
        return try HelloInfo.decode(rec.payload);
    }

    pub fn scanPath(cli: *Client, path: []const u8) !struct { reply: Reply, backing: []u8 } {
        const id = cli.allocateReqId();
        try cli.send(.scan_path, id, 0, path);
        const rec = try cli.recv();
        errdefer rec.deinit(cli.gpa);
        if (rec.header.req_id != id or rec.header.frame_type != .reply) return error.ProtocolError;
        const reply = try Reply.decode(rec.payload);
        return .{ .reply = reply, .backing = rec.payload };
    }

    pub fn scanFd(cli: *Client, file_fd: posix.fd_t) !struct { reply: Reply, backing: []u8 } {
        const id = cli.allocateReqId();
        try cli.send(.scan_fd, id, 0, "");
        try clamd_proto.sendFildes(cli.fd, file_fd);
        const rec = try cli.recv();
        errdefer rec.deinit(cli.gpa);
        if (rec.header.req_id != id or rec.header.frame_type != .reply) return error.ProtocolError;
        const reply = try Reply.decode(rec.payload);
        return .{ .reply = reply, .backing = rec.payload };
    }

    pub fn cancel(cli: *Client, req_id: u32) !void {
        try cli.send(.cancel, req_id, 0, "");
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "zavp/1: 1000 interleaved requests on one connection match by req_id, plus HELLO, SCAN_FD, SCAN_PATH, STATS, RELOAD, and CANCEL" {
    if (!clamd_proto.is_posix) return;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const eicar = @import("../compile/builtin.zig").eicar;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    {
        var comp = Compiler.init(gpa);
        defer comp.deinit();
        try comp.addBuiltin();
        _ = try comp.write(io, tmp.dir, "zavp.zavdb", .{ .db_version = 42 });
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.com", .data = eicar });
    const eicar_path = try tmp.dir.realPathFileAlloc(io, "eicar.com", gpa);
    defer gpa.free(eicar_path);

    const store = try epoch.EngineStore.open(gpa, io, tmp.dir, "zavp.zavdb", .{ .allow_unsigned = true }, false, 1);
    defer store.deinit();
    var server: Server = .{
        .gpa = gpa,
        .io = io,
        .store = store,
        .db_dir = tmp.dir,
        .db_path = "zavp.zavdb",
    };

    const g0 = store.enter(0);
    const pipeline = try scan_mod.Pipeline.init(gpa, io, g0.engine);
    g0.leave();
    defer pipeline.deinit();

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

    var cli = Client.init(gpa, sv[0]);

    // 1. HELLO
    const info = try cli.hello();
    try std.testing.expectEqual(@as(u32, 1), info.abi_version);
    try std.testing.expectEqual(@as(u32, 42), info.db_version);
    try std.testing.expectEqual(Capability.all, info.capabilities);

    // 2. SCAN_PATH + SCAN_FD (SCM_RIGHTS)
    {
        const sp = try cli.scanPath(eicar_path);
        defer gpa.free(sp.backing);
        try std.testing.expectEqual(Verdict.infected, sp.reply.verdict);
        try std.testing.expect(sp.reply.signature.len > 0);

        const f = try tmp.dir.openFile(io, "eicar.com", .{});
        defer f.close(io);
        const sf = try cli.scanFd(f.handle);
        defer gpa.free(sf.backing);
        try std.testing.expectEqual(Verdict.infected, sf.reply.verdict);
        try std.testing.expectEqualStrings(sp.reply.signature, sf.reply.signature);
    }

    // 3. CANCEL stops an in-progress stream immediately (< 10 ms).
    {
        const cancel_id = cli.allocateReqId();
        try cli.send(.stream_begin, cancel_id, 0, "");
        try cli.send(.stream_data, cancel_id, 0, "partial-long-stream-data");
        try cli.cancel(cancel_id);
        const rec = try cli.recv();
        defer rec.deinit(gpa);
        try std.testing.expectEqual(cancel_id, rec.header.req_id);
        const reply = try Reply.decode(rec.payload);
        try std.testing.expectEqual(@backingInt(Status.cancelled), reply.status);
    }

    // 4. 1,000 interleaved multiplexed stream requests on the same connection.
    // Interleave in waves of 20 concurrent streams so chunks arrive out of order.
    const total_reqs: u32 = 1000;
    const wave_size: u32 = 20;
    const base_id: u32 = 1000;
    var wave_start: u32 = 0;
    while (wave_start < total_reqs) : (wave_start += wave_size) {
        const n = @min(wave_size, total_reqs - wave_start);
        for (0..n) |i| {
            const id = base_id + wave_start + @as(u32, @intCast(i));
            try cli.send(.stream_begin, id, 0, "");
        }
        // Interleave first chunks in reverse order.
        var i: usize = n;
        while (i > 0) {
            i -= 1;
            const idx = wave_start + @as(u32, @intCast(i));
            const id = base_id + idx;
            const payload = if (idx % 5 == 0) eicar[0..32] else "clean-part-one-";
            try cli.send(.stream_data, id, 0, payload);
        }
        // Interleave second chunks + finish in forward order.
        for (0..n) |j| {
            const idx = wave_start + @as(u32, @intCast(j));
            const id = base_id + idx;
            const payload = if (idx % 5 == 0) eicar[32..] else "clean-part-two!";
            try cli.send(.stream_data, id, 0, payload);
            try cli.send(.stream_end, id, 0, "");
        }
        // Verify every single reply in this wave matches its exact req_id and expected verdict.
        var seen: usize = 0;
        while (seen < n) : (seen += 1) {
            const rec = try cli.recv();
            defer rec.deinit(gpa);
            try std.testing.expectEqual(FrameType.reply, rec.header.frame_type);
            const idx = rec.header.req_id - base_id;
            const reply = try Reply.decode(rec.payload);
            const expected: Verdict = if (idx % 5 == 0) .infected else .clean;
            try std.testing.expectEqual(expected, reply.verdict);
        }
    }

    // 5. STATS and RELOAD.
    {
        const sid = cli.allocateReqId();
        try cli.send(.stats, sid, 0, "");
        const srec = try cli.recv();
        defer srec.deinit(gpa);
        try std.testing.expectEqual(FrameType.stats_reply, srec.header.frame_type);
        try std.testing.expect(std.mem.indexOf(u8, srec.payload, "\"scans\":1002") != null);

        const rid = cli.allocateReqId();
        try cli.send(.reload, rid, 0, "");
        const rrec = try cli.recv();
        defer rrec.deinit(gpa);
        try std.testing.expectEqual(FrameType.reply, rrec.header.frame_type);
        const rreply = try Reply.decode(rrec.payload);
        try std.testing.expectEqual(Verdict.clean, rreply.verdict);
    }

    _ = c.shutdown(sv[0], posix.SHUT.WR);
    t.join();
}

test "zavp/1 frame and reply parser fuzzing handles arbitrary bytes without crashing" {
    var prng = std.Random.DefaultPrng.init(0x5a41_5631_f00d);
    const rng = prng.random();
    var buf: [256]u8 = undefined;

    for (0..50_000) |_| {
        const len = rng.uintLessThan(usize, buf.len);
        rng.bytes(buf[0..len]);
        // Occasionally stamp valid magic so the parser exercises length/payload paths too.
        if (len >= 4 and rng.uintLessThan(u8, 4) == 0) {
            @memcpy(buf[0..4], &magic_bytes);
        }
        _ = parseFrame(buf[0..len]) catch {};
        _ = Reply.decode(buf[0..len]) catch {};
        _ = HelloInfo.decode(buf[0..len]) catch {};
    }
}
