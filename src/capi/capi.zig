//! C ABI exports matching include/zav.h.
//!
//! Status codes, never Zig errors, cross the boundary. Every struct begins with its own byte
//! size so callers built against older or newer headers stay compatible.
const std = @import("std");
const zav = @import("zav");
const core = zav.capi.core;

pub const Status = core.Status;
pub const Verdict = core.Verdict;
pub const OpenOpts = core.OpenOpts;
pub const Result = core.Result;
pub const Job = core.Job;
pub const Completion = core.Completion;
pub const Engine = core.EngineHandle;
pub const Scratch = core.ScratchHandle;
pub const Stream = core.StreamHandle;
pub const Queue = core.QueueHandle;
pub const Watcher = zav.watch.fsevents.Watcher;

pub const WatchOpts = extern struct {
    size: u32 = @sizeOf(WatchOpts),
    scan_flags: u32 = 0,
    latency_ms: u32 = 0,
    debounce_ms: u32 = 0,
    paths: ?[*]const [*:0]const u8 = null,
    path_count: u32 = 0,
    exclude_count: u32 = 0,
    excludes: ?[*]const [*:0]const u8 = null,
};

export fn zav_abi_version() u32 {
    return 1;
}

export fn zav_version_v1() u32 {
    const v = zav.version;
    return @intCast(v.major * 10_000 + v.minor * 100 + v.patch);
}

export fn zav_engine_open(db_path: ?[*:0]const u8, opts: ?*const OpenOpts, out: ?*?*Engine) c_int {
    const dst = out orelse return @backingInt(Status.invalid_argument);
    dst.* = null;
    const raw_path = db_path orelse return @backingInt(Status.invalid_argument);
    const path = std.mem.span(raw_path);
    if (path.len == 0) return @backingInt(Status.invalid_argument);

    const handle = Engine.open(core.defaultAllocator(), core.capiIo(), path, opts) catch |err| {
        return @backingInt(core.statusFromError(err));
    };
    dst.* = handle;
    return @backingInt(Status.ok);
}

export fn zav_engine_retain(engine: ?*Engine) void {
    if (engine) |e| e.retain();
}

export fn zav_engine_release(engine: ?*Engine) void {
    if (engine) |e| e.release();
}

export fn zav_engine_reload(engine: ?*Engine, db_path: ?[*:0]const u8) c_int {
    const e = engine orelse return @backingInt(Status.invalid_argument);
    const raw_path = db_path orelse return @backingInt(Status.invalid_argument);
    const path = std.mem.span(raw_path);
    if (path.len == 0) return @backingInt(Status.invalid_argument);

    e.reload(path) catch |err| return @backingInt(core.statusFromError(err));
    return @backingInt(Status.ok);
}

export fn zav_scratch_new(engine: ?*Engine, out: ?*?*Scratch) c_int {
    const dst = out orelse return @backingInt(Status.invalid_argument);
    dst.* = null;
    const e = engine orelse return @backingInt(Status.invalid_argument);

    const scratch = Scratch.init(e.gpa, e) catch |err| return @backingInt(switch (err) {
        error.OutOfMemory => Status.out_of_memory,
        else => Status.internal_error,
    });
    dst.* = scratch;
    return @backingInt(Status.ok);
}

export fn zav_scratch_free(scratch: ?*Scratch) void {
    if (scratch) |s| s.deinit();
}

export fn zav_scan_buffer(scratch: ?*Scratch, data: ?[*]const u8, len: usize, flags: u32, out: ?*Result) c_int {
    const s = scratch orelse return @backingInt(Status.invalid_argument);
    const res = out orelse return @backingInt(Status.invalid_argument);
    if (len > 0 and data == null) return @backingInt(Status.invalid_argument);
    const slice: []const u8 = if (len == 0) &.{} else data.?[0..len];
    return @backingInt(s.scanBuffer(slice, flags, res));
}

export fn zav_scan_fd(scratch: ?*Scratch, fd: c_int, flags: u32, out: ?*Result) c_int {
    const s = scratch orelse return @backingInt(Status.invalid_argument);
    const res = out orelse return @backingInt(Status.invalid_argument);
    return @backingInt(s.scanFd(fd, flags, res));
}

export fn zav_scan_path(scratch: ?*Scratch, path: ?[*:0]const u8, flags: u32, out: ?*Result) c_int {
    const s = scratch orelse return @backingInt(Status.invalid_argument);
    const res = out orelse return @backingInt(Status.invalid_argument);
    const raw = path orelse return @backingInt(Status.invalid_argument);
    return @backingInt(s.scanPath(std.mem.span(raw), flags, res));
}

export fn zav_scan_all(
    scratch: ?*Scratch,
    data: ?[*]const u8,
    len: usize,
    flags: u32,
    out: ?*Result,
    cap: u32,
    out_count: ?*u32,
) c_int {
    const s = scratch orelse return @backingInt(Status.invalid_argument);
    const count_dst = out_count orelse return @backingInt(Status.invalid_argument);
    count_dst.* = 0;
    if (len > 0 and data == null) return @backingInt(Status.invalid_argument);
    if (cap > 0 and out == null) return @backingInt(Status.invalid_argument);
    const slice: []const u8 = if (len == 0) &.{} else data.?[0..len];
    const stride: usize = if (cap == 0) @sizeOf(Result) else blk: {
        const sz = out.?.size;
        break :blk if (sz == 0) @sizeOf(Result) else @as(usize, sz);
    };
    const raw_out: [*]u8 = if (out) |ptr| @ptrCast(ptr) else @ptrFromInt(@alignOf(Result));
    return @backingInt(s.scanAll(slice, flags, raw_out, cap, stride, count_dst));
}

export fn zav_stream_begin(scratch: ?*Scratch, flags: u32, out: ?*?*Stream) c_int {
    const dst = out orelse return @backingInt(Status.invalid_argument);
    dst.* = null;
    const s = scratch orelse return @backingInt(Status.invalid_argument);
    const stream = Stream.begin(s, flags) catch return @backingInt(Status.invalid_argument);
    dst.* = stream;
    return @backingInt(Status.ok);
}

export fn zav_stream_write(stream: ?*Stream, data: ?[*]const u8, len: usize) c_int {
    const st = stream orelse return @backingInt(Status.invalid_argument);
    if (len > 0 and data == null) return @backingInt(Status.invalid_argument);
    const slice: []const u8 = if (len == 0) &.{} else data.?[0..len];
    return @backingInt(st.write(slice));
}

export fn zav_stream_end(stream: ?*Stream, out: ?*Result) c_int {
    const st = stream orelse return @backingInt(Status.invalid_argument);
    const res = out orelse return @backingInt(Status.invalid_argument);
    return @backingInt(st.end(res));
}

export fn zav_stream_abort(stream: ?*Stream) void {
    if (stream) |st| st.abort();
}

export fn zav_queue_new(engine: ?*Engine, threads: u32, out: ?*?*Queue, notify_fd: ?*c_int) c_int {
    const dst = out orelse return @backingInt(Status.invalid_argument);
    dst.* = null;
    if (notify_fd) |nf| nf.* = -1;
    const e = engine orelse return @backingInt(Status.invalid_argument);

    const queue = Queue.init(e.gpa, e, threads, core.default_queue_capacity) catch |err| return @backingInt(switch (err) {
        error.OutOfMemory => Status.out_of_memory,
        error.InvalidWorkerCount => Status.invalid_argument,
        else => Status.internal_error,
    });
    dst.* = queue;
    if (notify_fd) |nf| nf.* = queue.notifyFd();
    return @backingInt(Status.ok);
}

export fn zav_submit(queue: ?*Queue, jobs: ?[*]const Job, n: u32) c_int {
    const q = queue orelse return @backingInt(Status.invalid_argument);
    if (n == 0) return @backingInt(Status.ok);
    const ptr = jobs orelse return @backingInt(Status.invalid_argument);
    const stride: usize = if (ptr[0].size == 0) @sizeOf(Job) else @as(usize, ptr[0].size);
    return @backingInt(q.submitRaw(@ptrCast(ptr), n, stride));
}

export fn zav_poll(queue: ?*Queue, out: ?[*]Completion, cap: u32) u32 {
    const q = queue orelse return 0;
    if (cap == 0) return 0;
    const ptr = out orelse return 0;
    const stride: usize = if (ptr[0].size == 0) @sizeOf(Completion) else @as(usize, ptr[0].size);
    return q.pollRaw(@ptrCast(ptr), cap, stride);
}

export fn zav_queue_free(queue: ?*Queue) void {
    if (queue) |q| q.deinit();
}

export fn zav_watch_start(queue: ?*Queue, raw_opts: ?*const WatchOpts, out: ?*?*Watcher) c_int {
    const dst = out orelse return @backingInt(Status.invalid_argument);
    dst.* = null;
    const q = queue orelse return @backingInt(Status.invalid_argument);
    const r = raw_opts orelse return @backingInt(Status.invalid_argument);
    const opts = core.readSizedStruct(WatchOpts, r) orelse return @backingInt(Status.invalid_argument);
    if (opts.path_count == 0 or opts.paths == null) return @backingInt(Status.invalid_argument);
    if (opts.exclude_count > 0 and opts.excludes == null) return @backingInt(Status.invalid_argument);

    const gpa = q.gpa;
    const paths = gpa.alloc([]const u8, opts.path_count) catch return @backingInt(Status.out_of_memory);
    defer gpa.free(paths);
    for (paths, 0..) |*slot, i| {
        slot.* = std.mem.span(opts.paths.?[i]);
    }
    const excludes = gpa.alloc([]const u8, opts.exclude_count) catch return @backingInt(Status.out_of_memory);
    defer gpa.free(excludes);
    for (excludes, 0..) |*slot, i| {
        slot.* = std.mem.span(opts.excludes.?[i]);
    }

    const watcher = Watcher.start(gpa, q.io, q, .{
        .paths = paths,
        .excludes = excludes,
        .scan_flags = opts.scan_flags,
        .latency_ms = if (opts.latency_ms == 0) 50 else opts.latency_ms,
        .debounce_ms = if (opts.debounce_ms == 0) 200 else opts.debounce_ms,
    }) catch |err| return @backingInt(switch (err) {
        error.UnsupportedPlatform => Status.unsupported,
        error.InvalidArgument => Status.invalid_argument,
        error.OutOfMemory => Status.out_of_memory,
        else => Status.internal_error,
    });
    dst.* = watcher;
    return @backingInt(Status.ok);
}

export fn zav_watch_stop(watcher: ?*Watcher) void {
    if (watcher) |w| w.stop();
}

test "abi version and version_v1" {
    try std.testing.expectEqual(@as(u32, 1), zav_abi_version());
    const v = zav.version;
    const expected: u32 = @intCast(v.major * 10_000 + v.minor * 100 + v.patch);
    try std.testing.expectEqual(expected, zav_version_v1());
}

test "capi engine, scratch, buffer/fd/path/stream/all scans, reload and async queue" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Compile two databases: db1 with built-in EICAR + 2 body rules + 1 PUA rule; db2 with extra body rule.
    var comp1 = zav.compile.compiler.Compiler.init(gpa);
    defer comp1.deinit();
    try comp1.addBuiltin();
    try comp1.addFile("test.ndb", "Test.Alpha:0:*:616c70686162657461\nTest.Beta:0:*:6265746167616d6d61\n");
    try comp1.addFile("pua.hdu", "9fae63efadf315eb302e089c73387a8b:16:Test.Pua.Hash-4-0\n");
    _ = try comp1.write(io, tmp.dir, "db1.zavdb", .{ .db_version = 1 });

    var comp2 = zav.compile.compiler.Compiler.init(gpa);
    defer comp2.deinit();
    try comp2.addBuiltin();
    try comp2.addFile("reloaded.ndb", "Test.Reloaded:0:*:72656c6f6164656421\n");
    _ = try comp2.write(io, tmp.dir, "db2.zavdb", .{ .db_version = 2 });

    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.bin", .data = zav.compile.builtin.eicar });
    try tmp.dir.writeFile(io, .{ .sub_path = "clean.bin", .data = "completely benign content for testing" });

    var path_buf1: [std.fs.max_path_bytes]u8 = undefined;
    const db1_len = try tmp.dir.realPathFile(io, "db1.zavdb", &path_buf1);
    path_buf1[db1_len] = 0;
    const db1_z: [*:0]const u8 = @ptrCast(path_buf1[0..db1_len :0]);

    var path_buf2: [std.fs.max_path_bytes]u8 = undefined;
    const db2_len = try tmp.dir.realPathFile(io, "db2.zavdb", &path_buf2);
    path_buf2[db2_len] = 0;
    const db2_z: [*:0]const u8 = @ptrCast(path_buf2[0..db2_len :0]);

    var eicar_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const eicar_len = try tmp.dir.realPathFile(io, "eicar.bin", &eicar_path_buf);
    eicar_path_buf[eicar_len] = 0;
    const eicar_z: [*:0]const u8 = @ptrCast(eicar_path_buf[0..eicar_len :0]);

    // Unsigned DB rejected when allow_unsigned is not set.
    var eng: ?*Engine = null;
    try std.testing.expectEqual(@backingInt(Status.db_unsigned), zav_engine_open(db1_z, null, &eng));
    try std.testing.expect(eng == null);

    // Open with allow_unsigned, PUA off by default.
    const opts: OpenOpts = .{ .size = @sizeOf(OpenOpts), .flags = core.OpenFlags.allow_unsigned };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_engine_open(db1_z, &opts, &eng));
    defer zav_engine_release(eng);

    var sc: ?*Scratch = null;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scratch_new(eng, &sc));
    defer zav_scratch_free(sc);

    // EICAR buffer scan.
    var res: Result = .{ .size = @sizeOf(Result) };
    const eicar = zav.compile.builtin.eicar;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, eicar.ptr, eicar.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);
    try std.testing.expectEqualStrings(zav.compile.builtin.eicar_name, std.mem.span(res.signature.?));

    // Clean buffer scan.
    const benign = "harmless test payload bytes";
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, benign.ptr, benign.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.clean), res.verdict);
    try std.testing.expect(res.signature == null);

    // PUA off by default, detected when ZAV_SCAN_DETECT_PUA flag is passed or open_opts.detect_pua is set.
    const pua_sample = "PUA hash sample!";
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, pua_sample.ptr, pua_sample.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.clean), res.verdict);

    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, pua_sample.ptr, pua_sample.len, core.ScanFlags.detect_pua, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);
    try std.testing.expectEqualStrings("Test.Pua.Hash-4-0", std.mem.span(res.signature.?));

    // Open with detect_pua = 1 in OpenOpts.
    var pua_eng: ?*Engine = null;
    const pua_opts: OpenOpts = .{ .size = @sizeOf(OpenOpts), .flags = core.OpenFlags.allow_unsigned, .detect_pua = 1 };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_engine_open(db1_z, &pua_opts, &pua_eng));
    defer zav_engine_release(pua_eng);
    var pua_sc: ?*Scratch = null;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scratch_new(pua_eng, &pua_sc));
    defer zav_scratch_free(pua_sc);
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(pua_sc, pua_sample.ptr, pua_sample.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);

    // Path scan.
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_path(sc, eicar_z, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);

    // Stream scan across chunks.
    var stream: ?*Stream = null;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_stream_begin(sc, 0, &stream));
    try std.testing.expectEqual(@backingInt(Status.ok), zav_stream_write(stream, eicar.ptr, 20));
    try std.testing.expectEqual(@backingInt(Status.ok), zav_stream_write(stream, eicar.ptr + 20, eicar.len - 20));
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_stream_end(stream, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);

    // zav_scan_all finds both body signatures in one buffer.
    const both = "prefix alphabetabetagamma suffix";
    var all_results: [4]Result = @splat(.{ .size = @sizeOf(Result) });
    var found_count: u32 = 0;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_all(sc, both.ptr, both.len, 0, &all_results[0], 4, &found_count));
    try std.testing.expectEqual(@as(u32, 2), found_count);

    // Atomic reload picks up db2 signature.
    const reloaded = "this payload is reloaded! now";
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, reloaded.ptr, reloaded.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.clean), res.verdict);

    try std.testing.expectEqual(@backingInt(Status.ok), zav_engine_reload(eng, db2_z));
    res = .{ .size = @sizeOf(Result) };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_scan_buffer(sc, reloaded.ptr, reloaded.len, 0, &res));
    try std.testing.expectEqual(@backingInt(Verdict.infected), res.verdict);
    try std.testing.expectEqualStrings("Test.Reloaded", std.mem.span(res.signature.?));

    // Async queue: submit batch and poll completions.
    var q: ?*Queue = null;
    var notify_fd: c_int = -1;
    try std.testing.expectEqual(@backingInt(Status.ok), zav_queue_new(eng, 2, &q, &notify_fd));
    defer zav_queue_free(q);
    if (@import("builtin").os.tag != .windows) try std.testing.expect(notify_fd >= 0);

    const jobs = [_]Job{
        .{ .size = @sizeOf(Job), .kind = @backingInt(core.JobKind.buffer), .user_data = 101, .data = eicar.ptr, .len = eicar.len },
        .{ .size = @sizeOf(Job), .kind = @backingInt(core.JobKind.buffer), .user_data = 102, .data = benign.ptr, .len = benign.len },
        .{ .size = @sizeOf(Job), .kind = @backingInt(core.JobKind.path), .user_data = 103, .path = eicar_z },
    };
    try std.testing.expectEqual(@backingInt(Status.ok), zav_submit(q, &jobs, jobs.len));

    var comps: [8]Completion = @splat(.{ .size = @sizeOf(Completion) });
    var got: usize = 0;
    var infected_seen: usize = 0;
    var clean_seen: usize = 0;
    var spins: usize = 0;
    while (got < jobs.len and spins < 50_000) : (spins += 1) {
        const n = zav_poll(q, &comps, comps.len);
        for (comps[0..n]) |*c| {
            got += 1;
            try std.testing.expectEqual(@backingInt(Status.ok), c.status);
            if (c.user_data == 102) {
                try std.testing.expectEqual(@backingInt(Verdict.clean), c.verdict);
                clean_seen += 1;
            } else {
                try std.testing.expectEqual(@backingInt(Verdict.infected), c.verdict);
                try std.testing.expectEqualStrings(zav.compile.builtin.eicar_name, c.signature[0..c.signature_len]);
                infected_seen += 1;
            }
        }
        if (got < jobs.len) std.Thread.yield() catch {};
    }
    try std.testing.expectEqual(jobs.len, got);
    try std.testing.expectEqual(@as(usize, 2), infected_seen);
    try std.testing.expectEqual(@as(usize, 1), clean_seen);
}
