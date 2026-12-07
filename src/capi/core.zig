//! C ABI runtime implementation: reference-counted engine with atomic reload, per-thread scratch
//! backed by the zero-heap scan pipeline, buffer/fd/path/stream/all-match scanning, and a bounded
//! worker-pool async completion queue.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const db = @import("../db/root.zig");
const bodyscan = @import("../engine/bodyscan.zig");
const hashscan = @import("../engine/hashscan.zig");
const layerscan = @import("../engine/layerscan.zig");
const limits_mod = @import("../engine/limits.zig");
const result_mod = @import("../engine/result.zig");
const scan_mod = @import("../engine/scan.zig");
const vm_match = @import("../match/verify_vm.zig");
const rt_pool = @import("../rt/pool.zig");

const is_windows = builtin.os.tag == .windows;
const is_linux = builtin.os.tag == .linux;

pub const completion_name_max: usize = 256;

/// Default bounded capacity for pending and completed async jobs per queue.
pub const default_queue_capacity: usize = 2048;

pub const Status = enum(c_int) {
    ok = 0,
    invalid_argument = 1,
    out_of_memory = 2,
    io_error = 3,
    db_invalid = 4,
    db_unsigned = 5,
    db_bad_signature = 6,
    queue_full = 7,
    unsupported = 8,
    internal_error = 9,
};

pub const Verdict = enum(u32) {
    clean = 0,
    infected = 1,
    limited = 2,
    err = 3,
};

pub const OpenFlags = struct {
    pub const default: u32 = 0;
    pub const allow_unsigned: u32 = 1 << 0;
};

pub const ScanFlags = struct {
    pub const default: u32 = 0;
    pub const detect_pua: u32 = 1 << 0;
};

pub const JobKind = enum(u32) {
    buffer = 0,
    fd = 1,
    path = 2,
    _,
};

pub const OpenOpts = extern struct {
    size: u32 = @sizeOf(OpenOpts),
    flags: u32 = 0,
    max_scan_size: u64 = 0,
    max_file_size: u64 = 0,
    max_recursion: u32 = 0,
    max_files: u32 = 0,
    trusted_keys: ?[*]const u8 = null,
    trusted_key_count: u32 = 0,
    detect_pua: u32 = 0,
};

pub const Result = extern struct {
    size: u32 = @sizeOf(Result),
    verdict: u32 = @backingInt(Verdict.clean),
    limit_event: u32 = 0,
    flags: u32 = 0,
    offset: u64 = 0,
    bytes_scanned: u64 = 0,
    signature: ?[*:0]const u8 = null,
    signature_len: usize = 0,
    container_path: ?[*:0]const u8 = null,
    container_path_len: usize = 0,
};

pub const Job = extern struct {
    size: u32 = @sizeOf(Job),
    kind: u32 = @backingInt(JobKind.buffer),
    flags: u32 = 0,
    fd: i32 = -1,
    user_data: u64 = 0,
    data: ?[*]const u8 = null,
    len: usize = 0,
    path: ?[*:0]const u8 = null,
};

pub const Completion = extern struct {
    size: u32 = @sizeOf(Completion),
    verdict: u32 = @backingInt(Verdict.clean),
    status: c_int = @backingInt(Status.ok),
    limit_event: u32 = 0,
    user_data: u64 = 0,
    offset: u64 = 0,
    bytes_scanned: u64 = 0,
    signature_len: u32 = 0,
    container_path_len: u32 = 0,
    signature: [completion_name_max]u8 = @splat(0),
    container_path: [completion_name_max]u8 = @splat(0),
};

comptime {
    std.debug.assert(@offsetOf(OpenOpts, "size") == 0);
    std.debug.assert(@offsetOf(OpenOpts, "flags") == 4);
    std.debug.assert(@offsetOf(OpenOpts, "max_scan_size") == 8);
    std.debug.assert(@offsetOf(OpenOpts, "max_file_size") == 16);
    std.debug.assert(@offsetOf(OpenOpts, "max_recursion") == 24);
    std.debug.assert(@offsetOf(OpenOpts, "max_files") == 28);
    std.debug.assert(@offsetOf(OpenOpts, "trusted_keys") == 32);
    if (@sizeOf(usize) == 8) {
        std.debug.assert(@offsetOf(OpenOpts, "trusted_key_count") == 40);
        std.debug.assert(@offsetOf(OpenOpts, "detect_pua") == 44);
        std.debug.assert(@sizeOf(OpenOpts) == 48);

        std.debug.assert(@offsetOf(Result, "size") == 0);
        std.debug.assert(@offsetOf(Result, "verdict") == 4);
        std.debug.assert(@offsetOf(Result, "offset") == 16);
        std.debug.assert(@offsetOf(Result, "signature") == 32);
        std.debug.assert(@offsetOf(Result, "container_path") == 48);
        std.debug.assert(@sizeOf(Result) == 64);

        std.debug.assert(@offsetOf(Job, "size") == 0);
        std.debug.assert(@offsetOf(Job, "user_data") == 16);
        std.debug.assert(@offsetOf(Job, "data") == 24);
        std.debug.assert(@offsetOf(Job, "len") == 32);
        std.debug.assert(@offsetOf(Job, "path") == 40);
        std.debug.assert(@sizeOf(Job) == 48);

        std.debug.assert(@offsetOf(Completion, "size") == 0);
        std.debug.assert(@offsetOf(Completion, "user_data") == 16);
        std.debug.assert(@offsetOf(Completion, "signature") == 48);
        std.debug.assert(@offsetOf(Completion, "container_path") == 304);
        std.debug.assert(@sizeOf(Completion) == 560);
    }
}

pub fn defaultAllocator() std.mem.Allocator {
    return if (builtin.link_libc) std.heap.c_allocator else std.heap.smp_allocator;
}

var capi_io_threaded: Io.Threaded = .init_single_threaded;
var next_snapshot_id: std.atomic.Value(u64) = .init(1);

pub fn capiIo() Io {
    return capi_io_threaded.io();
}

pub fn readSizedStruct(comptime T: type, raw: *const T) ?T {
    const caller_size = raw.size;
    if (caller_size < @sizeOf(u32)) return null;
    var dst: T = std.mem.zeroes(T);
    const copy_len = @min(@as(usize, caller_size), @sizeOf(T));
    const src_bytes: [*]const u8 = @ptrCast(raw);
    @memcpy(std.mem.asBytes(&dst)[0..copy_len], src_bytes[0..copy_len]);
    return dst;
}

pub fn writeSizedStruct(comptime T: type, dst_ptr: [*]u8, caller_size: usize, value: *const T) void {
    var tmp = value.*;
    tmp.size = @intCast(caller_size);
    const copy_len = @min(caller_size, @sizeOf(T));
    @memcpy(dst_ptr[0..copy_len], std.mem.asBytes(&tmp)[0..copy_len]);
}

fn mapOpenError(err: anyerror) Status {
    return switch (err) {
        error.OutOfMemory => .out_of_memory,
        error.Unsigned => .db_unsigned,
        error.BadSignature, error.UnknownKey => .db_bad_signature,
        error.TooSmall,
        error.BadMagic,
        error.UnsupportedVersion,
        error.BadHeader,
        error.SizeMismatch,
        error.BadSectionTable,
        error.SectionOutOfBounds,
        error.SectionsOverlap,
        error.RootMismatch,
        error.SectionHashMismatch,
        error.BadSigMeta,
        error.BadHashTable,
        error.BadYaraTable,
        error.BadRegexPool,
        => .db_invalid,
        else => .io_error,
    };
}

fn limitEventCode(ev: limits_mod.Event) u32 {
    return @as(u32, @backingInt(ev)) + 1;
}

/// Immutable, reference-counted database snapshot so reloads never disrupt in-flight scans.
pub const Snapshot = struct {
    gpa: std.mem.Allocator,
    id: u64,
    refs: std.atomic.Value(usize) = .init(1),
    engine: layerscan.Engine,
    /// Shallow value copy sharing the same read-only mapping with `detect_pua = true`,
    /// allowing per-scan `ZAV_SCAN_DETECT_PUA` without mutating the shared engine.
    pua_engine: layerscan.Engine,

    fn open(gpa: std.mem.Allocator, io: Io, path: []const u8, open_opts: db.reader.OpenOptions, detect_pua: bool) !*Snapshot {
        const snap = try gpa.create(Snapshot);
        errdefer gpa.destroy(snap);
        var eng = try layerscan.Engine.open(gpa, io, Io.Dir.cwd(), path, open_opts);
        eng.setDetectPua(detect_pua);
        var pua_eng = eng;
        pua_eng.setDetectPua(true);
        snap.* = .{
            .gpa = gpa,
            .id = next_snapshot_id.fetchAdd(1, .monotonic),
            .engine = eng,
            .pua_engine = pua_eng,
        };
        return snap;
    }

    pub fn view(snap: *const Snapshot, flags: u32) *const layerscan.Engine {
        return if ((flags & ScanFlags.detect_pua) != 0) &snap.pua_engine else &snap.engine;
    }

    pub fn retain(snap: *Snapshot) void {
        _ = snap.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(snap: *Snapshot) void {
        if (snap.refs.fetchSub(1, .acq_rel) == 1) {
            const gpa = snap.gpa;
            snap.engine.close(gpa);
            gpa.destroy(snap);
        }
    }
};

/// Shared, thread-safe engine handle.
pub const EngineHandle = struct {
    gpa: std.mem.Allocator,
    io: Io,
    refs: std.atomic.Value(usize) = .init(1),
    lock: Io.Mutex = .init,
    active: *Snapshot,
    active_id: std.atomic.Value(u64),
    limits: limits_mod.Limits,
    allow_unsigned: bool,
    detect_pua: bool,
    trusted_keys: []db.reader.TrustedKey,

    pub fn open(gpa: std.mem.Allocator, io: Io, db_path: []const u8, raw_opts: ?*const OpenOpts) !*EngineHandle {
        var opts: OpenOpts = .{};
        if (raw_opts) |r| {
            opts = readSizedStruct(OpenOpts, r) orelse return error.InvalidArgument;
        }
        if (opts.trusted_key_count > 0 and opts.trusted_keys == null) return error.InvalidArgument;
        const keys = try gpa.alloc(db.reader.TrustedKey, opts.trusted_key_count);
        errdefer gpa.free(keys);
        if (opts.trusted_key_count > 0) {
            const raw_keys = opts.trusted_keys.?;
            for (keys, 0..) |*k, i| {
                @memcpy(&k.public_key, raw_keys[i * 32 ..][0..32]);
            }
        }
        var lim: limits_mod.Limits = .{};
        if (opts.max_scan_size > 0) lim.max_scan_size = opts.max_scan_size;
        if (opts.max_file_size > 0) lim.max_file_size = opts.max_file_size;
        if (opts.max_recursion > 0) lim.max_recursion = @intCast(@min(opts.max_recursion, std.math.maxInt(u8)));
        if (opts.max_files > 0) lim.max_files = opts.max_files;

        const allow_unsigned = (opts.flags & OpenFlags.allow_unsigned) != 0;
        const detect_pua = opts.detect_pua != 0;
        const snap = try Snapshot.open(gpa, io, db_path, .{
            .trusted_keys = keys,
            .allow_unsigned = allow_unsigned,
        }, detect_pua);
        errdefer snap.release();

        const handle = try gpa.create(EngineHandle);
        handle.* = .{
            .gpa = gpa,
            .io = io,
            .active = snap,
            .active_id = .init(snap.id),
            .limits = lim,
            .allow_unsigned = allow_unsigned,
            .detect_pua = detect_pua,
            .trusted_keys = keys,
        };
        return handle;
    }

    pub fn retain(e: *EngineHandle) void {
        _ = e.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(e: *EngineHandle) void {
        if (e.refs.fetchSub(1, .acq_rel) == 1) {
            const gpa = e.gpa;
            e.active.release();
            gpa.free(e.trusted_keys);
            gpa.destroy(e);
        }
    }

    pub fn currentSnapshotId(e: *const EngineHandle) u64 {
        return e.active_id.load(.acquire);
    }

    pub fn acquireSnapshot(e: *EngineHandle) *Snapshot {
        e.lock.lockUncancelable(e.io);
        defer e.lock.unlock(e.io);
        const snap = e.active;
        snap.retain();
        return snap;
    }

    pub fn reload(e: *EngineHandle, db_path: []const u8) !void {
        const next = try Snapshot.open(e.gpa, e.io, db_path, .{
            .trusted_keys = e.trusted_keys,
            .allow_unsigned = e.allow_unsigned,
        }, e.detect_pua);
        e.lock.lockUncancelable(e.io);
        const old = e.active;
        e.active = next;
        e.active_id.store(next.id, .release);
        e.lock.unlock(e.io);
        old.release();
    }
};

/// Single-threaded scan scratch backed by `scan.Pipeline` (zero heap allocations per scan).
pub const ScratchHandle = struct {
    gpa: std.mem.Allocator,
    engine: *EngineHandle,
    /// Coarse snapshot reference held for the lifetime of this scratch (only swapped after a
    /// reload, never acquired/released per scan).
    snap: *Snapshot,
    pipeline: *scan_mod.Pipeline,
    /// Arena holding NUL-terminated signature names and container paths until the next scan call.
    strings: std.ArrayList(u8) = .empty,
    /// Reusable buffer for non-seekable fds and streaming scans.
    io_buf: std.ArrayList(u8) = .empty,
    /// Active stream state (one stream per scratch at a time).
    stream: StreamHandle = undefined,
    stream_active: bool = false,

    pub fn init(gpa: std.mem.Allocator, engine: *EngineHandle) !*ScratchHandle {
        const snap = engine.acquireSnapshot();
        errdefer snap.release();
        const pipeline = try scan_mod.Pipeline.init(gpa, engine.io, &snap.engine);
        errdefer pipeline.deinit();
        pipeline.limits = engine.limits;

        const s = try gpa.create(ScratchHandle);
        engine.retain();
        s.* = .{
            .gpa = gpa,
            .engine = engine,
            .snap = snap,
            .pipeline = pipeline,
        };
        return s;
    }

    pub fn deinit(s: *ScratchHandle) void {
        const gpa = s.gpa;
        s.strings.deinit(gpa);
        s.io_buf.deinit(gpa);
        s.pipeline.deinit();
        s.snap.release();
        s.engine.release();
        gpa.destroy(s);
    }

    fn ensurePipeline(s: *ScratchHandle, flags: u32) !*scan_mod.Pipeline {
        if (s.engine.currentSnapshotId() != s.snap.id) {
            const next = s.engine.acquireSnapshot();
            errdefer next.release();
            try s.pipeline.rebindEngine(next.view(flags));
            s.snap.release();
            s.snap = next;
        } else {
            s.pipeline.engine = s.snap.view(flags);
        }
        s.pipeline.limits = s.engine.limits;
        return s.pipeline;
    }

    fn resetStrings(s: *ScratchHandle) void {
        s.strings.clearRetainingCapacity();
    }

    fn storeZ(s: *ScratchHandle, text: []const u8) !struct { ptr: [*:0]const u8, len: usize } {
        const start = s.strings.items.len;
        try s.strings.ensureUnusedCapacity(s.gpa, text.len + 1);
        s.strings.appendSliceAssumeCapacity(text);
        s.strings.appendAssumeCapacity(0);
        const z: [*:0]const u8 = @ptrCast(s.strings.items.ptr + start);
        return .{ .ptr = z, .len = text.len };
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

    fn translateResult(s: *ScratchHandle, r: *const result_mod.Result, bytes_scanned: u64, root_name: []const u8, caller_size: u32, out_raw: *Result) Status {
        var res: Result = .{ .size = caller_size, .bytes_scanned = bytes_scanned };
        switch (r.verdict) {
            .clean => res.verdict = @backingInt(Verdict.clean),
            .found => {
                res.verdict = @backingInt(Verdict.infected);
                res.offset = r.offset;
                const name = r.nameText();
                const full_path = r.pathText();
                const cpath = stripRootName(full_path, root_name);
                s.strings.ensureTotalCapacity(s.gpa, name.len + cpath.len + 2) catch return .out_of_memory;
                if (name.len > 0) {
                    const stored_name = s.storeZ(name) catch return .out_of_memory;
                    res.signature = stored_name.ptr;
                    res.signature_len = stored_name.len;
                }
                if (cpath.len > 0) {
                    const stored_path = s.storeZ(cpath) catch return .out_of_memory;
                    res.container_path = stored_path.ptr;
                    res.container_path_len = stored_path.len;
                }
            },
            .limited => {
                res.verdict = @backingInt(Verdict.limited);
                if (r.limitEvent()) |ev| res.limit_event = limitEventCode(ev);
            },
        }
        writeSizedStruct(Result, @ptrCast(out_raw), caller_size, &res);
        return .ok;
    }

    fn stripRootName(full: []const u8, root: []const u8) []const u8 {
        if (root.len == 0) return full;
        if (std.mem.eql(u8, full, root)) return "";
        if (full.len > root.len and std.mem.startsWith(u8, full, root) and full[root.len] == '/') {
            return full[root.len + 1 ..];
        }
        return full;
    }

    pub fn scanBuffer(s: *ScratchHandle, data: []const u8, flags: u32, out_raw: *Result) Status {
        const caller_size = out_raw.size;
        if (caller_size < @offsetOf(Result, "verdict") + @sizeOf(u32)) return .invalid_argument;

        s.resetStrings();
        const p = s.ensurePipeline(flags) catch |err| return switch (err) {
            error.OutOfMemory => .out_of_memory,
            else => .internal_error,
        };
        if (data.len > p.limits.max_file_size) {
            const res: Result = .{
                .size = caller_size,
                .verdict = @backingInt(Verdict.limited),
                .limit_event = limitEventCode(.file_size),
                .bytes_scanned = data.len,
            };
            writeSizedStruct(Result, @ptrCast(out_raw), caller_size, &res);
            return .ok;
        }

        const r = p.scanSource(.{ .memory = data }, "buffer");
        return s.translateResult(&r, data.len, "buffer", caller_size, out_raw);
    }

    pub fn scanAll(s: *ScratchHandle, data: []const u8, flags: u32, out_raw: [*]u8, cap: u32, stride: usize, out_count: *u32) Status {
        out_count.* = 0;
        if (cap > 0 and stride < @offsetOf(Result, "verdict") + @sizeOf(u32)) return .invalid_argument;

        s.resetStrings();
        const p = s.ensurePipeline(flags) catch |err| return switch (err) {
            error.OutOfMemory => .out_of_memory,
            else => .internal_error,
        };
        const eng = s.snap.view(flags);

        if (data.len > p.limits.max_file_size) {
            if (cap > 0) {
                const res: Result = .{
                    .size = @intCast(stride),
                    .verdict = @backingInt(Verdict.limited),
                    .limit_event = limitEventCode(.file_size),
                    .bytes_scanned = data.len,
                };
                writeSizedStruct(Result, out_raw, stride, &res);
                out_count.* = 1;
            }
            return .ok;
        }
        if (data.len < limits_mod.min_scan_size) return .ok;

        const max_hits: usize = @min(@as(usize, cap), 128);
        var hits_buf: [128]bodyscan.Detection = undefined;
        var hit_count: usize = 0;

        // 1. Whole-file hashes.
        if (hashscan.FileHashes.init(&eng.hashes, data.len)) |fh_init| {
            var fh = fh_init;
            fh.update(data);
            switch (fh.finish(&eng.hashes)) {
                .infected => |sig| if (hit_count < max_hits) {
                    hits_buf[hit_count] = .{ .sig = sig, .start = 0, .end = data.len };
                    hit_count += 1;
                },
                .allowed => return .ok,
                else => {},
            }
        }

        // 2. Body + logical signatures (collecting all unique matches).
        if (hit_count < max_hits) {
            p.state.reset();
            p.state.regex_scratch = if (p.regex) |*rs| rs else null;
            var budget: vm_match.Budget = .{};
            var tracker: limits_mod.Tracker = .init(p.limits);
            const t = if (eng.classify(data)) |k| k.type else layerscan.fallbackType(data);
            const target = layerscan.targetOf(t);
            const file: bodyscan.File = .{ .info = .{ .size = data.len }, .target = target };
            const av = bodyscan.scanBufferAll(&eng.body, data, file, &budget, &tracker, &p.state, p.body_scratch, hits_buf[hit_count..max_hits]) catch |err| return switch (err) {
                error.OutOfMemory => .out_of_memory,
                else => .internal_error,
            };
            hit_count += av.count;
            if (hit_count == 0) {
                if (av.limited) |ev| {
                    if (cap > 0) {
                        const res: Result = .{
                            .size = @intCast(stride),
                            .verdict = @backingInt(Verdict.limited),
                            .limit_event = limitEventCode(ev),
                            .bytes_scanned = data.len,
                        };
                        writeSizedStruct(Result, out_raw, stride, &res);
                        out_count.* = 1;
                    }
                    return .ok;
                }
            }
        }

        if (hit_count == 0) return .ok;

        var total_str_bytes: usize = 0;
        var name_buf: [512]u8 = undefined;
        for (hits_buf[0..hit_count]) |d| {
            total_str_bytes += formatSigName(eng, d.sig, &name_buf).len + 1;
        }
        s.strings.ensureTotalCapacity(s.gpa, total_str_bytes) catch return .out_of_memory;

        for (hits_buf[0..hit_count], 0..) |d, i| {
            const name = formatSigName(eng, d.sig, &name_buf);
            const stored_name = s.storeZ(name) catch return .out_of_memory;
            const res: Result = .{
                .size = @intCast(stride),
                .verdict = @backingInt(Verdict.infected),
                .offset = d.start,
                .bytes_scanned = data.len,
                .signature = stored_name.ptr,
                .signature_len = stored_name.len,
            };
            writeSizedStruct(Result, out_raw + i * stride, stride, &res);
        }
        out_count.* = @intCast(hit_count);
        return .ok;
    }

    fn scanOpenFile(s: *ScratchHandle, file: Io.File, name: []const u8, flags: u32, out_raw: *Result) Status {
        const caller_size = out_raw.size;
        if (caller_size < @offsetOf(Result, "verdict") + @sizeOf(u32)) return .invalid_argument;

        const io = s.engine.io;
        const stat = file.stat(io) catch |err| switch (err) {
            error.AccessDenied, error.PermissionDenied => return .io_error,
            else => return s.scanFdStreaming(file, flags, out_raw),
        };
        if (stat.kind == .directory) return .io_error;
        if (stat.kind == .file) {
            s.resetStrings();
            const p = s.ensurePipeline(flags) catch |err| return switch (err) {
                error.OutOfMemory => .out_of_memory,
                else => .internal_error,
            };
            if (stat.size > p.limits.max_file_size) {
                const res: Result = .{
                    .size = caller_size,
                    .verdict = @backingInt(Verdict.limited),
                    .limit_event = limitEventCode(.file_size),
                    .bytes_scanned = 0,
                };
                writeSizedStruct(Result, @ptrCast(out_raw), caller_size, &res);
                return .ok;
            }
            const r = p.scanFile(file, stat, name);
            return s.translateResult(&r, stat.size, name, caller_size, out_raw);
        }
        return s.scanFdStreaming(file, flags, out_raw);
    }

    fn scanFdStreaming(s: *ScratchHandle, file: Io.File, flags: u32, out_raw: *Result) Status {
        const caller_size = out_raw.size;
        const io = s.engine.io;
        const max_file = s.engine.limits.max_file_size;
        s.io_buf.clearRetainingCapacity();
        var chunk: [16 * 1024]u8 = undefined;
        while (true) {
            var vec: [1][]u8 = .{&chunk};
            const n = file.readStreaming(io, &vec) catch return .io_error;
            if (n == 0) break;
            if (@as(u64, s.io_buf.items.len) + n > max_file) {
                const res: Result = .{
                    .size = caller_size,
                    .verdict = @backingInt(Verdict.limited),
                    .limit_event = limitEventCode(.file_size),
                    .bytes_scanned = s.io_buf.items.len,
                };
                writeSizedStruct(Result, @ptrCast(out_raw), caller_size, &res);
                return .ok;
            }
            s.io_buf.appendSlice(s.gpa, chunk[0..n]) catch return .out_of_memory;
        }
        return s.scanBuffer(s.io_buf.items, flags, out_raw);
    }

    pub fn scanFd(s: *ScratchHandle, fd: c_int, flags: u32, out_raw: *Result) Status {
        if (fd < 0) return .invalid_argument;
        if (is_windows) return .unsupported;
        const file: Io.File = .{ .handle = @intCast(fd), .flags = .{ .nonblocking = false } };
        return s.scanOpenFile(file, "fd", flags, out_raw);
    }

    pub fn scanPath(s: *ScratchHandle, path: []const u8, flags: u32, out_raw: *Result) Status {
        if (path.len == 0) return .invalid_argument;
        const io = s.engine.io;
        const file = Io.Dir.cwd().openFile(io, path, .{}) catch return .io_error;
        defer file.close(io);
        return s.scanOpenFile(file, path, flags, out_raw);
    }
};

pub const StreamHandle = struct {
    scratch: *ScratchHandle,
    flags: u32,
    limited: bool = false,
    total: u64 = 0,

    pub fn begin(scratch: *ScratchHandle, flags: u32) !*StreamHandle {
        if (scratch.stream_active) return error.StreamBusy;
        scratch.io_buf.clearRetainingCapacity();
        scratch.stream = .{ .scratch = scratch, .flags = flags };
        scratch.stream_active = true;
        return &scratch.stream;
    }

    pub fn write(st: *StreamHandle, data: []const u8) Status {
        if (!st.scratch.stream_active) return .invalid_argument;
        st.total +|= data.len;
        if (st.limited) return .ok;
        const max_file = st.scratch.engine.limits.max_file_size;
        if (@as(u64, st.scratch.io_buf.items.len) + data.len > max_file) {
            st.limited = true;
            st.scratch.io_buf.clearRetainingCapacity();
            return .ok;
        }
        st.scratch.io_buf.appendSlice(st.scratch.gpa, data) catch return .out_of_memory;
        return .ok;
    }

    pub fn end(st: *StreamHandle, out_raw: *Result) Status {
        if (!st.scratch.stream_active) return .invalid_argument;
        const caller_size = out_raw.size;
        if (caller_size < @offsetOf(Result, "verdict") + @sizeOf(u32)) return .invalid_argument;
        st.scratch.stream_active = false;
        if (st.limited) {
            const res: Result = .{
                .size = caller_size,
                .verdict = @backingInt(Verdict.limited),
                .limit_event = limitEventCode(.file_size),
                .bytes_scanned = st.total,
            };
            writeSizedStruct(Result, @ptrCast(out_raw), caller_size, &res);
            return .ok;
        }
        return st.scratch.scanBuffer(st.scratch.io_buf.items, st.flags, out_raw);
    }

    pub fn abort(st: *StreamHandle) void {
        st.scratch.stream_active = false;
        st.scratch.io_buf.clearRetainingCapacity();
    }
};

/// Cross-platform readiness notifier: eventfd on Linux, pipe on macOS/BSD, none on Windows.
const Notify = struct {
    read_fd: c_int = -1,
    write_fd: c_int = -1,

    fn init() !Notify {
        if (is_windows) return .{};
        if (is_linux) {
            const linux = std.os.linux;
            const rc = linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC);
            switch (linux.errno(rc)) {
                .SUCCESS => {
                    const fd: c_int = @intCast(rc);
                    return .{ .read_fd = fd, .write_fd = fd };
                },
                else => |e| return std.posix.unexpectedErrno(e),
            }
        }
        const c = std.c;
        var fds: [2]c.fd_t = undefined;
        switch (std.posix.errno(c.pipe(&fds))) {
            .SUCCESS => {},
            else => |e| return std.posix.unexpectedErrno(e),
        }
        errdefer {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        }
        for (fds) |fd| {
            const fl = c.fcntl(fd, c.F.GETFL);
            if (fl < 0) return error.SystemResources;
            const nb: c.O = .{ .NONBLOCK = true };
            if (c.fcntl(fd, c.F.SETFL, fl | @as(c_int, @bitCast(nb))) < 0) return error.SystemResources;
            if (c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) < 0) return error.SystemResources;
        }
        return .{ .read_fd = fds[0], .write_fd = fds[1] };
    }

    fn signal(n: *const Notify) void {
        if (is_windows or n.write_fd < 0) return;
        if (is_linux) {
            const linux = std.os.linux;
            const one: u64 = 1;
            _ = linux.write(n.write_fd, std.mem.asBytes(&one).ptr, @sizeOf(u64));
            return;
        }
        const one: [1]u8 = .{1};
        _ = std.c.write(n.write_fd, &one, 1);
    }

    fn drain(n: *const Notify) void {
        if (is_windows or n.read_fd < 0) return;
        if (is_linux) {
            const linux = std.os.linux;
            var val: u64 = 0;
            while (true) {
                const rc = linux.read(n.read_fd, std.mem.asBytes(&val).ptr, @sizeOf(u64));
                if (linux.errno(rc) != .SUCCESS) break;
            }
            return;
        }
        var buf: [64]u8 = undefined;
        while (true) {
            const rc = std.c.read(n.read_fd, &buf, buf.len);
            if (rc <= 0) break;
        }
    }

    fn deinit(n: *Notify) void {
        if (is_windows) return;
        if (is_linux) {
            if (n.read_fd >= 0) _ = std.os.linux.close(n.read_fd);
            n.read_fd = -1;
            n.write_fd = -1;
            return;
        }
        if (n.read_fd >= 0) _ = std.c.close(n.read_fd);
        if (n.write_fd >= 0 and n.write_fd != n.read_fd) _ = std.c.close(n.write_fd);
        n.read_fd = -1;
        n.write_fd = -1;
    }
};

const PendingJob = struct {
    kind: JobKind = .buffer,
    flags: u32 = 0,
    fd: c_int = -1,
    user_data: u64 = 0,
    data: ?[*]const u8 = null,
    len: usize = 0,
    /// When true (watcher-originated path scans), include the watched file path in Completion.container_path.
    report_path: bool = false,
    /// Inline path copy for small paths; heap copy only if > inline_path_cap.
    inline_path: [512]u8 = undefined,
    heap_path: ?[]u8 = null,
    path_len: usize = 0,

    fn pathSlice(j: *const PendingJob) []const u8 {
        if (j.heap_path) |hp| return hp;
        return j.inline_path[0..j.path_len];
    }

    fn freePath(j: *PendingJob, gpa: std.mem.Allocator) void {
        if (j.heap_path) |hp| {
            gpa.free(hp);
            j.heap_path = null;
        }
        j.path_len = 0;
    }
};

/// Bounded asynchronous scan queue backed by `rt.pool.Pool` and a POSIX notify fd.
pub const QueueHandle = struct {
    gpa: std.mem.Allocator,
    io: Io,
    engine: *EngineHandle,
    pool: *rt_pool.Pool,
    scanners: []*ScratchHandle,
    worker_jobs: []rt_pool.Job,
    worker_scheduled: []std.atomic.Value(bool),
    notify: Notify,

    /// Bounded FIFO of submitted jobs waiting for a worker.
    pending_lock: Io.Mutex = .init,
    pending: []PendingJob,
    pending_head: usize = 0,
    pending_count: usize = 0,
    closing: std.atomic.Value(bool) = .init(false),

    /// Bounded FIFO of finished completions waiting for `poll`.
    done_lock: Io.Mutex = .init,
    done: []Completion,
    done_head: usize = 0,
    done_count: usize = 0,
    notified: bool = false,

    pub fn init(gpa: std.mem.Allocator, engine: *EngineHandle, threads: u32, capacity: usize) !*QueueHandle {
        const cap = @max(capacity, 64);
        const worker_count: ?usize = if (threads == 0) null else @as(usize, threads);
        const pool = try rt_pool.Pool.init(gpa, engine.io, .{ .workers = worker_count });
        errdefer pool.deinit();

        const n_workers = pool.workers.len;
        const scanners = try gpa.alloc(*ScratchHandle, n_workers);
        errdefer gpa.free(scanners);
        var created_scanners: usize = 0;
        errdefer for (scanners[0..created_scanners]) |sc| sc.deinit();
        for (scanners) |*slot| {
            slot.* = try ScratchHandle.init(gpa, engine);
            created_scanners += 1;
        }

        const worker_jobs = try gpa.alloc(rt_pool.Job, n_workers);
        errdefer gpa.free(worker_jobs);
        const worker_scheduled = try gpa.alloc(std.atomic.Value(bool), n_workers);
        errdefer gpa.free(worker_scheduled);
        for (worker_scheduled) |*flag| flag.* = .init(false);

        const pending = try gpa.alloc(PendingJob, cap);
        errdefer gpa.free(pending);
        const done = try gpa.alloc(Completion, cap);
        errdefer gpa.free(done);

        var notify = try Notify.init();
        errdefer notify.deinit();

        const q = try gpa.create(QueueHandle);
        engine.retain();
        q.* = .{
            .gpa = gpa,
            .io = engine.io,
            .engine = engine,
            .pool = pool,
            .scanners = scanners,
            .worker_jobs = worker_jobs,
            .worker_scheduled = worker_scheduled,
            .notify = notify,
            .pending = pending,
            .done = done,
        };
        for (worker_jobs) |*wj| {
            wj.* = .{ .run = workerPump, .context = q };
        }
        pool.setIdleHook(workerIdleTrim, q);
        return q;
    }

    fn workerIdleTrim(ctx: ?*anyopaque, worker_id: usize) void {
        const q: *QueueHandle = @ptrCast(@alignCast(ctx orelse return));
        if (worker_id < q.scanners.len) {
            q.scanners[worker_id].pipeline.trim();
        }
    }

    pub fn notifyFd(q: *const QueueHandle) c_int {
        return q.notify.read_fd;
    }

    /// Enqueue a batch of C ABI jobs. Atomic: if all `n` jobs do not fit, none are enqueued
    /// and `.queue_full` is returned.
    pub fn submitRaw(q: *QueueHandle, raw_jobs: [*]const u8, count: u32, stride: usize) Status {
        if (count == 0) return .ok;
        if (stride < @offsetOf(Job, "kind") + @sizeOf(u32)) return .invalid_argument;

        q.pending_lock.lockUncancelable(q.io);
        if (q.closing.load(.acquire)) {
            q.pending_lock.unlock(q.io);
            return .invalid_argument;
        }
        if (q.pending_count + count > q.pending.len) {
            q.pending_lock.unlock(q.io);
            return .queue_full;
        }

        var enqueued: usize = 0;
        var err_status: Status = .ok;
        for (0..count) |i| {
            const raw_ptr: *const Job = @ptrCast(@alignCast(raw_jobs + i * stride));
            const job = readSizedStruct(Job, raw_ptr) orelse {
                err_status = .invalid_argument;
                break;
            };
            const kind: JobKind = @fromBackingInt(@intCast(job.kind));
            var pj: PendingJob = .{
                .kind = kind,
                .flags = job.flags,
                .fd = job.fd,
                .user_data = job.user_data,
                .data = job.data,
                .len = job.len,
            };
            switch (kind) {
                .buffer => {
                    if (job.len > 0 and job.data == null) {
                        err_status = .invalid_argument;
                        break;
                    }
                },
                .fd => {
                    if (job.fd < 0) {
                        err_status = .invalid_argument;
                        break;
                    }
                },
                .path => {
                    const p = job.path orelse {
                        err_status = .invalid_argument;
                        break;
                    };
                    const slice = std.mem.span(p);
                    if (slice.len == 0) {
                        err_status = .invalid_argument;
                        break;
                    }
                    if (slice.len <= pj.inline_path.len) {
                        @memcpy(pj.inline_path[0..slice.len], slice);
                        pj.path_len = slice.len;
                    } else {
                        const copy = q.gpa.dupe(u8, slice) catch {
                            err_status = .out_of_memory;
                            break;
                        };
                        pj.heap_path = copy;
                        pj.path_len = slice.len;
                    }
                },
                else => {
                    err_status = .invalid_argument;
                    break;
                },
            }
            const tail = (q.pending_head + q.pending_count) % q.pending.len;
            q.pending[tail] = pj;
            q.pending_count += 1;
            enqueued += 1;
        }

        if (err_status != .ok) {
            for (0..enqueued) |_| {
                q.pending_count -= 1;
                const idx = (q.pending_head + q.pending_count) % q.pending.len;
                q.pending[idx].freePath(q.gpa);
            }
            q.pending_lock.unlock(q.io);
            return err_status;
        }
        q.pending_lock.unlock(q.io);

        q.scheduleWorkers(@min(@as(usize, count), q.scanners.len));
        return .ok;
    }

    /// Submit a single path scan from Zig callers (e.g., FSEvents watcher) without C structs.
    pub fn submitPath(q: *QueueHandle, path: []const u8, flags: u32, user_data: u64) Status {
        if (path.len == 0) return .invalid_argument;
        q.pending_lock.lockUncancelable(q.io);
        if (q.closing.load(.acquire)) {
            q.pending_lock.unlock(q.io);
            return .invalid_argument;
        }
        if (q.pending_count >= q.pending.len) {
            q.pending_lock.unlock(q.io);
            return .queue_full;
        }
        var pj: PendingJob = .{
            .kind = .path,
            .flags = flags,
            .user_data = user_data,
            .report_path = true,
        };
        if (path.len <= pj.inline_path.len) {
            @memcpy(pj.inline_path[0..path.len], path);
            pj.path_len = path.len;
        } else {
            const copy = q.gpa.dupe(u8, path) catch {
                q.pending_lock.unlock(q.io);
                return .out_of_memory;
            };
            pj.heap_path = copy;
            pj.path_len = path.len;
        }
        const tail = (q.pending_head + q.pending_count) % q.pending.len;
        q.pending[tail] = pj;
        q.pending_count += 1;
        q.pending_lock.unlock(q.io);

        q.scheduleWorkers(1);
        return .ok;
    }

    fn scheduleWorkers(q: *QueueHandle, desired: usize) void {
        var submitted: usize = 0;
        for (q.worker_jobs, 0..) |*wj, i| {
            if (submitted >= desired) break;
            if (q.worker_scheduled[i].cmpxchgStrong(false, true, .acq_rel, .monotonic) == null) {
                switch (q.pool.trySubmit(wj)) {
                    .accepted => submitted += 1,
                    .full, .closed => q.worker_scheduled[i].store(false, .release),
                }
            }
        }
    }

    fn takePending(q: *QueueHandle) ?PendingJob {
        q.pending_lock.lockUncancelable(q.io);
        defer q.pending_lock.unlock(q.io);
        if (q.closing.load(.acquire) or q.pending_count == 0) return null;
        const pj = q.pending[q.pending_head];
        q.pending_head = (q.pending_head + 1) % q.pending.len;
        q.pending_count -= 1;
        return pj;
    }

    fn pushCompletion(q: *QueueHandle, comp: Completion) void {
        var should_signal = false;
        while (true) {
            q.done_lock.lockUncancelable(q.io);
            if (q.done_count < q.done.len) {
                const tail = (q.done_head + q.done_count) % q.done.len;
                q.done[tail] = comp;
                q.done_count += 1;
                if (!q.notified) {
                    q.notified = true;
                    should_signal = true;
                }
                q.done_lock.unlock(q.io);
                break;
            }
            const is_closing = q.closing.load(.acquire);
            q.done_lock.unlock(q.io);
            if (is_closing) return;
            std.Thread.yield() catch {};
        }
        if (should_signal) q.notify.signal();
    }

    fn workerPump(worker: *rt_pool.Worker, job: *rt_pool.Job) void {
        const q: *QueueHandle = @ptrCast(@alignCast(job.context));
        const slot_idx = (@intFromPtr(job) - @intFromPtr(q.worker_jobs.ptr)) / @sizeOf(rt_pool.Job);
        const scratch = q.scanners[worker.id];

        while (true) {
            while (q.takePending()) |pj_val| {
                var pj = pj_val;
                defer pj.freePath(q.gpa);
                var res: Result = .{ .size = @sizeOf(Result) };
                const status: Status = switch (pj.kind) {
                    .buffer => blk: {
                        const slice: []const u8 = if (pj.len == 0) &.{} else pj.data.?[0..pj.len];
                        break :blk scratch.scanBuffer(slice, pj.flags, &res);
                    },
                    .fd => scratch.scanFd(pj.fd, pj.flags, &res),
                    .path => scratch.scanPath(pj.pathSlice(), pj.flags, &res),
                    else => .invalid_argument,
                };
                var comp: Completion = .{
                    .verdict = if (status == .ok) res.verdict else @backingInt(Verdict.err),
                    .status = @backingInt(status),
                    .limit_event = res.limit_event,
                    .user_data = pj.user_data,
                    .offset = res.offset,
                    .bytes_scanned = res.bytes_scanned,
                };
                if (res.signature) |sig_ptr| {
                    const take = @min(res.signature_len, completion_name_max - 1);
                    @memcpy(comp.signature[0..take], sig_ptr[0..take]);
                    comp.signature[take] = 0;
                    comp.signature_len = @intCast(take);
                }
                if (pj.report_path) {
                    const src_path = pj.pathSlice();
                    if (res.container_path) |member_ptr| {
                        const member = member_ptr[0..res.container_path_len];
                        const written = std.fmt.bufPrint(comp.container_path[0 .. completion_name_max - 1], "{s}/{s}", .{ src_path, member }) catch comp.container_path[0 .. completion_name_max - 1];
                        comp.container_path[written.len] = 0;
                        comp.container_path_len = @intCast(written.len);
                    } else {
                        const take = @min(src_path.len, completion_name_max - 1);
                        @memcpy(comp.container_path[0..take], src_path[0..take]);
                        comp.container_path[take] = 0;
                        comp.container_path_len = @intCast(take);
                    }
                } else if (res.container_path) |path_ptr| {
                    const take = @min(res.container_path_len, completion_name_max - 1);
                    @memcpy(comp.container_path[0..take], path_ptr[0..take]);
                    comp.container_path[take] = 0;
                    comp.container_path_len = @intCast(take);
                }
                q.pushCompletion(comp);
            }

            q.worker_scheduled[slot_idx].store(false, .release);
            q.pending_lock.lockUncancelable(q.io);
            const more = q.pending_count > 0;
            q.pending_lock.unlock(q.io);
            if (!more) return;
            if (q.worker_scheduled[slot_idx].cmpxchgStrong(false, true, .acq_rel, .monotonic) != null) return;
        }
    }

    pub fn pollRaw(q: *QueueHandle, out_raw: [*]u8, cap: u32, stride: usize) u32 {
        if (cap == 0) return 0;
        if (stride < @offsetOf(Completion, "verdict") + @sizeOf(u32)) return 0;

        q.done_lock.lockUncancelable(q.io);
        defer q.done_lock.unlock(q.io);

        var popped: u32 = 0;
        while (popped < cap and q.done_count > 0) : (popped += 1) {
            const comp = q.done[q.done_head];
            q.done_head = (q.done_head + 1) % q.done.len;
            q.done_count -= 1;
            writeSizedStruct(Completion, out_raw + @as(usize, popped) * stride, stride, &comp);
        }
        if (q.done_count == 0 and q.notified) {
            q.notify.drain();
            q.notified = false;
        }
        return popped;
    }

    pub fn poll(q: *QueueHandle, out: []Completion) usize {
        if (out.len == 0) return 0;
        return q.pollRaw(@ptrCast(out.ptr), @intCast(out.len), @sizeOf(Completion));
    }

    pub fn deinit(q: *QueueHandle) void {
        const gpa = q.gpa;
        q.closing.store(true, .release);
        q.done_lock.lockUncancelable(q.io);
        q.done_count = 0;
        q.done_lock.unlock(q.io);

        q.pool.deinit();

        while (q.pending_count > 0) {
            q.pending[q.pending_head].freePath(gpa);
            q.pending_head = (q.pending_head + 1) % q.pending.len;
            q.pending_count -= 1;
        }
        for (q.scanners) |sc| sc.deinit();
        q.notify.deinit();
        gpa.free(q.done);
        gpa.free(q.pending);
        gpa.free(q.worker_scheduled);
        gpa.free(q.worker_jobs);
        gpa.free(q.scanners);
        q.engine.release();
        gpa.destroy(q);
    }
};

pub fn statusFromError(err: anyerror) Status {
    return switch (err) {
        error.InvalidArgument => .invalid_argument,
        else => mapOpenError(err),
    };
}
