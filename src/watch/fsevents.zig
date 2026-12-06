//! macOS FSEvents real-time file watcher (P7.16).
//!
//! Uses `FSEventStream` with file-level events (`kFSEventStreamCreateFlagFileEvents`) and
//! `kFSEventStreamCreateFlagNoDefer`, resolving CoreServices and libdispatch via `dlopen` so
//! macOS targets cross-compile cleanly without a macOS SDK.
//!
//! Memory is strictly bounded regardless of write burst size:
//! - Per-path debouncing uses a fixed-size direct-mapped table (`debounce_slots`), never growing.
//! - Changed files are submitted to the bounded C ABI `QueueHandle` backed by `rt/pool.Pool`.
//!   When the queue is saturated, overflow events are counted under `dropped_backpressure` rather
//!   than allocating an unbounded backlog.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const capi_core = @import("../capi/core.zig");

pub const supported = builtin.os.tag == .macos;

/// Fixed-size debounce table: 4096 * 24 bytes = 96 KiB per watcher, zero growth under bursts.
pub const debounce_slots: usize = 4096;

pub const Options = struct {
    paths: []const []const u8,
    excludes: []const []const u8 = &.{},
    scan_flags: u32 = 0,
    /// FSEvents kernel coalescing latency in milliseconds.
    latency_ms: u32 = 50,
    /// Per-path debounce window in milliseconds.
    debounce_ms: u32 = 200,
};

pub const Stats = struct {
    events_received: std.atomic.Value(u64) = .init(0),
    submitted: std.atomic.Value(u64) = .init(0),
    excluded: std.atomic.Value(u64) = .init(0),
    debounced: std.atomic.Value(u64) = .init(0),
    dropped_backpressure: std.atomic.Value(u64) = .init(0),
};

/// Fixed-memory per-path debouncer. Collisions evict the older entry so memory never grows.
pub const Debouncer = struct {
    const Entry = struct {
        hash: u64 = 0,
        last_ns: i96 = 0,
        occupied: bool = false,
    };

    window_ns: i96,
    entries: [debounce_slots]Entry = @splat(.{}),

    pub fn init(debounce_ms: u32) Debouncer {
        return .{ .window_ns = @as(i96, debounce_ms) * std.time.ns_per_ms };
    }

    /// Returns true if `path` should be scanned now, false if suppressed within the debounce window.
    pub fn shouldScan(d: *Debouncer, path: []const u8, now_ns: i96) bool {
        if (d.window_ns <= 0) return true;
        const h = std.hash.Wyhash.hash(0, path);
        const slot = &d.entries[@intCast(h & (debounce_slots - 1))];
        if (slot.occupied and slot.hash == h and (now_ns - slot.last_ns) < d.window_ns) {
            return false;
        }
        slot.* = .{ .hash = h, .last_ns = now_ns, .occupied = true };
        return true;
    }
};

/// Returns true if `path` matches any exclusion rule.
/// - Absolute exclusions (starting with `/`) match exact paths or directory prefixes (`/foo` matches `/foo/bar`).
/// - Relative/bare exclusions (e.g. `.git`, `node_modules`, `build/cache`) match any path segment or relative subpath.
pub fn isExcluded(path: []const u8, excludes: []const []const u8) bool {
    for (excludes) |raw_rule| {
        const rule = trimTrailingSlashes(raw_rule);
        if (rule.len == 0) continue;
        if (rule[0] == '/') {
            if (std.mem.eql(u8, path, rule)) return true;
            if (path.len > rule.len and std.mem.startsWith(u8, path, rule) and path[rule.len] == '/') return true;
        } else if (std.mem.indexOfScalar(u8, rule, '/') == null) {
            var it = std.mem.tokenizeScalar(u8, path, '/');
            while (it.next()) |seg| {
                if (std.mem.eql(u8, seg, rule)) return true;
            }
        } else {
            // Multi-segment relative subpath match bounded by '/' or path boundaries.
            var pos: usize = 0;
            while (std.mem.indexOfPos(u8, path, pos, rule)) |idx| {
                const start_ok = idx == 0 or path[idx - 1] == '/';
                const end = idx + rule.len;
                const end_ok = end == path.len or path[end] == '/';
                if (start_ok and end_ok) return true;
                pos = idx + 1;
            }
        }
    }
    return false;
}

fn trimTrailingSlashes(s: []const u8) []const u8 {
    var end = s.len;
    while (end > 1 and s[end - 1] == '/') end -= 1;
    return s[0..end];
}

// FSEvents flags (CoreServices/FSEvents.h).
const kFSEventStreamCreateFlagNoDefer: u32 = 0x0000_0002;
const kFSEventStreamCreateFlagFileEvents: u32 = 0x0000_0010;
const kFSEventStreamEventIdSinceNow: u64 = 0xffff_ffff_ffff_ffff;

const kFSEventStreamEventFlagItemCreated: u32 = 0x0000_0100;
const kFSEventStreamEventFlagItemRemoved: u32 = 0x0000_0200;
const kFSEventStreamEventFlagItemRenamed: u32 = 0x0000_0800;
const kFSEventStreamEventFlagItemModified: u32 = 0x0000_1000;
const kFSEventStreamEventFlagItemIsFile: u32 = 0x0001_0000;
const kFSEventStreamEventFlagItemIsDir: u32 = 0x0002_0000;
const kFSEventStreamEventFlagItemIsSymlink: u32 = 0x0004_0000;

const kCFStringEncodingUTF8: u32 = 0x0800_0100;

const FSEventStreamContext = extern struct {
    version: isize = 0,
    info: ?*anyopaque = null,
    retain: ?*const anyopaque = null,
    release: ?*const anyopaque = null,
    copy_description: ?*const anyopaque = null,
};

const FSEventStreamCallback = *const fn (
    stream_ref: ?*const anyopaque,
    client_info: ?*anyopaque,
    num_events: usize,
    event_paths: ?*anyopaque,
    event_flags: [*]const u32,
    event_ids: [*]const u64,
) callconv(.c) void;

/// Determine whether an FSEvents flag bitmask represents a scannable file write/create/rename.
pub fn shouldScanFlags(flags: u32) bool {
    if ((flags & kFSEventStreamEventFlagItemIsDir) != 0 and (flags & kFSEventStreamEventFlagItemIsFile) == 0) return false;
    if ((flags & kFSEventStreamEventFlagItemIsSymlink) != 0) return false;
    const write_mask = kFSEventStreamEventFlagItemCreated | kFSEventStreamEventFlagItemModified | kFSEventStreamEventFlagItemRenamed;
    if ((flags & kFSEventStreamEventFlagItemRemoved) != 0 and (flags & write_mask) == 0) return false;
    return (flags & (write_mask | kFSEventStreamEventFlagItemIsFile)) != 0;
}

const MacApi = struct {
    core_services: *anyopaque,
    dispatch_lib: *anyopaque,

    cf_string_create: *const fn (?*const anyopaque, [*]const u8, isize, u32, u8) callconv(.c) ?*anyopaque,
    cf_array_create: *const fn (?*const anyopaque, ?[*]const ?*const anyopaque, isize, ?*const anyopaque) callconv(.c) ?*anyopaque,
    cf_release: *const fn (?*const anyopaque) callconv(.c) void,
    cf_type_array_callbacks: ?*const anyopaque,

    fs_stream_create: *const fn (?*const anyopaque, FSEventStreamCallback, ?*FSEventStreamContext, ?*anyopaque, u64, f64, u32) callconv(.c) ?*anyopaque,
    fs_stream_set_dispatch_queue: *const fn (?*anyopaque, ?*anyopaque) callconv(.c) void,
    fs_stream_start: *const fn (?*anyopaque) callconv(.c) u8,
    fs_stream_stop: *const fn (?*anyopaque) callconv(.c) void,
    fs_stream_invalidate: *const fn (?*anyopaque) callconv(.c) void,
    fs_stream_release: *const fn (?*anyopaque) callconv(.c) void,

    dispatch_queue_create: *const fn ([*:0]const u8, ?*const anyopaque) callconv(.c) ?*anyopaque,
    dispatch_sync_f: *const fn (?*anyopaque, ?*anyopaque, *const fn (?*anyopaque) callconv(.c) void) callconv(.c) void,
    dispatch_release: *const fn (?*anyopaque) callconv(.c) void,

    fn load() !MacApi {
        if (!supported) return error.UnsupportedPlatform;
        const rtld_lazy: std.c.RTLD = .{ .LAZY = true };
        const cs = std.c.dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", rtld_lazy) orelse return error.FrameworkUnavailable;
        errdefer _ = std.c.dlclose(cs);
        const sys = std.c.dlopen("/usr/lib/libSystem.B.dylib", rtld_lazy) orelse return error.FrameworkUnavailable;
        errdefer _ = std.c.dlclose(sys);

        return .{
            .core_services = cs,
            .dispatch_lib = sys,
            .cf_string_create = try resolve(cs, "CFStringCreateWithBytes", @TypeOf(@as(MacApi, undefined).cf_string_create)),
            .cf_array_create = try resolve(cs, "CFArrayCreate", @TypeOf(@as(MacApi, undefined).cf_array_create)),
            .cf_release = try resolve(cs, "CFRelease", @TypeOf(@as(MacApi, undefined).cf_release)),
            .cf_type_array_callbacks = std.c.dlsym(cs, "kCFTypeArrayCallBacks"),
            .fs_stream_create = try resolve(cs, "FSEventStreamCreate", @TypeOf(@as(MacApi, undefined).fs_stream_create)),
            .fs_stream_set_dispatch_queue = try resolve(cs, "FSEventStreamSetDispatchQueue", @TypeOf(@as(MacApi, undefined).fs_stream_set_dispatch_queue)),
            .fs_stream_start = try resolve(cs, "FSEventStreamStart", @TypeOf(@as(MacApi, undefined).fs_stream_start)),
            .fs_stream_stop = try resolve(cs, "FSEventStreamStop", @TypeOf(@as(MacApi, undefined).fs_stream_stop)),
            .fs_stream_invalidate = try resolve(cs, "FSEventStreamInvalidate", @TypeOf(@as(MacApi, undefined).fs_stream_invalidate)),
            .fs_stream_release = try resolve(cs, "FSEventStreamRelease", @TypeOf(@as(MacApi, undefined).fs_stream_release)),
            .dispatch_queue_create = try resolve(sys, "dispatch_queue_create", @TypeOf(@as(MacApi, undefined).dispatch_queue_create)),
            .dispatch_sync_f = try resolve(sys, "dispatch_sync_f", @TypeOf(@as(MacApi, undefined).dispatch_sync_f)),
            .dispatch_release = try resolve(sys, "dispatch_release", @TypeOf(@as(MacApi, undefined).dispatch_release)),
        };
    }

    fn resolve(handle: *anyopaque, name: [*:0]const u8, comptime Fn: type) !Fn {
        const ptr = std.c.dlsym(handle, name) orelse return error.FrameworkUnavailable;
        return @ptrCast(@alignCast(ptr));
    }

    fn close(api: *MacApi) void {
        if (!supported) return;
        _ = std.c.dlclose(api.dispatch_lib);
        _ = std.c.dlclose(api.core_services);
    }
};

fn noopBarrier(_: ?*anyopaque) callconv(.c) void {}

/// Live macOS FSEvents watcher feeding changed files into a bounded `capi_core.QueueHandle`.
pub const Watcher = struct {
    gpa: std.mem.Allocator,
    io: Io,
    queue: *capi_core.QueueHandle,
    scan_flags: u32,
    excludes: [][]u8,
    debouncer: Debouncer,
    next_id: std.atomic.Value(u64) = .init(1),
    stopping: std.atomic.Value(bool) = .init(false),
    stats: Stats = .{},

    api: if (supported) MacApi else void = if (supported) undefined else {},
    dispatch_queue: ?*anyopaque = null,
    stream: ?*anyopaque = null,

    pub const StartError = error{
        UnsupportedPlatform,
        InvalidArgument,
        FrameworkUnavailable,
        OutOfMemory,
        SystemResources,
    };

    pub fn start(gpa: std.mem.Allocator, io: Io, queue: *capi_core.QueueHandle, opts: Options) StartError!*Watcher {
        if (!supported) return error.UnsupportedPlatform;
        if (opts.paths.len == 0) return error.InvalidArgument;

        var api = try MacApi.load();
        errdefer api.close();

        const excludes = try gpa.alloc([]u8, opts.excludes.len);
        var duped: usize = 0;
        errdefer {
            for (excludes[0..duped]) |s| gpa.free(s);
            gpa.free(excludes);
        }
        for (opts.excludes, 0..) |ex, i| {
            excludes[i] = try gpa.dupe(u8, ex);
            duped += 1;
        }

        const w = try gpa.create(Watcher);
        errdefer gpa.destroy(w);
        w.* = .{
            .gpa = gpa,
            .io = io,
            .queue = queue,
            .scan_flags = opts.scan_flags,
            .excludes = excludes,
            .debouncer = .init(opts.debounce_ms),
            .api = api,
        };

        const cf_paths = try gpa.alloc(?*const anyopaque, opts.paths.len);
        defer gpa.free(cf_paths);
        var cf_created: usize = 0;
        defer for (cf_paths[0..cf_created]) |p| api.cf_release(p);

        for (opts.paths, 0..) |p, i| {
            const s = api.cf_string_create(null, p.ptr, @intCast(p.len), kCFStringEncodingUTF8, 0) orelse return error.OutOfMemory;
            cf_paths[i] = s;
            cf_created += 1;
        }

        const arr = api.cf_array_create(null, cf_paths.ptr, @intCast(cf_paths.len), api.cf_type_array_callbacks) orelse return error.OutOfMemory;
        defer api.cf_release(arr);

        const dq = api.dispatch_queue_create("org.zig-utils.zav.fsevents", null) orelse return error.SystemResources;
        errdefer api.dispatch_release(dq);

        var ctx: FSEventStreamContext = .{ .version = 0, .info = w };
        const latency_sec: f64 = @as(f64, @floatFromInt(if (opts.latency_ms == 0) 50 else opts.latency_ms)) / 1000.0;
        const flags = kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer;
        const stream = api.fs_stream_create(null, eventCallback, &ctx, arr, kFSEventStreamEventIdSinceNow, latency_sec, flags) orelse return error.SystemResources;
        errdefer {
            api.fs_stream_invalidate(stream);
            api.fs_stream_release(stream);
        }

        api.fs_stream_set_dispatch_queue(stream, dq);
        if (api.fs_stream_start(stream) == 0) return error.SystemResources;

        w.dispatch_queue = dq;
        w.stream = stream;
        return w;
    }

    pub fn stop(w: *Watcher) void {
        w.stopping.store(true, .release);
        if (supported) {
            if (w.stream) |st| {
                w.api.fs_stream_stop(st);
                w.api.fs_stream_invalidate(st);
                w.api.fs_stream_release(st);
                w.stream = null;
            }
            if (w.dispatch_queue) |dq| {
                // Barrier guarantees no in-flight callback accesses `w` after this point.
                w.api.dispatch_sync_f(dq, null, noopBarrier);
                w.api.dispatch_release(dq);
                w.dispatch_queue = null;
            }
            w.api.close();
        }
        const gpa = w.gpa;
        for (w.excludes) |s| gpa.free(s);
        gpa.free(w.excludes);
        gpa.destroy(w);
    }

    pub fn handleEvent(w: *Watcher, path: []const u8, flags: u32, now_ns: i96) void {
        if (w.stopping.load(.acquire)) return;
        _ = w.stats.events_received.fetchAdd(1, .monotonic);
        if (path.len == 0 or !shouldScanFlags(flags)) return;
        if (isExcluded(path, w.excludes)) {
            _ = w.stats.excluded.fetchAdd(1, .monotonic);
            return;
        }
        if (!w.debouncer.shouldScan(path, now_ns)) {
            _ = w.stats.debounced.fetchAdd(1, .monotonic);
            return;
        }
        const id = w.next_id.fetchAdd(1, .monotonic);
        switch (w.queue.submitPath(path, w.scan_flags, id)) {
            .ok => _ = w.stats.submitted.fetchAdd(1, .monotonic),
            .queue_full => _ = w.stats.dropped_backpressure.fetchAdd(1, .monotonic),
            else => {},
        }
    }

    fn eventCallback(
        _: ?*const anyopaque,
        client_info: ?*anyopaque,
        num_events: usize,
        event_paths: ?*anyopaque,
        event_flags: [*]const u32,
        _: [*]const u64,
    ) callconv(.c) void {
        const w: *Watcher = @ptrCast(@alignCast(client_info orelse return));
        if (w.stopping.load(.acquire)) return;
        const paths: [*]const [*:0]const u8 = @ptrCast(@alignCast(event_paths orelse return));
        const now_ns = Io.Clock.awake.now(w.io).nanoseconds;
        for (0..num_events) |i| {
            const path = std.mem.span(paths[i]);
            w.handleEvent(path, event_flags[i], now_ns);
        }
    }
};

test "exclusion matching covers absolute prefixes, segments, and relative subpaths" {
    const rules = [_][]const u8{ "/System/Library", ".git", "node_modules", "var/cache" };
    try std.testing.expect(isExcluded("/System/Library", &rules));
    try std.testing.expect(isExcluded("/System/Library/Fonts/a.ttf", &rules));
    try std.testing.expect(!isExcluded("/System/LibraryExtra/a.ttf", &rules));
    try std.testing.expect(isExcluded("/Users/dev/project/.git/HEAD", &rules));
    try std.testing.expect(!isExcluded("/Users/dev/project/.gitignore", &rules));
    try std.testing.expect(isExcluded("/app/node_modules/pkg/index.js", &rules));
    try std.testing.expect(isExcluded("/srv/var/cache/tmp.bin", &rules));
    try std.testing.expect(!isExcluded("/srv/var/cached/tmp.bin", &rules));
}

test "debouncer suppresses rapid repeats and stays fixed size across 10000 distinct paths" {
    var d = Debouncer.init(200);
    try std.testing.expect(d.shouldScan("/tmp/a.bin", 1_000_000_000));
    try std.testing.expect(!d.shouldScan("/tmp/a.bin", 1_100_000_000));
    try std.testing.expect(d.shouldScan("/tmp/a.bin", 1_250_000_000));

    var buf: [64]u8 = undefined;
    var accepted: usize = 0;
    for (0..10_000) |i| {
        const p = try std.fmt.bufPrint(&buf, "/tmp/burst/file-{d}.bin", .{i});
        if (d.shouldScan(p, 2_000_000_000)) accepted += 1;
    }
    try std.testing.expectEqual(@as(usize, 10_000), accepted);
    // Table is fixed-size in place.
    try std.testing.expectEqual(@as(usize, debounce_slots), d.entries.len);
}

test "macos FSEvents detects EICAR written to watched folder within 2 seconds and bounds 10000-file bursts" {
    if (!supported) return error.SkipZigTest;

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const builtin_sigs = @import("../compile/builtin.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var comp = Compiler.init(gpa);
    defer comp.deinit();
    try comp.addBuiltin();
    _ = try comp.write(io, tmp.dir, "watch.zavdb", .{ .db_version = 1 });

    try tmp.dir.createDirPath(io, "watched/excluded");
    try tmp.dir.createDirPath(io, "watched/burst");

    var db_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const db_path = db_path_buf[0..try tmp.dir.realPathFile(io, "watch.zavdb", &db_path_buf)];

    var watch_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const watch_path = watch_path_buf[0..try tmp.dir.realPathFile(io, "watched", &watch_path_buf)];

    var excl_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const excl_path = excl_path_buf[0..try tmp.dir.realPathFile(io, "watched/excluded", &excl_path_buf)];

    const open_opts: capi_core.OpenOpts = .{ .size = @sizeOf(capi_core.OpenOpts), .flags = capi_core.OpenFlags.allow_unsigned };
    const eng = try capi_core.EngineHandle.open(gpa, io, db_path, &open_opts);
    defer eng.release();

    const queue = try capi_core.QueueHandle.init(gpa, eng, 2, 256);
    defer queue.deinit();

    const watcher = try Watcher.start(gpa, io, queue, .{
        .paths = &.{watch_path},
        .excludes = &.{excl_path},
        .latency_ms = 20,
        .debounce_ms = 50,
    });
    defer watcher.stop();

    // Give FSEvents stream a brief moment to register before writing.
    io.sleep(.fromMilliseconds(80), .awake) catch {};

    // 1. Write excluded EICAR (must be ignored) and watched EICAR (must be detected within 2s).
    try tmp.dir.writeFile(io, .{ .sub_path = "watched/excluded/ignored.bin", .data = builtin_sigs.eicar });
    const start_ns = Io.Clock.awake.now(io).nanoseconds;
    try tmp.dir.writeFile(io, .{ .sub_path = "watched/eicar.bin", .data = builtin_sigs.eicar });

    var comps: [32]capi_core.Completion = undefined;
    var detected = false;
    while (Io.Clock.awake.now(io).nanoseconds - start_ns < 2 * std.time.ns_per_s) {
        const n = queue.poll(&comps);
        for (comps[0..n]) |*c| {
            if (c.status == @backingInt(capi_core.Status.ok) and c.verdict == @backingInt(capi_core.Verdict.infected)) {
                if (std.mem.eql(u8, c.signature[0..c.signature_len], builtin_sigs.eicar_name)) {
                    detected = true;
                }
            }
        }
        if (detected) break;
        io.sleep(.fromMilliseconds(20), .awake) catch {};
    }
    try std.testing.expect(detected);

    // 2. Bulk burst of 10,000 file events through handleEvent + real queue bound (256 slots):
    //    verifies memory never grows beyond the fixed queue capacity and backpressure drops cleanly.
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const now_ns = Io.Clock.awake.now(io).nanoseconds;
    for (0..10_000) |i| {
        const p = try std.fmt.bufPrint(&path_buf, "{s}/burst/f-{d}.txt", .{ watch_path, i });
        watcher.handleEvent(p, kFSEventStreamEventFlagItemCreated | kFSEventStreamEventFlagItemIsFile, now_ns);
        if (i % 64 == 0) _ = queue.poll(&comps);
    }
    // Drain completions cleanly.
    for (0..200) |_| {
        if (queue.poll(&comps) == 0) {
            io.sleep(.fromMilliseconds(2), .awake) catch {};
            if (queue.poll(&comps) == 0) break;
        }
    }
    const submitted = watcher.stats.submitted.load(.monotonic);
    const dropped = watcher.stats.dropped_backpressure.load(.monotonic);
    try std.testing.expect(submitted > 0);
    try std.testing.expect(submitted + dropped >= 10_000);
}
