//! Guards for file mappings a scan reads while the file can change under it.
//!
//! A read-only mapping of a file that is truncated after it was mapped faults on the pages past
//! the new end: Linux raises SIGBUS for a private or a shared mapping. On macOS (measured on
//! Darwin 25, arm64, APFS) a shared mapping raises SIGBUS, never SIGSEGV, with `si_addr` the
//! exact byte, and a private one raises nothing: XNU keeps the pages the file loses in the
//! mapping's copy object, so it goes on reading the old bytes. Guarded mappings are shared on
//! macOS and private on Linux (`map_type`), so the two behave alike and SIGBUS is what a
//! truncation looks like.
//!
//! One process-wide SIGBUS handler, installed once, recovers from such a fault. Each thread
//! keeps a small table of the ranges it guards: a fault inside one maps anonymous zero pages
//! over the rest of that range, from the faulting page to its end, records the first page made
//! zero, and returns, so the faulting load runs again and reads zeros. Every other SIGBUS goes
//! to the handler installed before this one, or to the default action, which ends the process.
//!
//! The table is per thread because the handler runs on the thread that faulted: a fault on one
//! thread never marks another thread's guard. A thread holds several guards at once (a mapped
//! root, a spilled child mapped deeper in it, its spilled forms) and releases them in any order.
//!
//! In the handler: `mmap` is not on POSIX's async-signal-safe list, but on Linux it is the raw
//! system call, and on macOS a thin stub around one, with no libc state touched. With libc the
//! table is not read through a Zig `threadlocal`, whose first use on a thread can allocate (dyld
//! makes TLV storage on demand on macOS, and glibc does for a shared library loaded late): the
//! handler finds it with `pthread_getspecific`, a plain load, and gets null on a thread that
//! never guarded anything. Without libc (Linux only) the `threadlocal` is static TLS, set up
//! with the thread, and read directly.
//!
//! Windows has no handler: a file with a mapped view cannot be truncated there (SetEndOfFile
//! fails with ERROR_USER_MAPPED_FILE), so rt/vm.zig maps only files on local fixed volumes,
//! where that holds. Other systems have no guard, and nothing is mapped for a scan there.
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

/// Whether this target has the handler. Where it does not, `guard` always returns null.
pub const supported = switch (builtin.os.tag) {
    .linux => true,
    .macos => builtin.link_libc,
    else => false,
};

/// How rt/vm.zig maps a guarded file. Shared on macOS, where only a shared mapping faults when
/// the file is cut. Private on Linux, which faults just as well, since some filesystems refuse
/// a shared mapping they accept as private (FUSE with direct I/O, unless the server allows it).
pub const map_type: @FieldType(posix.MAP, "TYPE") = if (builtin.os.tag == .macos) .SHARED else .PRIVATE;

/// The handler finds the thread's table through a pthread key (see above).
const keyed_lookup = builtin.link_libc;

/// Guards one thread holds at once. A scan holds at most a view and its five spilled forms per
/// depth, nine depths deep (54); a guard asked for past this is refused, and the caller reads
/// the file instead of mapping it.
pub const max_guards = 64;

/// A guard held by the calling thread, from `guard` until `unguard`.
pub const Token = u8;

/// Process-wide detachable fault ranges (e.g. a shared persisted scan-cache mapping read by
/// many threads). Checked by the SIGBUS handler alongside the faulting thread's own table.
pub const max_global_guards = 16;
pub const GlobalToken = u8;

const none = std.math.maxInt(usize);

const Slot = struct {
    lo: std.atomic.Value(usize) = .init(0),
    hi: std.atomic.Value(usize) = .init(0),
    /// The first byte the handler made zero (page aligned), or `none`.
    first: std.atomic.Value(usize) = .init(none),
};

const Table = struct {
    slots: [max_guards]Slot = @splat(.{}),
    /// A bit per slot in use. Written by the thread outside the handler, read inside it.
    live: std.atomic.Value(u64) = .init(0),
    registered: bool = false,
};

threadlocal var table: Table = .{};

/// Guards held across all threads: the handler goes straight to the previous one when none is.
var active: std.atomic.Value(usize) = .init(0);

var global_slots: [max_global_guards]Slot = @splat(.{});
var global_live: std.atomic.Value(u32) = .init(0);
var global_lock: std.atomic.Value(bool) = .init(false);

var key: if (keyed_lookup) std.c.pthread_key_t else void = undefined;
/// The handler is installed (with libc, the key was made first). Until then nothing is guarded.
var ready: bool = false;
var previous: posix.Sigaction = undefined;
var state: std.atomic.Value(u8) = .init(0);

/// Install the handler, once per process. Safe to call from any thread, any number of times.
pub fn install() void {
    if (!supported) return;
    if (state.load(.acquire) == 2) return;
    if (state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
        if (!keyed_lookup or std.c.pthread_key_create(&key, null) == .SUCCESS) {
            installNow();
            ready = true;
        }
        state.store(2, .release);
        return;
    }
    while (state.load(.acquire) != 2) std.atomic.spinLoopHint();
}

/// Take the handler installed now as the one to chain to, and install ours over it.
fn installNow() void {
    // Read the previous action before ours goes in, so a fault on another thread never finds
    // it unset.
    var old: posix.Sigaction = undefined;
    posix.sigaction(.BUS, null, &old);
    // Installed again over itself (a test does), it keeps what it chained to.
    if (old.flags & posix.SA.SIGINFO == 0 or old.handler.sigaction != &handle) previous = old;
    const act: posix.Sigaction = .{
        .handler = .{ .sigaction = handle },
        .mask = posix.sigemptyset(),
        .flags = posix.SA.SIGINFO | posix.SA.ONSTACK,
    };
    posix.sigaction(.BUS, &act, null);
}

/// Guard `[lo, lo + len)` on the calling thread: a fault in it is answered with zero pages.
/// Null when the platform has no handler or the thread holds `max_guards` already.
pub fn guard(lo: usize, len: usize) ?Token {
    if (!supported or len == 0) return null;
    install();
    if (!ready) return null;
    const t = &table;
    if (keyed_lookup and !t.registered) {
        if (std.c.pthread_setspecific(key, t) != 0) return null;
        t.registered = true;
    }
    const live = t.live.load(.monotonic);
    if (live == std.math.maxInt(u64)) return null;
    const i: Token = @intCast(@ctz(~live));
    const s = &t.slots[i];
    s.lo.store(lo, .monotonic);
    s.hi.store(lo + std.mem.alignForward(usize, len, std.heap.pageSize()), .monotonic);
    s.first.store(none, .monotonic);
    _ = active.fetchAdd(1, .monotonic);
    // The handler sees the bounds before the bit.
    t.live.store(live | bit(i), .release);
    return i;
}

/// The offset of the first byte the handler made zero in the guard, or null.
pub fn zeroedFrom(t: Token) ?usize {
    const s = &table.slots[t];
    const first = s.first.load(.acquire);
    return if (first == none) null else first - s.lo.load(.monotonic);
}

/// Release a guard; it reports what `zeroedFrom` would. The range must still be mapped while
/// it is guarded: release it before unmapping.
pub fn unguard(t: Token) ?usize {
    const zeroed = zeroedFrom(t);
    _ = table.live.fetchAnd(~bit(t), .release);
    _ = active.fetchSub(1, .monotonic);
    return zeroed;
}

/// Guard `[lo, lo + len)` across every thread in the process (for a shared mapping such as
/// the persisted scan cache). A SIGBUS anywhere inside the range maps read-only zero pages
/// over the truncated tail and records the first zeroed page without killing the process.
pub fn guardGlobal(lo: usize, len: usize) ?GlobalToken {
    if (!supported or len == 0) return null;
    install();
    if (!ready) return null;
    while (global_lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    defer global_lock.store(false, .release);

    const live = global_live.load(.monotonic);
    const full_mask: u32 = (@as(u32, 1) << max_global_guards) - 1;
    if ((live & full_mask) == full_mask) return null;
    const i: GlobalToken = @intCast(@ctz(~live));
    const s = &global_slots[i];
    s.lo.store(lo, .monotonic);
    s.hi.store(lo + std.mem.alignForward(usize, len, std.heap.pageSize()), .monotonic);
    s.first.store(none, .monotonic);
    _ = active.fetchAdd(1, .monotonic);
    global_live.store(live | (@as(u32, 1) << @intCast(i)), .release);
    return i;
}

/// The offset of the first byte zero-filled in a process-wide guarded range, or null.
pub fn globalZeroedFrom(t: GlobalToken) ?usize {
    const s = &global_slots[t];
    const first = s.first.load(.acquire);
    return if (first == none) null else first - s.lo.load(.monotonic);
}

/// Release a process-wide guard before unmapping its range.
pub fn unguardGlobal(t: GlobalToken) ?usize {
    const zeroed = globalZeroedFrom(t);
    while (global_lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    _ = global_live.fetchAnd(~(@as(u32, 1) << @intCast(t)), .release);
    global_lock.store(false, .release);
    _ = active.fetchSub(1, .monotonic);
    return zeroed;
}

/// A range the calling thread guards.
pub const Range = struct {
    lo: usize,
    hi: usize,
    /// The first address made zero, if any.
    first: ?usize,
};

/// The guarded range of the calling thread that holds `addr`, if any.
pub fn find(addr: usize) ?Range {
    if (!supported) return null;
    const t = &table;
    var live = t.live.load(.acquire);
    while (live != 0) : (live &= live - 1) {
        const s = &t.slots[@ctz(live)];
        const lo = s.lo.load(.monotonic);
        const hi = s.hi.load(.monotonic);
        if (addr >= lo and addr < hi) {
            const first = s.first.load(.acquire);
            return .{ .lo = lo, .hi = hi, .first = if (first == none) null else first };
        }
    }
    return null;
}

fn bit(i: usize) u64 {
    return @as(u64, 1) << @intCast(i);
}

fn faultAddress(info: *const posix.siginfo_t) usize {
    return switch (builtin.os.tag) {
        .linux => @intFromPtr(info.fields.sigfault.addr),
        else => @intFromPtr(info.addr),
    };
}

/// Map zero pages over `[lo, hi)`, page aligned, in place of what is there.
fn zeroFill(lo: usize, hi: usize) bool {
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        const rc = linux.mmap(@ptrFromInt(lo), hi - lo, .{ .READ = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
        return linux.errno(rc) == .SUCCESS;
    }
    const rc = std.c.mmap(@ptrFromInt(lo), hi - lo, .{ .READ = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
    return rc != std.c.MAP_FAILED;
}

/// Map private RW zero pages over `[lo, hi)` for a global RW mapping (such as a shared scan
/// cache) so neither a reader nor a racing writer faults after truncation.
fn zeroFillRw(lo: usize, hi: usize) bool {
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        const rc = linux.mmap(@ptrFromInt(lo), hi - lo, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
        return linux.errno(rc) == .SUCCESS;
    }
    const rc = std.c.mmap(@ptrFromInt(lo), hi - lo, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
    return rc != std.c.MAP_FAILED;
}

/// The faulting thread's table, as the handler may read it: null on a thread that never guarded.
fn current() ?*Table {
    if (!keyed_lookup) return &table;
    const ptr = std.c.pthread_getspecific(key) orelse return null;
    return @ptrCast(@alignCast(ptr));
}

fn handle(sig: posix.SIG, info: *const posix.siginfo_t, ctx: ?*anyopaque) callconv(.c) void {
    if (active.load(.monotonic) != 0) {
        const addr = faultAddress(info);
        if (current()) |t| {
            var live = t.live.load(.acquire);
            while (live != 0) : (live &= live - 1) {
                const s = &t.slots[@ctz(live)];
                const lo = s.lo.load(.monotonic);
                const hi = s.hi.load(.monotonic);
                if (addr < lo or addr >= hi) continue;
                const page = std.mem.alignBackward(usize, addr, std.heap.pageSize());
                if (!zeroFill(page, hi)) break;
                // A later fault can only be lower: everything from this page on is zero now.
                if (page < s.first.load(.monotonic)) s.first.store(page, .release);
                return;
            }
        }
        // Check process-wide guarded ranges (e.g. shared persisted scan-cache mappings).
        var glive = global_live.load(.acquire);
        while (glive != 0) : (glive &= glive - 1) {
            const s = &global_slots[@ctz(glive)];
            const lo = s.lo.load(.monotonic);
            const hi = s.hi.load(.monotonic);
            if (addr < lo or addr >= hi) continue;
            const page = std.mem.alignBackward(usize, addr, std.heap.pageSize());
            if (!zeroFillRw(page, hi)) break;
            if (page < s.first.load(.monotonic)) s.first.store(page, .release);
            return;
        }
    }
    chain(sig, info, ctx);
}

/// A SIGBUS that is not ours: what was installed before, or the default action.
fn chain(sig: posix.SIG, info: *const posix.siginfo_t, ctx: ?*anyopaque) void {
    const prev = previous;
    if (prev.flags & posix.SA.SIGINFO != 0) {
        if (prev.handler.sigaction) |f| return f(sig, info, ctx);
    } else if (prev.handler.handler) |f| {
        // SIG_DFL is 0 and SIG_IGN is 1 on both systems.
        if (@intFromPtr(f) > 1) return f(sig);
    }
    // The default action ends the process. An ignored SIGBUS from a fault ends it too: the
    // kernel does not let a fault be ignored, and returning would fault again forever.
    const dfl: posix.Sigaction = .{ .handler = .{ .handler = posix.SIG.DFL }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(sig, &dfl, null);
    // Delivered when the handler returns, if the fault itself does not come first. On Linux
    // to the thread id the kernel gives, not one libc cached: after a fork made by a raw
    // system call, libc's `raise` would signal the parent.
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        _ = linux.tkill(linux.gettid(), sig);
    } else posix.raise(sig) catch {};
}

// -----------------------------------------------------------------------------------------------
// Tests

const testing = std.testing;

/// The system calls the tests make: through libc where it is linked, raw on Linux without it.
/// A forked child makes only these.
const sys = struct {
    const linux = std.os.linux;

    fn ok(rc: usize) bool {
        return linux.errno(rc) == .SUCCESS;
    }

    fn ftruncate(fd: posix.fd_t, len: usize) bool {
        if (builtin.os.tag == .linux) return ok(linux.ftruncate(fd, @intCast(len)));
        return std.c.ftruncate(fd, @intCast(len)) == 0;
    }

    fn fork() ?posix.pid_t {
        // libc's own fork where it is linked, so its state in the child (the thread id it
        // caches, its locks) is the child's.
        if (builtin.os.tag == .linux and !builtin.link_libc) {
            const rc = linux.fork();
            return if (ok(rc)) @intCast(rc) else null;
        }
        const pid = std.c.fork();
        return if (pid < 0) null else pid;
    }

    /// The wait status of `pid`, once it ends.
    fn wait(pid: posix.pid_t) ?u32 {
        var status: i32 = 0;
        if (builtin.os.tag == .linux) {
            if (!ok(linux.wait4(pid, &status, 0, null))) return null;
        } else if (std.c.waitpid(pid, &status, 0) != pid) return null;
        return @bitCast(status);
    }

    fn exit(code: u8) noreturn {
        if (builtin.os.tag == .linux) linux.exit_group(code);
        std.c._exit(code);
    }
};

/// A file of `pages` pages of 0xaa mapped as rt/vm.zig maps a guarded one, and a handle
/// to shorten it with.
const Truncatable = struct {
    file: std.Io.File,
    map: []align(std.heap.page_size_min) const u8,

    fn open(dir: std.Io.Dir, name: []const u8, pages: usize) !Truncatable {
        const io = testing.io;
        const page = std.heap.pageSize();
        const data = try testing.allocator.alloc(u8, pages * page);
        defer testing.allocator.free(data);
        @memset(data, 0xaa);
        try dir.writeFile(io, .{ .sub_path = name, .data = data });
        const file = try dir.openFile(io, name, .{ .mode = .read_write });
        errdefer file.close(io);
        const map = try posix.mmap(null, data.len, .{ .READ = true }, .{ .TYPE = map_type }, file.handle, 0);
        return .{ .file = file, .map = map };
    }

    fn truncate(t: *const Truncatable, len: usize) void {
        std.debug.assert(sys.ftruncate(t.file.handle, len));
    }

    fn read(t: *const Truncatable, at: usize) u8 {
        const p: *const volatile u8 = &t.map[at];
        return p.*;
    }

    fn close(t: *const Truncatable) void {
        posix.munmap(t.map);
        t.file.close(testing.io);
    }
};

test "a guarded mapping truncated under its reader reads zeros past the cut, and says where" {
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    const f = try Truncatable.open(tmp.dir, "f", 8);
    defer f.close();
    const lo = @intFromPtr(f.map.ptr);
    const g = guard(lo, f.map.len).?;
    try testing.expectEqual(@as(u8, 0xaa), f.read(7 * page));
    try testing.expectEqual(@as(?usize, null), zeroedFrom(g));
    f.truncate(3 * page);
    try testing.expectEqual(@as(u8, 0xaa), f.read(2 * page + 9));
    try testing.expectEqual(@as(u8, 0), f.read(5 * page + 1));
    try testing.expectEqual(@as(?usize, 5 * page), zeroedFrom(g));
    // Everything from the first fault on is zero now; a fault lower down moves the mark back.
    try testing.expectEqual(@as(u8, 0), f.read(7 * page));
    try testing.expectEqual(@as(u8, 0), f.read(4 * page));
    try testing.expectEqual(@as(?usize, 4 * page), zeroedFrom(g));
    try testing.expectEqual(@as(?usize, lo + 4 * page), find(lo + page).?.first);
    try testing.expectEqual(@as(?usize, 4 * page), unguard(g));
    try testing.expectEqual(@as(?Range, null), find(lo + page));
}

test "nested guards: a fault marks only the range it is in, released in any order" {
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    const outer = try Truncatable.open(tmp.dir, "outer", 6);
    defer outer.close();
    const inner = try Truncatable.open(tmp.dir, "inner", 6);
    defer inner.close();
    const go = guard(@intFromPtr(outer.map.ptr), outer.map.len).?;
    const gi = guard(@intFromPtr(inner.map.ptr), inner.map.len).?;
    try testing.expect(go != gi);
    inner.truncate(2 * page);
    try testing.expectEqual(@as(u8, 0), inner.read(4 * page));
    try testing.expectEqual(@as(u8, 0xaa), outer.read(4 * page));
    try testing.expectEqual(@as(?usize, null), zeroedFrom(go));
    try testing.expectEqual(@as(?usize, 4 * page), zeroedFrom(gi));
    // The outer guard goes first; the inner one still answers.
    try testing.expectEqual(@as(?usize, null), unguard(go));
    try testing.expectEqual(@as(u8, 0), inner.read(3 * page));
    try testing.expectEqual(@as(?usize, 3 * page), unguard(gi));
}

test "a thread runs out of guards at max_guards, and gets them back" {
    if (!supported) return error.SkipZigTest;
    const page = std.heap.pageSize();
    var tokens: [max_guards]Token = undefined;
    for (&tokens, 0..) |*t, i| t.* = guard((i + 1) * 1024 * page, page).?;
    try testing.expectEqual(@as(?Token, null), guard(0x7000_0000, page));
    for (tokens) |t| _ = unguard(t);
    _ = unguard(guard(0x7000_0000, page).?);
}

test "a guard is per thread: a fault on one thread does not mark another's" {
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    const a = try Truncatable.open(tmp.dir, "a", 4);
    defer a.close();
    const b = try Truncatable.open(tmp.dir, "b", 4);
    defer b.close();
    const Flag = struct {
        v: std.atomic.Value(bool) = .init(false),
        fn set(f: *@This()) void {
            f.v.store(true, .release);
        }
        fn wait(f: *@This()) void {
            while (!f.v.load(.acquire)) std.Thread.yield() catch {};
        }
    };
    const Worker = struct {
        f: *const Truncatable,
        fault: bool,
        go: Flag = .{},
        guarded: Flag = .{},
        done: Flag = .{},
        zeroed: ?usize = null,
        seen_other: bool = true,
        other: usize = 0,

        fn run(w: *@This()) void {
            const g = guard(@intFromPtr(w.f.map.ptr), w.f.map.len).?;
            w.guarded.set();
            w.go.wait();
            if (w.fault) _ = w.f.read(3 * std.heap.pageSize());
            w.zeroed = zeroedFrom(g);
            // The other thread's range is not this thread's guard.
            w.seen_other = find(w.other) != null;
            _ = unguard(g);
            w.done.set();
        }
    };
    var wa: Worker = .{ .f = &a, .fault = true, .other = @intFromPtr(b.map.ptr) };
    var wb: Worker = .{ .f = &b, .fault = false, .other = @intFromPtr(a.map.ptr) };
    const ta = try std.Thread.spawn(.{}, Worker.run, .{&wa});
    const tb = try std.Thread.spawn(.{}, Worker.run, .{&wb});
    wa.guarded.wait();
    wb.guarded.wait();
    // Both files lose their last two pages; only thread A reads past the cut.
    a.truncate(2 * page);
    b.truncate(2 * page);
    wa.go.set();
    wa.done.wait();
    wb.go.set();
    ta.join();
    tb.join();
    try testing.expectEqual(@as(?usize, 3 * page), wa.zeroed);
    try testing.expectEqual(@as(?usize, null), wb.zeroed);
    try testing.expect(!wa.seen_other and !wb.seen_other);
}

/// The file forked children map, made by the parent: they only resize it.
var child_fd: posix.fd_t = -1;

/// Run `child` in a forked process, with `before` as the SIGBUS action the guard's handler is
/// installed over, and return its wait status.
fn forked(before: posix.Sigaction, comptime child: fn () void) !u32 {
    const pid = sys.fork() orelse return error.ForkFailed;
    if (pid == 0) {
        // Installed (or inherited) first, so the second install below chains to `before`.
        install();
        posix.sigaction(.BUS, &before, null);
        installNow();
        child();
        sys.exit(0);
    }
    return sys.wait(pid) orelse error.WaitFailed;
}

/// A guarded-style mapping of two pages of a file that is then emptied: both pages fault.
fn emptied() []align(std.heap.page_size_min) const u8 {
    const page = std.heap.pageSize();
    if (!sys.ftruncate(child_fd, 2 * page)) sys.exit(91);
    const map = posix.mmap(null, 2 * page, .{ .READ = true }, .{ .TYPE = map_type }, child_fd, 0) catch sys.exit(92);
    if (!sys.ftruncate(child_fd, 0)) sys.exit(93);
    return map;
}

/// A SIGBUS outside every guard: a guard elsewhere on the thread does not cover it.
fn strayFault() void {
    const map = emptied();
    _ = guard(@intFromPtr(map.ptr) + 4 * std.heap.pageSize(), std.heap.pageSize());
    const p: *const volatile u8 = &map[std.heap.pageSize()];
    stray_at = p;
    _ = p.*;
}

fn exitOnBus(_: posix.SIG) callconv(.c) void {
    sys.exit(42);
}

/// As `exitOnBus`, installed with SA_SIGINFO, as Zig's own fault handler and most runtimes'
/// are; it checks the fault it is handed is the one taken.
fn exitOnBusInfo(sig: posix.SIG, info: *const posix.siginfo_t, _: ?*anyopaque) callconv(.c) void {
    if (sig != .BUS or faultAddress(info) != @intFromPtr(stray_at)) sys.exit(81);
    sys.exit(43);
}

/// Where `strayFault` reads.
var stray_at: ?*const volatile u8 = null;

test "a SIGBUS outside every guard goes to the handler installed before, or ends the process" {
    // Forked children: the handlers they install and the faults they take stay out of the
    // test runner's process.
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(testing.io, "forked", .{ .read = true });
    defer file.close(testing.io);
    child_fd = file.handle;
    const W = posix.W;
    const empty = posix.sigemptyset();
    // A handler installed first is called.
    const chained = try forked(.{ .handler = .{ .handler = exitOnBus }, .mask = empty, .flags = 0 }, strayFault);
    try testing.expect(W.IFEXITED(chained));
    try testing.expectEqual(@as(u8, 42), W.EXITSTATUS(chained));
    // So is one installed with SA_SIGINFO, handed the fault's own siginfo.
    const chained_info = try forked(.{ .handler = .{ .sigaction = exitOnBusInfo }, .mask = empty, .flags = posix.SA.SIGINFO }, strayFault);
    try testing.expect(W.IFEXITED(chained_info));
    try testing.expectEqual(@as(u8, 43), W.EXITSTATUS(chained_info));
    // With the default action before it, the process dies by SIGBUS.
    const default = try forked(.{ .handler = .{ .handler = posix.SIG.DFL }, .mask = empty, .flags = 0 }, strayFault);
    try testing.expect(W.IFSIGNALED(default));
    const sig = W.TERMSIG(default);
    try testing.expect(if (@TypeOf(sig) == posix.SIG) sig == .BUS else sig == @backingInt(posix.SIG.BUS));
    // The same fault inside a guard is answered, and the child exits normally.
    const answered = try forked(.{ .handler = .{ .handler = posix.SIG.DFL }, .mask = empty, .flags = 0 }, struct {
        fn run() void {
            const map = emptied();
            const g = guard(@intFromPtr(map.ptr), map.len).?;
            const p: *const volatile u8 = &map[std.heap.pageSize()];
            if (p.* != 0 or zeroedFrom(g) != std.heap.pageSize()) sys.exit(80);
        }
    }.run);
    try testing.expect(W.IFEXITED(answered));
    try testing.expectEqual(@as(u8, 0), W.EXITSTATUS(answered));
}

test "process-wide global guard recovers from truncation of a shared RW mapping" {
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    const file = try tmp.dir.createFile(testing.io, "global_trunc", .{ .read = true });
    defer file.close(testing.io);
    try file.setLength(testing.io, 2 * page);

    const map = try posix.mmap(
        null,
        2 * page,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .SHARED },
        file.handle,
        0,
    );
    defer posix.munmap(map);

    const tok = guardGlobal(@intFromPtr(map.ptr), map.len).?;
    defer _ = unguardGlobal(tok);

    try file.setLength(testing.io, 0);
    const p: *volatile u8 = &map[page];
    try testing.expectEqual(@as(u8, 0), p.*);
    p.* = 0x55; // racing write lands safely in private zero-filled page
    try testing.expectEqual(@as(?usize, page), globalZeroedFrom(tok));
}
