//! Per-worker scratch memory. A large region is reserved as anonymous virtual memory; pages are
//! only backed (and only count as private memory) once touched. Everything a scan needs comes from
//! here, so the hot loop never calls the heap. After a burst the worker trims back to a small
//! resident size (`trim`, through vm.discard), returning the pages to the system.
const std = @import("std");
const vm = @import("../rt/vm.zig");

pub const default_reservation: usize = 64 * 1024 * 1024;
/// Bytes kept resident after an idle trim.
pub const default_keep: usize = 2 * 1024 * 1024;

pub const Scratch = struct {
    region: []align(std.heap.page_size_min) u8,
    fba: std.heap.FixedBufferAllocator,
    /// The most bytes ever allocated at once (since the last `trim`), including a buffer grown in
    /// place and shrunk again before its release: every page below it has been touched.
    high_water: usize = 0,

    pub fn init(reservation: usize) !Scratch {
        const region = try vm.reserve(reservation);
        return .{ .region = region, .fba = .init(region) };
    }

    pub fn deinit(s: *Scratch) void {
        vm.release(s.region);
    }

    /// Allocator for one scan's working set. Freed all at once by `reset`.
    pub fn allocator(s: *Scratch) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &vtable };
    }

    const Fba = std.heap.FixedBufferAllocator;
    const vtable: std.mem.Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(ctx: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Scratch = @ptrCast(@alignCast(ctx));
        const p = Fba.alloc(&s.fba, n, alignment, ra);
        s.high_water = @max(s.high_water, s.fba.end_index);
        return p;
    }

    fn resize(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *Scratch = @ptrCast(@alignCast(ctx));
        const ok = Fba.resize(&s.fba, buf, alignment, new_len, ra);
        s.high_water = @max(s.high_water, s.fba.end_index);
        return ok;
    }

    fn remap(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        return if (resize(ctx, buf, alignment, new_len, ra)) buf.ptr else null;
    }

    fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const s: *Scratch = @ptrCast(@alignCast(ctx));
        Fba.free(&s.fba, buf, alignment, ra);
    }

    /// Forget every allocation from the last scan. O(1); keeps pages resident for the next one.
    pub fn reset(s: *Scratch) void {
        s.high_water = @max(s.high_water, s.fba.end_index);
        s.fba.reset();
    }

    /// The current allocation point. Everything allocated after it is released by `release`, which
    /// is how a container frees a child's working set (decoder windows, materialised members) as
    /// soon as the child is done, while its own allocations stay.
    pub fn mark(s: *const Scratch) usize {
        return s.fba.end_index;
    }

    pub fn release(s: *Scratch, m: usize) void {
        std.debug.assert(m <= s.fba.end_index);
        s.high_water = @max(s.high_water, s.fba.end_index);
        s.fba.end_index = m;
    }

    /// Bytes allocated right now.
    pub fn used(s: *const Scratch) usize {
        return s.fba.end_index;
    }

    /// Return touched pages above `offset` (never below `s.fba.end_index`) to the OS via
    /// `vm.discard` without resetting live allocations below `offset`.
    pub fn discardAbove(s: *Scratch, offset: usize) void {
        const floor = @max(offset, s.fba.end_index);
        const start = std.mem.alignForward(usize, floor, std.heap.pageSize());
        if (s.high_water <= start) return;
        const len = std.mem.alignForward(usize, s.high_water, std.heap.pageSize()) - start;
        vm.discard(@alignCast(s.region[start..][0..len]));
        s.high_water = start;
    }

    /// Return pages above `keep` to the system (call after the worker has been idle a while).
    pub fn trim(s: *Scratch, keep: usize) void {
        s.reset();
        s.discardAbove(keep);
    }
};

test "scratch allocates without the heap and resets in place" {
    var s = try Scratch.init(4 * 1024 * 1024);
    defer s.deinit();
    const a = s.allocator();
    const buf = try a.alloc(u8, 1024 * 1024);
    @memset(buf, 0xab);
    try std.testing.expectError(error.OutOfMemory, a.alloc(u8, 8 * 1024 * 1024));
    s.reset();
    const again = try a.alloc(u8, 3 * 1024 * 1024);
    try std.testing.expectEqual(@intFromPtr(buf.ptr), @intFromPtr(again.ptr));
    @memset(again, 1);
    s.trim(64 * 1024);
    // Memory is still usable after a trim; trimmed pages come back zeroed or as they were.
    const after = try a.alloc(u8, 2 * 1024 * 1024);
    @memset(after, 2);
    try std.testing.expectEqual(@as(u8, 2), after[after.len - 1]);
}

test "mark and release free a child's allocations in place" {
    var s = try Scratch.init(1024 * 1024);
    defer s.deinit();
    const a = s.allocator();
    _ = try a.alloc(u8, 100);
    const m = s.mark();
    _ = try a.alloc(u8, 4096);
    try std.testing.expect(s.used() > m);
    s.release(m);
    try std.testing.expectEqual(m, s.used());
}

test "high_water counts a buffer grown in place and shrunk before its release" {
    var s = try Scratch.init(1024 * 1024);
    defer s.deinit();
    const a = s.allocator();
    const m = s.mark();
    const buf = try a.alloc(u8, 4096);
    try std.testing.expect(a.resize(buf, 64 * 1024));
    try std.testing.expect(a.resize(buf.ptr[0 .. 64 * 1024], 100));
    a.free(buf.ptr[0..100]);
    s.release(m);
    try std.testing.expectEqual(@as(usize, 64 * 1024), s.high_water);
}

test "discardAbove preserves live allocations below mark and lowers high_water" {
    var s = try Scratch.init(4 * 1024 * 1024);
    defer s.deinit();
    const a = s.allocator();
    const kept = try a.alloc(u8, 4096);
    @memset(kept, 0x3c);
    const m = s.mark();
    const big = try a.alloc(u8, 2 * 1024 * 1024);
    @memset(big, 0x55);
    s.release(m);
    s.discardAbove(m);
    try std.testing.expect(s.high_water <= std.mem.alignForward(usize, m, std.heap.pageSize()));
    try std.testing.expect(std.mem.allEqual(u8, kept, 0x3c));
}
