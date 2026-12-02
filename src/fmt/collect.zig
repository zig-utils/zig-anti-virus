//! A child assembled from pieces: the decoded body of a MIME part, a PDF stream after its
//! filters, the hex of an RTF object. Push parsers produce these a slice at a time, so they cannot
//! hand the walker a reader; the bytes are collected first and then scanned as one child.
//!
//! Bytes go to a scratch buffer reserved when the collector is made (so a parser may mark and
//! release scratch around its own work while collecting), then to an unlinked spill file. Past
//! MaxFileSize the rest is dropped and the file_size limit is reported once; what was collected
//! is still scanned.
//!
//! The scan pipeline collects the normalised forms of an object (engine/scan.zig) the same way,
//! with a bound of its own and quietly: what stopped a form is noted only if the form is used.
//! A form is matched in place, so one that cannot spill grows in scratch instead.
const std = @import("std");
const container = @import("../engine/container.zig");
const limits = @import("../engine/limits.zig");
const source_mod = @import("../engine/source.zig");
const Walker = container.Walker;
const Source = source_mod.Source;
const Spill = source_mod.Spill;

/// Scratch bytes a collector reserves by default; larger children spill.
pub const default_capacity: usize = 1024 * 1024;

pub const Collector = struct {
    w: *Walker,
    buf: []u8 = &.{},
    len: usize = 0,
    spill: ?Spill = null,
    /// Bytes past `max`, or storage failed: the rest of this child is dropped.
    full: bool = false,
    /// The most bytes kept.
    max: u64 = std.math.maxInt(u64),
    /// Nothing is reported as it happens; `stopped` holds it for the caller.
    quiet: bool = false,
    /// When no spill can be made, grow in scratch instead.
    grow: bool = false,
    /// Why bytes were dropped: `file_size` past `max`, `memory` when storing failed.
    stopped: ?limits.Event = null,

    pub const Options = struct {
        /// Scratch reserved now (at most memory_child_max and `max`); past it the bytes spill.
        capacity: usize = default_capacity,
        /// The most bytes kept; the rest is dropped. Null is MaxFileSize, a child's bound.
        max: ?u64 = null,
        /// Report nothing as it happens, for a caller that notes `stopped` only when it uses
        /// what was collected.
        quiet: bool = false,
        /// When no spill can be made (an unwritable spill directory, a full disk), keep the
        /// bytes in scratch, growing the buffer, as a caller that matches them in place would
        /// have without a spill. Only a scratch that cannot grow then stops it.
        grow: bool = false,
    };

    /// Reserve `default_capacity` (at most memory_child_max) of scratch now.
    pub fn init(w: *Walker) Collector {
        return initCapacity(w, default_capacity);
    }

    pub fn initCapacity(w: *Walker, capacity: usize) Collector {
        return initOptions(w, .{ .capacity = capacity });
    }

    pub fn initOptions(w: *Walker, o: Options) Collector {
        const max = o.max orelse w.tracker.limits.max_file_size;
        const cap: usize = @intCast(@min(o.capacity, w.options.memory_child_max, max));
        const buf: []u8 = w.scratch.allocator().alloc(u8, cap) catch &[_]u8{};
        return .{ .w = w, .buf = buf, .max = max, .quiet = o.quiet, .grow = o.grow };
    }

    /// Bytes collected so far.
    pub fn size(c: *const Collector) u64 {
        return if (c.spill) |s| s.len else c.len;
    }

    pub fn append(c: *Collector, bytes: []const u8) void {
        if (c.full or bytes.len == 0) return;
        const w = c.w;
        var take = bytes;
        if (c.size() + take.len > c.max) {
            take = take[0..@intCast(c.max -| c.size())];
            c.full = true;
            c.stopped = .file_size;
            if (!c.quiet) w.limit(.file_size);
        }
        if (c.spill == null and c.len + take.len > c.buf.len) {
            // Past the reserved buffer: move to a spill file, or grow when none can be made.
            if (!c.spillOut() and !(c.grow and c.growTo(c.len + take.len))) return c.fail();
        }
        if (c.spill) |*s| {
            s.append(w.io, take) catch c.fail();
            return;
        }
        @memcpy(c.buf[c.len..][0..take.len], take);
        c.len += take.len;
    }

    /// Move what is in the scratch buffer to a new spill file. False when it cannot be made.
    fn spillOut(c: *Collector) bool {
        const w = c.w;
        var s = Spill.create(w.io, w.spill_dir) catch return false;
        s.append(w.io, c.buf[0..c.len]) catch {
            s.close(w.io);
            return false;
        };
        c.spill = s;
        c.len = 0;
        return true;
    }

    /// Grow the scratch buffer to hold `need` bytes: in place while it is the last allocation,
    /// else in a bigger one. It doubles, or takes exactly what it needs when doubling does not fit.
    fn growTo(c: *Collector, need: usize) bool {
        const a = c.w.scratch.allocator();
        const double: usize = @intCast(@min(@max(need, 2 * c.buf.len, 4096), c.max));
        for ([_]usize{ double, need }) |want| {
            if (want < need) continue;
            if (c.buf.len != 0 and a.resize(c.buf, want)) {
                c.buf = c.buf.ptr[0..want];
                return true;
            }
            const grown = a.alloc(u8, want) catch continue;
            @memcpy(grown[0..c.len], c.buf[0..c.len]);
            c.buf = grown;
            return true;
        }
        return false;
    }

    fn fail(c: *Collector) void {
        c.full = true;
        c.stopped = .memory;
        if (!c.quiet) c.w.limit(.memory);
    }

    pub fn source(c: *const Collector) Source {
        if (c.spill) |*s| return s.source();
        return .{ .memory = c.buf[0..c.len] };
    }

    /// Scan what was collected as a child, then start over (the scratch buffer is kept).
    pub fn emit(c: *Collector, name: []const u8, kind: container.Kind) container.Error!void {
        defer c.reset();
        try c.w.child(name, c.source(), kind);
    }

    pub fn reset(c: *Collector) void {
        if (c.spill) |*s| s.close(c.w.io);
        c.spill = null;
        c.len = 0;
        c.full = false;
        c.stopped = null;
    }

    pub fn deinit(c: *Collector) void {
        c.reset();
    }
};

test "collects in scratch, then spills, and stops at MaxFileSize" {
    var rig: @import("scan.zig").TestRig = undefined;
    try rig.init(.{ .max_file_size = 300 * 1024 });
    defer rig.deinit();
    const mark = rig.scratch.mark();
    var c: Collector = .initCapacity(&rig.walker, 128 * 1024);
    defer c.deinit();
    var block: [1000]u8 = undefined;
    for (&block, 0..) |*b, i| b.* = @truncate(i);
    for (0..100) |_| c.append(&block);
    try std.testing.expect(c.spill == null);
    try std.testing.expectEqual(@as(u64, 100_000), c.size());
    for (0..400) |_| c.append(&block);
    try std.testing.expect(c.spill != null);
    try std.testing.expect(c.full);
    try std.testing.expectEqual(@as(u64, 300 * 1024), c.size());
    try std.testing.expect(rig.rec.hasLimit(.file_size));
    var got: [1000]u8 = undefined;
    try c.source().readAllAt(std.testing.io, 99_000, &got);
    try std.testing.expectEqualSlices(u8, &block, &got);
    c.reset();
    c.append("abc");
    try std.testing.expectEqualStrings("abc", c.source().memory);
    rig.scratch.release(mark);
}

test "a quiet collector keeps its own bound and reports nothing" {
    var rig: @import("scan.zig").TestRig = undefined;
    try rig.init(.{});
    defer rig.deinit();
    const mark = rig.scratch.mark();
    defer rig.scratch.release(mark);
    var block: [1000]u8 = undefined;
    for (&block, 0..) |*b, i| b.* = @truncate(i *% 7);
    // Past its 4 KiB in scratch it spills, past 10,000 bytes it drops the rest.
    var c: Collector = .initOptions(&rig.walker, .{ .capacity = 4096, .max = 10_000, .quiet = true });
    defer c.deinit();
    for (0..12) |_| c.append(&block);
    try std.testing.expect(c.spill != null);
    try std.testing.expect(c.full);
    try std.testing.expectEqual(@as(?limits.Event, .file_size), c.stopped);
    try std.testing.expectEqual(@as(u64, 10_000), c.size());
    try std.testing.expect(!rig.rec.hasLimit(.file_size));
    try std.testing.expect(!rig.tracker.raised.contains(.file_size));
    var got: [1000]u8 = undefined;
    try c.source().readAllAt(std.testing.io, 9_000, &got);
    try std.testing.expectEqualSlices(u8, &block, &got);
    c.reset();
    try std.testing.expectEqual(@as(?limits.Event, null), c.stopped);
    // Unbounded, it keeps everything it is given.
    var u: Collector = .initOptions(&rig.walker, .{ .capacity = 0, .max = std.math.maxInt(u64), .quiet = true });
    defer u.deinit();
    for (0..300) |_| u.append(&block);
    try std.testing.expectEqual(@as(u64, 300_000), u.size());
    try std.testing.expect(!u.full);
}
