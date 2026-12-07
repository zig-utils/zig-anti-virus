//! The global big-window budget. Decoders whose window exceeds 1 MiB (zstd, xz/LZMA, large
//! spills) take tokens from one process-wide pool, default 64 MiB, so peak memory stays bounded no
//! matter how many workers hit such members at once. Without a token a member is reported with
//! the big_window_budget limit event instead of being decoded.
const std = @import("std");
const Io = std.Io;
const Scratch = @import("scratch.zig").Scratch;

pub const default_capacity: u64 = 64 * 1024 * 1024;
/// Windows at or below this size need no token.
pub const small_window: u64 = 1024 * 1024;

pub const Budget = struct {
    capacity: u64,
    used: std.atomic.Value(u64) = .init(0),
    /// The most `used` has been since `init`: the figure DESIGN section 8 reports as the
    /// budget's peak.
    peak: std.atomic.Value(u64) = .init(0),

    pub fn init(capacity: u64) Budget {
        return .{ .capacity = capacity };
    }

    pub const Token = struct {
        budget: ?*Budget = null,
        bytes: u64 = 0,
        /// Optional scratch arena whose touched pages above `discard_from` are returned to the OS
        /// before `bytes` go back to `budget`. This keeps resident big-window and materialisation
        /// pages across all workers bounded by `budget.capacity` instead of multiplying by N.
        scratch: ?*Scratch = null,
        discard_from: usize = 0,

        pub fn release(token: Token) void {
            if (token.bytes > 0) {
                if (token.scratch) |s| s.discardAbove(token.discard_from);
            }
            if (token.budget) |b| _ = b.used.fetchSub(token.bytes, .release);
        }

        /// Raise this token's reservation to cover `total` bytes (above `small_window`).
        /// Returns false without modifying the token when the pool cannot cover the increase.
        pub fn grow(token: *Token, b: *Budget, total: u64) bool {
            if (total <= small_window or total <= token.bytes) return true;
            const extra = total - token.bytes;
            var current = b.used.load(.monotonic);
            while (true) {
                if (current + extra > b.capacity) return false;
                current = b.used.cmpxchgWeak(current, current + extra, .acquire, .monotonic) orelse {
                    _ = b.peak.fetchMax(current + extra, .monotonic);
                    token.budget = b;
                    token.bytes = total;
                    return true;
                };
            }
        }
    };

    /// A token for a window of `bytes`, or null if the pool cannot cover it right now.
    pub fn tryAcquire(b: *Budget, bytes: u64) ?Token {
        if (bytes <= small_window) return .{ .budget = null, .bytes = 0 };
        var current = b.used.load(.monotonic);
        while (true) {
            if (current + bytes > b.capacity) return null;
            current = b.used.cmpxchgWeak(current, current + bytes, .acquire, .monotonic) orelse {
                _ = b.peak.fetchMax(current + bytes, .monotonic);
                return .{ .budget = b, .bytes = bytes };
            };
        }
    }

    /// Like `tryAcquire`, but waits up to `wait_ms` for other workers to release tokens before
    /// giving up. Null means the caller reports the big_window_budget limit event.
    pub fn acquire(b: *Budget, io: Io, bytes: u64, wait_ms: u32) ?Token {
        if (b.tryAcquire(bytes)) |t| return t;
        if (bytes > b.capacity) return null;
        var waited: u32 = 0;
        while (waited < wait_ms) : (waited += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch return null;
            if (b.tryAcquire(bytes)) |t| return t;
        }
        return null;
    }
};

test "acquire waits briefly, then gives up" {
    var b = Budget.init(4 * 1024 * 1024);
    const held = b.acquire(std.testing.io, 3 * 1024 * 1024, 0).?;
    try std.testing.expectEqual(@as(?Budget.Token, null), b.acquire(std.testing.io, 3 * 1024 * 1024, 2));
    try std.testing.expectEqual(@as(?Budget.Token, null), b.acquire(std.testing.io, 5 * 1024 * 1024, 2));
    held.release();
    (b.acquire(std.testing.io, 3 * 1024 * 1024, 2) orelse return error.TestUnexpectedResult).release();
}

test "small windows are free, large ones share the pool" {
    var b = Budget.init(10 * 1024 * 1024);
    const small = b.tryAcquire(512 * 1024).?;
    try std.testing.expectEqual(@as(u64, 0), b.used.load(.monotonic));
    const a = b.tryAcquire(8 * 1024 * 1024).?;
    try std.testing.expectEqual(@as(?Budget.Token, null), b.tryAcquire(8 * 1024 * 1024));
    a.release();
    const c = b.tryAcquire(8 * 1024 * 1024).?;
    c.release();
    small.release();
    try std.testing.expectEqual(@as(u64, 0), b.used.load(.monotonic));
}

test "the pool remembers its peak, never above its capacity" {
    var b = Budget.init(10 * 1024 * 1024);
    const a = b.tryAcquire(4 * 1024 * 1024).?;
    const c = b.tryAcquire(6 * 1024 * 1024).?;
    try std.testing.expectEqual(@as(?Budget.Token, null), b.tryAcquire(2 * 1024 * 1024));
    a.release();
    c.release();
    const d = b.tryAcquire(2 * 1024 * 1024).?;
    d.release();
    // Small windows take no token and do not count.
    _ = b.tryAcquire(512 * 1024).?;
    try std.testing.expectEqual(@as(u64, 10 * 1024 * 1024), b.peak.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), b.used.load(.monotonic));
}

test "token grow accounts for slab expansion and refuses past capacity" {
    var b = Budget.init(6 * 1024 * 1024);
    var tok: Budget.Token = .{};
    // <= small_window needs no reservation.
    try std.testing.expect(tok.grow(&b, small_window));
    try std.testing.expectEqual(@as(u64, 0), b.used.load(.monotonic));
    // Growing past small_window reserves the full slab size.
    try std.testing.expect(tok.grow(&b, 2 * 1024 * 1024));
    try std.testing.expectEqual(@as(u64, 2 * 1024 * 1024), b.used.load(.monotonic));
    // Growing again reserves only the delta.
    try std.testing.expect(tok.grow(&b, 5 * 1024 * 1024));
    try std.testing.expectEqual(@as(u64, 5 * 1024 * 1024), b.used.load(.monotonic));
    // Growing past capacity fails cleanly without mutating the token.
    try std.testing.expect(!tok.grow(&b, 7 * 1024 * 1024));
    try std.testing.expectEqual(@as(u64, 5 * 1024 * 1024), b.used.load(.monotonic));
    tok.release();
    try std.testing.expectEqual(@as(u64, 0), b.used.load(.monotonic));
}
