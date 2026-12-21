//! Finding a short record signature anywhere in a buffer. `std.mem.indexOfPos` compares a needle
//! of 4 bytes or fewer at every position, and its Boyer-Moore-Horspool path for longer needles
//! still steps a byte or a few at a time; on a 21 MB log each of the ZIP, CAB and 7z searches took
//! about 10 ms. This runs the vectorized byte search for one anchor byte of the signature and
//! compares the whole signature only where that byte lands. Each caller anchors on a byte that is
//! rare in the data it mostly sees (a control byte, never seen in text), so a log or JSON file is
//! read once in wide steps.
const std = @import("std");

/// The first `sig` at or after `start`, like `std.mem.indexOfPos`, found through `sig[anchor]`.
pub fn indexOfAnchored(data: []const u8, start: usize, sig: []const u8, anchor: usize) ?usize {
    std.debug.assert(anchor < sig.len);
    if (sig.len > data.len or start > data.len - sig.len) return null;
    const tail = sig.len - anchor;
    var i = start + anchor;
    while (std.mem.indexOfScalarPos(u8, data, i, sig[anchor])) |at| : (i = at + 1) {
        if (at + tail > data.len) return null;
        if (std.mem.eql(u8, data[at - anchor ..][0..sig.len], sig)) return at - anchor;
    }
    return null;
}

test "the anchored search finds what the standard search finds" {
    var prng: std.Random.DefaultPrng = .init(0x5a17);
    const rand = prng.random();
    var buf: [600]u8 = undefined;
    const Case = struct { sig: []const u8, anchor: usize };
    const cases = [_]Case{
        .{ .sig = "PK\x03\x04", .anchor = 2 },
        .{ .sig = "PK\x05\x06", .anchor = 2 },
        .{ .sig = "MSCF\x00\x00\x00\x00", .anchor = 3 },
        .{ .sig = "7z\xbc\xaf\x27\x1c", .anchor = 5 },
        .{ .sig = "PK", .anchor = 0 },
    };
    for (0..400) |round| {
        const c = cases[round % cases.len];
        const len = rand.uintLessThan(usize, buf.len + 1);
        const data = buf[0..len];
        // Mostly the signature's own bytes, so partial and overlapping matches are common.
        for (data) |*b| b.* = if (rand.boolean()) c.sig[rand.uintLessThan(usize, c.sig.len)] else rand.int(u8);
        if (len >= c.sig.len and round % 3 == 0) {
            const at = rand.uintLessThan(usize, len - c.sig.len + 1);
            @memcpy(data[at..][0..c.sig.len], c.sig);
        }
        var start: usize = 0;
        while (start <= len + 1) : (start += 1 + rand.uintLessThan(usize, 7)) {
            const want = if (start <= len) std.mem.indexOfPos(u8, data, start, c.sig) else null;
            try std.testing.expectEqual(want, indexOfAnchored(data, start, c.sig, c.anchor));
        }
    }
}
