//! The `javascript` file clamscan --leave-temps keeps for an HTML object, observed black-box
//! (docs/clean-room.md, "Scan model"): each script's normalised JavaScript behind `<script>`,
//! followed by `</script>` unless the normalised text already ends with it, one script per
//! line. The scripts come from fmt/html_norm.zig's `Outputs.scripts`.
const std = @import("std");
const html_norm = @import("html_norm.zig");
const js_norm = @import("js_norm.zig");

/// The JavaScript file clamscan writes for an HTML object: each script's normalised text
/// behind `<script>`, followed by `</script>` unless it already ends with it, scripts one per
/// line.
pub const JavascriptFile = struct {
    out: html_norm.Output,
    js: js_norm.Normalizer = undefined,
    scripts: usize = 0,
    /// The last bytes written for the current script, to see whether it ends with `</script>`.
    tail: [9]u8 = @splat(0),
    tail_len: usize = 0,

    pub fn initInPlace(j: *JavascriptFile, out: html_norm.Output) void {
        j.out = out;
        j.scripts = 0;
        @memset(&j.tail, 0);
        j.tail_len = 0;
    }

    pub fn pieces(j: *JavascriptFile) html_norm.Pieces {
        return .{ .ctx = j, .begin = begin, .data = data, .end = end, .boundary = boundary };
    }

    fn put(j: *JavascriptFile, bytes: []const u8) error{Stop}!void {
        try j.out.write(j.out.ctx, bytes);
        for (bytes) |b| {
            if (j.tail_len == j.tail.len) {
                std.mem.copyForwards(u8, j.tail[0 .. j.tail.len - 1], j.tail[1..]);
                j.tail_len -= 1;
            }
            j.tail[j.tail_len] = b;
            j.tail_len += 1;
        }
    }

    fn sink(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const j: *JavascriptFile = @ptrCast(@alignCast(ctx));
        try j.put(bytes);
    }

    fn begin(ctx: *anyopaque) error{Stop}!void {
        const j: *JavascriptFile = @ptrCast(@alignCast(ctx));
        if (j.scripts > 0) try j.out.write(j.out.ctx, "\n");
        j.scripts += 1;
        j.tail_len = 0;
        try j.put("<script>");
        // Initialize `js_norm.Normalizer` in place so no temporary lands on the stack.
        j.js.initInPlace(.{ .ctx = j, .write = sink }, true);
    }

    fn data(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const j: *JavascriptFile = @ptrCast(@alignCast(ctx));
        j.js.feed(bytes) catch return error.Stop;
    }

    fn boundary(ctx: *anyopaque) error{Stop}!void {
        const j: *JavascriptFile = @ptrCast(@alignCast(ctx));
        j.js.chunkBoundary() catch return error.Stop;
    }

    fn end(ctx: *anyopaque) error{Stop}!void {
        const j: *JavascriptFile = @ptrCast(@alignCast(ctx));
        j.js.finish() catch return error.Stop;
        if (!(j.tail_len == j.tail.len and std.mem.eql(u8, &j.tail, "</script>"))) try j.put("</script>");
    }
};

const testing = std.testing;

const Collect = struct {
    list: std.ArrayList(u8) = .empty,

    fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const c: *Collect = @ptrCast(@alignCast(ctx));
        c.list.appendSlice(testing.allocator, bytes) catch return error.Stop;
    }
};

/// The javascript file for a page with a script, fed in `step`-byte pieces.
fn javascriptOf(page: []const u8, step: usize) ![]u8 {
    var c: Collect = .{};
    const j = try testing.allocator.create(JavascriptFile);
    defer testing.allocator.destroy(j);
    j.* = .{ .out = .{ .ctx = &c, .write = Collect.write } };
    var n = html_norm.Normalizer.init(.{ .scripts = j.pieces() });
    var i: usize = 0;
    while (i < page.len) : (i += step) try n.feed(page[i..@min(page.len, i + step)]);
    try n.finish();
    return c.list.toOwnedSlice(testing.allocator);
}

test "a script across the HTML layer's chunks, as libclamav writes it" {
    // Pages of the form `<html><body><script>v=1;v=1;...BEFORE|AFTER` with the split at byte
    // 8191 of the page, where the first chunk ends (the filler holds no whitespace); the
    // expected ends are libclamav's javascript file.
    const head = "<html><body><script>";
    const rest = "</script>x y</body></html>\n";
    const cases = [_]struct { []const u8, []const u8, []const u8 }{
        // The whitespace that starts a chunk is dropped from the HTML forms, not from a script.
        .{ "s=\"ab", " cd\";" ++ rest, "qqs=\"ab cd\";</script>" },
        .{ "var ab", " cd;" ++ rest, "qvar ab cd;</script>" },
        // Nor from the whitespace after its end tag.
        .{ "a=\"x</script>", "  y</body></html>\n", "qqa=\"x</script>  \"</script>" },
        // The lexer settles at the chunk's end what it waited on the next byte for.
        .{ "x=a\\", "u0041b;" ++ rest, "x=a u0041b;</script>" },
        .{ "s=\"a\\", "\"b\";" ++ rest, "s=\"a\\\"b\";</script>\"</script>" },
        // Bytes held as a possible end tag come before the boundary (`\\<` is an escape).
        .{ "s=\"a\\<", "/>b\";" ++ rest, "qs=\"a</>b\";</script>" },
        // A `</script` the chunk ends in waits for the next byte, past the dropped whitespace.
        .{ "a=\"x</script", "  y</body></html>\n", "qqqa=\"x</script  y</body></html> \"</script>" },
    };
    for (cases) |c| for ([_]usize{ 1, 4096, 1 << 20 }) |step| {
        var page: std.ArrayList(u8) = .empty;
        defer page.deinit(testing.allocator);
        try page.appendSlice(testing.allocator, head);
        const fill = 8191 - head.len - c[0].len;
        for (0..fill / 4) |_| try page.appendSlice(testing.allocator, "v=1;");
        for (0..fill % 4) |_| try page.append(testing.allocator, 'q');
        try page.appendSlice(testing.allocator, c[0]);
        try testing.expectEqual(@as(usize, 8191), page.items.len);
        try page.appendSlice(testing.allocator, c[1]);
        const got = try javascriptOf(page.items, step);
        defer testing.allocator.free(got);
        testing.expect(std.mem.endsWith(u8, got, c[2])) catch |e| {
            std.debug.print("case {s}|{s} step {d}: ...{s}\n", .{ c[0], c[1], step, got[got.len -| 40..] });
            return e;
        };
    };
}

test "the end of a script: the word the input ends in, the whitespace after the end tag" {
    const cases = [_][2][]const u8{
        .{ "<html><script>a=b", "<script>a=</script>" },
        .{ "<html><script>var a", "<script>var</script>" },
        .{ "<html><script>a=b.c", "<script>a=b.</script>" },
        .{ "<html><script>a=b</script", "<script>a=b</</script>" },
        .{ "<html><script>a \"b c", "<script>a\"b c\"</script>" },
        .{ "<html><script>a=b;", "<script>a=b;</script>" },
        // The whitespace after the end tag goes with the script, and a `>` right after it.
        .{ "<html><script>a=\"x</script>   b", "<script>a=\"x</script>   \"</script>" },
        .{ "<html><script>a=\"x</script  >b", "<script>a=\"x</script  \"</script>" },
    };
    for (cases) |c| {
        const got = try javascriptOf(c[0], 1 << 20);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(c[1], got);
    }
}
