//! Scan pipeline: sources, limits, scratch arenas, budgets, results, scan cache.
//! See docs/DESIGN.md for the design this module implements.

const std = @import("std");

pub const source = @import("source.zig");
pub const scratch = @import("scratch.zig");
pub const limits = @import("limits.zig");
pub const budget = @import("budget.zig");
pub const hashscan = @import("hashscan.zig");
pub const bodyscan = @import("bodyscan.zig");
pub const container = @import("container.zig");
pub const heuristics = @import("heuristics.zig");
pub const layerscan = @import("layerscan.zig");
pub const result = @import("result.zig");
pub const scan = @import("scan.zig");
pub const cache = @import("cache.zig");
pub const scan_cache = @import("scan_cache.zig");

test {
    _ = source;
    _ = scratch;
    _ = limits;
    _ = budget;
    _ = hashscan;
    _ = bodyscan;
    _ = container;
    _ = heuristics;
    _ = layerscan;
    _ = result;
    _ = scan;
    _ = cache;
    _ = scan_cache;
    _ = @import("testmix.zig");
    _ = @import("scan_test.zig");
}

test "a file scan's working set comes from scratch, not the heap" {
    // The pipeline's heap is the allocator it was made with, and the only one it holds. Once
    // it is made, that heap is swapped for one that counts every call, alloc, resize, remap and
    // free alike: a file read whole, a zip, a mail attachment and an HTML page's data URI (a
    // mail file of its own), and a root over 1 MiB that is mapped, are all scanned without a
    // call to it.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const eicar = @import("../compile/builtin.zig").eicar;
    const testmix = @import("testmix.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var c = Compiler.init(gpa);
        defer c.deinit();
        try c.addBuiltin();
        _ = try c.write(io, tmp.dir, "b.zavdb", .{ .db_version = 1 });
    }
    var engine = try scan.Engine.open(gpa, io, tmp.dir, "b.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const p = try scan.Pipeline.init(gpa, io, &engine);
    var heap: testmix.Counting = .{ .child = gpa };
    p.gpa = heap.allocator();
    defer {
        p.gpa = gpa;
        p.deinit();
    }
    p.spill_dir = tmp.dir;

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const zip = try testmix.storedZip(a, &.{ .{ "a.txt", "a member\n" }, .{ "eicar.com", eicar } });
    const b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(zip.len));
    _ = std.base64.standard.Encoder.encode(b64, zip);
    const mail = try std.mem.concat(a, u8, &.{ "From: a@example.org\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" ++
        "--B\r\nContent-Type: application/octet-stream; name=\"e.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", b64, "\r\n--B--\r\n" });
    const page = try std.mem.concat(a, u8, &.{ "<html><body><a href=\"data:application/zip;base64,", b64, "\">x</a></body></html>" });
    const pad = try a.alloc(u8, 3 * 512 * 1024);
    @memset(pad, 'p');
    const big = try testmix.storedZip(a, &.{ .{ "pad.bin", pad }, .{ "eicar.com", eicar } });
    for ([_]struct { name: []const u8, bytes: []const u8, path: []const u8 }{
        .{ .name = "eicar.com", .bytes = eicar, .path = "eicar.com" },
        .{ .name = "e.zip", .bytes = zip, .path = "e.zip/eicar.com" },
        .{ .name = "m.eml", .bytes = mail, .path = "m.eml/e.zip/eicar.com" },
        .{ .name = "p.html", .bytes = page, .path = "p.html/data/0/body/eicar.com" },
        .{ .name = "big.zip", .bytes = big, .path = "big.zip/eicar.com" },
    }) |case| {
        try tmp.dir.writeFile(io, .{ .sub_path = case.name, .data = case.bytes });
        const file = try tmp.dir.openFile(io, case.name, .{});
        defer file.close(io);
        const r = p.scanFile(file, try file.stat(io), case.name);
        try std.testing.expectEqual(result.Verdict.found, r.verdict);
        try std.testing.expectEqualStrings(case.path, r.pathText());
        try std.testing.expectEqual(@as(u64, 0), heap.calls);
    }
    try std.testing.expect(p.probe.root_mapped);
}
