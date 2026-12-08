//! Whole-run tests of the scan pipeline (engine/scan.zig) over the seeded mix in testmix.zig,
//! for P6.03's acceptance items 2, 3 and 5:
//!
//! - Zero heap once warm: after a warm-up, a scan calls neither the heap given to `Engine.open`
//!   and `Pipeline.init` nor `vm.reserve`, and every file mapping, spill file and scratch
//!   allocation it made is given back by the time its result is.
//! - Byte identity: the same objects in a shuffled order on a second pipeline, and on the
//!   seal-time reference (`Pipeline.fused` off), give the same `Result` byte for byte. A hashed
//!   payload of several feed blocks, alone and in containers, puts whole-file hashing in it.
//! - A bounded stack: the deepest nests, a `max_depth` chain, large HTML and JavaScript, and
//!   mail scan on a thread with a 256 KiB stack, with the results of the main thread.
//! - With no scan cache, or one that misses (P6.04), a file's result is `scanFile`'s byte for
//!   byte, whether the pipeline takes the stat itself (`scanFileStat`) or is given one, and
//!   asking the cache takes no heap.
//!
//! The mix is 10,000 objects in optimised builds (CI runs `zig build test -Doptimize=safe`)
//! and `debug_count` in Debug, where three passes of 10,000 take minutes.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const testing = std.testing;
const scan = @import("scan.zig");
const testmix = @import("testmix.zig");
const result_mod = @import("result.zig");
const source = @import("source.zig");
const layerscan = @import("layerscan.zig");
const scan_cache = @import("scan_cache.zig");
const rt_vm = @import("../rt/vm.zig");
const Compiler = @import("../compile/compiler.zig").Compiler;
const builtin_rules = @import("../compile/builtin.zig");
const fixtures = @import("../fmt/fixtures/fixtures.zig");
const mime = @import("../fmt/mime.zig");

const Pipeline = scan.Pipeline;
const Result = scan.Result;
const Engine = scan.Engine;

const debug_count = 1000;
const mix_count: usize = if (builtin.mode == .debug) debug_count else 10_000;
const warm_up = 100;
const seed: u64 = 0x7a61_765f_6d69_7801;
/// Stream children past this are spilled and mapped rather than held in scratch, so the mix
/// makes spill files too.
const spill_past: u64 = 192 * 1024;

const Counting = testmix.Counting;

/// The built-in signatures and the mix's, compiled into `dir` and opened with `gpa`.
fn mixEngine(gpa: std.mem.Allocator, dir: Io.Dir) !Engine {
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var c = Compiler.init(testing.allocator);
    defer c.deinit();
    try c.addBuiltin();
    for (try testmix.database(arena.allocator())) |f| try c.addFile(f[0], f[1]);
    _ = try c.write(io, dir, "mix.zavdb", .{ .db_version = 1 });
    return Engine.open(gpa, io, dir, "mix.zavdb", .{ .allow_unsigned = true });
}

/// A pipeline as the mix is scanned: no deadline, its own big-window pool, spills in `dir`.
fn mixPipeline(gpa: std.mem.Allocator, engine: *const Engine, dir: Io.Dir) !*Pipeline {
    const p = try Pipeline.init(gpa, testing.io, engine);
    p.limits = .{ .max_scan_time_ms = 0 };
    p.budget = null;
    p.spill_dir = dir;
    p.memory_child_max = spill_past;
    if (p.regex) |*rs| rs.setStepBudget(testmix.regex_steps);
    return p;
}

/// Scan `obj`: from memory, or a big one from a file in `dir`, which maps it.
fn scanObject(p: *Pipeline, dir: Io.Dir, obj: testmix.Object) !Result {
    if (!obj.big) return p.scanSource(.{ .memory = obj.bytes }, obj.name);
    const io = testing.io;
    try dir.writeFile(io, .{ .sub_path = obj.name, .data = obj.bytes });
    defer dir.deleteFile(io, obj.name) catch {};
    const file = try dir.openFile(io, obj.name, .{});
    defer file.close(io);
    return p.scanFile(file, try file.stat(io), obj.name);
}

fn same(a: *const Result, b: *const Result) bool {
    return std.mem.eql(u8, std.mem.asBytes(a), std.mem.asBytes(b));
}

/// Whether every byte of `r` past its name and path, and its reserved bytes, is zero.
fn zeroTails(r: *const Result) bool {
    return std.mem.allEqual(u8, r.name[r.name_len..], 0) and std.mem.allEqual(u8, r.path[r.path_len..], 0) and
        std.mem.allEqual(u8, &r.reserved, 0);
}

/// Counts of what failed, each printed the first few times.
const Failures = struct {
    counts: std.EnumArray(What, usize) = .initFill(0),

    const What = enum { heap, reserve, maps, spills, scratch, tails, environmental, shuffled, seal, unmapped, cached, inserted };

    fn note(f: *Failures, what: What, i: usize, r: *const Result, other: ?*const Result) void {
        const n = f.counts.getPtr(what);
        n.* += 1;
        if (n.* > 3) return;
        std.debug.print("mix {d} ({t}): {t} {s} {d}..{d} events {x} at {s}\n", .{ i, what, r.verdict, r.nameText(), r.offset, r.end, r.events, r.pathText() });
        if (other) |o| std.debug.print("  against {t} {s} {d}..{d} events {x} at {s}\n", .{ o.verdict, o.nameText(), o.offset, o.end, o.events, o.pathText() });
    }

    fn expectNone(f: *Failures) !void {
        var ok = true;
        var it = f.counts.iterator();
        while (it.next()) |e| if (e.value.* != 0) {
            std.debug.print("{t}: {d} objects\n", .{ e.key, e.value.* });
            ok = false;
        };
        if (!ok) return error.TestUnexpectedResult;
    }
};

test "the scan mix: no heap once warm, the same result in any order and on the seal-time path" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var heap: Counting = .{ .child = gpa };
    const counted = heap.allocator();
    var engine = try mixEngine(counted, tmp.dir);
    defer engine.close(counted);
    const a = try mixPipeline(counted, &engine, tmp.dir);
    defer a.deinit();
    const b = try mixPipeline(counted, &engine, tmp.dir);
    defer b.deinit();
    const seal = try mixPipeline(counted, &engine, tmp.dir);
    defer seal.deinit();
    seal.fused = false;

    const mix: testmix.Mix = .{ .seed = seed, .count = mix_count };
    const results = try gpa.alloc(Result, mix.count);
    defer gpa.free(results);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var failures: Failures = .{};

    // (a) One pass in order. Mappings and spills open before it (the database's mapping) are
    // all that is open after each object; scratch is back at the pipeline's base.
    const maps_open = rt_vm.counts.openMaps();
    const spills_open = source.Spill.counts.open();
    const spills_before = source.Spill.counts.created.load(.monotonic);
    const maps_before = rt_vm.counts.maps.load(.monotonic);
    var heap_warm: u64 = 0;
    var reserves_warm: u64 = 0;
    var found: usize = 0;
    var limited: usize = 0;
    var big: usize = 0;
    var with_events: usize = 0;
    var past_depth: usize = 0;
    // The long hashed payload found alone and in a container: fused hashing over blocks.
    var long_root: usize = 0;
    var long_nested: usize = 0;
    for (results, 0..) |*r, i| {
        if (i == warm_up) {
            heap_warm = heap.calls;
            reserves_warm = rt_vm.counts.reserves.load(.monotonic);
        }
        _ = arena.reset(.retain_capacity);
        const obj = try mix.object(arena.allocator(), i);
        r.* = try scanObject(a, tmp.dir, obj);
        if (i >= warm_up and heap.calls != heap_warm) {
            failures.note(.heap, i, r, null);
            heap_warm = heap.calls;
        }
        if (i >= warm_up and rt_vm.counts.reserves.load(.monotonic) != reserves_warm) {
            failures.note(.reserve, i, r, null);
            reserves_warm = rt_vm.counts.reserves.load(.monotonic);
        }
        if (rt_vm.counts.openMaps() != maps_open) failures.note(.maps, i, r, null);
        if (source.Spill.counts.open() != spills_open) failures.note(.spills, i, r, null);
        if (a.scratch.used() != a.base) failures.note(.scratch, i, r, null);
        if (!zeroTails(r)) failures.note(.tails, i, r, null);
        if (r.flags.environmental) failures.note(.environmental, i, r, null);
        if (obj.big) {
            big += 1;
            if (!a.probe.root_mapped) failures.note(.unmapped, i, r, null);
        }
        switch (r.verdict) {
            .found => found += 1,
            .limited => limited += 1,
            .clean => {},
        }
        if (r.events != 0) with_events += 1;
        if (r.hasEvent(.recursion)) past_depth += 1;
        if (std.mem.eql(u8, r.nameText(), "Mix.Hash.Long")) {
            if (r.depth == 0) long_root += 1 else long_nested += 1;
        }
    }
    const spills = source.Spill.counts.created.load(.monotonic) - spills_before;
    const maps = rt_vm.counts.maps.load(.monotonic) - maps_before;
    std.debug.print("scan mix: {d} objects ({d} over 1 MiB), {d} found, {d} limited, {d} with events, {d} nested past max_depth, {d} mappings, {d} spills, long hash {d} alone and {d} nested\n", .{
        mix.count, big, found, limited, with_events, past_depth, maps, spills, long_root, long_nested,
    });

    // (b) Again in a shuffled order on a second pipeline, and (c) on the seal-time path, in
    // order: byte for byte the same. A result that depended on time or other workers would be
    // left out, but this mix has none (counted above).
    const order = try gpa.alloc(usize, mix.count);
    defer gpa.free(order);
    for (order, 0..) |*o, i| o.* = i;
    var prng = std.Random.DefaultPrng.init(seed +% 1);
    prng.random().shuffle(usize, order);
    for (order) |i| {
        _ = arena.reset(.retain_capacity);
        const r = try scanObject(b, tmp.dir, try mix.object(arena.allocator(), i));
        if (!results[i].flags.environmental and !same(&results[i], &r)) failures.note(.shuffled, i, &r, &results[i]);
    }
    for (results, 0..) |*want, i| {
        _ = arena.reset(.retain_capacity);
        const r = try scanObject(seal, tmp.dir, try mix.object(arena.allocator(), i));
        if (!want.flags.environmental and !same(want, &r)) failures.note(.seal, i, &r, want);
    }
    try failures.expectNone();

    // The mix exercises what the asserts are about: detections and limits, mapped roots,
    // spilled children, and objects walked to `max_depth` with more below it.
    try testing.expect(found * 10 > mix.count);
    try testing.expect(limited > 0);
    try testing.expect(big > 0);
    try testing.expect(maps >= big);
    try testing.expect(spills > 0);
    try testing.expect(past_depth > 0);
    try testing.expect(long_root > 0);
    try testing.expect(long_nested > 0);
}

/// A scan cache that never hits, admits every miss and counts what it is asked and told.
const Missing = struct {
    probes: usize = 0,
    admits: usize = 0,
    inserts: usize = 0,

    fn cache(m: *Missing) scan_cache.Cache {
        return .{ .ctx = m, .probe = probe, .admit = admit, .insert = insert };
    }
    fn probe(ctx: *anyopaque, _: *const scan_cache.Query) bool {
        const m: *Missing = @ptrCast(@alignCast(ctx));
        m.probes += 1;
        return false;
    }
    fn admit(ctx: *anyopaque, _: Io.File, _: *const scan_cache.Query) bool {
        const m: *Missing = @ptrCast(@alignCast(ctx));
        m.admits += 1;
        return true;
    }
    fn insert(ctx: *anyopaque, _: *const scan_cache.Query) void {
        const m: *Missing = @ptrCast(@alignCast(ctx));
        m.inserts += 1;
    }
};

test "the mix from files, with no cache or one that misses: scanFile's result byte for byte, and no heap once warm" {
    // The first `debug_count` objects of the mix, each written to a file and scanned by
    // `scanFile`, then by `scanFileStat` with no cache, and by `scanFileCached` and
    // `scanFileStat` through a cache that misses (keys on every system: the `platform` seam).
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var heap: Counting = .{ .child = gpa };
    const counted = heap.allocator();
    var engine = try mixEngine(counted, tmp.dir);
    defer engine.close(counted);
    const p = try mixPipeline(counted, &engine, tmp.dir);
    defer p.deinit();
    p.seams.platform = true;
    const mix: testmix.Mix = .{ .seed = seed, .count = debug_count };
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var failures: Failures = .{};
    var m: Missing = .{};
    var heap_warm: u64 = 0;
    var insertable: usize = 0;
    var refused: usize = 0;
    var queried: usize = 0;
    for (0..mix.count) |i| {
        if (i == warm_up) heap_warm = heap.calls;
        _ = arena.reset(.retain_capacity);
        const obj = try mix.object(arena.allocator(), i);
        try tmp.dir.writeFile(io, .{ .sub_path = "obj", .data = obj.bytes });
        const file = try tmp.dir.openFile(io, "obj", .{});
        defer file.close(io);
        const st = try file.stat(io);
        const want = p.scanFile(file, st, obj.name);
        // Stated here rather than asked of `scan_cache.insertable`, so a wrong rule there
        // fails this test: clean, decided, no event, and not environmental (the file does not
        // change between the stats).
        const clean = want.verdict == .clean and want.limit == result_mod.no_limit and want.events == 0 and
            !want.flags.environmental;
        if (clean) insertable += 1;
        if (want.verdict == .clean and !clean) refused += 1;
        const probes = m.probes;
        const inserts = m.inserts;
        const got = [_]Result{
            try p.scanFileStat(file, obj.name, null),
            p.scanFileCached(file, st, obj.name, m.cache()),
            try p.scanFileStat(file, obj.name, m.cache()),
        };
        if (m.probes != probes) queried += 1;
        if (m.inserts - inserts != @as(usize, if (clean) 2 else 0)) failures.note(.inserted, i, &want, null);
        for (&got) |*r| if (!same(&want, r)) failures.note(.cached, i, r, &want);
        if (i >= warm_up and heap.calls != heap_warm) {
            failures.note(.heap, i, &want, null);
            heap_warm = heap.calls;
        }
    }
    try failures.expectNone();
    // Every object had a key, was asked about twice and admitted on each miss, and every clean
    // result with no event was inserted both times and nothing else was. Some clean results
    // raised an event, so the rule's event term is exercised and not only its verdict.
    try testing.expectEqual(mix.count, queried);
    try testing.expectEqual(2 * mix.count, m.probes);
    try testing.expectEqual(2 * mix.count, m.admits);
    try testing.expectEqual(2 * insertable, m.inserts);
    try testing.expect(insertable > 0 and insertable < mix.count);
    try testing.expect(refused > 0);
}

/// `bytes` inside `levels` containers, zip or stored gzip as `kinds` says per level (bit set:
/// gzip), innermost first.
fn nest(a: std.mem.Allocator, bytes: []const u8, levels: usize, kinds: u64) ![]u8 {
    var cur: []const u8 = bytes;
    for (0..levels) |l| {
        cur = if (kinds >> @intCast(l) & 1 != 0) try testmix.gzipStored(a, cur) else try testmix.storedZip(a, &.{.{ "n.bin", cur }});
    }
    return @constCast(cur);
}

/// Objects that make the deepest stacks: the 40-deep fixtures, `max_depth` chains, an HTML
/// page whose data URIs and scripts hold nests, a large script, mail, and the first objects of
/// the mix, with one big root scanned from a file.
fn stackSet(a: std.mem.Allocator) ![]testmix.Object {
    var out: std.ArrayList(testmix.Object) = .empty;
    const eicar = builtin_rules.eicar;
    for (fixtures.archives) |x| {
        if (std.mem.startsWith(u8, x.name, "deep-") or std.mem.startsWith(u8, x.name, "nested-") or std.mem.indexOf(u8, x.name, "zst") != null)
            try out.append(a, .{ .name = x.name, .bytes = x.bytes, .big = false });
    }
    // Text with the text-form probe, which only the innermost object's text form holds: the
    // stored containers around it show its raw bytes, which no signature matches.
    const leaf = "a text " ++ testmix.probe_text ++ " in a nest\n";
    for ([_]usize{ 8, 12, 16, 17, 18 }) |levels| {
        try out.append(a, .{ .name = "zips", .bytes = try nest(a, leaf, levels, 0), .big = false });
        try out.append(a, .{ .name = "mixed", .bytes = try nest(a, leaf, levels, 0x5555), .big = false });
    }
    // An HTML page of about 256 KiB: scripts, and data URIs holding nests.
    {
        var html: std.ArrayList(u8) = .empty;
        try html.appendSlice(a, "<html><body>\n");
        const inner = try nest(a, eicar, 6, 0x2a);
        const enc = std.base64.standard.Encoder;
        var n: usize = 0;
        while (html.items.len < 256 * 1024) : (n += 1) {
            try html.print(a, "<p>paragraph {d} of the page</p><script>var v{d} = {d}; function f{d}() {{ return v{d} + 1; }}</script>\n", .{ n, n, n, n, n });
            if (n % 64 == 0) {
                try html.appendSlice(a, "<a href=\"data:application/octet-stream;base64,");
                const dst = try html.addManyAsSlice(a, enc.calcSize(inner.len));
                _ = enc.encode(dst, inner);
                try html.appendSlice(a, "\">x</a>\n");
            }
        }
        try html.appendSlice(a, "</body></html>\n");
        try out.append(a, .{ .name = "page.html", .bytes = html.items, .big = false });
        // The same page five levels down.
        try out.append(a, .{ .name = "page.zip", .bytes = try nest(a, html.items, 5, 0b10110), .big = false });
    }
    // One script of about 200 KiB.
    {
        var js: std.ArrayList(u8) = .empty;
        try js.appendSlice(a, "<html><script>\n");
        var n: usize = 0;
        while (js.items.len < 200 * 1024) : (n += 1) try js.print(a, "var a{d} = \"{d}\" + unescape('%41%42') + String.fromCharCode(67);\n", .{ n, n });
        try js.appendSlice(a, "var " ++ testmix.probe_js ++ " = 1;\n</script></html>\n");
        try out.append(a, .{ .name = "script.html", .bytes = js.items, .big = false });
    }
    // Mail: the evasion samples, and one whose attachment is a nest.
    for (mime.evasion_bytes, mime.evasion_samples) |bytes, name| try out.append(a, .{ .name = name, .bytes = bytes, .big = false });
    {
        var mail: std.ArrayList(u8) = .empty;
        try mail.appendSlice(a, "From: a@example.org\r\nSubject: nest\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n" ++
            "--B\r\nContent-Type: application/octet-stream; name=\"n.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        const enc = std.base64.standard.Encoder;
        const inner = try nest(a, eicar, 6, 0b100101);
        const dst = try mail.addManyAsSlice(a, enc.calcSize(inner.len));
        _ = enc.encode(dst, inner);
        try mail.appendSlice(a, "\r\n--B--\r\n");
        try out.append(a, .{ .name = "nest.eml", .bytes = mail.items, .big = false });
        try out.append(a, .{ .name = "nest.eml.zip", .bytes = try nest(a, mail.items, 4, 0b1010), .big = false });
    }
    // A big root, mapped, holding a nest at its end.
    {
        const pad = try a.alloc(u8, 3 * 512 * 1024);
        @memset(pad, 'p');
        const tar = try testmix.ustar(a, &.{ .{ "pad.bin", pad }, .{ "n.zip", try nest(a, eicar, 6, 0b11) } });
        try out.append(a, .{ .name = "big.tar", .bytes = tar, .big = true });
    }
    // The first objects of the mix.
    const mix: testmix.Mix = .{ .seed = seed, .count = 60 };
    for (0..mix.count) |i| try out.append(a, try mix.object(a, i));
    return out.toOwnedSlice(a);
}

const StackRun = struct {
    p: *Pipeline,
    dir: Io.Dir,
    objects: []const testmix.Object,
    out: []Result,
    err: ?anyerror = null,

    fn run(r: *StackRun) void {
        for (r.objects, r.out) |obj, *res| res.* = scanObject(r.p, r.dir, obj) catch |err| {
            r.err = err;
            return;
        };
    }
};

/// The stack to ask for so a thread's code has `usable` bytes of it. glibc carves the thread's
/// static TLS out of the stack it is given and refuses a stack too small to hold it: std keeps a
/// 256 KiB signal stack in TLS (`std.options.signal_stack_size`), so a 256 KiB request cannot
/// start a thread at all. There the TLS, and room for glibc's own thread block, is added on top.
/// musl and Zig's own threads map TLS beside the stack, and macOS allocates it apart.
fn stackFor(usable: usize) usize {
    if (builtin.os.tag != .linux or !builtin.link_libc or !builtin.abi.isGnu()) return usable;
    var tls: usize = 0;
    std.posix.dl_iterate_phdr(&tls, error{Unused}, struct {
        fn add(info: *std.posix.dl_phdr_info, _: usize, total: *usize) error{Unused}!void {
            for (info.phdr[0..info.phnum]) |ph| if (ph.type == .TLS) {
                total.* += std.mem.alignForward(usize, ph.memsz, @max(ph.@"align", 1));
            };
        }
    }.add) catch unreachable;
    return usable + tls + 64 * 1024;
}

test "the deepest nests, large HTML and JavaScript, and mail scan on a 256 KiB stack" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try mixEngine(gpa, tmp.dir);
    defer engine.close(gpa);
    const p = try mixPipeline(gpa, &engine, tmp.dir);
    defer p.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const set = try stackSet(arena.allocator());
    const want = try gpa.alloc(Result, set.len);
    defer gpa.free(want);
    const got = try gpa.alloc(Result, set.len);
    defer gpa.free(got);
    var main: StackRun = .{ .p = p, .dir = tmp.dir, .objects = set, .out = want };
    main.run();
    if (main.err) |err| return err;
    var small: StackRun = .{ .p = p, .dir = tmp.dir, .objects = set, .out = got };
    const thread = try std.Thread.spawn(.{ .stack_size = stackFor(256 * 1024) }, StackRun.run, .{&small});
    thread.join();
    if (small.err) |err| return err;
    var found: usize = 0;
    var deepest: u8 = 0;
    for (set, want, got) |obj, *w, *g| {
        if (!same(w, g)) {
            std.debug.print("{s}: main {t} {s} at {s}, 256 KiB stack {t} {s} at {s}\n", .{ obj.name, w.verdict, w.nameText(), w.pathText(), g.verdict, g.nameText(), g.pathText() });
            return error.TestUnexpectedResult;
        }
        if (w.verdict == .found) found += 1;
        deepest = @max(deepest, w.depth);
    }
    try testing.expect(found > 10);
    try testing.expectEqual(@as(u8, layerscan.max_depth), deepest);
}

/// `text` with its top-level test blocks blanked out.
fn withoutTests(a: std.mem.Allocator, text: []const u8) ![]u8 {
    const out = try a.dupe(u8, text);
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, out, from, "\ntest ")) |at| {
        const end = if (std.mem.indexOfPos(u8, out, at, "\n}\n")) |e| e + 2 else out.len;
        @memset(out[at + 1 .. end], ' ');
        from = end;
    }
    return out;
}

test "the scan path names no process-wide heap" {
    // The zero-heap checks count the heap a pipeline is given and `vm.reserve`. A process-wide
    // allocator would get past both, so the code `engine/scan.zig` reaches through its imports,
    // test blocks aside, must not name one. The tree is read from the build root, which is
    // where `zig build test` runs the tests.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const forbidden = [_][]const u8{ "page_allocator", "smp_allocator", "c_allocator", "wasm_allocator", "DebugAllocator", "GeneralPurposeAllocator" };
    var files: std.StringArrayHashMapUnmanaged(void) = .empty;
    try files.put(a, "src/engine/scan.zig", {});
    var bad: usize = 0;
    var i: usize = 0;
    while (i < files.count()) : (i += 1) {
        const path = files.keys()[i];
        const text = Io.Dir.cwd().readFileAlloc(testing.io, path, a, .limited(8 * 1024 * 1024)) catch |err| {
            std.debug.print("{s}: {t} (the tests run from the build root)\n", .{ path, err });
            return err;
        };
        const code = try withoutTests(a, text);
        for (forbidden) |f| if (std.mem.indexOf(u8, code, f) != null) {
            std.debug.print("{s} names {s}\n", .{ path, f });
            bad += 1;
        };
        var from: usize = 0;
        while (std.mem.indexOfPos(u8, code, from, "@import(\"")) |at| {
            const start = at + "@import(\"".len;
            const end = std.mem.indexOfScalarPos(u8, code, start, '"') orelse break;
            from = end;
            const name = code[start..end];
            if (!std.mem.endsWith(u8, name, ".zig")) continue;
            const dir = std.fs.path.dirnamePosix(path) orelse ".";
            try files.put(a, try std.fs.path.resolvePosix(a, &.{ dir, name }), {});
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
    // The walk reached the decoders and the matcher, not just the engine.
    try testing.expect(files.contains("src/fmt/decode.zig"));
    try testing.expect(files.contains("src/match/stage1.zig"));
}
