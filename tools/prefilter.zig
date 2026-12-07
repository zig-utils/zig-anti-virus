//! Prefilter census and measurements against a compiled database and benign corpora
//! (bench/corpus, fetched by `bun bench/fetch.ts`). Single-threaded: every rate is per core.
//!
//!   zig build prefilter -Doptimize=ReleaseFast -- census <db>
//!       partitions: filter sizes and loads, atom table sizes, programs by tier and target
//!   zig build prefilter -Doptimize=ReleaseFast -- scan <db> <dir>... [--reference] [--limit N]
//!       the body scan over every file: MB/s, candidates, probes and verifies per MB, detections
//!   zig build prefilter -Doptimize=ReleaseFast -- stages <db> <dir>...
//!       stage one alone, and stages one and two (no verify), per partition the files use
//!   zig build prefilter -Doptimize=ReleaseFast -- diff <db> <dir>... [--limit N]
//!       prefiltered against reference verdicts, file by file
//!   zig build prefilter -Doptimize=ReleaseFast -- deferral-diff <db> <no-defer-db> <dir>...
//!       compare first raw-body verdicts under both compiled prefilters; a file the non-deferred
//!       build leaves limited is rescanned without the verify-count and per-file step caps
//!   zig build prefilter -Doptimize=ReleaseFast -- prefix <db> <dir>...
//!       E3: candidates per MB with 3-byte prefixes (ClamAV's Aho-Corasick depth) against atoms
//!   zig build prefilter -Doptimize=ReleaseFast -- ac <db> <dir>... [--partition N] [--rounds N]
//!       [--keys window|anchor] [--shallow-depth N] [--shallow-kib N]
//!       E2: zig-regex's Aho-Corasick as stage one over one partition's keys (default target 1)
//!   zig build prefilter -Doptimize=ReleaseFast -- teddy <db> <dir>... [--partition N] [--rounds N]
//!       E2: zig-regex's Teddy over the stride-one grams, against the stride-one gate
//!   zig build prefilter -Doptimize=ReleaseFast -- dac <db> <dir>... [--partition N] [--rounds N]
//!       [--keys window|anchor] [--depth N]
//!       E2: a double-array Aho-Corasick prototype, its trie cut at depth N (default 4, 0: none)
//!   zig build prefilter -Doptimize=ReleaseFast -- fdr <db> <dir>... [--partition N] [--rounds N]
//!       [--domain N]
//!       E2: an FDR-style shift-or prototype over the window keys, 8 to 16 domain bits
const std = @import("std");
const builtin = @import("builtin");
const zav = @import("zav");
const prog = zav.match.prog;
const pf = zav.match.prefilter;
const bodyscan = zav.engine.bodyscan;
const vm = zav.match.verify_vm;
const ir = zav.compile.ir;

/// `--partition N`: type every file as target N (E2 measures the PE partition over all of B1).
var force_partition: ?u8 = null;
/// `planted --record N`: only logical signature record N.
var planted_record: ?usize = null;
/// `worst --max-ms X`: exit 1 when an input takes longer than X ms per MB (the E4 pass line).
var worst_max_ms: f64 = std.math.inf(f64);
/// `worst --max-ratio X`: exit 1 when an input's ms per MB exceeds X times a plain stage-one
/// pass over the same bytes on the same machine (the E4 pass line, machine-relative).
var worst_max_ratio: f64 = std.math.inf(f64);
/// `--verify-per-kib N`: the verify count budget per KiB (vm.Budget.verify_per_kib) in `worst`.
var verify_per_kib: u64 = (vm.Budget{}).verify_per_kib;
/// `--rounds N`: best of N passes in `stages` (a loaded machine needs more than three), and of
/// N scans per file in `scan` (default 1 there).
var rounds: usize = 3;
/// `--regex-steps N`: a PCRE step budget per search (0: none). Without it the scanner's own
/// defaults apply, as in production (engine/layerscan.zig): no budget for the linear engine,
/// zig-regex's default for the backtracking one. The tools used to set 2^20 for both, which
/// stopped any search that had to read a file larger than 1 MiB.
var regex_steps: ?u64 = null;
var rounds_set = false;
/// `ac|dac --keys anchor`: key each program by its whole anchor literal (ClamAV-like) instead
/// of the atom window stage one holds (`--keys window`, the default).
var ac_anchor_keys = false;
/// `ac --shallow-depth N --shallow-kib N`: the sparse layout's complete rows.
var ac_options: zav.regex.literals.aho_corasick.Options = .{};

const Corpus = struct {
    paths: std.ArrayList([]const u8) = .empty,
    bytes: u64 = 0,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 3) return usage();
    const cmd = args[1];
    if (std.mem.eql(u8, cmd, "compile")) return compileVariant(gpa, io, args[2..]);
    const database = try zav.db.reader.open(io, std.Io.Dir.cwd(), args[2], .{ .allow_unsigned = true });
    defer database.close();
    index_db = database;
    var index = try bodyscan.BodyIndex.load(database);
    if (std.mem.eql(u8, cmd, "deferral-diff")) {
        if (args.len < 5) return error.MissingDeferralInputs;
        return deferralDiff(gpa, arena, io, database, &index, args[3], args[4..]);
    }

    var dirs: std.ArrayList([]const u8) = .empty;
    var reference = false;
    var limit: usize = std.math.maxInt(usize);
    var i: usize = 3;
    force_partition = null;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--reference")) {
            reference = true;
        } else if (std.mem.eql(u8, args[i], "--rounds")) {
            i += 1;
            rounds = try std.fmt.parseInt(usize, args[i], 10);
            rounds_set = true;
        } else if (std.mem.eql(u8, args[i], "--verify-per-kib")) {
            i += 1;
            verify_per_kib = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--max-ratio")) {
            i += 1;
            worst_max_ratio = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, args[i], "--max-ms")) {
            i += 1;
            worst_max_ms = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, args[i], "--detect-pua")) {
            // Report PUA signatures (.ndu, .ldu, ...), as clamscan --detect-pua=yes does.
            index.detect_pua = true;
        } else if (std.mem.eql(u8, args[i], "--regex-steps")) {
            i += 1;
            regex_steps = try std.fmt.parseInt(u64, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--record")) {
            i += 1;
            planted_record = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--partition")) {
            i += 1;
            force_partition = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--keys")) {
            i += 1;
            if (std.mem.eql(u8, args[i], "anchor")) {
                ac_anchor_keys = true;
            } else if (std.mem.eql(u8, args[i], "window")) {
                ac_anchor_keys = false;
            } else {
                std.debug.print("--keys takes window or anchor, not '{s}'\n", .{args[i]});
                return error.BadKeys;
            }
        } else if (std.mem.eql(u8, args[i], "--depth")) {
            i += 1;
            da_depth = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--domain")) {
            i += 1;
            const bits = try std.fmt.parseInt(u5, args[i], 10);
            if (bits < 8 or bits > 16) {
                std.debug.print("--domain takes 8 to 16 bits, not {d}\n", .{bits});
                return error.BadDomain;
            }
            fdr_domain = bits;
        } else if (std.mem.eql(u8, args[i], "--shallow-depth")) {
            i += 1;
            ac_options.shallow_depth = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--shallow-kib")) {
            i += 1;
            ac_options.shallow_max_bytes = 1024 * try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--limit")) {
            i += 1;
            limit = try std.fmt.parseInt(usize, args[i], 10);
        } else try dirs.append(arena, args[i]);
    }
    var corpus: Corpus = .{};
    if (!std.mem.eql(u8, cmd, "show") and !std.mem.eql(u8, cmd, "gated") and !std.mem.eql(u8, cmd, "rec") and !std.mem.eql(u8, cmd, "short") and !std.mem.eql(u8, cmd, "vmprog") and !std.mem.eql(u8, cmd, "planted") and !std.mem.eql(u8, cmd, "worst")) for (dirs.items) |d| try list(io, arena, d, &corpus, limit);

    if (std.mem.eql(u8, cmd, "census")) return census(database, index);
    if (std.mem.eql(u8, cmd, "tierd")) return tierD(gpa, index);
    if (std.mem.eql(u8, cmd, "short")) {
        if (dirs.items.len > 1) hot_key = @byteSwap(try std.fmt.parseInt(u16, dirs.items[1], 16));
        return shortAtoms(gpa, index, if (dirs.items.len > 0) try std.fmt.parseInt(u8, dirs.items[0], 10) else 1);
    }
    if (std.mem.eql(u8, cmd, "scan")) {
        if (!rounds_set) rounds = 1;
        return scan(gpa, io, index, corpus, if (reference) .reference else .auto);
    }
    if (std.mem.eql(u8, cmd, "stages")) return stages(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "diff")) return diff(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "resolve")) return resolve(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "prefix")) return prefix(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "ac") or std.mem.eql(u8, cmd, "teddy") or std.mem.eql(u8, cmd, "dac") or std.mem.eql(u8, cmd, "fdr")) {
        if (!rounds_set) rounds = 5;
        if (std.mem.eql(u8, cmd, "teddy")) return teddyStage(gpa, io, index, corpus);
        if (std.mem.eql(u8, cmd, "dac")) return doubleArray(gpa, io, index, corpus);
        if (std.mem.eql(u8, cmd, "fdr")) return fdrStage(gpa, io, index, corpus);
        return ahoCorasick(gpa, io, index, corpus);
    }
    if (std.mem.eql(u8, cmd, "top")) return top(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "grams")) return grams(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "kernel")) return kernelDiff(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "stage2")) return stage2Split(gpa, io, index, corpus);
    if (std.mem.eql(u8, cmd, "planted")) return planted(gpa, io, index, limit);
    if (std.mem.eql(u8, cmd, "worst")) return worst(gpa, io, index);
    if (std.mem.eql(u8, cmd, "vmprog")) {
        // vmprog <db> <prog> <file>: verify one program at every anchor occurrence, with one
        // memo for the whole file, and report steps and time.
        const k = try std.fmt.parseInt(usize, dirs.items[0], 10);
        const p = index.programs.?.get(k);
        const data = try std.Io.Dir.cwd().readFileAlloc(io, dirs.items[1], gpa, .limited(1 << 31));
        defer gpa.free(data);
        var budget: vm.Budget = .{ .per_file = 1 << 40, .per_verify = if (dirs.items.len > 2) try std.fmt.parseInt(u32, dirs.items[2], 10) else 4096 };
        var memo: vm.Memo = undefined;
        memo.prepare(p.header.part_count);
        const lit = p.pattern.bytes(p.pattern.ops[p.header.anchor_op]);
        var n: usize = 0;
        var hits: usize = 0;
        var exhausted: usize = 0;
        const t = now(io);
        var pos: usize = 0;
        while (std.mem.indexOfPos(u8, data, pos, lit)) |at| : (pos = at + 1) {
            if (at < p.header.anchor_delta) continue;
            n += 1;
            const w = vm.startWindow(p.offset(), .{ .size = data.len }).?;
            const before = budget.used;
            if (vm.verifyMemo(p, data, w, at - p.header.anchor_delta, &budget, &memo)) |m| {
                if (m != null) hits += 1;
            } else |_| exhausted += 1;
            if (n <= 5) std.debug.print("  candidate at {d}: {d} steps\n", .{ at, budget.used - before });
        }
        std.debug.print("{d} candidates, {d} matches, {d} exhausted, {d} steps, {d:.1} ms\n", .{ n, hits, exhausted, budget.used, @as(f64, @floatFromInt(nsSince(io, t))) / 1e6 });
        return;
    }
    if (std.mem.eql(u8, cmd, "rec")) {
        // rec <db> <record>: the programs of one logical signature.
        const rec = index.ldb.?.records[try std.fmt.parseInt(usize, dirs.items[0], 10)];
        var buf: [4096]u8 = undefined;
        for (rec.prog_first..rec.prog_first + rec.prog_count) |k| {
            const p = index.programs.?.get(k);
            var wr: std.Io.Writer = .fixed(&buf);
            zav.compile.hexsig.format(p.pattern, &wr) catch {};
            std.debug.print("prog {d} sub {d} t{d} flags {x} anchor op {d}: {s}\n", .{ k, p.header.subsig, p.header.target, p.header.flags, p.header.anchor_op, wr.buffered() });
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "gated")) {
        // gated <db>: the PE partition's entries of the stride-one filters, by gram length.
        const part = index.partitionFor(1).?;
        var counts: [5]usize = @splat(0);
        for (part.entries) |e| {
            const tg = e.flags >> pf.entry_target_shift;
            if (e.stride != 1 or !(tg == 0 or tg == 1)) continue;
            counts[e.q] += 1;
            if (e.q == 2) std.debug.print("q2 prog {d} target {d} back {d} window at {d} mask {x}\n", .{ e.prog, tg, e.back, e.rel, e.mask });
        }
        std.debug.print("stride-one entries: q4 {d}, q3 {d}, q2 {d}\n", .{ counts[4], counts[3], counts[2] });
        for (part.short) |k| {
            var buf: [4096]u8 = undefined;
            var wr: std.Io.Writer = .fixed(&buf);
            zav.compile.hexsig.format(index.programs.?.get(k).pattern, &wr) catch {};
            std.debug.print("no atom: prog {d}: {s}\n", .{ k, wr.buffered() });
        }
        var firsts: [3][256]u32 = @splat(@splat(0));
        for (part.slots) |sl| {
            if (sl.first == pf.empty_slot) continue;
            var e = sl.first;
            while (true) : (e += 1) {
                const en = part.entries[e];
                const tg = en.flags >> pf.entry_target_shift;
                if (en.stride == 1 and (tg == 0 or tg == 1)) {
                    firsts[en.q - 2][sl.key & 0xff] += 1;
                    if (en.q == 2) std.debug.print("q2 key {x:0>4}\n", .{@byteSwap(@as(u16, @truncate(sl.key)))});
                }
                if (en.flags & pf.entry_last != 0) break;
            }
        }
        for (firsts, 2..) |f, qq| {
            var n: usize = 0;
            for (f) |c| n += @intFromBool(c > 0);
            std.debug.print("q{d}: {d} distinct first bytes\n", .{ qq, n });
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "show")) {
        // show <db> <prog index>...: print programs.
        var buf: [4096]u8 = undefined;
        for (dirs.items) |a| {
            const k = try std.fmt.parseInt(usize, a, 10);
            const p = index.programs.?.get(k);
            var wr: std.Io.Writer = .fixed(&buf);
            zav.compile.hexsig.format(p.pattern, &wr) catch {};
            std.debug.print("prog {d}: {any}\n  {s}\n", .{ k, p.header, wr.buffered() });
        }
        return;
    }
    return usage();
}

/// compile <out.zavdb> <cvd>... [--prefix] [--no-defer] [--strides 8,4] [--gate-ns X]
/// [--penalty-scale X]: a database with atom selection varied, for E2 and E3 (prefix
/// selection; no deferral; other sampled strides; the gate cost; the stride penalties scaled).
fn compileVariant(gpa: std.mem.Allocator, io: std.Io, args: []const []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const tmp = try std.fmt.allocPrint(gpa, "{s}.spill", .{args[0]});
    defer gpa.free(tmp);
    try cwd.createDirPath(io, tmp);
    defer cwd.deleteTree(io, tmp) catch {};
    var spill_dir = try cwd.openDir(io, tmp, .{});
    defer spill_dir.close(io);
    var spill = zav.compile.spill.Spill.init(io, spill_dir);
    var c = zav.compile.compiler.Compiler.initOptions(gpa, .{ .spill = &spill });
    defer c.deinit();
    for (args[1..]) |a| if (std.mem.endsWith(u8, a, ".cvd")) try c.preloadIgnores(io, cwd, a, .{ .kind = .cvd, .allow_unverified = true });
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--prefix")) {
            c.atom_costs.prefix = true;
        } else if (std.mem.eql(u8, a, "--no-defer")) {
            c.atom_costs.no_defer = true;
        } else if (std.mem.eql(u8, a, "--max-chain")) {
            i += 1;
            c.crowd.max_chain = try std.fmt.parseInt(u32, args[i], 10);
            if (c.crowd.max_chain == 0) c.crowd.max_chain = std.math.maxInt(u32);
        } else if (std.mem.eql(u8, a, "--no-q2")) {
            c.atom_costs.q2_penalty = std.math.inf(f64);
        } else if (std.mem.eql(u8, a, "--no-text")) {
            c.atom_costs.text = false;
        } else if (std.mem.eql(u8, a, "--gate-ns")) {
            i += 1;
            c.atom_costs.gate_ns = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, a, "--strides")) {
            // --strides 8,4: the sampled strides windows may use (the previous design's tiers).
            i += 1;
            var picked: std.ArrayList(u8) = .empty;
            var it = std.mem.splitScalar(u8, args[i], ',');
            while (it.next()) |x| try picked.append(gpa, try std.fmt.parseInt(u8, x, 10));
            c.atom_costs.sampled = picked.items;
        } else if (std.mem.eql(u8, a, "--penalty-scale")) {
            i += 1;
            const k = try std.fmt.parseFloat(f64, args[i]);
            for (&c.atom_costs.stride_penalty) |*x| x.* *= k;
            c.atom_costs.q3_penalty *= k;
            c.atom_costs.q2_penalty *= k;
        }
    }
    for (args[1..]) |a| {
        if (std.mem.endsWith(u8, a, ".cvd")) {
            _ = try c.addContainer(io, cwd, a, .{ .kind = .cvd, .allow_unverified = true });
        } else if (std.mem.endsWith(u8, a, ".ldb") or std.mem.endsWith(u8, a, ".ndb") or
            std.mem.endsWith(u8, a, ".hdb") or std.mem.endsWith(u8, a, ".hsb") or
            std.mem.endsWith(u8, a, ".yar") or std.mem.endsWith(u8, a, ".yara"))
        {
            const text = try cwd.readFileAlloc(io, a, gpa, .limited(64 * 1024 * 1024));
            defer gpa.free(text);
            try c.addFile(a, text);
        }
    }
    try c.addBuiltin();
    const summary = try c.write(io, cwd, args[0], .{ .db_version = 1 });
    std.debug.print("{s}: {d} programs\n", .{ args[0], summary.programs });
    var buf: [1024]u8 = undefined;
    var w = std.debug.lockStderr(&buf).terminal().writer;
    defer std.debug.unlockStderr();
    try c.histogram.render(w);
    try w.flush();
}

fn usage() void {
    std.debug.print("usage: prefilter census|scan|stages|diff|prefix|ac|teddy|dac|fdr <db> [dir...] [--reference] [--limit N]\n", .{});
    std.debug.print("       prefilter deferral-diff <db> <no-defer-db> <dir>...\n", .{});
}

fn list(io: std.Io, arena: std.mem.Allocator, dir_path: []const u8, corpus: *Corpus, limit: usize) !void {
    var dir = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    var it = dir.iterate();
    while (try it.next(io)) |e| if (e.kind == .file) try names.append(arena, try arena.dupe(u8, e.name));
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    for (names.items[0..@min(names.items.len, limit)]) |n| {
        const p = try std.fs.path.join(arena, &.{ dir_path, n });
        const st = try std.Io.Dir.cwd().statFile(io, p, .{});
        corpus.bytes += st.size;
        try corpus.paths.append(arena, p);
    }
}

/// ClamAV target type from the first bytes (enough for benchmarks; the engine has the real
/// file-type pipeline).
fn targetOf(data: []const u8) u8 {
    if (force_partition) |p| return p;
    if (data.len >= 2 and data[0] == 'M' and data[1] == 'Z') return 1;
    if (data.len >= 4 and std.mem.eql(u8, data[0..4], "\x7fELF")) return 6;
    if (data.len >= 4) {
        const m = std.mem.readInt(u32, data[0..4], .little);
        if (m == 0xfeedface or m == 0xfeedfacf or m == 0xcafebabe or m == 0xbebafeca) return 9;
    }
    if (data.len >= 8 and std.mem.eql(u8, data[0..8], "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) return 2;
    if (data.len >= 5 and std.mem.eql(u8, data[0..5], "%PDF-")) return 10;
    return 0;
}

fn now(io: std.Io) std.Io.Timestamp {
    return std.Io.Clock.awake.now(io);
}

fn nsSince(io: std.Io, t: std.Io.Timestamp) u64 {
    return @intCast(t.durationTo(now(io)).toNanoseconds());
}

const Worker = struct {
    scratch: []u8,
    fba: std.heap.FixedBufferAllocator,
    state: zav.match.logical.State,
    regex_scratch: zav.match.regex_pool.Scratch,
    scan: *bodyscan.Scratch,

    fn init(gpa: std.mem.Allocator, index: *const bodyscan.BodyIndex) !*Worker {
        const w = try gpa.create(Worker);
        errdefer gpa.destroy(w);
        w.scratch = try gpa.alloc(u8, 64 * 1024 * 1024);
        errdefer gpa.free(w.scratch);
        w.fba = .init(w.scratch);
        w.state = try .init(w.fba.allocator());
        w.scan = try w.fba.allocator().create(bodyscan.Scratch);
        if (index.regexes) |pool| {
            const mem = try w.fba.allocator().alignedAlloc(u8, .@"8", pool.scratchBytes(256));
            w.regex_scratch = try .initBuffer(mem, pool, 256);
            if (regex_steps) |steps| {
                w.regex_scratch.setStepBudget(if (steps == 0) std.math.maxInt(u64) else steps);
                if (steps == 0) w.regex_scratch.linear.step_budget = null;
            }
            w.state.regex_scratch = &w.regex_scratch;
        }
        return w;
    }

    fn deinit(w: *Worker, gpa: std.mem.Allocator) void {
        gpa.free(w.scratch);
        gpa.destroy(w);
    }
};

fn scanOne(index: *const bodyscan.BodyIndex, w: *Worker, data: []const u8, mode: bodyscan.Mode, stats: ?*pf.Stats) !bodyscan.Verdict {
    return scanBody(index, w, data, .{ .info = .{ .size = data.len }, .target = targetOf(data) }, mode, stats);
}

fn scanBody(index: *const bodyscan.BodyIndex, w: *Worker, data: []const u8, file: bodyscan.File, mode: bodyscan.Mode, stats: ?*pf.Stats) !bodyscan.Verdict {
    return scanBodyBudget(index, w, data, file, mode, stats, .{});
}

fn scanBodyBudget(index: *const bodyscan.BodyIndex, w: *Worker, data: []const u8, file: bodyscan.File, mode: bodyscan.Mode, stats: ?*pf.Stats, start: vm.Budget) !bodyscan.Verdict {
    w.state.reset();
    var budget = start;
    var tracker = zav.engine.limits.Tracker.init(.{});
    return bodyscan.scanBufferScratch(index, data, file, &budget, &tracker, &w.state, mode, stats, w.scan);
}

fn scan(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus, mode: bodyscan.Mode) !void {
    const w = try Worker.init(gpa, &index);
    var stats: pf.Stats = .{};
    var ns: u64 = 0;
    var infected: usize = 0;
    var limited: usize = 0;
    var slowest: struct { ns: u64 = 0, path: []const u8 = "", size: usize = 0 } = .{};
    var densest: struct { per_kib: f64 = 0, path: []const u8 = "", size: usize = 0 } = .{};
    var verifies_before: u64 = 0;
    var name_buf: [512]u8 = undefined;
    const names = try zav.engine.hashscan.HashIndex.load(index_db);
    // With --rounds N each file is scanned N times and its fastest scan counts (counters and
    // verdicts from the last).
    for (corpus.paths.items) |p| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(data);
        var dt: u64 = std.math.maxInt(u64);
        var verdict: bodyscan.Verdict = undefined;
        for (0..rounds) |r| {
            const before = stats;
            const t = now(io);
            verdict = try scanOne(&index, w, data, mode, &stats);
            dt = @min(dt, nsSince(io, t));
            if (r + 1 < rounds) stats = before;
        }
        ns += dt;
        if (dt > slowest.ns) slowest = .{ .ns = dt, .path = p, .size = data.len };
        // Densest file by verifies and by verify steps per KiB (files of 4 KiB or more).
        if (data.len >= 4096) {
            const kib = @as(f64, @floatFromInt(data.len)) / 1024;
            const v = @as(f64, @floatFromInt(stats.verifies - verifies_before)) / kib;
            if (v > densest.per_kib) densest = .{ .per_kib = v, .path = p, .size = data.len };
        }
        verifies_before = stats.verifies;
        switch (verdict) {
            .clean => {},
            .infected => |d| {
                infected += 1;
                const name = if (names.meta) |m| m.name(d.sig, &name_buf) catch "?" else "?";
                std.debug.print("FOUND {s} {s}\n", .{ p, name });
            },
            .limited => |e| {
                limited += 1;
                std.debug.print("LIMITED {s} {t}\n", .{ p, e });
            },
        }
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    const secs = @as(f64, @floatFromInt(ns)) / 1e9;
    std.debug.print("{d} files, {d:.1} MB, {d:.3} s, {d:.1} MB/s per core ({t}); {d} detected, {d} limited\n", .{ corpus.paths.items.len, mb, secs, mb / secs, mode, infected, limited });
    std.debug.print("per MB: {d:.1} candidates, {d:.1} probes, {d:.1} verifies, {d:.2} deferred programs searched\n", .{
        @as(f64, @floatFromInt(stats.candidates)) / mb,
        @as(f64, @floatFromInt(stats.probes)) / mb,
        @as(f64, @floatFromInt(stats.verifies)) / mb,
        @as(f64, @floatFromInt(stats.deferred)) / mb,
    });
    std.debug.print("deferred pass: {d} runs over {d} files, {d:.1} probes and {d:.1} verifies per MB\n", .{ stats.deferred_runs, corpus.paths.items.len, @as(f64, @floatFromInt(stats.deferred_probes)) / mb, @as(f64, @floatFromInt(stats.deferred_verifies)) / mb });
    for (stats.by_kind, [_][]const u8{ "stride 8", "stride 4", "stride 3", "stride 2", "stride 1", "3-gram", "2-gram" }) |k, name| {
        std.debug.print("  {s:<9} per MB: {d:>9.1} candidates {d:>9.1} probes {d:>8.1} verifies\n", .{ name, @as(f64, @floatFromInt(k.candidates)) / mb, @as(f64, @floatFromInt(k.probes)) / mb, @as(f64, @floatFromInt(k.verifies)) / mb });
    }
    std.debug.print("densest: {s} ({d} bytes) {d:.1} verifies per KiB\n", .{ densest.path, densest.size, densest.per_kib });
    std.debug.print("slowest: {s} ({d} bytes) {d:.2} ms\n", .{ slowest.path, slowest.size, @as(f64, @floatFromInt(slowest.ns)) / 1e6 });
}

var index_db: zav.db.reader.Database = undefined;

const CountSink = struct {
    n: u64 = 0,
    pub fn candidate(s: *CountSink, prog_index: u32, anchor_start: usize) bool {
        s.n +%= prog_index +% anchor_start;
        return true;
    }
};

/// Stage two alone over recorded stage-one candidates, split into its parts: the slot probes
/// only, then probes and chain walks (the production stage two).
fn stage2Split(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var datas: std.ArrayList([]u8) = .empty;
    defer {
        for (datas.items) |d| gpa.free(d);
        datas.deinit(gpa);
    }
    for (corpus.paths.items) |p| try datas.append(gpa, try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31)));
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    var ring: [pf.ring_len]pf.Candidate = undefined;
    var cands: std.ArrayList(pf.Candidate) = .empty;
    defer cands.deinit(gpa);
    var ends: std.ArrayList(usize) = .empty;
    defer ends.deinit(gpa);
    for (datas.items) |d| {
        const part = index.partitionFor(targetOf(d)) orelse {
            try ends.append(gpa, cands.items.len);
            continue;
        };
        var pos: usize = 0;
        while (pos < d.len) {
            const n, const next = pf.stage1(part, d, pos, d.len, &ring);
            try cands.appendSlice(gpa, ring[0..n]);
            pos = next;
        }
        try ends.append(gpa, cands.items.len);
    }
    var best_probe: u64 = std.math.maxInt(u64);
    var best_full: u64 = std.math.maxInt(u64);
    var sum: u64 = 0;
    for (0..rounds) |_| {
        var t = now(io);
        var start: usize = 0;
        for (datas.items, ends.items) |d, end| {
            defer start = end;
            const part = index.partitionFor(targetOf(d)) orelse continue;
            for (cands.items[start..end]) |c| {
                const f = part.filters[c.filter];
                var k: usize = 0;
                while (k < f.stride and k <= c.pos) : (k += 1) {
                    const at = c.pos - k;
                    if (at + 4 > d.len) continue;
                    const key = switch (f.q) {
                        4 => pf.load4(d, at),
                        3 => pf.load4(d, at) & 0xff_ffff,
                        else => pf.load4(d, at) & 0xffff,
                    };
                    sum +%= part.lookup(key) orelse 0;
                }
            }
        }
        best_probe = @min(best_probe, nsSince(io, t));
        t = now(io);
        var sink: CountSink = .{};
        start = 0;
        for (datas.items, ends.items) |d, end| {
            defer start = end;
            const part = index.partitionFor(targetOf(d)) orelse continue;
            _ = pf.stage2(part, d, cands.items[start..end], &sink, null);
        }
        best_full = @min(best_full, nsSince(io, t));
        sum +%= sink.n;
    }
    std.mem.doNotOptimizeAway(sum);
    {
        // Which grams the stride-3 candidates sit on.
        var counts: std.AutoHashMapUnmanaged(u32, u32) = .empty;
        defer counts.deinit(gpa);
        var start: usize = 0;
        var s3: u64 = 0;
        for (datas.items, ends.items) |d, end| {
            defer start = end;
            const part = index.partitionFor(targetOf(d)) orelse continue;
            for (cands.items[start..end]) |c| {
                if (part.filters[c.filter].stride != 3 or c.pos + 4 > d.len) continue;
                s3 += 1;
                const gop = try counts.getOrPut(gpa, pf.load4(d, c.pos));
                if (!gop.found_existing) gop.value_ptr.* = 0;
                gop.value_ptr.* += 1;
            }
        }
        var vals: std.ArrayList(u32) = .empty;
        defer vals.deinit(gpa);
        var it = counts.valueIterator();
        while (it.next()) |v| try vals.append(gpa, v.*);
        std.mem.sort(u32, vals.items, {}, std.sort.desc(u32));
        var acc: u64 = 0;
        var shown: usize = 0;
        for (vals.items, 0..) |v, k| {
            acc += v;
            if (k + 1 == 10 or k + 1 == 100 or k + 1 == 1000 or k + 1 == 10000) {
                std.debug.print("  top {d} of {d} grams: {d:.1}% of stride-3 candidates\n", .{ k + 1, vals.items.len, 100 * @as(f64, @floatFromInt(acc)) / @as(f64, @floatFromInt(s3)) });
                shown += 1;
            }
        }
        var hot = counts.iterator();
        var hot_list: std.ArrayList(struct { u32, u32 }) = .empty;
        defer hot_list.deinit(gpa);
        while (hot.next()) |e| if (e.value_ptr.* >= vals.items[@min(39, vals.items.len - 1)]) try hot_list.append(gpa, .{ e.key_ptr.*, e.value_ptr.* });
        // How many stride-3 atoms carry each hot gram in their window.
        const part1 = index.prefilters[1].?;
        const progs = index.programs.?;
        var owners: std.AutoHashMapUnmanaged(u32, u32) = .empty;
        defer owners.deinit(gpa);
        for (hot_list.items) |e| try owners.put(gpa, e[0], 0);
        for (part1.entries) |en| {
            if (en.stride != 3 or en.q != 4) continue;
            const p = progs.get(en.prog);
            const lit = p.pattern.bytes(p.pattern.ops[p.header.anchor_op]);
            if (en.back < p.header.anchor_delta) continue;
            const off = en.back - p.header.anchor_delta;
            if (off + 6 > lit.len) continue;
            for (0..3) |k| if (owners.getPtr(std.mem.readInt(u32, lit[off + k ..][0..4], .little))) |c| {
                c.* += 1;
                if (c.* == 1) {
                    var buf: [600]u8 = undefined;
                    var wr: std.Io.Writer = .fixed(&buf);
                    zav.compile.hexsig.format(p.pattern, &wr) catch {};
                    std.debug.print("  owner of {x:0>8} (offset {d}): prog {d} target {d} atom off {d}: {s}\n", .{ @byteSwap(std.mem.readInt(u32, lit[off + k ..][0..4], .little)), k, en.prog, p.header.target, off, wr.buffered() });
                }
            };
        }
        for (hot_list.items) |e| std.debug.print("  gram {x:0>8}: {d:.1} per MB, in {d} atom windows\n", .{ @byteSwap(e[0]), @as(f64, @floatFromInt(e[1])) / mb, owners.get(e[0]).? });
    }
    std.debug.print("{d} candidates over {d:.1} MB, best of {d}\n", .{ cands.items.len, mb, rounds });
    std.debug.print("probes only: {d:.1} us per MB; probes and chains (stage two): {d:.1} us per MB\n", .{ @as(f64, @floatFromInt(best_probe)) / 1e3 / mb, @as(f64, @floatFromInt(best_full)) / 1e3 / mb });
}

fn stages(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var datas: std.ArrayList([]u8) = .empty;
    defer {
        for (datas.items) |d| gpa.free(d);
        datas.deinit(gpa);
    }
    for (corpus.paths.items) |p| try datas.append(gpa, try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31)));
    var ring: [pf.ring_len]pf.Candidate = undefined;
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    // Keep every runnable variant's measurement; the dispatch winner alone cannot show
    // whether a portable binary improves with the CPU-specific objects.
    const Measurement = struct { best1: u64 = std.math.maxInt(u64), best12: u64 = std.math.maxInt(u64), cands: u64 = 0, stats: pf.Stats = .{} };
    var measurements: [8]Measurement = @splat(.{});
    var kbuf: [8]*const pf.Kernel = undefined;
    const kernels = pf.runnableKernels(&kbuf);
    for (kernels, measurements[0..kernels.len]) |kern, *m| {
        for (0..rounds) |_| {
            var t = now(io);
            m.cands = 0;
            for (datas.items) |d| {
                const part = index.partitionFor(targetOf(d)) orelse continue;
                var pos: usize = 0;
                while (pos < d.len) {
                    const n, const next = pf.stage1With(kern.run, part, d, pos, d.len, &ring);
                    m.cands += n;
                    pos = next;
                }
            }
            m.best1 = @min(m.best1, nsSince(io, t));
            t = now(io);
            const checksum = probeCorpus(&index, datas.items, kern, &ring, null);
            m.best12 = @min(m.best12, nsSince(io, t));
            std.mem.doNotOptimizeAway(checksum);
        }
        // Gather diagnostic counts separately so timed scans use the production path.
        var per_chain: []u32 = &.{};
        if (index.prefilters[1]) |p1| {
            per_chain = try gpa.alloc(u32, p1.entries.len);
            @memset(per_chain, 0);
            m.stats.per_chain = per_chain;
        }
        defer if (per_chain.len > 0) gpa.free(per_chain);
        _ = probeCorpus(&index, datas.items, kern, &ring, &m.stats);
        if (per_chain.len > 0 and kern == kernels[0]) {
            const p1 = &index.prefilters[1].?;
            var total: u64 = 0;
            for (per_chain) |c| total += c;
            for (0..15) |_| {
                const top_e = std.mem.indexOfMax(u32, per_chain);
                if (per_chain[top_e] == 0) break;
                var len: usize = 1;
                while (p1.entries[top_e + len - 1].flags & pf.entry_last == 0) len += 1;
                const e0 = p1.entries[top_e];
                std.debug.print("  chain at entry {d}: {d} entries, stride {d} q {d}, {d:.1} reads per MB ({d:.1}% of reads), first prog {d}, window at {d} mask {x}\n", .{ top_e, len, e0.stride, e0.q, @as(f64, @floatFromInt(per_chain[top_e])) / mb, 100 * @as(f64, @floatFromInt(per_chain[top_e])) / @as(f64, @floatFromInt(@max(total, 1))), e0.prog, e0.rel, e0.mask });
                per_chain[top_e] = 0;
            }
        }
    }
    var gate_pass: u64 = 0;
    var gate_pos: u64 = 0;
    for (datas.items) |d| {
        const part = index.partitionFor(targetOf(d)) orelse continue;
        if (part.gate.len == 0 or d.len < 2) continue;
        for (0..d.len - 1) |k| {
            const two = @as(u32, d[k]) | @as(u32, d[k + 1]) << 8;
            gate_pass += @intFromBool(part.gate[two] != 0);
        }
        gate_pos += d.len - 1;
    }
    // What a vector filter on one byte of the pair would pass: the gate's first and second bytes.
    var first_pass: u64 = 0;
    var second_pass: u64 = 0;
    var firsts: [256]bool = @splat(false);
    var seconds: [256]bool = @splat(false);
    for (datas.items) |d| {
        const part = index.partitionFor(targetOf(d)) orelse continue;
        if (part.gate.len == 0 or d.len < 2) continue;
        firsts = @splat(false);
        seconds = @splat(false);
        for (part.gate, 0..) |g, k| if (g != 0) {
            firsts[k & 0xff] = true;
            seconds[k >> 8] = true;
        };
        for (0..d.len - 1) |k| {
            first_pass += @intFromBool(firsts[d[k]]);
            second_pass += @intFromBool(seconds[d[k + 1]]);
        }
    }
    {
        // The gate keys that pass most often.
        const counts = try gpa.alloc(u64, 65536);
        defer gpa.free(counts);
        @memset(counts, 0);
        var gp: ?*const pf.Partition = null;
        for (datas.items) |d| {
            const part = index.partitionFor(targetOf(d)) orelse continue;
            gp = part;
            if (part.gate.len == 0 or d.len < 2) continue;
            for (0..d.len - 1) |k| {
                const two = @as(u32, d[k]) | @as(u32, d[k + 1]) << 8;
                if (part.gate[two] != 0) counts[two] += 1;
            }
        }
        for (0..12) |_| {
            const top_k = std.mem.indexOfMax(u64, counts);
            if (counts[top_k] == 0) break;
            std.debug.print("  gate key {x:0>2}{x:0>2} flags {d}: {d:.3}% of positions\n", .{ top_k & 0xff, top_k >> 8, gp.?.gate[top_k], 100 * @as(f64, @floatFromInt(counts[top_k])) / @as(f64, @floatFromInt(@max(gate_pos, 1))) });
            counts[top_k] = 0;
        }
    }
    var nf: usize = 0;
    var ns: usize = 0;
    for (firsts, seconds) |f, sec| {
        nf += @intFromBool(f);
        ns += @intFromBool(sec);
    }
    std.debug.print("gate: {d} first bytes pass {d:.1}%, {d} second bytes pass {d:.1}% (last file's partition)\n", .{ nf, 100 * @as(f64, @floatFromInt(first_pass)) / @as(f64, @floatFromInt(@max(gate_pos, 1))), ns, 100 * @as(f64, @floatFromInt(second_pass)) / @as(f64, @floatFromInt(@max(gate_pos, 1))) });
    std.debug.print("{d} files, {d:.1} MB, stride-one gate passes {d:.2}% of positions\n", .{ datas.items.len, mb, 100 * @as(f64, @floatFromInt(gate_pass)) / @as(f64, @floatFromInt(@max(gate_pos, 1))) });
    std.debug.print("best of {d} rounds; active kernel {s}\n", .{ rounds, pf.activeKernel().name });
    for (kernels, measurements[0..kernels.len]) |kern, m| {
        std.debug.print("stage 1 [{s}]:    {d:.1} MB/s per core, {d:.1} candidates per MB\n", .{ kern.name, mb / (@as(f64, @floatFromInt(m.best1)) / 1e9), @as(f64, @floatFromInt(m.cands)) / mb });
        std.debug.print("stages 1+2 [{s}]: {d:.1} MB/s per core, {d:.1} probes and {d:.1} verifies per MB\n", .{ kern.name, mb / (@as(f64, @floatFromInt(m.best12)) / 1e9), @as(f64, @floatFromInt(m.stats.probes)) / mb, @as(f64, @floatFromInt(m.stats.verifies)) / mb });
        std.debug.print("  per MB: {d:.1} probes find a slot, {d:.1} entries read ({d:.1} another kind, {d:.1} another target, {d:.1} same kind and target)\n", .{ @as(f64, @floatFromInt(m.stats.slot_hits)) / mb, @as(f64, @floatFromInt(m.stats.entries_read)) / mb, @as(f64, @floatFromInt(m.stats.drop_kind)) / mb, @as(f64, @floatFromInt(m.stats.drop_target)) / mb, @as(f64, @floatFromInt(m.stats.drop_ext)) / mb });
        for (m.stats.by_kind, [_][]const u8{ "s8", "s4", "s3", "s2", "s1", "q3", "q2" }) |bk, name| if (bk.candidates > 0) {
            std.debug.print("  {s}: {d:.1} candidates, {d:.1} probes, {d:.1} verifies per MB\n", .{ name, @as(f64, @floatFromInt(bk.candidates)) / mb, @as(f64, @floatFromInt(bk.probes)) / mb, @as(f64, @floatFromInt(bk.verifies)) / mb });
        };
    }
}

fn probeCorpus(index: *const bodyscan.BodyIndex, datas: []const []u8, kern: *const pf.Kernel, ring: *[pf.ring_len]pf.Candidate, stats: ?*pf.Stats) u64 {
    var sink: CountSink = .{};
    for (datas) |data| {
        const part = index.partitionFor(targetOf(data)) orelse continue;
        var pos: usize = 0;
        while (pos < data.len) {
            const n, const next = pf.stage1With(kern.run, part, data, pos, data.len, ring);
            pos = next;
            if (stats) |s| s.candidates += n;
            _ = pf.stage2(part, data, ring[0..n], &sink, stats);
        }
    }
    return sink.n;
}

fn diff(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    const w = try Worker.init(gpa, &index);
    var mismatches: usize = 0;
    var undecided: usize = 0;
    for (corpus.paths.items) |p| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(data);
        const a = try scanOne(&index, w, data, .auto, null);
        const b = try scanOne(&index, w, data, .reference, null);
        if (std.meta.activeTag(a) == std.meta.activeTag(b)) continue;
        // The reference path searches every program, so it runs PCRE subsigs the prefiltered
        // path never triggers; when one of those runs out of its step budget the reference has
        // no verdict to compare. `resolve --regex-steps 0` decides such a file.
        if (b == .limited and (b.limited == .regex_steps or b.limited == .verify_steps or b.limited == .verify_count)) {
            undecided += 1;
            std.debug.print("REFERENCE EXHAUSTED ITS BUDGET {s}: prefilter {any}, reference {any}\n", .{ p, a, b });
            continue;
        }
        mismatches += 1;
        std.debug.print("MISMATCH {s}: prefilter {any}, reference {any}\n", .{ p, a, b });
    }
    std.debug.print("{d} files compared, {d} mismatches, {d} where the reference exhausted its budget\n", .{ corpus.paths.items.len, mismatches, undecided });
}

/// The reference path on each file under `--regex-steps` (0: no PCRE step budget), with the
/// prefiltered path's verdict beside it, the time it took, and the signature whose PCRE took
/// the most steps (or ran out first).
fn resolve(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    const w = try Worker.init(gpa, &index);
    const names = try zav.engine.hashscan.HashIndex.load(index_db);
    const table = index.ldb.?;
    var nb: [256]u8 = undefined;
    var disagree: usize = 0;
    for (corpus.paths.items) |p| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(data);
        const a = try scanOne(&index, w, data, .auto, null);
        const t = now(io);
        const b = try scanOne(&index, w, data, .reference, null);
        const ms = @as(f64, @floatFromInt(nsSince(io, t))) / 1e6;
        const heavy = w.state.regex_worst;
        const top_name = names.meta.?.name(table.records[heavy.ldb].sig, &nb) catch "?";
        std.debug.print("{s}: {d} bytes, prefilter {any}, reference {any} in {d:.0} ms; most PCRE steps {s}: {d} ({d:.1} per byte)\n", .{
            std.fs.path.basename(p), data.len, a, b, ms, top_name, heavy.steps, @as(f64, @floatFromInt(heavy.steps)) / @as(f64, @floatFromInt(@max(data.len, 1))),
        });
        if (w.state.regex_limited_ldb) |l| std.debug.print("  out of budget first: {s}\n", .{names.meta.?.name(table.records[l].sig, &nb) catch "?"});
        if (std.meta.activeTag(a) != std.meta.activeTag(b)) disagree += 1;
    }
    std.debug.print("{d} files, {d} where the verdicts differ\n", .{ corpus.paths.items.len, disagree });
}

fn deferralDiff(gpa: std.mem.Allocator, arena: std.mem.Allocator, io: std.Io, database: zav.db.reader.Database, index: *const bodyscan.BodyIndex, baseline_path: []const u8, dirs: []const []const u8) !void {
    const cwd = std.Io.Dir.cwd();
    const baseline_db = try zav.db.reader.open(io, cwd, baseline_path, .{ .allow_unsigned = true });
    defer baseline_db.close();
    const baseline = try bodyscan.BodyIndex.load(baseline_db);
    try checkDeferralPair(database, index, baseline_db, &baseline);

    var corpus: Corpus = .{};
    for (dirs) |dir| try list(io, arena, dir, &corpus, std.math.maxInt(usize));
    if (corpus.paths.items.len == 0) return error.EmptyCorpus;

    const classifier = try zav.engine.layerscan.Scanner.init(gpa, io);
    defer classifier.deinit();
    const enabled = try Worker.init(gpa, index);
    defer enabled.deinit(gpa);
    const disabled = try Worker.init(gpa, &baseline);
    defer disabled.deinit(gpa);
    // A file the non-deferred build leaves inconclusive under the production budgets (it runs
    // out of verify calls, since it verifies every short subsig the file holds) is scanned again
    // with no verify-count or per-file step cap, so it still gets a verdict. The deferred build
    // is rescanned only when it was limited too.
    const unbounded: vm.Budget = .{ .per_file = std.math.maxInt(u64), .verify_floor = std.math.maxInt(u64), .verify_per_kib = 0 };
    var clean: usize = 0;
    var detected: usize = 0;
    var different: usize = 0;
    var limited: usize = 0;
    var resolved: usize = 0;
    for (corpus.paths.items) |path| {
        const data = try cwd.readFileAlloc(io, path, gpa, .limited(1 << 31));
        defer gpa.free(data);
        const file = classifier.classify(data).file;
        var a = try scanBody(index, enabled, data, file, .auto, null);
        var b = try scanBody(&baseline, disabled, data, file, .auto, null);
        // Deferral must never lose a verdict the non-deferred build reaches under the same
        // budgets, so the deferred build being limited alone is a difference, not a rescan.
        if (a == .limited and b != .limited) {
            different += 1;
            std.debug.print("MISMATCH {s}: deferred {any}, non-deferred {any}\n", .{ std.fs.path.basename(path), a, b });
            continue;
        }
        if (b == .limited) {
            // Only a limited side is rescanned; a conclusive verdict stands as it is.
            std.debug.print("RESCAN {s}: deferred {any}, non-deferred {any}\n", .{ std.fs.path.basename(path), a, b });
            if (a == .limited) a = try scanBodyBudget(index, enabled, data, file, .auto, null, unbounded);
            b = try scanBodyBudget(&baseline, disabled, data, file, .auto, null, unbounded);
            if (a != .limited and b != .limited) resolved += 1;
        }
        if (a == .limited or b == .limited) {
            limited += 1;
            std.debug.print("INCONCLUSIVE {s}: deferred {any}, non-deferred {any}\n", .{ std.fs.path.basename(path), a, b });
        } else if (a == .clean and b == .clean) {
            clean += 1;
        } else if (a == .infected and b == .infected and a.infected.sig == b.infected.sig) {
            detected += 1;
        } else {
            different += 1;
            std.debug.print("MISMATCH {s}: deferred {any}, non-deferred {any}\n", .{ std.fs.path.basename(path), a, b });
        }
    }
    std.debug.print("{d} files: {d} clean, {d} same first detection, {d} mismatched, {d} inconclusive ({d} rescanned without the verify-count and per-file step caps to reach a verdict)\n", .{
        corpus.paths.items.len, clean, detected, different, limited, resolved,
    });
    if (different != 0 or limited != 0) return error.DeferralComparisonFailed;
}

/// Require matching signatures and allow differences in the atom plans and their reports.
fn checkDeferralPair(a: zav.db.reader.Database, enabled: *const bodyscan.BodyIndex, b: zav.db.reader.Database, disabled: *const bodyscan.BodyIndex) !void {
    if (!std.meta.eql(a.header().sources, b.header().sources)) return error.DifferentSignatureSources;
    for ([_]zav.db.reader.Database{ a, b }, [_]zav.db.reader.Database{ b, a }) |left, right| {
        for (left.sections()) |section| {
            switch (section.kind) {
                .prefilter, .atom_table, .coverage_report => continue,
                .subsig_prog => if (section.variant == 0) continue,
                else => {},
            }
            const x = left.section(section.kind, section.variant).?;
            const y = right.section(section.kind, section.variant) orelse return error.DifferentSignatureTables;
            if (!std.mem.eql(u8, x, y)) return error.DifferentSignatureTables;
        }
    }
    if (enabled.partitionFor(0) == null or disabled.partitionFor(0) == null) return error.MissingPrefilter;
    const x = enabled.programs orelse return error.MissingPrograms;
    const y = disabled.programs orelse return error.MissingPrograms;
    if (x.count() != y.count()) return error.DifferentPrograms;
    var deferred: usize = 0;
    for (0..x.count()) |i| {
        const p = x.get(i);
        const q = y.get(i);
        if (q.header.flags & prog.flag_deferred != 0) return error.BaselineHasDeferredPrograms;
        deferred += @intFromBool(p.header.flags & prog.flag_deferred != 0);
        var header = p.header;
        header.flags &= ~prog.flag_deferred;
        header.anchor_op = q.header.anchor_op;
        header.anchor_part = q.header.anchor_part;
        header.anchor_delta = q.header.anchor_delta;
        if (!std.meta.eql(header, q.header) or
            !std.mem.eql(u8, std.mem.sliceAsBytes(p.pattern.ops), std.mem.sliceAsBytes(q.pattern.ops)) or
            !std.mem.eql(u8, p.pattern.data, q.pattern.data)) return error.DifferentPrograms;
    }
    if (deferred == 0) return error.NoDeferredPrograms;
    std.debug.print("{d} equivalent verify programs, {d} deferred only in the first database\n", .{ x.count(), deferred });
}

fn prefix(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    // Every searched program (deferred ones too: prefix selection has no deferral) contributes
    // the first three bytes of its first literal, as ClamAV's Aho-Corasick depth-3 trie would.
    const progs = index.programs.?;
    const bitmap = try gpa.alloc(u64, (1 << 24) / 64);
    defer gpa.free(bitmap);
    @memset(bitmap, 0);
    var counted: usize = 0;
    for (0..progs.count()) |i| {
        const p = progs.get(i);
        if (p.header.off_kind != .any) continue;
        for (p.pattern.ops) |o| {
            if (o.code != .lit or o.len < 3) continue;
            const b = p.pattern.bytes(o);
            const g = @as(u32, b[0]) | @as(u32, b[1]) << 8 | @as(u32, b[2]) << 16;
            bitmap[g >> 6] |= @as(u64, 1) << @intCast(g & 63);
            counted += 1;
            break;
        }
    }
    var hits: u64 = 0;
    for (corpus.paths.items) |p| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(data);
        if (data.len < 3) continue;
        for (0..data.len - 2) |k| {
            const g = @as(u32, data[k]) | @as(u32, data[k + 1]) << 8 | @as(u32, data[k + 2]) << 16;
            hits += (bitmap[g >> 6] >> @intCast(g & 63)) & 1;
        }
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    std.debug.print("{d} programs with a 3-byte literal prefix; {d:.1} prefix candidates per MB\n", .{ counted, @as(f64, @floatFromInt(hits)) / mb });
}

/// One partition's stage-one keys for the E2 bake-off commands (`ac`, `teddy`, `dac`, `fdr`).
const KeySet = struct {
    part: *const pf.Partition,
    /// Distinct keys in byte order; each `id` is its index.
    patterns: []zav.regex.literals.Pattern,
};

const KeyKind = enum { window, anchor, stride_one };

/// The keys of one partition (`--partition`, default the PE partition) for the E2 commands,
/// from the shared atom table's entries of its target and type 0 that have a filter in it,
/// as stage one and stage two see them. `.window`: a stride-s atom's s + q - 1 byte window of
/// its anchor literal (every ASCII case variant when the anchor folds case, up to 256), a
/// stride-one atom's grams as the table keys them (expansions and case variants included),
/// deduplicated. `.stride_one`: only the stride-one grams. `.anchor`: the same programs keyed
/// by their whole anchor literal (ClamAV-like); case-folding anchors are left out, as an
/// automaton folds case for all patterns or none. Whether an anchor folds case is its op's
/// `op_nocase` flag, as prefilter_build.zig decides for windows: an expansion entry never
/// carries `entry_nocase`, even when its op folds case.
fn partitionKeys(gpa: std.mem.Allocator, arena: std.mem.Allocator, index: *const bodyscan.BodyIndex, kind: KeyKind) !KeySet {
    const lits = zav.regex.literals;
    const part = index.partitionFor(force_partition orelse 1) orelse return error.NoPartition;
    const progs = index.programs.?;
    var keys: std.ArrayList([]const u8) = .empty;
    var seen = try std.DynamicBitSetUnmanaged.initEmpty(gpa, progs.count());
    defer seen.deinit(gpa);
    var atoms: [7]u32 = @splat(0);
    var excluded: usize = 0;
    // An entry's key gram sits in the slot whose chain holds it.
    for (part.slots) |sl| {
        if (sl.first == pf.empty_slot) continue;
        var ei = sl.first;
        var last = false;
        while (!last) : (ei += 1) {
            const e = part.entries[ei];
            last = e.flags & pf.entry_last != 0;
            const tg = e.flags >> pf.entry_target_shift;
            if (!(tg == 0 or tg == part.partition)) continue;
            for (part.filters[0..part.filter_count]) |f| {
                if (f.stride == e.stride and f.q == e.q) break;
            } else continue;
            const first = !seen.isSet(e.prog);
            seen.set(e.prog);
            const k: usize = switch (e.q) {
                4 => switch (e.stride) {
                    8 => 0,
                    4 => 1,
                    3 => 2,
                    2 => 3,
                    else => 4,
                },
                3 => 5,
                else => 6,
            };
            if (first) atoms[k] += 1;
            const p = progs.get(e.prog);
            const op = p.pattern.ops[p.header.anchor_op];
            const nocase = op.flags & ir.op_nocase != 0;
            const lit = p.pattern.bytes(op);
            if (kind == .anchor) {
                if (!first) continue;
                if (nocase) excluded += 1 else try keys.append(arena, lit);
                continue;
            }
            if (e.stride == 1) {
                // One table entry per gram: the window itself, an expansion or a case variant.
                const g = try arena.alloc(u8, e.q);
                for (g, 0..) |*b, j| b.* = @truncate(sl.key >> @intCast(8 * j));
                try keys.append(arena, g);
                continue;
            }
            if (!first or kind == .stride_one) continue;
            const len = @as(usize, e.stride) + e.q - 1;
            if (e.back < p.header.anchor_delta or e.back - p.header.anchor_delta + len > lit.len) {
                excluded += 1;
                continue;
            }
            const w = lit[e.back - p.header.anchor_delta ..][0..len];
            var letters: [16]u8 = undefined;
            var n: usize = 0;
            if (nocase) for (w, 0..) |b, j| if (std.ascii.isAlphabetic(b)) {
                letters[n] = @intCast(j);
                n += 1;
            };
            if (n > 8) {
                excluded += 1;
                continue;
            }
            for (0..@as(usize, 1) << @intCast(n)) |v| {
                const out = try arena.dupe(u8, w);
                for (letters[0..n], 0..) |at, bit| out[at] = if ((v >> @intCast(bit)) & 1 != 0) std.ascii.toUpper(out[at]) else std.ascii.toLower(out[at]);
                try keys.append(arena, out);
            }
        }
    }
    const listed = keys.items.len;
    std.mem.sort([]const u8, keys.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    const patterns = try arena.alloc(lits.Pattern, keys.items.len);
    var distinct: usize = 0;
    var key_bytes: usize = 0;
    var max_len: usize = 0;
    var by_len: [10]u64 = @splat(0);
    for (keys.items, 0..) |key, i| {
        if (i > 0 and std.mem.eql(u8, key, keys.items[i - 1])) continue;
        patterns[distinct] = .{ .bytes = key, .id = @intCast(distinct) };
        distinct += 1;
        key_bytes += key.len;
        max_len = @max(max_len, key.len);
        by_len[@min(key.len, 9)] += 1;
    }
    std.debug.print("partition {d}, {s} keys: programs by kind s8 {d}, s4 {d}, s3 {d}, s2 {d}, s1 {d}, q3 {d}, q2 {d}; {d} keys listed, {d} distinct ({d} bytes, longest {d}), {d} programs left out\n", .{
        part.partition, @tagName(kind), atoms[0], atoms[1], atoms[2], atoms[3], atoms[4], atoms[5], atoms[6], listed, distinct, key_bytes, max_len, excluded,
    });
    std.debug.print("distinct keys by length 1 to 8, 9 or more: {any}\n", .{by_len[1..]});
    return .{ .part = part, .patterns = patterns[0..distinct] };
}

/// Every corpus file read into memory, so timed loops never touch the file system.
fn readCorpus(gpa: std.mem.Allocator, io: std.Io, corpus: Corpus) ![][]u8 {
    var datas: std.ArrayList([]u8) = .empty;
    errdefer {
        for (datas.items) |d| gpa.free(d);
        datas.deinit(gpa);
    }
    for (corpus.paths.items) |p| try datas.append(gpa, try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31)));
    return datas.toOwnedSlice(gpa);
}

fn freeCorpus(gpa: std.mem.Allocator, datas: [][]u8) void {
    for (datas) |d| gpa.free(d);
    gpa.free(datas);
}

fn mbPerS(mb: f64, ns: u64) f64 {
    return mb / (@as(f64, @floatFromInt(ns)) / 1e9);
}

fn perMb(n: u64, mb: f64) f64 {
    return @as(f64, @floatFromInt(n)) / mb;
}

/// E2: zig-regex's Aho-Corasick as stage one of one partition, every file scanned with it,
/// over `partitionKeys` (`--keys window|anchor`). Every occurrence of every key is counted,
/// overlapping ones included, as `scanAll` reports them.
fn ahoCorasick(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    const lits = zav.regex.literals;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const ks = try partitionKeys(gpa, arena_state.allocator(), &index, if (ac_anchor_keys) .anchor else .window);

    const rss_before = peakRss();
    const t = now(io);
    var owned = try lits.AhoCorasick.build(gpa, ks.patterns, ac_options);
    defer owned.deinit(gpa);
    const build_ns = nsSince(io, t);
    const ac = &owned.view;
    const rows = if (ac.dense) 0 else ac.trans.len / ac.num_classes;
    std.debug.print("built in {d:.2} s: layout {s}, {d} states, {d} classes, {d} edges, {d} complete rows (shallow depth {d}, {d} KiB), {d:.1} MiB; peak RSS {d:.0} MiB before the build, {d:.0} MiB after\n", .{
        @as(f64, @floatFromInt(build_ns)) / 1e9,            if (ac.dense) "dense" else "sparse",           ac.info.len,                                  ac.num_classes, ac.edge_class.len, rows, ac_options.shallow_depth, ac_options.shallow_max_bytes / 1024,
        @as(f64, @floatFromInt(owned.bytes.len)) / 1048576, @as(f64, @floatFromInt(rss_before)) / 1048576, @as(f64, @floatFromInt(peakRss())) / 1048576,
    });
    arena_state.deinit();
    arena_state = .init(gpa);

    const datas = try readCorpus(gpa, io, corpus);
    defer freeCorpus(gpa, datas);
    const Count = struct {
        n: u64 = 0,
        fn hit(c: *@This(), _: lits.Match) bool {
            c.n += 1;
            return true;
        }
    };
    // Matches by key length, in an untimed pass.
    const ByLen = struct {
        n: [10]u64 = @splat(0),
        fn hit(c: *@This(), m: lits.Match) bool {
            c.n[@min(m.end - m.start, 9)] += 1;
            return true;
        }
    };
    var best: u64 = std.math.maxInt(u64);
    var matches: u64 = 0;
    for (0..rounds) |_| {
        var c: Count = .{};
        const ts = now(io);
        for (datas) |d| _ = ac.scanAll(d, &c, Count.hit);
        best = @min(best, nsSince(io, ts));
        matches = c.n;
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    std.debug.print("{d} files, {d:.1} MB, best of {d}: {d:.1} MB/s per core, {d:.1} matches per MB; peak RSS {d:.0} MiB\n", .{
        datas.len, mb, rounds, mbPerS(mb, best), perMb(matches, mb), @as(f64, @floatFromInt(peakRss())) / 1048576,
    });
    var by: ByLen = .{};
    for (datas) |d| _ = ac.scanAll(d, &by, ByLen.hit);
    std.debug.print("matches per MB by key length 1 to 8, 9 or more:", .{});
    for (by.n[1..]) |n| std.debug.print(" {d:.1}", .{perMb(n, mb)});
    std.debug.print("\n", .{});
}

/// Stage one over every file with one partition, through the active kernel.
fn stage1Corpus(part: *const pf.Partition, datas: []const []u8, ring: *[pf.ring_len]pf.Candidate) u64 {
    var cands: u64 = 0;
    for (datas) |d| {
        var pos: usize = 0;
        while (pos < d.len) {
            const n, const next = pf.stage1(part, d, pos, d.len, ring);
            cands += n;
            pos = next;
        }
    }
    return cands;
}

/// E2: Teddy (zig-regex's nibble buckets, at most 64 literals each) in place of the stride-one
/// gate. No partition is small enough for one Teddy over all its keys (each has tens of
/// thousands of stride-three atoms), so this measures the part Teddy can take: the stride-one
/// grams, grouped by length (a group's fingerprint is its shortest key, up to 3 bytes) and
/// split into searchers of at most 64. Each round times, interleaved: stage one as built
/// (sampled filters and the gated stride-one filters), stage one with the sampled filters
/// alone (the stride-one filters and the gate dropped from a copy of the partition), and
/// every Teddy over every file. Sampled alone plus the Teddys is the composite design.
fn teddyStage(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    const lits = zav.regex.literals;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const ks = try partitionKeys(gpa, arena_state.allocator(), &index, .stride_one);
    const pats = ks.patterns;
    std.mem.sort(lits.Pattern, pats, {}, struct {
        fn lt(_: void, a: lits.Pattern, b: lits.Pattern) bool {
            if (a.bytes.len != b.bytes.len) return a.bytes.len < b.bytes.len;
            return std.mem.lessThan(u8, a.bytes, b.bytes);
        }
    }.lt);
    const Group = struct { len: usize, owned: lits.Teddy.Owned };
    var groups: std.ArrayList(Group) = .empty;
    defer {
        for (groups.items) |*g| g.owned.deinit(gpa);
        groups.deinit(gpa);
    }
    var i: usize = 0;
    while (i < pats.len) {
        var j = i;
        while (j < pats.len and pats[j].bytes.len == pats[i].bytes.len) j += 1;
        // Even splits of one length's keys, so no searcher is left nearly empty.
        const parts = (j - i + lits.teddy.max_patterns - 1) / lits.teddy.max_patterns;
        for (0..parts) |k| {
            const lo = i + k * (j - i) / parts;
            const hi = i + (k + 1) * (j - i) / parts;
            try groups.append(gpa, .{ .len = pats[i].bytes.len, .owned = try lits.Teddy.build(gpa, pats[lo..hi], .{}) });
        }
        i = j;
    }
    var sampled = ks.part.*;
    sampled.filter_count = 0;
    sampled.gate = &.{};
    for (ks.part.filters[0..ks.part.filter_count]) |f| if (f.stride != 1) {
        sampled.filters[sampled.filter_count] = f;
        sampled.filter_count += 1;
    };
    std.debug.print("{d} Teddy searchers:", .{groups.items.len});
    for (groups.items) |g| std.debug.print(" {d}x{d}B (fp {d})", .{ g.owned.view.patternCount(), g.len, g.owned.view.fp_len });
    std.debug.print("\nsampled-only stage one keeps {d} of {d} filters\n", .{ sampled.filter_count, ks.part.filter_count });

    const datas = try readCorpus(gpa, io, corpus);
    defer freeCorpus(gpa, datas);
    var ring: [pf.ring_len]pf.Candidate = undefined;
    const Count = struct {
        n: u64 = 0,
        fn hit(c: *@This(), _: lits.Match) bool {
            c.n += 1;
            return true;
        }
    };
    const max_len = 9;
    var best_full: u64 = std.math.maxInt(u64);
    var best_sampled: u64 = std.math.maxInt(u64);
    var best_teddy: u64 = std.math.maxInt(u64);
    var best_composite: u64 = std.math.maxInt(u64);
    var best_by_len: [max_len]u64 = @splat(std.math.maxInt(u64));
    var matches_by_len: [max_len]u64 = @splat(0);
    var cands_full: u64 = 0;
    var cands_sampled: u64 = 0;
    for (0..rounds) |_| {
        var t = now(io);
        cands_full = stage1Corpus(ks.part, datas, &ring);
        best_full = @min(best_full, nsSince(io, t));
        t = now(io);
        cands_sampled = stage1Corpus(&sampled, datas, &ring);
        const sampled_ns = nsSince(io, t);
        best_sampled = @min(best_sampled, sampled_ns);
        var round_by_len: [max_len]u64 = @splat(0);
        matches_by_len = @splat(0);
        for (groups.items) |g| {
            var c: Count = .{};
            t = now(io);
            for (datas) |d| _ = g.owned.view.scan(d, &c, Count.hit);
            round_by_len[g.len] += nsSince(io, t);
            matches_by_len[g.len] += c.n;
        }
        var teddy_ns: u64 = 0;
        for (round_by_len, &best_by_len) |r, *b| {
            teddy_ns += r;
            if (r > 0) b.* = @min(b.*, r);
        }
        best_teddy = @min(best_teddy, teddy_ns);
        best_composite = @min(best_composite, sampled_ns + teddy_ns);
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    const ns_per_b = struct {
        fn f(ns: u64, bytes: u64) f64 {
            return @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(bytes));
        }
    }.f;
    std.debug.print("{d} files, {d:.1} MB, best of {d}; active kernel {s}\n", .{ datas.len, mb, rounds, pf.activeKernel().name });
    std.debug.print("stage 1 as built:          {d:.1} MB/s per core ({d:.3} ns/B), {d:.1} candidates per MB\n", .{ mbPerS(mb, best_full), ns_per_b(best_full, corpus.bytes), perMb(cands_full, mb) });
    std.debug.print("stage 1 sampled only:      {d:.1} MB/s per core ({d:.3} ns/B), {d:.1} candidates per MB\n", .{ mbPerS(mb, best_sampled), ns_per_b(best_sampled, corpus.bytes), perMb(cands_sampled, mb) });
    for (best_by_len, matches_by_len, 0..) |b, m, len| if (b != std.math.maxInt(u64)) {
        std.debug.print("Teddy, {d}-byte keys:       {d:.1} MB/s per core ({d:.3} ns/B), {d:.1} matches per MB\n", .{ len, mbPerS(mb, b), ns_per_b(b, corpus.bytes), perMb(m, mb) });
    };
    std.debug.print("Teddy, all stride-one:     {d:.1} MB/s per core ({d:.3} ns/B)\n", .{ mbPerS(mb, best_teddy), ns_per_b(best_teddy, corpus.bytes) });
    std.debug.print("sampled + Teddy (one round): {d:.1} MB/s per core ({d:.3} ns/B)\n", .{ mbPerS(mb, best_composite), ns_per_b(best_composite, corpus.bytes) });
}

/// `dac --depth N`: keys cut to their first N bytes (0: whole keys).
var da_depth: usize = 4;

/// E2: a double-array Aho-Corasick prototype (the variant issue P4.16 names) over
/// `partitionKeys` (`--keys window|anchor`), its trie cut at `--depth N` as ClamAV cuts its
/// own (keys shorter than N stay whole). A state is one 16-byte cell holding its base, its
/// parent check, its failure link and how many cut keys end at it or along its failure chain;
/// a transition is one cell read (`base + byte`, then `check`). Stage one counts cut-key
/// occurrences; the confirm pass also compares each whole key behind a cut key with the input,
/// which on window keys must give exactly the matches `ac` reports.
fn doubleArray(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const ks = try partitionKeys(gpa, arena, &index, if (ac_anchor_keys) .anchor else .window);
    const pats = ks.patterns;
    const none = std.math.maxInt(u32);
    const cut = struct {
        fn f(k: []const u8) []const u8 {
            return if (da_depth == 0) k else k[0..@min(k.len, da_depth)];
        }
    }.f;

    const rss_before = peakRss();
    const t_build = now(io);
    // The trie of cut keys. Keys are sorted and cutting keeps the order, so a key's path
    // either follows each node's newest child or adds a new one.
    var label: std.ArrayList(u8) = .empty;
    var first_child: std.ArrayList(u32) = .empty;
    var next_sibling: std.ArrayList(u32) = .empty;
    var last_child: std.ArrayList(u32) = .empty;
    var term_lo: std.ArrayList(u32) = .empty;
    var term_hi: std.ArrayList(u32) = .empty;
    var term_len: std.ArrayList(u16) = .empty;
    const addNode = struct {
        fn f(a: std.mem.Allocator, l: *std.ArrayList(u8), fc: *std.ArrayList(u32), ns: *std.ArrayList(u32), lc: *std.ArrayList(u32), lo: *std.ArrayList(u32), hi: *std.ArrayList(u32), tl: *std.ArrayList(u16), c: u8) !u32 {
            try l.append(a, c);
            try fc.append(a, none);
            try ns.append(a, none);
            try lc.append(a, none);
            try lo.append(a, none);
            try hi.append(a, none);
            try tl.append(a, 0);
            return @intCast(l.items.len - 1);
        }
    }.f;
    _ = try addNode(arena, &label, &first_child, &next_sibling, &last_child, &term_lo, &term_hi, &term_len, 0);
    var cut_keys: usize = 0;
    var i: usize = 0;
    while (i < pats.len) {
        const key = cut(pats[i].bytes);
        var j = i + 1;
        while (j < pats.len and std.mem.eql(u8, cut(pats[j].bytes), key)) j += 1;
        var node: u32 = 0;
        for (key) |c| {
            const lc = last_child.items[node];
            if (lc != none and label.items[lc] == c) {
                node = lc;
                continue;
            }
            const child = try addNode(arena, &label, &first_child, &next_sibling, &last_child, &term_lo, &term_hi, &term_len, c);
            if (lc == none) first_child.items[node] = child else next_sibling.items[lc] = child;
            last_child.items[node] = child;
            node = child;
        }
        term_lo.items[node] = @intCast(i);
        term_hi.items[node] = @intCast(j);
        term_len.items[node] = @intCast(key.len);
        cut_keys += 1;
        i = j;
    }
    const nodes = label.items.len;

    // Placement, breadth first: each node's children go where every `base + label` is free.
    const Cell = extern struct { base: u32 = 0, check: u32 = none, fail: u32 = 0, out: u32 = 0 };
    var cells: std.ArrayList(Cell) = .empty;
    defer cells.deinit(gpa);
    var used: std.ArrayList(bool) = .empty;
    defer used.deinit(gpa);
    const da_of = try arena.alloc(u32, nodes);
    var queue = try arena.alloc(u32, nodes);
    var q_len: usize = 1;
    queue[0] = 0;
    da_of[0] = 0;
    try cells.appendNTimes(gpa, .{}, 257);
    try used.appendNTimes(gpa, false, 257);
    used.items[0] = true;
    var next_free: usize = 1;
    var high: usize = 1;
    var labels: [256]u8 = undefined;
    var qi: usize = 0;
    while (qi < q_len) : (qi += 1) {
        const node = queue[qi];
        const s = da_of[node];
        var nl: usize = 0;
        var ch = first_child.items[node];
        while (ch != none) : (ch = next_sibling.items[ch]) {
            labels[nl] = label.items[ch];
            nl += 1;
        }
        if (nl == 0) continue;
        var p = @max(next_free, labels[0]);
        var tries: usize = 0;
        const base: usize = search: while (true) : (p += 1) {
            // A crowded region costs a long search for nodes with many children: after
            // 1,024 failed bases, start where nothing has been placed yet.
            tries += 1;
            if (tries == 1024) p = @max(p, high + labels[0]);
            if (p >= used.items.len) break :search p - labels[0];
            if (used.items[p]) continue;
            const b = p - labels[0];
            for (labels[1..nl]) |c| {
                if (b + c < used.items.len and used.items[b + c]) continue :search;
            }
            break :search b;
        };
        if (base + 257 > cells.items.len) {
            const grow = base + 257 - cells.items.len;
            try cells.appendNTimes(gpa, .{}, grow);
            try used.appendNTimes(gpa, false, grow);
        }
        cells.items[s].base = @intCast(base);
        ch = first_child.items[node];
        while (ch != none) : (ch = next_sibling.items[ch]) {
            const at = base + label.items[ch];
            used.items[at] = true;
            cells.items[at].check = s;
            da_of[ch] = @intCast(at);
            queue[q_len] = ch;
            q_len += 1;
            high = @max(high, at + 1);
        }
        while (next_free < used.items.len and used.items[next_free]) next_free += 1;
    }

    // Failure links and outputs, breadth first, so a state's failure target is done first.
    const lo_of = try arena.alloc(u32, cells.items.len);
    const hi_of = try arena.alloc(u32, cells.items.len);
    const len_of = try arena.alloc(u16, cells.items.len);
    const dict = try arena.alloc(u32, cells.items.len);
    @memset(dict, none);
    for (queue[0..q_len]) |node| {
        const s = da_of[node];
        lo_of[s] = term_lo.items[node];
        hi_of[s] = term_hi.items[node];
        len_of[s] = term_len.items[node];
    }
    const cs = cells.items;
    for (queue[1..q_len]) |node| {
        const t = da_of[node];
        const parent = cs[t].check;
        const c = t - cs[parent].base;
        var fail: u32 = 0;
        if (parent != 0) {
            var f = cs[parent].fail;
            while (true) {
                const x = cs[f].base + c;
                if (cs[x].check == f) {
                    fail = x;
                    break;
                }
                if (f == 0) break;
                f = cs[f].fail;
            }
        }
        cs[t].fail = fail;
        const term = lo_of[t] != none;
        cs[t].out = @intFromBool(term) + cs[fail].out;
        dict[t] = if (term) t else dict[fail];
    }
    const build_ns = nsSince(io, t_build);
    var placed: usize = 0;
    for (used.items) |u| placed += @intFromBool(u);
    std.debug.print("depth {d}: {d} cut keys, {d} states in {d} cells ({d:.1}% used), {d:.1} MiB of cells; built in {d:.2} s; peak RSS {d:.0} MiB before the build, {d:.0} MiB after\n", .{
        da_depth, cut_keys, nodes, cs.len, 100 * @as(f64, @floatFromInt(placed)) / @as(f64, @floatFromInt(cs.len)), @as(f64, @floatFromInt(cs.len * @sizeOf(Cell))) / 1048576, @as(f64, @floatFromInt(build_ns)) / 1e9, @as(f64, @floatFromInt(rss_before)) / 1048576, @as(f64, @floatFromInt(peakRss())) / 1048576,
    });

    const datas = try readCorpus(gpa, io, corpus);
    defer freeCorpus(gpa, datas);
    var best1: u64 = std.math.maxInt(u64);
    var best12: u64 = std.math.maxInt(u64);
    var cands: u64 = 0;
    var verified: u64 = 0;
    for (0..rounds) |_| {
        var t = now(io);
        var n: u64 = 0;
        for (datas) |d| {
            var s: u32 = 0;
            for (d) |c| {
                while (true) {
                    const x = cs[s].base + c;
                    if (cs[x].check == s) {
                        s = x;
                        break;
                    }
                    if (s == 0) break;
                    s = cs[s].fail;
                }
                n += cs[s].out;
            }
        }
        best1 = @min(best1, nsSince(io, t));
        cands = n;
        t = now(io);
        var v: u64 = 0;
        for (datas) |d| {
            var s: u32 = 0;
            for (d, 0..) |c, at| {
                while (true) {
                    const x = cs[s].base + c;
                    if (cs[x].check == s) {
                        s = x;
                        break;
                    }
                    if (s == 0) break;
                    s = cs[s].fail;
                }
                var k = dict[s];
                while (k != none) : (k = dict[cs[k].fail]) {
                    const start = at + 1 - len_of[k];
                    for (pats[lo_of[k]..hi_of[k]]) |key| {
                        if (key.bytes.len <= d.len - start and std.mem.eql(u8, d[start..][0..key.bytes.len], key.bytes)) v += 1;
                    }
                }
            }
        }
        best12 = @min(best12, nsSince(io, t));
        verified = v;
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    std.debug.print("{d} files, {d:.1} MB, best of {d}\n", .{ datas.len, mb, rounds });
    std.debug.print("stage 1 (cut keys):        {d:.1} MB/s per core, {d:.1} candidates per MB\n", .{ mbPerS(mb, best1), perMb(cands, mb) });
    std.debug.print("stage 1 + confirm:         {d:.1} MB/s per core, {d:.1} whole-key matches per MB\n", .{ mbPerS(mb, best12), perMb(verified, mb) });
}

/// `fdr --domain N`: bits of the reach table index (a hash of two bytes; 16 is exact).
var fdr_domain: u5 = 13;

/// E2: an FDR-style shift-or prototype (Hyperscan's FDR, simplified) over the window keys.
/// Keys go to 8 buckets, each of one key length (a length gets buckets in proportion to its
/// keys, at least one). A 64-bit state holds 8 lanes of 8 bucket bits; each position shifts
/// it up a lane and ORs in the reach-table word for the hash of its two bytes, in which a
/// zero bit says some key of that bucket has those two bytes that many positions before its
/// end. A zero bit in the top lane is a candidate: that bucket may have a key ending here,
/// confirmed by looking the input's last `len` bytes up in the bucket's hash set.
fn fdrStage(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    if (ac_anchor_keys) return error.FdrTakesWindowKeys;
    const ks = try partitionKeys(gpa, arena, &index, .window);
    const pats = ks.patterns;
    // Buckets take runs of one length.
    std.mem.sort(zav.regex.literals.Pattern, pats, {}, struct {
        fn lt(_: void, a: zav.regex.literals.Pattern, b: zav.regex.literals.Pattern) bool {
            if (a.bytes.len != b.bytes.len) return a.bytes.len < b.bytes.len;
            return std.mem.lessThan(u8, a.bytes, b.bytes);
        }
    }.lt);
    const buckets = 8;
    var count_by_len: [10]usize = @splat(0);
    for (pats) |p| {
        if (p.bytes.len < 2 or p.bytes.len > 8) return error.FdrKeyLength;
        count_by_len[p.bytes.len] += 1;
    }
    var share: [10]usize = @splat(0);
    var assigned: usize = 0;
    for (count_by_len, &share) |c, *s| if (c > 0) {
        s.* = 1;
        assigned += 1;
    };
    if (assigned > buckets) return error.FdrTooManyLengths;
    while (assigned < buckets) : (assigned += 1) {
        var pick: usize = 0;
        var most: f64 = 0;
        for (count_by_len, share, 0..) |c, s, len| if (s > 0) {
            const per = @as(f64, @floatFromInt(c)) / @as(f64, @floatFromInt(s));
            if (per > most) {
                most = per;
                pick = len;
            }
        };
        share[pick] += 1;
    }
    const domain_size = @as(usize, 1) << fdr_domain;
    const reach = try arena.alloc(u64, domain_size);
    @memset(reach, std.math.maxInt(u64));
    var bucket_len: [buckets]usize = undefined;
    var sets: [buckets]std.AutoHashMapUnmanaged(u64, void) = @splat(.empty);
    defer for (&sets) |*s| s.deinit(gpa);
    const pack = struct {
        fn f(b: []const u8) u64 {
            var v: u64 = 0;
            for (b, 0..) |x, k| v |= @as(u64, x) << @intCast(8 * k);
            return v;
        }
    }.f;
    const hashPair = struct {
        inline fn f(pair: u32) usize {
            if (fdr_domain == 16) return pair;
            return (pair *% 0x9e37_79b1) >> @intCast(32 - @as(u32, fdr_domain));
        }
    }.f;
    const t_build = now(io);
    var b: usize = 0;
    var start: usize = 0;
    var care: [buckets]u64 = @splat(0);
    for (share, 0..) |s, len| if (s > 0) {
        const n = count_by_len[len];
        for (0..s) |k| {
            const lo = start + k * n / s;
            const hi = start + (k + 1) * n / s;
            bucket_len[b] = len;
            const nwin = @min(len - 1, 8);
            for (0..nwin) |j| care[b] |= @as(u64, 1) << @intCast(8 * (7 - j) + b);
            for (pats[lo..hi]) |p| {
                for (0..nwin) |j| {
                    const end = len - 1 - j;
                    const pair = @as(u32, p.bytes[end - 1]) | @as(u32, p.bytes[end]) << 8;
                    reach[hashPair(pair)] &= ~(@as(u64, 1) << @intCast(8 * (7 - j) + b));
                }
                try sets[b].put(gpa, pack(p.bytes), {});
            }
            b += 1;
        }
        start += n;
    };
    // A lane before a bucket's first window never rules it out.
    var dont_care: u64 = 0;
    for (care, 0..) |c, k| {
        for (0..8) |lane| {
            const bit = @as(u64, 1) << @intCast(8 * lane + k);
            if (c & bit == 0) dont_care |= bit;
        }
    }
    var cleared: [buckets]u64 = @splat(0);
    for (reach) |*r| {
        r.* &= ~dont_care;
        for (0..buckets) |k| {
            for (0..8) |lane| cleared[k] += @intFromBool(r.* >> @intCast(8 * lane + k) & 1 == 0 and care[k] >> @intCast(8 * lane + k) & 1 != 0);
        }
    }
    const build_ns = nsSince(io, t_build);
    std.debug.print("domain {d} bits ({d} KiB reach table), built in {d:.2} s; buckets:", .{ fdr_domain, domain_size * 8 / 1024, @as(f64, @floatFromInt(build_ns)) / 1e9 });
    for (0..buckets) |k| {
        const lanes = @popCount(care[k]);
        std.debug.print(" [{d}B, {d} keys, {d:.1}% of reach bits clear]", .{ bucket_len[k], sets[k].count(), 100 * @as(f64, @floatFromInt(cleared[k])) / @as(f64, @floatFromInt(domain_size * lanes)) });
    }
    std.debug.print("\n", .{});

    const datas = try readCorpus(gpa, io, corpus);
    defer freeCorpus(gpa, datas);
    var best1: u64 = std.math.maxInt(u64);
    var best12: u64 = std.math.maxInt(u64);
    var cands: u64 = 0;
    var verified: u64 = 0;
    for (0..rounds) |_| {
        var t = now(io);
        var n: u64 = 0;
        for (datas) |d| {
            if (d.len < 2) continue;
            // Zero lanes before the input: a key may start at its first byte.
            var st: u64 = 0;
            for (1..d.len) |k| {
                st = (st << 8) | reach[hashPair(@as(u32, d[k - 1]) | @as(u32, d[k]) << 8)];
                n += @popCount(~@as(u8, @truncate(st >> 56)));
            }
        }
        best1 = @min(best1, nsSince(io, t));
        cands = n;
        t = now(io);
        var v: u64 = 0;
        for (datas) |d| {
            if (d.len < 2) continue;
            var st: u64 = 0;
            for (1..d.len) |k| {
                st = (st << 8) | reach[hashPair(@as(u32, d[k - 1]) | @as(u32, d[k]) << 8)];
                var hit = ~@as(u8, @truncate(st >> 56));
                while (hit != 0) : (hit &= hit - 1) {
                    const bk = @ctz(hit);
                    const len = bucket_len[bk];
                    if (k + 1 < len) continue;
                    v += @intFromBool(sets[bk].contains(pack(d[k + 1 - len .. k + 1])));
                }
            }
        }
        best12 = @min(best12, nsSince(io, t));
        verified = v;
    }
    const mb = @as(f64, @floatFromInt(corpus.bytes)) / 1e6;
    std.debug.print("{d} files, {d:.1} MB, best of {d}\n", .{ datas.len, mb, rounds });
    std.debug.print("stage 1 (shift-or):        {d:.1} MB/s per core, {d:.1} bucket candidates per MB\n", .{ mbPerS(mb, best1), perMb(cands, mb) });
    std.debug.print("stage 1 + confirm:         {d:.1} MB/s per core, {d:.1} whole-key matches per MB\n", .{ mbPerS(mb, best12), perMb(verified, mb) });
}

/// The process's peak resident set in bytes (macOS reports bytes, Linux KiB).
fn peakRss() u64 {
    const r = std.posix.getrusage(std.posix.rusage.SELF);
    const v: u64 = @intCast(r.maxrss);
    return if (builtin.os.tag.isDarwin()) v else v * 1024;
}

/// The programs whose atoms reach the verifier most often, and the programs most often run
/// by the whole-buffer scanner (no atom, or deferred and not batched).
fn top(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    const progs = index.programs.?;
    const verifies = try gpa.alloc(u32, progs.count());
    defer gpa.free(verifies);
    @memset(verifies, 0);
    const scans = try gpa.alloc(u32, progs.count());
    defer gpa.free(scans);
    @memset(scans, 0);
    const w = try Worker.init(gpa, &index);
    const exhausted = try gpa.alloc(u32, progs.count());
    defer gpa.free(exhausted);
    @memset(exhausted, 0);
    var stats: pf.Stats = .{ .per_prog = verifies, .per_prog_scans = scans, .per_prog_exhausted = exhausted };
    for (corpus.paths.items) |p| {
        const data = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(data);
        _ = try scanOne(&index, w, data, .auto, &stats);
    }
    std.debug.print("{d} verifies, {d} whole-buffer scans\n", .{ stats.verifies, stats.scans });
    for ([_][]const u32{ verifies, scans, exhausted }, 0..) |counts, which| {
        const order = try gpa.alloc(u32, progs.count());
        defer gpa.free(order);
        for (order, 0..) |*o, k| o.* = @intCast(k);
        std.mem.sortUnstable(u32, order, counts, struct {
            fn lt(c: []const u32, a: u32, b: u32) bool {
                return c[a] > c[b];
            }
        }.lt);
        std.debug.print("{s}\n", .{([_][]const u8{ "most verified atoms", "most scanned programs", "verify budget exhausted" })[which]});
        var buf: [160]u8 = undefined;
        for (order[0..25]) |k| {
            const n = counts[k];
            if (n == 0) break;
            const p = progs.get(k);
            var wr: std.Io.Writer = .fixed(&buf);
            zav.compile.hexsig.format(p.pattern, &wr) catch {};
            const deferred = p.header.flags & prog.flag_deferred != 0;
            std.debug.print("  {d:>7}  prog {d} sig {d}.{d} t={d}{s}: {s}\n", .{ n, k, p.header.sig, p.header.subsig, p.header.target, if (deferred) " deferred" else "", wr.buffered() });
        }
    }
}

/// The grams at stage-one candidates most often, per filter kind.
fn grams(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var counts: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    defer counts.deinit(gpa);
    var ring: [pf.ring_len]pf.Candidate = undefined;
    for (corpus.paths.items) |p| {
        const d = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(d);
        const part = index.partitionFor(targetOf(d)) orelse continue;
        var pos: usize = 0;
        while (pos < d.len) {
            const n, const next = pf.stage1(part, d, pos, d.len, &ring);
            pos = next;
            for (ring[0..n]) |c| {
                if (c.pos + 4 > d.len) continue;
                const f = part.filters[c.filter];
                const key = @as(u64, pf.load4(d, c.pos)) | @as(u64, f.stride) << 32 | @as(u64, f.q) << 40;
                const e = try counts.getOrPut(gpa, key);
                if (!e.found_existing) e.value_ptr.* = 0;
                e.value_ptr.* += 1;
            }
        }
    }
    const Pair = struct { k: u64, n: u32 };
    var pairs: std.ArrayList(Pair) = .empty;
    defer pairs.deinit(gpa);
    var it = counts.iterator();
    while (it.next()) |e| try pairs.append(gpa, .{ .k = e.key_ptr.*, .n = e.value_ptr.* });
    std.mem.sortUnstable(Pair, pairs.items, {}, struct {
        fn lt(_: void, a: Pair, b: Pair) bool {
            return a.n > b.n;
        }
    }.lt);
    for (pairs.items[0..@min(40, pairs.items.len)]) |x| {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, @truncate(x.k), .little);
        for (&b) |*c| if (c.* < 0x20 or c.* > 0x7e) {
            c.* = '.';
        };
        std.debug.print("  {d:>8}  stride {d} q {d}  {x:0>8} '{s}'\n", .{ x.n, (x.k >> 32) & 0xff, x.k >> 40, @as(u32, @truncate(x.k)), &b });
    }
}

/// The stage-one kernel against the scalar reference, file by file, plus as much random data.
fn kernelDiff(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, corpus: Corpus) !void {
    var ring: [pf.ring_len]pf.Candidate = undefined;
    var want: std.ArrayList(pf.Candidate) = .empty;
    defer want.deinit(gpa);
    var got: std.ArrayList(pf.Candidate) = .empty;
    defer got.deinit(gpa);
    var bytes: u64 = 0;
    var cands: u64 = 0;
    var prng = std.Random.DefaultPrng.init(1);
    const lt = struct {
        fn less(_: void, a: pf.Candidate, b: pf.Candidate) bool {
            return @as(u64, @bitCast(a)) < @as(u64, @bitCast(b));
        }
    }.less;
    for (0..2 * corpus.paths.items.len) |k| {
        const random_round = k >= corpus.paths.items.len;
        const p = corpus.paths.items[k % corpus.paths.items.len];
        const d = try std.Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 31));
        defer gpa.free(d);
        if (random_round) prng.random().bytes(d);
        const part = index.partitionFor(targetOf(d)) orelse continue;
        want.clearRetainingCapacity();
        try pf.stage1Reference(part, d, &want, gpa);
        std.mem.sort(pf.Candidate, want.items, {}, lt);
        // Every CPU variant of the kernel this machine can run.
        var kbuf: [8]*const pf.Kernel = undefined;
        for (pf.runnableKernels(&kbuf)) |kern| {
            got.clearRetainingCapacity();
            var pos: usize = 0;
            while (pos < d.len) {
                const n, const next = pf.stage1With(kern.run, part, d, pos, d.len, &ring);
                try got.appendSlice(gpa, ring[0..n]);
                pos = next;
            }
            std.mem.sort(pf.Candidate, got.items, {}, lt);
            if (!std.mem.eql(u64, @ptrCast(want.items), @ptrCast(got.items))) {
                std.debug.print("MISMATCH {s}{s} ({s}): kernel {d}, reference {d}\n", .{ p, if (random_round) " (random)" else "", kern.name, got.items.len, want.items.len });
                var x: usize = 0;
                var y: usize = 0;
                while (x < got.items.len or y < want.items.len) {
                    const g: u64 = if (x < got.items.len) @bitCast(got.items[x]) else std.math.maxInt(u64);
                    const h: u64 = if (y < want.items.len) @bitCast(want.items[y]) else std.math.maxInt(u64);
                    if (g == h) {
                        x += 1;
                        y += 1;
                    } else if (g < h) {
                        const c = got.items[x];
                        std.debug.print("  kernel only: pos {d} filter {d} (stride {d} q {d}) len {d}\n", .{ c.pos, c.filter, part.filters[c.filter].stride, part.filters[c.filter].q, d.len });
                        x += 1;
                    } else {
                        const c = want.items[y];
                        std.debug.print("  reference only: pos {d} filter {d} (stride {d} q {d}) len {d}\n", .{ c.pos, c.filter, part.filters[c.filter].stride, part.filters[c.filter].q, d.len });
                        y += 1;
                    }
                }
                return error.KernelMismatch;
            }
        }
        bytes += d.len;
        cands += got.items.len;
    }
    var kbuf: [8]*const pf.Kernel = undefined;
    std.debug.print("kernel = reference for variants", .{});
    for (pf.runnableKernels(&kbuf)) |kern| std.debug.print(" {s}", .{kern.name});
    std.debug.print(" on {d} files and as many random buffers: {d:.1} MB, {d} candidates\n", .{ corpus.paths.items.len, @as(f64, @floatFromInt(bytes)) / 1e6, cands });
}

/// Logical signatures planted one per file, prefiltered (with deferral) against reference
/// verdicts: each hex subsig's first variant is synthesised (shortest gaps, first
/// alternatives) and the subsigs are concatenated with filler between them.
fn planted(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex, limit: usize) !void {
    const progs = index.programs.?;
    const table = index.ldb.?;
    const w = try Worker.init(gpa, &index);
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(gpa);
    var tested: usize = 0;
    var detected_both: usize = 0;
    var deferred_rules: usize = 0;
    var inconclusive: usize = 0;
    var detected_prefilter_only_limited: usize = 0;
    var mismatches: usize = 0;
    var other_first: usize = 0;
    var clean_both: usize = 0;
    const n = @min(limit, table.records.len);
    const step = @max(1, table.records.len / n);
    var rec_i: usize = planted_record orelse 0;
    while (rec_i < table.records.len and tested < n) : (rec_i += step) {
        if (planted_record != null and tested > 0) break;
        const rec = table.records[rec_i];
        if (rec.prog_count == 0) continue;
        buf.clearRetainingCapacity();
        for (0..64) |_| try buf.append(gpa, ' ');
        var last_subsig: i32 = -1;
        var any_deferred = false;
        var target: u8 = 0;
        var pinned = false;
        for (rec.prog_first..rec.prog_first + rec.prog_count) |i| {
            const p = progs.get(i);
            if (@as(i32, p.header.subsig) == last_subsig) continue;
            last_subsig = p.header.subsig;
            target = p.header.target;
            if (p.header.off_kind != .any) pinned = true;
            any_deferred = any_deferred or p.header.flags & prog.flag_deferred != 0;
            try sample(gpa, &buf, p, r);
            for (0..16) |_| try buf.append(gpa, ' ');
        }
        if (pinned) continue;
        tested += 1;
        if (any_deferred) deferred_rules += 1;
        w.state.reset();
        var budget: vm.Budget = .{};
        var tracker = zav.engine.limits.Tracker.init(.{});
        const file: bodyscan.File = .{ .info = .{ .size = buf.items.len }, .target = target };
        const a = try bodyscan.scanBufferScratch(&index, buf.items, file, &budget, &tracker, &w.state, .auto, null, w.scan);
        w.state.reset();
        budget = .{};
        const b = try bodyscan.scanBufferScratch(&index, buf.items, file, &budget, &tracker, &w.state, .reference, null, w.scan);
        // The reference path searches every program, so its logical state can overflow
        // where the prefiltered one does not: such a file decides nothing.
        if (b == .limited) {
            inconclusive += 1;
            if (a == .infected) {
                detected_prefilter_only_limited += 1;
            } else {
                // Neither path decides this file: name it, so `--record N` can rerun it against
                // a `--no-defer` build.
                std.debug.print("UNDECIDED record {d}: prefiltered {any}, reference {any}\n", .{ rec_i, a, b });
            }
            continue;
        }
        // Both detecting, but another signature first: a planted file can satisfy several
        // signatures of one family, and the two paths find matches in a different order.
        if (a == .infected and b == .infected and a.infected.sig != b.infected.sig) {
            other_first += 1;
            continue;
        }
        if (std.meta.activeTag(a) != std.meta.activeTag(b)) {
            std.debug.print("MISMATCH record {d}: prefiltered {any}, reference {any}\n", .{ rec_i, a, b });
            // The file, for `top` and `vmprog`.
            var name_buf: [64]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "planted-{d}.bin", .{rec_i});
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = name, .data = buf.items });
            mismatches += 1;
            continue;
        }
        if (a == .infected) detected_both += 1 else clean_both += 1;
    }
    std.debug.print("{d} logical signatures planted ({d} with deferred subsigs): {d} mismatches, {d} detected by both ({d} reporting another signature of the file first), {d} where the reference ran out of logical state ({d} of them detected by the prefiltered path), {d} clean in both\n", .{ tested, deferred_rules, mismatches, detected_both + other_first, other_first, inconclusive, detected_prefilter_only_limited, clean_both });
    if (mismatches > 0) return error.Mismatch;
}

/// E4: worst-case inputs built from the database itself (so they are never committed; this is
/// their generator), 1 MiB each, scanned with the default budgets: time and verify steps per
/// MB, and the verdict (a budget that runs out must say so).
fn worst(gpa: std.mem.Allocator, io: std.Io, index: bodyscan.BodyIndex) !void {
    const progs = index.programs.?;
    const w = try Worker.init(gpa, &index);
    var prng = std.Random.DefaultPrng.init(9);
    const r = prng.random();
    const size = 1 << 20;
    const Kind = enum { anchors, unbounded, subsigs, zeros_opcodes };
    var over: usize = 0;
    for (std.enums.values(Kind)) |kind| {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(gpa);
        var i: usize = 0;
        var used: usize = 0;
        while (buf.items.len < size) : (i = (i + 7919) % progs.count()) {
            const p = progs.get(i);
            if (p.header.off_kind != .any or p.header.anchor_op == prog.no_anchor) continue;
            const ldb = p.header.flags & prog.flag_ldb != 0;
            switch (kind) {
                // Every program's anchor literal alone, back to back: the most candidates
                // that all fail in the verifier.
                .anchors => {
                    if (p.header.target > 1) continue;
                    const lit = p.pattern.bytes(p.pattern.ops[p.header.anchor_op]);
                    if (lit.len < 5) continue;
                    // The last byte changed: the atom still fires, the verifier fails.
                    try buf.appendSlice(gpa, lit[0 .. lit.len - 1]);
                    try buf.append(gpa, lit[lit.len - 1] ^ 0x55);
                },
                // Programs with an unbounded gap: everything but their last part, repeated,
                // so each candidate searches to the end of the data.
                .unbounded => {
                    if (p.header.part_count < 2 or p.header.target > 1) continue;
                    var part: usize = 0;
                    var unbounded = false;
                    for (p.pattern.ops) |o| if (o.code == .part_end and o.b == zav.compile.ir.unbounded) {
                        unbounded = true;
                    };
                    if (!unbounded) continue;
                    // Every part but the last.
                    var last_end: usize = 0;
                    for (p.pattern.ops, 0..) |o, k| if (o.code == .part_end) {
                        last_end = k;
                        part += 1;
                    };
                    const cut: prog.Program = .{ .header = p.header, .pattern = .{ .ops = p.pattern.ops[0..last_end], .data = p.pattern.data } };
                    try sample(gpa, &buf, cut, r);
                },
                // One subsig of many logical signatures, complete: every one touches state.
                .subsigs => {
                    if (!ldb or p.header.flags & prog.flag_deferred != 0 or p.header.target > 1) continue;
                    try sample(gpa, &buf, p, r);
                    // The last byte changed, so the subsig is verified and fails at its end.
                    buf.items[buf.items.len - 1] ^= 0x55;
                },
                // Zero padding and the short opcodes the tier-D body signatures start with.
                .zeros_opcodes => {
                    for (0..64) |_| try buf.appendSlice(gpa, &[_]u8{ 0, 0, 0, 0, 0xe8, 0x01, 0, 0, 0, 0x86, 0x01, 0x66, 0x88, 0x01, 0xff, 0xe9, 0x68, 0, 0, 0, 0, 0xff, 0x25 });
                    used += 1;
                    if (used > 1000) break;
                },
            }
        }
        const data = buf.items[0..@min(buf.items.len, size)];
        // Break every whole match the pieces happen to make, so the scan runs to the end:
        // overwrite each detection's bytes with noise until the file is clean.
        var broken: usize = 0;
        while (broken < 2000) : (broken += 1) {
            w.state.reset();
            var budget: vm.Budget = .{ .verify_per_kib = verify_per_kib };
            var tracker = zav.engine.limits.Tracker.init(.{});
            const v = try bodyscan.scanBufferScratch(&index, data, .{ .info = .{ .size = data.len }, .target = 1 }, &budget, &tracker, &w.state, .auto, null, w.scan);
            if (v != .infected) break;
            const d = v.infected;
            const lo = d.start -| 4;
            const hi = @min(data.len, @max(d.end, d.start + 1) + 4);
            r.bytes(data[lo..hi]);
        }
        var best: u64 = std.math.maxInt(u64);
        var steps: u64 = 0;
        var verdict: bodyscan.Verdict = .clean;
        var stats: pf.Stats = .{};
        for (0..3) |_| {
            w.state.reset();
            var budget: vm.Budget = .{ .verify_per_kib = verify_per_kib };
            var tracker = zav.engine.limits.Tracker.init(.{});
            stats = .{};
            const t = now(io);
            verdict = try bodyscan.scanBufferScratch(&index, data, .{ .info = .{ .size = data.len }, .target = 1 }, &budget, &tracker, &w.state, .auto, &stats, w.scan);
            best = @min(best, nsSince(io, t));
            steps = budget.used;
        }
        const mb = @as(f64, @floatFromInt(data.len)) / 1e6;
        if (verdict == .infected) {
            const names = try zav.engine.hashscan.HashIndex.load(index_db);
            var nb: [256]u8 = undefined;
            std.debug.print("  ({s} at {d})\n", .{ names.meta.?.name(verdict.infected.sig, &nb) catch "?", verdict.infected.start });
        }
        std.debug.print("  ({d} matches broken)\n", .{broken});
        const ms_per_mb = @as(f64, @floatFromInt(best)) / 1e6 / mb;
        // The machine's own yardstick: stage one alone over the same bytes, best of 20.
        const part = index.partitionFor(1).?;
        var base: u64 = std.math.maxInt(u64);
        var ring: [pf.ring_len]pf.Candidate = undefined;
        for (0..20) |_| {
            const t = now(io);
            var pos: usize = 0;
            var n: usize = 0;
            while (pos < data.len) {
                const got, const next = pf.stage1(part, data, pos, data.len, &ring);
                n += got;
                pos = next;
            }
            std.mem.doNotOptimizeAway(n);
            base = @min(base, nsSince(io, t));
        }
        const base_ms = @as(f64, @floatFromInt(base)) / 1e6 / mb;
        const ratio = ms_per_mb / base_ms;
        {
            const names = try zav.engine.hashscan.HashIndex.load(index_db);
            var nb: [256]u8 = undefined;
            const heavy = w.state.regex_worst;
            if (heavy.steps > 0) std.debug.print("  most PCRE steps: {s}, {d} ({d:.1} per byte){s}\n", .{
                names.meta.?.name(index.ldb.?.records[heavy.ldb].sig, &nb) catch "?",
                heavy.steps,
                @as(f64, @floatFromInt(heavy.steps)) / @as(f64, @floatFromInt(data.len)),
                if (w.state.regex_limited_ldb != null) ", out of budget" else "",
            });
            std.debug.print("  stage one alone {d:.3} ms/MB; this input {d:.1}x that\n", .{ base_ms, ratio });
        }
        var what_buf: [64]u8 = undefined;
        const what = switch (verdict) {
            .limited => |e| std.fmt.bufPrint(&what_buf, "limited ({t})", .{e}) catch "limited",
            else => @tagName(std.meta.activeTag(verdict)),
        };
        std.debug.print("{t:<14} {d:>7.2} ms/MB  {d:>9.0} steps/MB  {d:>8.0} verifies/MB  {d:>8.0} candidates/MB  {s}\n", .{
            kind,                                           ms_per_mb,
            @as(f64, @floatFromInt(steps)) / mb,            @as(f64, @floatFromInt(stats.verifies)) / mb,
            @as(f64, @floatFromInt(stats.candidates)) / mb, what,
        });
        if (ms_per_mb > worst_max_ms or ratio > worst_max_ratio) over += 1;
    }
    if (over > 0) {
        std.debug.print("{d} inputs over the pass line ({d} ms/MB, {d}x stage one)\n", .{ over, worst_max_ms, worst_max_ratio });
        std.process.exit(1);
    }
}

fn sample(gpa: std.mem.Allocator, out: *std.ArrayList(u8), p: prog.Program, r: std.Random) !void {
    for (p.pattern.ops) |o| switch (o.code) {
        .lit => try out.appendSlice(gpa, p.pattern.bytes(o)),
        .masked => for (p.pattern.bytes(o), p.pattern.masks(o)) |v, m| {
            if (o.flags & zav.compile.ir.op_negate != 0) {
                try out.append(gpa, (v & m) ^ m ^ 0xff);
            } else try out.append(gpa, (r.int(u8) & ~m) | (v & m));
        },
        .gapf => for (0..o.a) |_| try out.append(gpa, 'x'),
        .alt => for (p.pattern.altOps(p.pattern.alternatives(o)[0])) |x| switch (x.code) {
            .lit, .masked => try out.appendSlice(gpa, p.pattern.bytes(x)),
            else => for (0..x.a) |_| try out.append(gpa, 'x'),
        },
        .nalt => for (0..o.b & 0xffff) |_| try out.append(gpa, 0xa5),
        .bound => try out.append(gpa, ' '),
        .part_end => for (0..o.a) |_| try out.append(gpa, 'x'),
        else => {},
    };
}

fn census(database: zav.db.reader.Database, index: bodyscan.BodyIndex) !void {
    if (database.section(.prefilter, 0)) |sec| std.debug.print("PREFILTER section: {d} bytes\n", .{sec.len});
    var buf: [4096]u8 = undefined;
    var w = std.debug.lockStderr(&buf).terminal().writer;
    defer std.debug.unlockStderr();
    try zav.match.prefilter.describe(&index.prefilters, w);
    // Anchored index groups by offset kind, and their list programs.
    for ([_]u8{ 0, 1 }) |part| if (index.anchored[part]) |ai| {
        var kinds: [8]u64 = @splat(0);
        var lists: [8]u64 = @splat(0);
        var keyed: [8]u64 = @splat(0);
        for (ai.groups) |g| {
            const k = @min(7, @backingInt(g.off_kind));
            kinds[k] += 1;
            lists[k] += g.list_count;
            keyed[k] += g.keyed_count;
        }
        try w.print("  anchored {d}: groups by kind {any}, list programs {any}, keyed {any}\n", .{ part, kinds, lists, keyed });
        if (part == 0) {
            var shown: usize = 0;
            var wins: [6]u64 = @splat(0);
            for (ai.groups) |g| for (ai.groupList(g)) |pi| {
                const p = index.programs.?.get(pi);
                const sh = p.header.off_shift;
                wins[if (sh == 0) 0 else if (sh <= 16) 1 else if (sh <= 256) 2 else if (sh <= 4096) 3 else if (sh <= 65536) 4 else 5] += 1;
                if (shown < 12 and pi % 97 == 0) {
                    shown += 1;
                    var wb: [160]u8 = undefined;
                    var wr: std.Io.Writer = .fixed(&wb);
                    zav.compile.hexsig.format(p.pattern, &wr) catch {};
                    try w.print("    {t} {d},{d}: {s}\n", .{ p.header.off_kind, p.header.off_a, sh, wr.buffered() });
                }
            };
            try w.print("    list windows: shift 0, <=16, <=256, <=4096, <=65536, more: {any}\n", .{wins});
        }
    };
    // Chain lengths of the shared atom table: every candidate walks its key's whole chain.
    if (index.partitionFor(1)) |part| {
        var hist: [8]u64 = @splat(0);
        var longest: usize = 0;
        var in_long: u64 = 0;
        for (part.slots) |sl| {
            if (sl.first == pf.empty_slot) continue;
            var k = sl.first;
            while (part.entries[k].flags & pf.entry_last == 0) k += 1;
            const len = k - sl.first + 1;
            longest = @max(longest, len);
            hist[@min(7, std.math.log2_int(usize, len))] += 1;
            if (len >= 64) in_long += len;
            if (len >= 5000) {
                var wb: [200]u8 = undefined;
                var wr: std.Io.Writer = .fixed(&wb);
                const p0 = index.programs.?.get(part.entries[sl.first].prog);
                zav.compile.hexsig.format(p0.pattern, &wr) catch {};
                try w.print("  key {x:0>8}: {d} entries, stride {d}, e.g. {s}\n", .{ @byteSwap(sl.key), len, part.entries[sl.first].stride, wr.buffered() });
                var lens: [32]u32 = @splat(0);
                var parts_one: usize = 0;
                for (part.entries[sl.first..][0..len], 0..) |e, ei| {
                    const pp = index.programs.?.get(e.prog);
                    lens[@min(31, pp.pattern.ops[pp.header.anchor_op].len)] += 1;
                    if (pp.header.part_count == 1 and pp.pattern.ops.len <= 2) parts_one += 1;
                    if (ei % 20000 == 7) {
                        var wb2: [200]u8 = undefined;
                        var wr2: std.Io.Writer = .fixed(&wb2);
                        zav.compile.hexsig.format(pp.pattern, &wr2) catch {};
                        try w.print("    {s} (sig {d}.{d} flags {x})\n", .{ wr2.buffered(), pp.header.sig, pp.header.subsig, pp.header.flags });
                    }
                }
                try w.print("    anchor literal lengths {any}; single-literal programs {d}\n", .{ lens, parts_one });
            }
        }
        try w.print("  chains: longest {d}; by length 1, 2-3, 4-7, ..., 128+: {any}; {d} entries in chains of 64 or more\n", .{ longest, hist, in_long });
    }
    try w.flush();
}

/// short <db> [target]: the stride-one atoms of one partition (its own target and type 0), by
/// gram length and anchor literal length, with sample patterns.
var hot_key: ?u16 = null;

fn shortAtoms(gpa: std.mem.Allocator, index: bodyscan.BodyIndex, target: u8) !void {
    const progs = index.programs.?;
    const part = index.partitionFor(target).?;
    var seen: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer seen.deinit(gpa);
    var hist: [5][17]u32 = @splat(@splat(0));
    var buf: [200]u8 = undefined;
    var shown: usize = 0;
    // Each entry's key, from the slots.
    const keys = try gpa.alloc(u32, part.entries.len);
    defer gpa.free(keys);
    for (part.slots) |sl| {
        if (sl.first == pf.empty_slot) continue;
        var k = sl.first;
        while (true) : (k += 1) {
            keys[k] = sl.key;
            if (part.entries[k].flags & pf.entry_last != 0) break;
        }
    }
    for (part.entries) |*ep| {
        const e = ep.*;
        if (e.stride != 1) continue;
        const t = e.flags >> pf.entry_target_shift;
        if (t != 0 and t != target) continue;
        if ((try seen.getOrPut(gpa, e.prog)).found_existing) continue;
        const p = progs.get(e.prog);
        const lit_len = p.pattern.ops[p.header.anchor_op].len;
        hist[e.q][@min(lit_len, 16)] += 1;
        const key_hot = if (hot_key) |hk| @as(u16, @truncate(keys[(@intFromPtr(ep) - @intFromPtr(part.entries.ptr)) / @sizeOf(pf.Entry)])) == hk else false;
        if (key_hot or (hot_key == null and shown < 400 and (e.prog % 7 == 0))) {
            shown += 1;
            var wr: std.Io.Writer = .fixed(&buf);
            zav.compile.hexsig.format(p.pattern, &wr) catch {};
            std.debug.print("q{d} lit{d} t{d} {s}\n", .{ e.q, lit_len, t, wr.buffered() });
        }
    }
    for (2..5) |qq| {
        std.debug.print("q={d}:", .{qq});
        for (hist[qq], 0..) |n, l| if (n > 0) std.debug.print(" lit{d}={d}", .{ l, n });
        std.debug.print("\n", .{});
    }
}

/// tierd <db>: the searched programs with a 3- or 2-byte atom, by whether a 4-byte window
/// exists across masks and single-byte alternations (bounded expansion, 16 variants or fewer)
/// or across single-byte wildcards (a sparse gram), and how many programs share each key.
fn tierD(gpa: std.mem.Allocator, index: bodyscan.BodyIndex) !void {
    const progs = index.programs.?;
    const part = index.partitionFor(1).?;
    var seen: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer seen.deinit(gpa);
    var sparse_keys: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    defer sparse_keys.deinit(gpa);
    var expand_keys: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    defer expand_keys.deinit(gpa);
    var total: usize = 0;
    var expandable: usize = 0;
    var sparse_only: usize = 0;
    for (part.entries) |e| {
        if (e.q == 4) continue;
        if ((try seen.getOrPut(gpa, e.prog)).found_existing) continue;
        total += 1;
        const p = progs.get(e.prog);
        // Byte sets of every part at fixed distance from its start: value count and one value.
        var counts: [64]u32 = undefined;
        var vals: [64]u8 = undefined;
        var best_expand: ?u64 = null;
        var best_sparse: ?u64 = null;
        var n: usize = 0;
        for (p.pattern.ops) |o| {
            switch (o.code) {
                .lit => for (p.pattern.bytes(o)) |b| {
                    if (n < counts.len) {
                        counts[n] = 1;
                        vals[n] = b;
                        n += 1;
                    }
                },
                .masked => for (p.pattern.bytes(o), p.pattern.masks(o)) |v, m| {
                    if (n < counts.len) {
                        counts[n] = if (o.flags & zav.compile.ir.op_negate != 0) 255 else @as(u32, 1) << @intCast(8 - @popCount(m));
                        vals[n] = v;
                        n += 1;
                    }
                },
                .gapf => for (0..o.a) |_| {
                    if (n < counts.len) {
                        counts[n] = 256;
                        vals[n] = 0;
                        n += 1;
                    }
                },
                .alt => {
                    var single = o.b & 0xffff == 1 and o.b >> 16 == 1;
                    for (p.pattern.alternatives(o)) |alt| {
                        const ops = p.pattern.altOps(alt);
                        single = single and ops.len == 1 and ops[0].code == .lit and ops[0].len == 1;
                    }
                    if (single and n < counts.len) {
                        counts[n] = o.len;
                        vals[n] = 0;
                        n += 1;
                    } else n = 0;
                },
                else => {
                    // A part boundary or anything variable: windows restart.
                    windows(&counts, &vals, n, &best_expand, &best_sparse);
                    n = 0;
                },
            }
        }
        windows(&counts, &vals, n, &best_expand, &best_sparse);
        if (best_expand) |k| {
            expandable += 1;
            const g = try expand_keys.getOrPut(gpa, k);
            g.value_ptr.* = if (g.found_existing) g.value_ptr.* + 1 else 1;
        } else if (best_sparse) |k| {
            sparse_only += 1;
            const g = try sparse_keys.getOrPut(gpa, k);
            g.value_ptr.* = if (g.found_existing) g.value_ptr.* + 1 else 1;
        }
    }
    var largest_sparse: u32 = 0;
    var it = sparse_keys.valueIterator();
    while (it.next()) |v| largest_sparse = @max(largest_sparse, v.*);
    var largest_expand: u32 = 0;
    var it2 = expand_keys.valueIterator();
    while (it2.next()) |v| largest_expand = @max(largest_expand, v.*);
    std.debug.print("{d} searched programs with 3- or 2-byte atoms (PE partition and type 0): {d} have a 4-byte window across masks or single-byte alternations ({d} distinct keys, largest shared by {d}); {d} more only a sparse gram across wildcards ({d} distinct keys, largest shared by {d}); {d} neither\n", .{ total, expandable, expand_keys.count(), largest_expand, sparse_only, sparse_keys.count(), largest_sparse, total - expandable - sparse_only });
}

/// The first expansion window (4 positions, 16 variants or fewer) and the first sparse gram (4
/// single-valued positions within 8) of a run of byte sets, as keys (positions folded in).
fn windows(counts: *[64]u32, vals: *[64]u8, n: usize, expand: *?u64, sparse: *?u64) void {
    if (n >= 4 and expand.* == null) for (0..n - 3) |s| {
        var prod: u64 = 1;
        for (counts[s..][0..4]) |c| prod *= c;
        if (prod <= 16 and prod > 1) {
            var k: u64 = prod << 40;
            for (vals[s..][0..4], 0..) |v, i| k |= @as(u64, v) << @intCast(8 * i);
            expand.* = k;
            break;
        }
    };
    if (sparse.* == null) for (0..n) |s| {
        var got: usize = 0;
        var k: u64 = 0;
        var shape: u64 = 0;
        var j = s;
        while (j < n and j < s + 8 and got < 4) : (j += 1) if (counts[j] == 1) {
            k |= @as(u64, vals[j]) << @intCast(8 * got);
            shape |= @as(u64, 1) << @intCast(j - s);
            got += 1;
        };
        if (got == 4 and counts[s] == 1) {
            sparse.* = k | shape << 32;
            break;
        }
    };
}
