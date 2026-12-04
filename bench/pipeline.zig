//! The scan pipeline's throughput (P6.03) on a compiled database and the benign corpora
//! (bench/corpus), one core, every file read into memory before anything is timed.
//!
//!   zig build pipeline-bench -Doptimize=ReleaseFast -- <db.zavdb> <corpus-dir>...
//!       [--partition N] [--rounds N] [--out FILE] [--cvd FILE]... [--commit SHA]
//!       [--max-ratio X] [--detect-pua]
//!
//! For each corpus directory, best of `--rounds` passes (default 3) over every file in name
//! order, after an untimed one for each pipeline:
//! 1. the full pipeline: `scan.Pipeline.scanSource` on `Source.memory`, so typing, whole-file
//!    and PE hashes, the fused body scan, the normalisers and the containers, and no I/O;
//! 2. the same pipeline with whole-file hashing off: the database's whole-file need map is
//!    dropped from a copy of the engine, so no object is hashed whole (PE section and import
//!    hashes stay), and nothing in scan.zig changes;
//! 3. stages one and two alone, as `prefilter stages` measures them (E2): stage one on the
//!    active kernel and stage two to a counting sink, no verify, each file typed by its magic
//!    or, with `--partition N`, as target N (E2 runs the PE partition, 1, over all of B1);
//!    stage one alone beside it;
//! 4. stages one and two over the ring and prefetch matrix the design lists, 1024 or 4096
//!    candidates per stage-two batch by 8 or 12 candidates of prefetch. The kernel's ring is
//!    1024 entries, compiled in: a 4096 batch is four stage-one fills into one 32 KiB buffer,
//!    drained together, which is the batch and the cache footprint a 4096 ring would have,
//!    but not its stage-one calls: each fill still returns near 1024 entries. The report says
//!    so beside the matrix.
//!
//! The 1 GB/s target applies to stages one and two (maintainer decision, 2026-12-02): the
//! report states their gap to it plainly, with the full pipeline and the pipeline without
//! whole-file hashing recorded beside them. `--max-ratio X` exits 1 when the full pipeline is
//! more than X times slower than stages one and two on any corpus: a ratio on one machine, as
//! E4 gates (`prefilter worst --max-ratio`), never an absolute MB/s line. A corpus with no
//! bytes gives no ratio, and fails the gate rather than passing it unmeasured.
//!
//! Results are deterministic in content: every timed pass must give each file the `Result` an
//! untimed first pass gave it, byte for byte, and every stage-two pass must hand the verifier
//! the same candidates; a difference is an error. The pipelines run with no scan deadline, and
//! with MaxFileSize and MaxScanSize raised to the largest file when it is over them, so every
//! byte goes through every stage, as it does for stages one and two; the report states both.
//! The Markdown report goes to stdout and to `--out`; the header records the CPU, OS, commit,
//! database identity and each corpus's file and byte counts.
const std = @import("std");
const builtin = @import("builtin");
const zav = @import("zav");
const Io = std.Io;
const pf = zav.match.prefilter;
const scan = zav.engine.scan;
const layerscan = zav.engine.layerscan;
const bodyscan = zav.engine.bodyscan;

/// The target, in bytes per second per core, for stages one and two.
const target_bps: f64 = 1e9;
/// A matrix cell faster than 1024/12 by more than this share is reported as a win.
const win_share: f64 = 0.03;

const usage_text =
    \\usage: pipeline-bench <db.zavdb> <corpus-dir>... [--partition N] [--rounds N] [--out FILE]
    \\                      [--cvd FILE]... [--commit SHA] [--max-ratio X] [--detect-pua]
    \\
    \\  Scan pipeline throughput per core, files read into memory first (Source.memory):
    \\  the full pipeline, the pipeline with whole-file hashing off, stages one and two alone
    \\  (as `prefilter stages`), and stages one and two over the ring and prefetch matrix.
    \\
    \\  --partition N  type every file as target N for stages one and two (E2: 1, the PE partition)
    \\  --rounds N     best of N passes (default 3)
    \\  --out FILE     also write the Markdown report to FILE
    \\  --cvd FILE     a CVD the database was compiled from: its version and SHA-256 are recorded
    \\  --commit SHA   the commit measured (default: git rev-parse HEAD, where it runs)
    \\  --max-ratio X  exit 1 when the full pipeline is over X times slower than stages one and two
    \\  --detect-pua   report PUA signatures, as clamscan --detect-pua=yes
    \\
;

const Options = struct {
    db: []const u8 = "",
    dirs: std.ArrayList([]const u8) = .empty,
    cvds: std.ArrayList([]const u8) = .empty,
    partition: ?u8 = null,
    rounds: usize = 3,
    out: ?[]const u8 = null,
    commit: ?[]const u8 = null,
    max_ratio: ?f64 = null,
    detect_pua: bool = false,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var o: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const has_value = i + 1 < args.len;
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            std.debug.print("{s}", .{usage_text});
            return;
        } else if (std.mem.eql(u8, a, "--partition") and has_value) {
            i += 1;
            o.partition = try std.fmt.parseInt(u8, args[i], 10);
        } else if (std.mem.eql(u8, a, "--rounds") and has_value) {
            i += 1;
            o.rounds = @max(1, try std.fmt.parseInt(usize, args[i], 10));
        } else if (std.mem.eql(u8, a, "--out") and has_value) {
            i += 1;
            o.out = args[i];
        } else if (std.mem.eql(u8, a, "--cvd") and has_value) {
            i += 1;
            try o.cvds.append(arena, args[i]);
        } else if (std.mem.eql(u8, a, "--commit") and has_value) {
            i += 1;
            o.commit = args[i];
        } else if (std.mem.eql(u8, a, "--max-ratio") and has_value) {
            i += 1;
            o.max_ratio = try std.fmt.parseFloat(f64, args[i]);
        } else if (std.mem.eql(u8, a, "--detect-pua")) {
            o.detect_pua = true;
        } else if (std.mem.startsWith(u8, a, "--")) {
            std.debug.print("unknown or incomplete option '{s}'\n{s}", .{ a, usage_text });
            std.process.exit(2);
        } else if (o.db.len == 0) {
            o.db = a;
        } else try o.dirs.append(arena, a);
    }
    if (o.db.len == 0 or o.dirs.items.len == 0) {
        std.debug.print("{s}", .{usage_text});
        std.process.exit(2);
    }

    const cwd = Io.Dir.cwd();
    var engine = try layerscan.Engine.open(gpa, io, cwd, o.db, .{ .allow_unsigned = true });
    defer engine.close(gpa);
    if (o.detect_pua) engine.setDetectPua(true);
    // The same database without whole-file hashing: no need map, so `FileHashes.init` gives
    // null for every size. The copy shares the mapping, and only `engine` is closed.
    var bare = engine;
    bare.hashes.need[@backingInt(zav.compile.ir.HashScope.file)] = null;

    // Spills (stream children and forms past the scratch threshold) go here, removed at the end.
    const spill_path = "zig-out/pipeline-bench-spill";
    try cwd.createDirPath(io, spill_path);
    defer cwd.deleteTree(io, spill_path) catch {};
    var spill = try cwd.openDir(io, spill_path, .{});
    defer spill.close(io);

    const full = try scan.Pipeline.init(gpa, io, &engine);
    defer full.deinit();
    const unhashed = try scan.Pipeline.init(gpa, io, &bare);
    defer unhashed.deinit();
    for ([_]*scan.Pipeline{ full, unhashed }) |p| {
        p.spill_dir = spill;
        // No deadline: every result depends on the bytes, the database and the options alone.
        p.limits.max_scan_time_ms = 0;
    }

    var report: Io.Writer.Allocating = .init(gpa);
    defer report.deinit();
    const w = &report.writer;
    try header(gpa, io, arena, w, &o, &engine);

    var gate_failed = false;
    for (o.dirs.items) |dir| {
        const ratio = try corpus(gpa, io, arena, w, &o, dir, &engine, full, unhashed);
        if (o.max_ratio) |max| if (!gateHolds(ratio, max)) {
            gate_failed = true;
        };
    }
    if (o.max_ratio) |max| {
        try w.print("## Ratio gate\n\nThe full pipeline may be at most {d:.1}x slower than stages one and two on the same machine: {s}.\n", .{ max, if (gate_failed) "FAILED" else "passed" });
    }

    var out_buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    try stdout.interface.writeAll(report.written());
    try stdout.interface.flush();
    if (o.out) |path| {
        if (std.fs.path.dirname(path)) |d| try cwd.createDirPath(io, d);
        try cwd.writeFile(io, .{ .sub_path = path, .data = report.written() });
    }
    if (gate_failed) {
        // An error, not `exit`, so the deferred cleanup (the spill directory) still runs.
        std.debug.print("pipeline-bench: the ratio gate failed: the full pipeline is over --max-ratio {d:.1} times slower than stages one and two, or a corpus had no bytes to measure\n", .{o.max_ratio.?});
        return error.RatioGateFailed;
    }
}

fn header(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, w: *Io.Writer, o: *const Options, engine: *const layerscan.Engine) !void {
    try w.writeAll("# Scan pipeline throughput (P6.03)\n\n");
    const commit = o.commit orelse gitHead(gpa, io, arena) orelse "unknown";
    try w.print("- Commit: {s}\n", .{commit});
    var brand_buf: [64]u8 = undefined;
    const cores = std.Thread.getCpuCount() catch 0;
    try w.print("- CPU: {s} ({t}, {d} logical cores); one core measured, stage-one kernel {s}\n", .{ zav.simd.arch.brand(&brand_buf) orelse "unknown", builtin.cpu.arch, cores, pf.activeKernel().name });
    try w.writeAll("- OS: ");
    try osLine(w);
    try w.print("\n- Build: {s}\n", .{switch (builtin.mode) {
        .debug => "Debug",
        .safe => "ReleaseSafe",
        .fast => "ReleaseFast",
        .small => "ReleaseSmall",
    }});
    const day = std.time.epoch.EpochSeconds{ .secs = @intCast(@max(0, Io.Clock.real.now(io).toSeconds())) };
    const yd = day.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    try w.print("- Date: {d}-{d:0>2}-{d:0>2} (UTC)\n", .{ yd.year, md.month.numeric(), md.day_index + 1 });

    const h = engine.database.header();
    try w.print("- Database: {s}, format {d}.{d}, db_version {d}, BLAKE3 root {x}\n", .{ std.fs.path.basename(o.db), h.format_major, h.format_minor, h.db_version, h.blake3_root });
    try w.print("- Compiled from: ClamAV main {d}, daily {d}, bytecode {d} (0: not included), Guardian rules {d}\n", .{ h.sources.clamav_main, h.sources.clamav_daily, h.sources.clamav_bytecode, h.sources.guardian_rules });
    for (o.cvds.items) |path| {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 31)) catch |err| {
            try w.print("- CVD {s}: unreadable ({t})\n", .{ std.fs.path.basename(path), err });
            continue;
        };
        defer gpa.free(bytes);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        const cvd = zav.compile.cvd.parseHeader(bytes[0..@min(bytes.len, zav.compile.cvd.header_len)]) catch {
            try w.print("- CVD {s}: SHA-256 {x}, no container header\n", .{ std.fs.path.basename(path), digest });
            continue;
        };
        try w.print("- CVD {s}: version {d}, {d} signatures, functionality level {d}, SHA-256 {x}\n", .{ std.fs.path.basename(path), cvd.version, cvd.signatures, cvd.functionality_level, digest });
    }
    try w.print("- Method: best of {d} timed passes over every file after an untimed one, every file read into memory first (`Source.memory`), so no I/O is timed; no scan deadline; MaxFileSize and MaxScanSize raised to the largest file of a corpus where it is over them (stated per corpus); PUA {s}\n", .{ o.rounds, if (o.detect_pua) "reported" else "not reported (the default)" });
    if (o.partition) |p| {
        try w.print("- Stages one and two: every file typed as target {d}, as `prefilter stages --partition {d}` (E2); the pipeline types each object itself\n", .{ p, p });
    } else try w.writeAll("- Stages one and two: each file typed by its magic, as `prefilter stages`; the pipeline types each object itself\n");
    try w.writeAll("- Target: 1 GB/s (10^9 bytes per second) per core for stages one and two, restated by the maintainer on 2026-12-02. The full pipeline and the pipeline without whole-file hashing are recorded beside it and are not held to it.\n\n");
}

fn osLine(w: *Io.Writer) !void {
    switch (builtin.os.tag) {
        .linux, .macos, .freebsd, .netbsd, .openbsd => {
            // Not `nodename`: the host's name stays out of the report.
            const u = std.posix.uname();
            try w.print("{s} {s} ({s})", .{ std.mem.sliceTo(&u.sysname, 0), std.mem.sliceTo(&u.release, 0), std.mem.sliceTo(&u.machine, 0) });
        },
        else => try w.print("{t}", .{builtin.os.tag}),
    }
}

/// `git rev-parse HEAD` in the working directory, or null.
fn gitHead(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator) ?[]const u8 {
    const r = std.process.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "HEAD" } }) catch return null;
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) return null;
    const sha = std.mem.trim(u8, r.stdout, " \r\n");
    if (sha.len == 0) return null;
    return arena.dupe(u8, sha) catch null;
}

/// Every file of `dir_path`, in name order: the order every bench tool reads a corpus in.
fn listFiles(io: Io, arena: std.mem.Allocator, dir_path: []const u8) ![]const []const u8 {
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    var it = dir.iterate();
    while (try it.next(io)) |e| if (e.kind == .file) try names.append(arena, try arena.dupe(u8, e.name));
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    return names.items;
}

/// ClamAV target type from the first bytes, as tools/prefilter.zig types corpus files.
fn targetOf(data: []const u8) u8 {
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

fn now(io: Io) Io.Timestamp {
    return Io.Clock.awake.now(io);
}

fn nsSince(io: Io, t: Io.Timestamp) u64 {
    return @intCast(t.durationTo(now(io)).toNanoseconds());
}

fn mbPerS(bytes: u64, ns: u64) f64 {
    return @as(f64, @floatFromInt(bytes)) / @as(f64, @floatFromInt(@max(ns, 1))) * 1e3;
}

const Counts = struct {
    clean: usize = 0,
    found: usize = 0,
    limited: usize = 0,
};

/// Best-of-`rounds` nanoseconds for one pipeline over the corpus, with its verdict counts. An
/// untimed first pass records each file's result (and reports detections on stderr); every
/// timed pass must give each file a result identical to it, byte for byte.
fn pipelinePasses(io: Io, p: *scan.Pipeline, label: []const u8, datas: []const []const u8, names: []const []const u8, rounds: usize, digests: []u64) !struct { u64, Counts } {
    var counts: Counts = .{};
    for (datas, names, digests) |d, name, *digest| {
        const r = p.scanSource(.{ .memory = d }, name);
        digest.* = std.hash.Wyhash.hash(0, std.mem.asBytes(&r));
        switch (r.verdict) {
            .clean => counts.clean += 1,
            .found => {
                counts.found += 1;
                std.debug.print("{s}: FOUND {s} {s}\n", .{ label, r.pathText(), r.nameText() });
            },
            .limited => {
                counts.limited += 1;
                const e = if (r.limitEvent()) |ev| @tagName(ev) else "?";
                std.debug.print("{s}: LIMITED {s} {s}\n", .{ label, r.pathText(), e });
            },
        }
    }
    var best: u64 = std.math.maxInt(u64);
    for (0..rounds) |round| {
        const t = now(io);
        for (datas, names, digests) |d, name, want| {
            const r = p.scanSource(.{ .memory = d }, name);
            if (std.hash.Wyhash.hash(0, std.mem.asBytes(&r)) != want) {
                std.debug.print("{s}: {s} scanned to a different result on timed pass {d} ({t})\n", .{ label, name, round + 1, r.verdict });
                return error.Nondeterministic;
            }
        }
        best = @min(best, nsSince(io, t));
    }
    return .{ best, counts };
}

/// Counts what stage two hands the verifier: an order-free checksum, so every batching of
/// the same candidates gives the same value.
const CountSink = struct {
    n: u64 = 0,
    pub fn candidate(s: *CountSink, prog_index: u32, anchor_start: usize) bool {
        s.n +%= (@as(u64, prog_index) << 32) +% anchor_start +% 1;
        return true;
    }
};

/// The candidate buffer: `fills` stage-one fills of the kernel's ring, drained together.
const max_fills = 4;
const Batch = [max_fills * pf.ring_len]pf.Candidate;

/// Stages one and two over every file: `fills` stage-one fills per stage-two batch, `ahead`
/// candidates of slot prefetch. With 1 and `pf.prefetch_ahead` this is `prefilter stages`'s
/// stages-one-and-two pass.
fn stagesPass(comptime fills: usize, comptime ahead: usize, index: *const bodyscan.BodyIndex, datas: []const []const u8, targets: []const u8, batch: *Batch) u64 {
    var sink: CountSink = .{};
    for (datas, targets) |data, target| {
        const part = index.partitionFor(target) orelse continue;
        var pos: usize = 0;
        while (pos < data.len) {
            var n: usize = 0;
            for (0..fills) |_| {
                if (pos >= data.len) break;
                const got, const next = pf.stage1(part, data, pos, data.len, batch[n..][0..pf.ring_len]);
                n += got;
                pos = next;
            }
            _ = pf.stage2Ahead(ahead, part, data, batch[0..n], &sink, null);
        }
    }
    return sink.n;
}

/// Stage one alone over every file: the candidate count.
fn stageOnePass(index: *const bodyscan.BodyIndex, datas: []const []const u8, targets: []const u8, ring: *[pf.ring_len]pf.Candidate) u64 {
    var n: u64 = 0;
    for (datas, targets) |data, target| {
        const part = index.partitionFor(target) orelse continue;
        var pos: usize = 0;
        while (pos < data.len) {
            const got, const next = pf.stage1(part, data, pos, data.len, ring);
            n += got;
            pos = next;
        }
    }
    return n;
}

const Cell = struct { fills: usize, ahead: usize };
/// The design's matrix (section 4, decision 4); the first cell is production's.
const cells = [_]Cell{
    .{ .fills = 1, .ahead = pf.prefetch_ahead },
    .{ .fills = 1, .ahead = 8 },
    .{ .fills = 4, .ahead = pf.prefetch_ahead },
    .{ .fills = 4, .ahead = 8 },
};

/// Whether a corpus passes `--max-ratio max`: it was measured, and the full pipeline is at most
/// `max` times slower than stages one and two. No ratio (a corpus with no bytes), or one that is
/// not a finite number, fails: an unmeasured corpus never passes the gate.
fn gateHolds(ratio: ?f64, max: f64) bool {
    const r = ratio orelse return false;
    return std.math.isFinite(r) and r <= max;
}

/// One corpus: read, measured and reported. Returns how many times slower than stages one and
/// two the full pipeline is, or null for a corpus with no bytes to measure.
fn corpus(gpa: std.mem.Allocator, io: Io, arena: std.mem.Allocator, w: *Io.Writer, o: *const Options, dir: []const u8, engine: *const layerscan.Engine, full: *scan.Pipeline, unhashed: *scan.Pipeline) !?f64 {
    const names = try listFiles(io, arena, dir);
    const name = std.fs.path.basename(std.mem.trimEnd(u8, dir, "/"));
    if (names.len == 0) {
        try w.print("## {s}\n\nNo files: nothing measured.\n\n", .{name});
        if (o.max_ratio) |max| try w.print("Ratio gate (at most {d:.1}x): FAILED, no ratio without bytes.\n\n", .{max});
        return null;
    }
    // Every file in memory before anything is timed.
    const datas = try gpa.alloc([]u8, names.len);
    var loaded: usize = 0;
    defer {
        for (datas[0..loaded]) |d| gpa.free(d);
        gpa.free(datas);
    }
    var dir_handle = try Io.Dir.cwd().openDir(io, dir, .{});
    defer dir_handle.close(io);
    var bytes: u64 = 0;
    var largest: u64 = 0;
    for (names, datas) |n, *d| {
        d.* = try dir_handle.readFileAlloc(io, n, gpa, .limited(1 << 31));
        loaded += 1;
        bytes += d.len;
        largest = @max(largest, d.len);
    }
    const views: []const []const u8 = datas;
    if (bytes == 0) {
        try w.print("## {s}: {d} files, 0 bytes\n\nEvery file is empty: nothing measured.\n\n", .{ name, names.len });
        if (o.max_ratio) |max| try w.print("Ratio gate (at most {d:.1}x): FAILED, no ratio without bytes.\n\n", .{max});
        return null;
    }

    // So every byte reaches every stage, as it does for stages one and two.
    const defaults: zav.engine.limits.Limits = .{};
    for ([_]*scan.Pipeline{ full, unhashed }) |p| {
        p.limits.max_file_size = @max(defaults.max_file_size, largest);
        p.limits.max_scan_size = @max(defaults.max_scan_size, largest);
    }

    const targets = try gpa.alloc(u8, names.len);
    defer gpa.free(targets);
    var by_magic: [11]usize = @splat(0);
    var hashed_files: usize = 0;
    var hashed_bytes: u64 = 0;
    for (views, targets) |d, *t| {
        const magic = targetOf(d);
        by_magic[magic] += 1;
        t.* = o.partition orelse magic;
        if (zav.engine.hashscan.FileHashes.init(&engine.hashes, d.len) != null) {
            hashed_files += 1;
            hashed_bytes += d.len;
        }
    }

    const digests = try gpa.alloc(u64, names.len);
    defer gpa.free(digests);
    const full_ns, const full_counts = try pipelinePasses(io, full, "full pipeline", views, names, o.rounds, digests);
    const bare_ns, const bare_counts = try pipelinePasses(io, unhashed, "without whole-file hashing", views, names, o.rounds, digests);

    // Stages one and two, and the matrix: cells interleaved within each round, so drift on a
    // loaded machine falls on every cell alike.
    const batch = try gpa.create(Batch);
    defer gpa.destroy(batch);
    var cell_ns: [cells.len]u64 = @splat(std.math.maxInt(u64));
    var checksum: ?u64 = null;
    var one_ns: u64 = std.math.maxInt(u64);
    var one_cands: u64 = 0;
    for (0..o.rounds) |_| {
        inline for (cells, 0..) |c, k| {
            const t = now(io);
            const sum = stagesPass(c.fills, c.ahead, &engine.body, views, targets, batch);
            cell_ns[k] = @min(cell_ns[k], nsSince(io, t));
            if (checksum) |want| {
                if (sum != want) return error.Nondeterministic;
            } else checksum = sum;
        }
        const t = now(io);
        one_cands = stageOnePass(&engine.body, views, targets, batch[0..pf.ring_len]);
        one_ns = @min(one_ns, nsSince(io, t));
    }

    const full_mb = mbPerS(bytes, full_ns);
    const bare_mb = mbPerS(bytes, bare_ns);
    const s12_mb = mbPerS(bytes, cell_ns[0]);
    const s1_mb = mbPerS(bytes, one_ns);
    const target_mb = target_bps / 1e6;
    const ratio = s12_mb / full_mb;

    try w.print("## {s}: {d} files, {d} bytes ({d:.1} MB)\n\n", .{ name, names.len, bytes, @as(f64, @floatFromInt(bytes)) / 1e6 });
    try w.writeAll("| Measurement | MB/s per core | Share of 1 GB/s | Times slower than stages one and two |\n|---|---:|---:|---:|\n");
    const rows = [_]struct { what: []const u8, mb: f64 }{
        .{ .what = "Full pipeline", .mb = full_mb },
        .{ .what = "Pipeline, whole-file hashing off", .mb = bare_mb },
        .{ .what = "Stages one and two (E2)", .mb = s12_mb },
        .{ .what = "Stage one alone", .mb = s1_mb },
    };
    for (rows) |r| try w.print("| {s} | {d:.1} | {d:.0}% | {d:.2} |\n", .{ r.what, r.mb, 100 * r.mb / target_mb, s12_mb / r.mb });
    try w.writeAll("\n");
    if (s12_mb >= target_mb) {
        try w.print("Stages one and two run at {d:.1} MB/s: the 1 GB/s target is met, with {d:.1} MB/s to spare.\n", .{ s12_mb, s12_mb - target_mb });
    } else try w.print("Stages one and two run at {d:.1} MB/s: the 1 GB/s target is missed by {d:.1} MB/s ({d:.0}% of it).\n", .{ s12_mb, target_mb - s12_mb, 100 * s12_mb / target_mb });
    try w.print("The full pipeline runs at {d:.1} MB/s, {d:.2}x slower than stages one and two and {d:.2}x below 1 GB/s; without whole-file hashing it runs at {d:.1} MB/s.\n", .{ full_mb, ratio, target_mb / full_mb, bare_mb });
    if (o.max_ratio) |max| try w.print("Ratio gate (at most {d:.1}x): {s}.\n", .{ max, if (gateHolds(ratio, max)) "passed" else "FAILED" });
    try w.writeAll("\n");
    try w.print("- Verdicts, every result identical on every pass: full pipeline {d} clean, {d} found, {d} limited; without whole-file hashing {d} clean, {d} found, {d} limited.\n", .{ full_counts.clean, full_counts.found, full_counts.limited, bare_counts.clean, bare_counts.found, bare_counts.limited });
    try w.print("- Whole-file hashing applies to {d} of {d} files by their size ({d:.1}% of bytes), before any container member is counted.\n", .{ hashed_files, names.len, 100 * @as(f64, @floatFromInt(hashed_bytes)) / @as(f64, @floatFromInt(@max(bytes, 1))) });
    try w.print("- Files by magic: PE {d}, ELF {d}, Mach-O {d}, OLE2 {d}, PDF {d}, other {d}.\n", .{ by_magic[1], by_magic[6], by_magic[9], by_magic[2], by_magic[10], by_magic[0] });
    try w.print("- Stage one: {d:.1} candidates per MB. Largest file {d} bytes.\n", .{ @as(f64, @floatFromInt(one_cands)) / (@as(f64, @floatFromInt(bytes)) / 1e6), largest });
    if (largest > defaults.max_file_size or largest > defaults.max_scan_size) {
        try w.print("- Limits: both pipelines ran with MaxFileSize {d} and MaxScanSize {d} bytes, raised from the defaults {d} and {d} to the largest file, so it is scanned whole; MaxScanSize counts decoded container members as well, so a container can still reach it.\n\n", .{ @max(defaults.max_file_size, largest), @max(defaults.max_scan_size, largest), defaults.max_file_size, defaults.max_scan_size });
    } else try w.print("- Limits: both pipelines ran with the default MaxFileSize {d} and MaxScanSize {d} bytes; no file is over them.\n\n", .{ defaults.max_file_size, defaults.max_scan_size });

    try w.print("### Ring and prefetch, stages one and two ({s})\n\n", .{name});
    try w.writeAll("| Candidates per batch | Prefetch distance | MB/s per core | Against 1024 / 12 |\n|---:|---:|---:|---:|\n");
    var best_k: usize = 0;
    for (cells, cell_ns, 0..) |c, ns, k| {
        const mb = mbPerS(bytes, ns);
        if (ns < cell_ns[best_k]) best_k = k;
        try w.print("| {d}{s} | {d} | {d:.1} | {s}{d:.1}% |\n", .{ c.fills * pf.ring_len, if (c.fills > 1) " (approximated)" else "", c.ahead, mb, if (mb >= s12_mb) "+" else "", 100 * (mb - s12_mb) / s12_mb });
    }
    const big = max_fills * pf.ring_len;
    try w.print("\nThe {d} rows are an approximation, not a {d}-entry ring. Stage one's ring is {d} entries, compiled into the CPU-specific kernel objects, so a {d} batch is {d} stage-one fills of it into one {d} KiB buffer, drained by one stage-two call. That gives a {d} ring's batch size and cache footprint, but not its stage-one calls: there are as many as for the {d} rows, each returning when {d} entries are nearly full. The rows can therefore understate what a true {d} ring would gain.\n", .{ big, big, pf.ring_len, big, max_fills, @sizeOf(Batch) / 1024, big, pf.ring_len, pf.ring_len, big });
    const best_gain = (mbPerS(bytes, cell_ns[best_k]) - s12_mb) / s12_mb;
    if (best_k == 0 or best_gain <= win_share) {
        try w.print("\nNo cell beats 1024 / 12 by more than {d:.0}%: the sweep shows no win, and 1024 / 12 stays. A true {d} ring was not measured.\n\n", .{ 100 * win_share, max_fills * pf.ring_len });
    } else try w.print("\n{d} / {d}{s} beats 1024 / 12 by {d:.1}%: a win to review before the spec changes.\n\n", .{ cells[best_k].fills * pf.ring_len, cells[best_k].ahead, if (cells[best_k].fills > 1) " (approximated)" else "", 100 * best_gain });
    return ratio;
}

test "the ratio gate fails a corpus with no ratio or a ratio that is not a number" {
    try std.testing.expect(gateHolds(5, 10));
    try std.testing.expect(gateHolds(10, 10));
    try std.testing.expect(!gateHolds(10.5, 10));
    // A corpus whose files are all empty: 0 MB/s over 0 MB/s.
    const zero: f64 = 0;
    try std.testing.expect(!gateHolds(zero / zero, 10));
    try std.testing.expect(!gateHolds(std.math.inf(f64), 10));
    // A corpus with no files, or no bytes, gives no ratio.
    try std.testing.expect(!gateHolds(null, 10));
}

test "every ring and prefetch cell hands stage two the candidates production's scan does" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var c = zav.compile.compiler.Compiler.init(gpa);
    defer c.deinit();
    // Target 0 and target 1 partitions, so typing by target picks a different one per file.
    try c.addFile("t.ndb", "T.A-1-0:0:*:13a7c95be2f1408d77e3b1aa\nT.C-2-0:0:*:c95be2f1\nT.P-3-0:1:*:5be2f1408d77e3\n");
    _ = try c.write(io, tmp.dir, "t.zavdb", .{ .db_version = 1 });
    var engine = try layerscan.Engine.open(gpa, io, tmp.dir, "t.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);

    // Random bytes with the atoms planted every 24 bytes, so each file fills the ring many
    // times over and the four-fill batches are full ones.
    var prng = std.Random.DefaultPrng.init(0x603);
    const r = prng.random();
    const atoms = [_][]const u8{ "\xc9\x5b\xe2\xf1", "\x5b\xe2\xf1\x40\x8d\x77\xe3" };
    var files: [3][]u8 = undefined;
    for (&files, 0..) |*f, k| {
        f.* = try gpa.alloc(u8, (256 << 10) + 37 * k);
        r.bytes(f.*);
        var at: usize = 0;
        while (at + 8 < f.len) : (at += 24) @memcpy(f.*[at..][0..atoms[at / 24 % 2].len], atoms[at / 24 % 2]);
    }
    defer for (files) |f| gpa.free(f);
    const datas: []const []const u8 = &.{ files[0], files[1], files[2] };
    const targets: []const u8 = &.{ 0, 1, 1 };

    // Production's path: `prefilter.scan`, one ring drained per fill, the default prefetch.
    var want: CountSink = .{};
    var ring: [pf.ring_len]pf.Candidate = undefined;
    for (datas, targets) |d, t| _ = pf.scan(engine.body.partitionFor(t).?, d, 0, d.len, &ring, &want, null);
    try std.testing.expect(want.n != 0);
    try std.testing.expect(stageOnePass(&engine.body, datas, targets, &ring) > 4 * max_fills * pf.ring_len);

    const batch = try gpa.create(Batch);
    defer gpa.destroy(batch);
    inline for (cells) |cell| {
        try std.testing.expectEqual(want.n, stagesPass(cell.fills, cell.ahead, &engine.body, datas, targets, batch));
    }
}
