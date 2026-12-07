//! Process memory and wall time on the adversarial corpus (P5.20; DESIGN section 8 and A1 in
//! section 12). Every case of src/fmt/adversarial.zig is scanned with clamd's default limits
//! (engine/limits.zig), not the tests' tight ones, by N threads at once that share ONE
//! big-window budget, so the budget is actually contended and exhausted:
//!
//! - `walk`: the container walker over the real format dispatcher (fmt/scan.zig), the layer
//!   every scan streams through, positionally and as a forward-only stream. Each thread is a
//!   worker with its own scratch reservation, trimmed back as after an idle period between
//!   cases.
//! - `layer`: the layer scan (engine/layerscan.zig) on the built-in database, positionally
//!   (it holds every object in memory by design).
//! - `pipeline`: the scan pipeline (engine/scan.zig) on the same database, from memory, one
//!   pipeline per worker. Its scratch keeps the fixed region `Pipeline.init` carves, so a
//!   trim between cases returns only the pages above it.
//!
//! With `all`, each case also compares the two scans: the pipeline must give the layer scan's
//! verdict and raise at least its limit events. It may raise more: it notes as events limits the
//! layer scan passes over silently, and passes it ran ahead of a decided slot. Events that depend
//! on timing or on other workers (`scan_time`, `big_window_budget`) are left out, and so is a
//! verdict either scan reached through one. A case that differs otherwise is printed and fails the
//! run.
//!
//! For each case and mode it prints the slowest thread's wall time, the largest scratch high
//! water, the budget's peak, whether any thread was refused a window, and the process memory
//! by the DESIGN section 8 metric (macOS `phys_footprint`, Linux Private_Dirty + Anonymous +
//! SwapPss from /proc/self/smaps_rollup), sampled while the case runs. On macOS a row that
//! raises the process's lifetime peak reports that exact peak, as samples can miss a spike of
//! under a millisecond. The input bytes themselves (at most a few MB) are part of the figure,
//! and the overall and lifetime peaks also cover building each case between rows.
//!
//! Workers start each case together. `--wait-ms` sets how long a walker waits for a window
//! token (the walker's default otherwise; 0 refuses at once, which shows the budget exhausted).
//! The pipeline waits as long; the layer scan's own walks wait 1 ms.
//!
//! zig build adversarial-mem -Doptimize=ReleaseSafe -- [--threads N|cores]
//!     [--engine walk|layer|pipeline|all] [--wait-ms N] [--only TEXT]
//!
//! Exits 1 when the process peak is over the ceiling (the budget, the nominal 64 MB and each
//! worker's 64 MiB scratch reservation), or when the pipeline and the layer scan differ.
const std = @import("std");
const builtin = @import("builtin");
const zav = @import("zav");
const Io = std.Io;
const adversarial = zav.fmt.adversarial;
const container = zav.engine.container;
const limits = zav.engine.limits;
const Scratch = zav.engine.scratch.Scratch;
const Budget = zav.engine.budget.Budget;
const layerscan = zav.engine.layerscan;
const Pipeline = zav.engine.scan.Pipeline;

const mib = 1024 * 1024;
/// DESIGN section 11: private dirty under nominal load. The gate's ceiling is the big-window
/// budget plus this figure (P5.01 acceptance).
const nominal_bytes: u64 = 64 * 1000 * 1000;

const Engine = enum { walk, layer, pipeline, all };
const Mode = enum { positional, stream };

// ---------------------------------------------------------------------------------------------
// The DESIGN section 8 metric.

const Metric = struct {
    total: u64,
    /// Linux: Private_Dirty, Anonymous, SwapPss. macOS: phys_footprint, resident, compressed.
    parts: [3]u64,
};

fn sample(io: Io) ?Metric {
    switch (builtin.os.tag) {
        .macos => {
            var info: std.c.task_vm_info_data_t = undefined;
            var count: std.c.mach_msg_type_number_t = std.c.TASK.VM.INFO_COUNT;
            if (std.c.task_info(std.c.mach_task_self(), std.c.TASK.VM.INFO, @ptrCast(&info), &count) != 0) return null;
            return .{ .total = info.phys_footprint, .parts = .{ info.phys_footprint, info.resident_size, info.compressed } };
        },
        .linux => {
            var buf: [4096]u8 = undefined;
            const text = Io.Dir.cwd().readFile(io, "/proc/self/smaps_rollup", &buf) catch return null;
            const fields = [_][]const u8{ "Private_Dirty:", "Anonymous:", "SwapPss:" };
            var m: Metric = .{ .total = 0, .parts = @splat(0) };
            var lines = std.mem.splitScalar(u8, text, '\n');
            while (lines.next()) |line| for (fields, 0..) |f, i| {
                if (!std.mem.startsWith(u8, line, f)) continue;
                var parts = std.mem.tokenizeAny(u8, line[f.len..], " kB\t");
                m.parts[i] = 1024 * (std.fmt.parseInt(u64, parts.next() orelse "0", 10) catch 0);
            };
            m.total = m.parts[0] + m.parts[1] + m.parts[2];
            return m;
        },
        else => return null,
    }
}

/// macOS keeps the process's lifetime footprint peak exactly; elsewhere only the samples exist.
fn lifetimePeak() ?u64 {
    if (builtin.os.tag != .macos) return null;
    var info: std.c.task_vm_info_data_t = undefined;
    var count: std.c.mach_msg_type_number_t = std.c.TASK.VM.INFO_COUNT;
    if (std.c.task_info(std.c.mach_task_self(), std.c.TASK.VM.INFO, @ptrCast(&info), &count) != 0) return null;
    return @intCast(info.ledger_phys_footprint_peak);
}

/// Samples the metric every 200 µs (macOS) or millisecond (Linux) and keeps the largest value since the last `reset`.
const Sampler = struct {
    io: Io,
    stop: std.atomic.Value(bool) = .init(false),
    peak: std.atomic.Value(u64) = .init(0),
    overall: Metric = .{ .total = 0, .parts = @splat(0) },
    /// Each part's own maximum (Linux's sum counts an anonymous dirty page twice).
    parts_max: [3]u64 = @splat(0),
    lock: std.atomic.Value(bool) = .init(false),
    samples: std.atomic.Value(u64) = .init(0),

    fn run(s: *Sampler) void {
        while (!s.stop.load(.acquire)) {
            s.take();
            // task_info costs about a microsecond; smaps_rollup walks every mapping.
            s.io.sleep(if (builtin.os.tag == .macos) .fromMicroseconds(200) else .fromMilliseconds(1), .awake) catch {};
        }
    }

    fn take(s: *Sampler) void {
        const m = sample(s.io) orelse return;
        _ = s.samples.fetchAdd(1, .monotonic);
        _ = s.peak.fetchMax(m.total, .monotonic);
        while (s.lock.swap(true, .acquire)) std.atomic.spinLoopHint();
        if (m.total > s.overall.total) s.overall = m;
        for (&s.parts_max, m.parts) |*p, v| p.* = @max(p.*, v);
        s.lock.store(false, .release);
    }

    /// Start a new interval at the current value.
    fn reset(s: *Sampler) u64 {
        const now = if (sample(s.io)) |m| m.total else 0;
        s.peak.store(now, .monotonic);
        return now;
    }
};

// ---------------------------------------------------------------------------------------------
// Workers.

/// Holds every worker until all of them are ready, so their windows overlap.
const Gate = struct {
    ready: std.atomic.Value(usize) = .init(0),
    /// How many workers to wait for (lowered when a spawn fails).
    n: std.atomic.Value(usize),

    fn wait(g: *Gate) void {
        _ = g.ready.fetchAdd(1, .acq_rel);
        while (g.ready.load(.acquire) < g.n.load(.acquire)) std.atomic.spinLoopHint();
    }
};

const Worker = struct {
    io: Io,
    spill: Io.Dir,
    scratch: Scratch,
    wait_ms: u32,
    /// Layer engine only.
    scanner: ?*layerscan.Scanner = null,
    /// Pipeline only.
    pipeline: ?*Pipeline = null,
    // Per run:
    ms: u64 = 0,
    high_water: usize = 0,
    counter: adversarial.Counter = .{},
    verdict: ?layerscan.Result = null,

    fn walk(w: *Worker, case: adversarial.Case, mode: Mode, budget: *Budget, gate: *Gate) void {
        var tracker = limits.Tracker.init(.{});
        w.counter = .{};
        var walker: container.Walker = .{
            .io = w.io,
            .scratch = &w.scratch,
            .tracker = &tracker,
            .budget = budget,
            .spill_dir = w.spill,
            .visitor = w.counter.visitor(),
            .parse = zav.fmt.scan.parse,
            .options = .{ .budget_wait_ms = w.wait_ms },
        };
        w.scratch.high_water = 0;
        gate.wait();
        const start = Io.Clock.awake.now(w.io);
        switch (mode) {
            .positional => walker.scan(.{ .memory = case.bytes }, case.name) catch {},
            .stream => {
                var r: Io.Reader = .fixed(case.bytes);
                walker.scan(.{ .stream = .{ .reader = &r } }, case.name) catch {};
            },
        }
        w.ms = elapsedMs(w.io, start);
        w.scratch.reset();
        w.high_water = w.scratch.high_water;
        if (w.scratch.used() != 0) @panic("adversarial-mem: scratch not released after a walk");
    }

    fn layer(w: *Worker, case: adversarial.Case, engine: *layerscan.Engine, budget: *Budget, gate: *Gate) void {
        const s = w.scanner.?;
        s.budget = budget;
        s.scratch.high_water = 0;
        s.walk_scratch.high_water = 0;
        gate.wait();
        const start = Io.Clock.awake.now(w.io);
        w.verdict = s.scan(engine, case.bytes) catch null;
        w.ms = elapsedMs(w.io, start);
        s.scratch.reset();
        s.walk_scratch.reset();
        w.high_water = s.scratch.high_water + s.walk_scratch.high_water;
        w.counter = .{};
        // Every event the scan raised, its walks' included (not only the last one).
        w.counter.events.setUnion(s.tracker.raised);
    }

    fn pipe(w: *Worker, case: adversarial.Case, budget: *Budget, gate: *Gate) void {
        const p = w.pipeline.?;
        p.budget = budget;
        p.budget_wait_ms = w.wait_ms;
        p.scratch.high_water = 0;
        gate.wait();
        const start = Io.Clock.awake.now(w.io);
        const r = p.scanSource(.{ .memory = case.bytes }, case.name);
        w.ms = elapsedMs(w.io, start);
        w.high_water = p.scratch.high_water;
        if (p.scratch.used() != p.base) @panic("adversarial-mem: pipeline scratch not released after a scan");
        w.verdict = switch (r.verdict) {
            .clean => .clean,
            .found => .{ .found = r.sig },
            .limited => if (r.limitEvent()) |ev| .{ .limited = ev } else @panic("adversarial-mem: limited with no limit"),
        };
        w.counter = .{};
        for (std.enums.values(limits.Event)) |ev| if (r.hasEvent(ev)) w.counter.events.insert(ev);
    }

    /// Return pages to the system, as a worker does after an idle period.
    fn trim(w: *Worker) void {
        w.scratch.trim(zav.engine.scratch.default_keep);
        if (w.scanner) |s| {
            s.scratch.trim(zav.engine.scratch.default_keep);
            s.walk_scratch.trim(zav.engine.scratch.default_keep);
        }
        if (w.pipeline) |p| p.trim();
    }
};

fn fmtVerdict(v: ?layerscan.Result) std.fmt.Alt(?layerscan.Result, formatVerdict) {
    return .{ .data = v };
}

fn formatVerdict(v: ?layerscan.Result, w: *Io.Writer) Io.Writer.Error!void {
    const r = v orelse return w.writeAll("none");
    switch (r) {
        .clean => try w.writeAll("clean"),
        .found => |sig| try w.print("found {d}", .{sig}),
        .limited => |ev| try w.print("limited {t}", .{ev}),
    }
}

fn elapsedMs(io: Io, start: Io.Timestamp) u64 {
    return @intCast(@divTrunc(start.durationTo(Io.Clock.awake.now(io)).nanoseconds, std.time.ns_per_ms));
}

// ---------------------------------------------------------------------------------------------
// The run.

const Totals = struct {
    rows: usize = 0,
    /// Cases where the pipeline and the layer scan differ (with `all`).
    differ: usize = 0,
    max_ms: u64 = 0,
    max_ms_label: []const u8 = "",
    over_bound: usize = 0,
    max_scratch: usize = 0,
    max_scratch_label: []const u8 = "",
    max_budget: u64 = 0,
    refused_rows: usize = 0,
    max_footprint: u64 = 0,
    max_footprint_label: []const u8 = "",
    max_delta: u64 = 0,
};

const Run = struct {
    gpa: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    engine: Engine,
    only: []const u8,
    workers: []Worker,
    sampler: *Sampler,
    database: ?*layerscan.Engine,
    totals: Totals = .{},
    label_buf: std.ArrayList(u8) = .empty,
    /// The last layer and pipeline rows' outcomes, for `compare`.
    seen: [2]Outcome = @splat(.{}),

    const Outcome = struct {
        events: std.EnumSet(limits.Event) = .empty,
        /// Null when the scan failed (the layer scan returns errors).
        verdict: ?layerscan.Result = null,

        /// Events that depend on timing or on other workers.
        const environmental = [_]limits.Event{ .scan_time, .big_window_budget };

        /// How the pipeline's outcome differs from the layer scan's: the layer scan's events it
        /// lacks, environmental ones aside, and whether the verdicts differ. Verdicts are not
        /// compared when either was reached through an environmental limit; a scan that failed
        /// agrees with nothing.
        fn differ(layer: Outcome, pipe: Outcome) struct { verdict: bool, missing: std.EnumSet(limits.Event) } {
            var missing = layer.events;
            for (environmental) |ev| missing.remove(ev);
            missing.setIntersection(pipe.events.complement());
            const verdict = verdict: {
                const l = layer.verdict orelse break :verdict true;
                const q = pipe.verdict orelse break :verdict true;
                for ([_]layerscan.Result{ l, q }) |v| {
                    if (v == .limited and std.mem.indexOfScalar(limits.Event, &environmental, v.limited) != null) break :verdict false;
                }
                break :verdict !std.meta.eql(l, q);
            };
            return .{ .verdict = verdict, .missing = missing };
        }
    };

    fn case(r: *Run, c: adversarial.Case) anyerror!void {
        if (r.only.len > 0 and std.mem.indexOf(u8, c.label, r.only) == null) return;
        if (r.engine == .walk or r.engine == .all) {
            try r.measure(c, .walk, .positional);
            if (!c.positional_only) try r.measure(c, .walk, .stream);
        }
        if (r.engine == .layer or r.engine == .all) try r.measure(c, .layer, .positional);
        if (r.engine == .pipeline or r.engine == .all) try r.measure(c, .pipeline, .positional);
        if (r.engine == .all) try r.compare(c);
    }

    /// The pipeline gives the layer scan's verdict and raises at least its events, environmental
    /// ones aside.
    fn compare(r: *Run, c: adversarial.Case) !void {
        const layer, const pipe = r.seen;
        const d = Outcome.differ(layer, pipe);
        if (d.missing.count() == 0 and !d.verdict) return;
        r.totals.differ += 1;
        try r.out.print("DIFFER {s}: layer {f}, pipeline {f}", .{ c.label, fmtVerdict(layer.verdict), fmtVerdict(pipe.verdict) });
        var it = d.missing.iterator();
        var first = true;
        while (it.next()) |ev| {
            try r.out.print("{s}{t}", .{ if (first) "; pipeline lacks " else ",", ev });
            first = false;
        }
        try r.out.writeAll("\n");
    }

    fn measure(r: *Run, c: adversarial.Case, engine: Engine, mode: Mode) !void {
        for (r.workers) |*w| w.trim();
        var budget = Budget.init(zav.engine.budget.default_capacity);
        var gate: Gate = .{ .n = .init(r.workers.len) };
        const before = r.sampler.reset();
        const ledger_before = lifetimePeak();
        const threads = try r.gpa.alloc(std.Thread, r.workers.len);
        defer r.gpa.free(threads);
        var spawned: usize = 0;
        // A spawn that fails leaves the threads already started waiting at the gate for workers
        // that will never come: let them through with the count that did start, and join them
        // before `gate`, `budget` and the case go out of scope.
        errdefer {
            gate.n.store(spawned, .release);
            for (threads[0..spawned]) |t| t.join();
        }
        for (r.workers, threads) |*w, *t| {
            t.* = switch (engine) {
                .walk => try std.Thread.spawn(.{ .stack_size = 16 * mib }, Worker.walk, .{ w, c, mode, &budget, &gate }),
                .layer => try std.Thread.spawn(.{ .stack_size = 16 * mib }, Worker.layer, .{ w, c, r.database.?, &budget, &gate }),
                .pipeline => try std.Thread.spawn(.{ .stack_size = 16 * mib }, Worker.pipe, .{ w, c, &budget, &gate }),
                .all => unreachable,
            };
            spawned += 1;
        }
        for (threads) |t| t.join();
        r.io.sleep(.fromMilliseconds(20), .awake) catch {};
        r.sampler.take();
        var peak = r.sampler.peak.load(.monotonic);
        // A row that raised the lifetime peak reached exactly that value: samples can miss it.
        if (ledger_before) |lb| if (lifetimePeak()) |after| if (after > lb) {
            peak = @max(peak, after);
        };
        if (budget.used.load(.monotonic) != 0) @panic("adversarial-mem: big-window token leaked");

        var ms: u64 = 0;
        var high: usize = 0;
        var refused: usize = 0;
        var events: std.EnumSet(limits.Event) = .empty;
        for (r.workers) |w| {
            ms = @max(ms, w.ms);
            high = @max(high, w.high_water);
            if (w.counter.events.contains(.big_window_budget)) refused += 1;
            events.setUnion(w.counter.events);
        }
        const budget_peak = budget.peak.load(.monotonic);
        const delta = peak -| before;
        const over = c.max_ms > 0 and ms > @as(u64, @intCast(c.max_ms));

        var ev_buf: [256]u8 = undefined;
        var ev: Io.Writer = .fixed(&ev_buf);
        var it = events.iterator();
        var first = true;
        while (it.next()) |e| {
            ev.print("{s}{t}", .{ if (first) "" else ",", e }) catch break;
            first = false;
        }
        if (first) ev.writeAll("-") catch {};
        if (engine == .layer or engine == .pipeline) {
            if (r.workers[0].verdict) |v| switch (v) {
                .found => ev.writeAll(" (found)") catch {},
                .limited => |l| ev.print(" (limited {t})", .{l}) catch {},
                .clean => {},
            };
            r.seen[@intFromBool(engine == .pipeline)] = .{ .events = events, .verdict = r.workers[0].verdict };
        }

        try r.out.print("| {s} | {t} {t} | {d}{s} | {d:.1} | {d:.1} | {d}/{d} | {d:.1} | {d:.1} | {s} |\n", .{
            c.label,                                    engine,                               mode,
            ms,                                         if (over) " (over)" else "",          @as(f64, @floatFromInt(high)) / mib,
            @as(f64, @floatFromInt(budget_peak)) / mib, refused,                              r.workers.len,
            @as(f64, @floatFromInt(peak)) / mib,        @as(f64, @floatFromInt(delta)) / mib, ev.buffered(),
        });
        try r.out.flush();

        const label = try std.fmt.allocPrint(r.gpa, "{s} {t} {t}", .{ c.label, engine, mode });
        const t = &r.totals;
        t.rows += 1;
        if (over) t.over_bound += 1;
        if (refused > 0) t.refused_rows += 1;
        t.max_budget = @max(t.max_budget, budget_peak);
        t.max_delta = @max(t.max_delta, delta);
        if (ms >= t.max_ms) {
            t.max_ms = ms;
            t.max_ms_label = label;
        }
        if (high >= t.max_scratch) {
            t.max_scratch = high;
            t.max_scratch_label = label;
        }
        if (peak >= t.max_footprint) {
            t.max_footprint = peak;
            t.max_footprint_label = label;
        }
    }
};

fn compileBuiltin(gpa: std.mem.Allocator, io: Io, dir: Io.Dir) !layerscan.Engine {
    var c = zav.compile.compiler.Compiler.init(gpa);
    defer c.deinit();
    try c.addBuiltin();
    _ = try c.write(io, dir, "builtin.zavdb", .{ .db_version = 1 });
    return layerscan.Engine.open(gpa, io, dir, "builtin.zavdb", .{ .allow_unsigned = true });
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var threads: usize = 1;
    var engine: Engine = .walk;
    var only: []const u8 = "";
    var wait_ms: u32 = (container.Walker.Options{}).budget_wait_ms;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--threads") and i + 1 < args.len) {
            i += 1;
            threads = if (std.mem.eql(u8, args[i], "cores")) try std.Thread.getCpuCount() else try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--engine") and i + 1 < args.len) {
            i += 1;
            engine = std.meta.stringToEnum(Engine, args[i]) orelse return error.InvalidArguments;
        } else if (std.mem.eql(u8, a, "--wait-ms") and i + 1 < args.len) {
            i += 1;
            wait_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--only") and i + 1 < args.len) {
            i += 1;
            only = args[i];
        } else {
            std.debug.print("usage: adversarial-mem [--threads N|cores] [--engine walk|layer|pipeline|all] [--wait-ms N] [--only TEXT]\n", .{});
            return error.InvalidArguments;
        }
    }
    if (threads == 0 or threads > 256) return error.InvalidArguments;

    var out_buf: [4096]u8 = undefined;
    var out_file = Io.File.stdout().writer(io, &out_buf);
    const out = &out_file.interface;

    const spill = try Io.Dir.cwd().createDirPathOpen(io, ".zig-cache/zav-adversarial-mem", .{});
    defer spill.close(io);

    var sampler: Sampler = .{ .io = io };
    const start_metric = sample(io);
    const sampler_thread = try std.Thread.spawn(.{}, Sampler.run, .{&sampler});
    var sampler_running = true;
    const stopSampler = struct {
        fn f(sm: *Sampler, t: std.Thread, running: *bool) void {
            if (!running.*) return;
            sm.stop.store(true, .release);
            t.join();
            running.* = false;
        }
    }.f;
    defer stopSampler(&sampler, sampler_thread, &sampler_running);

    var database: ?layerscan.Engine = if (engine != .walk) try compileBuiltin(gpa, io, spill) else null;
    defer if (database) |*d| d.close(gpa);

    const workers = try gpa.alloc(Worker, threads);
    defer gpa.free(workers);
    for (workers) |*w| {
        w.* = .{ .io = io, .spill = spill, .wait_ms = wait_ms, .scratch = try .init(zav.engine.scratch.default_reservation) };
        if (engine == .layer or engine == .all) w.scanner = try layerscan.Scanner.init(gpa, io);
        if (engine == .pipeline or engine == .all) {
            const p = try Pipeline.init(gpa, io, &database.?);
            p.spill_dir = spill;
            w.pipeline = p;
        }
    }
    defer for (workers) |*w| {
        w.scratch.deinit();
        if (w.scanner) |s| s.deinit();
        if (w.pipeline) |p| p.deinit();
    };

    const os_name = @tagName(builtin.os.tag);
    try out.print("adversarial-mem: {s} {t}, {t} build, {d} thread(s) sharing one {d} MiB big-window budget (walkers wait {d} ms for a token), default limits\n", .{
        os_name, builtin.cpu.arch, builtin.mode, threads, zav.engine.budget.default_capacity / mib, wait_ms,
    });
    try out.print("metric: {s}; at start {d:.1} MiB\n\n", .{
        if (builtin.os.tag == .macos) "phys_footprint (task_info TASK_VM_INFO)" else "Private_Dirty + Anonymous + SwapPss (smaps_rollup)",
        if (start_metric) |m| @as(f64, @floatFromInt(m.total)) / mib else 0,
    });
    try out.writeAll("| Case | Engine, mode | Wall ms | Scratch MiB | Budget peak MiB | Refused | Process peak MiB | Over start MiB | Limit events |\n");
    try out.writeAll("|---|---|---:|---:|---:|---:|---:|---:|---|\n");

    var run: Run = .{
        .gpa = init.arena.allocator(),
        .io = io,
        .out = out,
        .engine = engine,
        .only = only,
        .workers = workers,
        .sampler = &sampler,
        .database = if (database) |*d| d else null,
    };
    for (std.enums.values(adversarial.Group)) |g| try adversarial.each(gpa, g, &run, Run.case);

    // The summary reads what the sampler keeps: stop it first.
    stopSampler(&sampler, sampler_thread, &sampler_running);
    const t = run.totals;
    // Tightened ceiling (P6.24 / #111):
    // - `walk`: materialisation slabs over 1 MiB, decoder work buffers, and large parser tables
    //   all share the 64 MiB big-window budget and discard pages before releasing tokens, so
    //   peak memory gates directly on P5.01's budget + nominal line (125.0 MiB).
    // - `pipeline`: adds each worker's fixed setup region (`p.base`) plus sub-1 MiB per-depth
    //   nested scratch (bounded to 8 MiB per worker instead of the full 64 MiB reservation).
    // - `layer` / `all`: keeps the heap-retaining reference model's reservation ceiling.
    const original = zav.engine.budget.default_capacity + nominal_bytes;
    const per_worker_headroom: u64 = switch (engine) {
        .walk => 0,
        .pipeline => 8 * mib,
        .layer, .all => zav.engine.scratch.default_reservation,
    };
    const ceiling = original + run.workers.len * per_worker_headroom;
    try out.print("\ncases x modes: {d}; samples: {d}\n", .{ t.rows, sampler.samples.load(.monotonic) });
    if (engine == .all) try out.print("pipeline against the layer scan: {d} case(s) differ\n", .{t.differ});
    try out.print("slowest: {d} ms ({s}); over the case's declared bound: {d}\n", .{ t.max_ms, t.max_ms_label, t.over_bound });
    try out.print("largest scratch high water (one worker): {d:.1} MiB ({s})\n", .{ @as(f64, @floatFromInt(t.max_scratch)) / mib, t.max_scratch_label });
    try out.print("budget peak: {d:.1} MiB of {d} MiB; rows with a refused window: {d}\n", .{
        @as(f64, @floatFromInt(t.max_budget)) / mib, zav.engine.budget.default_capacity / mib, t.refused_rows,
    });
    try out.print("process peak (sampled): {d:.1} MiB ({s}); largest rise over a row's start: {d:.1} MiB\n", .{
        @as(f64, @floatFromInt(t.max_footprint)) / mib, t.max_footprint_label, @as(f64, @floatFromInt(t.max_delta)) / mib,
    });
    // `overall` is the largest sample of the whole run, database building and the time between
    // rows included, which can be larger than any row's peak.
    try out.print("  largest sample of the run (between rows too): {s} {d:.1} / {d:.1} / {d:.1} MiB\n", .{
        if (builtin.os.tag == .macos) "phys_footprint / resident / compressed" else "Private_Dirty / Anonymous / SwapPss",
        @as(f64, @floatFromInt(sampler.overall.parts[0])) / mib,
        @as(f64, @floatFromInt(sampler.overall.parts[1])) / mib,
        @as(f64, @floatFromInt(sampler.overall.parts[2])) / mib,
    });
    try out.print("  largest of each: {d:.1} / {d:.1} / {d:.1} MiB\n", .{
        @as(f64, @floatFromInt(sampler.parts_max[0])) / mib,
        @as(f64, @floatFromInt(sampler.parts_max[1])) / mib,
        @as(f64, @floatFromInt(sampler.parts_max[2])) / mib,
    });
    if (lifetimePeak()) |p| try out.print("process lifetime peak (ledger_phys_footprint_peak): {d:.1} MiB\n", .{@as(f64, @floatFromInt(p)) / mib});
    const worst = @max(t.max_footprint, lifetimePeak() orelse 0);
    try out.print("budget {d} MiB + nominal 64 MB: {d:.1} MiB: {s}\n", .{
        zav.engine.budget.default_capacity / mib, @as(f64, @floatFromInt(original)) / mib, if (worst <= original) "under" else "over",
    });
    try out.print("ceiling (+ {d} workers x {d} MiB headroom): {d:.1} MiB: {s}\n", .{
        run.workers.len, per_worker_headroom / mib, @as(f64, @floatFromInt(ceiling)) / mib, if (worst <= ceiling) "under" else "OVER",
    });
    try out.flush();
    // Over the ceiling, or a pipeline that differs from the layer scan, is a failing exit, so a
    // job can gate on it.
    if (worst > ceiling or t.differ > 0) std.process.exit(1);
}

test "the pipeline against the layer scan: a scan that failed differs, an environmental verdict is not compared" {
    const Outcome = Run.Outcome;
    const found: Outcome = .{ .verdict = .{ .found = 3 } };
    try std.testing.expect(!Outcome.differ(found, found).verdict);
    try std.testing.expect(Outcome.differ(found, .{ .verdict = .clean }).verdict);
    // The layer scan returned an error: no verdict to agree with.
    try std.testing.expect(Outcome.differ(.{}, found).verdict);
    try std.testing.expect(Outcome.differ(found, .{}).verdict);
    try std.testing.expect(!Outcome.differ(.{ .verdict = .{ .limited = .scan_time } }, found).verdict);
    // Missing events count, more events do not, and environmental ones are left out.
    var events: std.EnumSet(limits.Event) = .initMany(&.{ .files, .scan_time });
    const pipe: Outcome = .{ .verdict = .clean, .events = .initMany(&.{.recursion}) };
    const d = Outcome.differ(.{ .verdict = .clean, .events = events }, pipe);
    try std.testing.expect(!d.verdict);
    try std.testing.expectEqual(std.EnumSet(limits.Event).initOne(.files), d.missing);
    events.remove(.files);
    try std.testing.expectEqual(@as(usize, 0), Outcome.differ(.{ .verdict = .clean, .events = events }, pipe).missing.count());
}
