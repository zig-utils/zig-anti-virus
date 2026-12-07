//! Compare two benchmark JSON result files (`zav bench --compare a.json b.json`), supporting
//! both daemon harness result files (P6.15, #73) and kernel micro-benchmark JSON files
//! (`zig build bench`). Reports medians, percentage deltas, ratios and two-sided Mann-Whitney U
//! p-values across multi-run samples.
const std = @import("std");

pub const MetricDirection = enum {
    /// Higher is better (e.g. files/s, MB/s, hashed bytes skipped).
    higher_is_better,
    /// Lower is better (e.g. latency, memory, startup time, faults, ns/op).
    lower_is_better,
};

pub const MetricSeries = struct {
    name: []const u8,
    unit: []const u8,
    direction: MetricDirection,
    median: f64,
    samples: []const f64 = &.{},
};

pub const BenchmarkReport = struct {
    kind: enum { harness, kernel },
    engine: []const u8 = "",
    corpus: []const u8 = "",
    commit: []const u8 = "",
    db_version: u64 = 0,
    metrics: []MetricSeries,
};

pub const MannWhitney = struct {
    u: f64,
    z: f64,
    p_value: f64,
    significant: bool,
};

/// Two-sided Mann-Whitney U test with tie correction and continuity correction.
/// Returns null when either sample has fewer than 2 observations.
pub fn mannWhitneyU(a: []const f64, b: []const f64) ?MannWhitney {
    const n1 = a.len;
    const n2 = b.len;
    if (n1 < 2 or n2 < 2) return null;
    const total = n1 + n2;
    if (total > 256) return null;

    const Item = struct { val: f64, group: u1 };
    var items: [256]Item = undefined;
    for (a, 0..) |v, i| items[i] = .{ .val = v, .group = 0 };
    for (b, 0..) |v, i| items[n1 + i] = .{ .val = v, .group = 1 };

    const slice = items[0..total];
    std.mem.sort(Item, slice, {}, struct {
        fn less(_: void, x: Item, y: Item) bool {
            return x.val < y.val;
        }
    }.less);

    var r1: f64 = 0;
    var tie_term: f64 = 0;
    var i: usize = 0;
    while (i < total) {
        var j = i + 1;
        while (j < total and slice[j].val == slice[i].val) : (j += 1) {}
        const avg_rank = (@as(f64, @floatFromInt(i + 1)) + @as(f64, @floatFromInt(j))) / 2.0;
        const t: f64 = @floatFromInt(j - i);
        if (t > 1.0) tie_term += (t * t * t - t);
        for (slice[i..j]) |it| {
            if (it.group == 0) r1 += avg_rank;
        }
        i = j;
    }

    const fn1: f64 = @floatFromInt(n1);
    const fn2: f64 = @floatFromInt(n2);
    const fn_tot: f64 = @floatFromInt(total);
    const u_a = r1 - (fn1 * (fn1 + 1.0)) / 2.0;
    const u_b = fn1 * fn2 - u_a;
    const u = @min(u_a, u_b);
    const mean_u = (fn1 * fn2) / 2.0;
    const var_u = (fn1 * fn2 / 12.0) * ((fn_tot + 1.0) - tie_term / (fn_tot * (fn_tot - 1.0)));
    if (var_u <= 0.0) {
        return .{ .u = u, .z = 0.0, .p_value = 1.0, .significant = false };
    }
    const diff = @abs(u - mean_u);
    const z = @max(0.0, diff - 0.5) / @sqrt(var_u);
    const p = erfcApprox(z / @sqrt(2.0));
    return .{ .u = u, .z = z, .p_value = p, .significant = p < 0.05 };
}

/// Complementary error function erfc(x) for x >= 0 (Abramowitz and Stegun 7.1.26, max error < 1.5e-7).
fn erfcApprox(x: f64) f64 {
    if (x <= 0.0) return 1.0;
    const t = 1.0 / (1.0 + 0.3275911 * x);
    const poly = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    return std.math.clamp(poly * @exp(-x * x), 0.0, 1.0);
}

fn jsonFloat(v: std.json.Value) ?f64 {
    return switch (v) {
        .float => |f| f,
        .integer => |n| @floatFromInt(n),
        else => null,
    };
}

fn jsonString(obj: std.json.ObjectMap, key: []const u8) []const u8 {
    const v = obj.get(key) orelse return "";
    return switch (v) {
        .string => |s| s,
        else => "",
    };
}

fn jsonU64(obj: std.json.ObjectMap, key: []const u8) u64 {
    const v = obj.get(key) orelse return 0;
    return switch (v) {
        .integer => |n| if (n >= 0) @intCast(n) else 0,
        else => 0,
    };
}

fn extractRunField(arena: std.mem.Allocator, runs: []const std.json.Value, path: []const []const u8) ![]const f64 {
    var list: std.ArrayList(f64) = .empty;
    for (runs) |run| {
        var cur = run;
        var ok = true;
        for (path) |seg| {
            if (cur != .object) {
                ok = false;
                break;
            }
            cur = cur.object.get(seg) orelse {
                ok = false;
                break;
            };
        }
        if (ok) if (jsonFloat(cur)) |f| try list.append(arena, f);
    }
    return list.toOwnedSlice(arena);
}

fn lookupPath(root: std.json.Value, path: []const []const u8) ?f64 {
    var cur = root;
    for (path) |seg| {
        if (cur != .object) return null;
        cur = cur.object.get(seg) orelse return null;
    }
    return jsonFloat(cur);
}

/// Parse a benchmark JSON document (either a `bench-harness` daemon report or a `zig build bench`
/// kernel report). All slices live in `arena`.
pub fn parseReport(arena: std.mem.Allocator, json_bytes: []const u8) !BenchmarkReport {
    const parsed = try std.json.parseFromSlice(std.json.Value, arena, json_bytes, .{});
    const root = parsed.value;
    if (root != .object) return error.InvalidBenchmarkJson;
    const obj = root.object;

    if (obj.get("median")) |med| {
        const runs: []const std.json.Value = if (obj.get("runs")) |r| (if (r == .array) r.array.items else &.{}) else &.{};
        const Spec = struct { name: []const u8, unit: []const u8, dir: MetricDirection, path: []const []const u8 };
        const specs = [_]Spec{
            .{ .name = "files_per_sec", .unit = "files/s", .dir = .higher_is_better, .path = &.{"files_per_sec"} },
            .{ .name = "mb_per_sec", .unit = "MB/s", .dir = .higher_is_better, .path = &.{"mb_per_sec"} },
            .{ .name = "cpu_user_ms", .unit = "ms", .dir = .lower_is_better, .path = &.{"cpu_user_ms"} },
            .{ .name = "cpu_sys_ms", .unit = "ms", .dir = .lower_is_better, .path = &.{"cpu_sys_ms"} },
            .{ .name = "startup_to_ping_ms", .unit = "ms", .dir = .lower_is_better, .path = &.{"startup_to_ping_ms"} },
            .{ .name = "instream_p50_us", .unit = "us", .dir = .lower_is_better, .path = &.{ "instream_latency_us", "p50" } },
            .{ .name = "instream_p95_us", .unit = "us", .dir = .lower_is_better, .path = &.{ "instream_latency_us", "p95" } },
            .{ .name = "instream_p99_us", .unit = "us", .dir = .lower_is_better, .path = &.{ "instream_latency_us", "p99" } },
            .{ .name = "instream_p99_9_us", .unit = "us", .dir = .lower_is_better, .path = &.{ "instream_latency_us", "p99_9" } },
            .{ .name = "idle_phys_footprint", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "idle_phys_footprint" } },
            .{ .name = "scan_peak_phys_footprint", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "scan_peak_phys_footprint" } },
            .{ .name = "reload_peak_phys_footprint", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "reload_peak_phys_footprint" } },
            .{ .name = "reload_delta_bytes", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "reload_delta_bytes" } },
            .{ .name = "idle_private_dirty", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "idle_private_dirty" } },
            .{ .name = "scan_peak_private_dirty", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "scan_peak_private_dirty" } },
            .{ .name = "scan_peak_rss", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "scan_peak_rss" } },
            .{ .name = "scan_peak_pss", .unit = "bytes", .dir = .lower_is_better, .path = &.{ "memory_bytes", "scan_peak_pss" } },
            .{ .name = "minor_faults", .unit = "faults", .dir = .lower_is_better, .path = &.{"minor_faults"} },
            .{ .name = "major_faults", .unit = "faults", .dir = .lower_is_better, .path = &.{"major_faults"} },
            .{ .name = "candidates_per_mb", .unit = "cand/MB", .dir = .lower_is_better, .path = &.{"candidates_per_mb"} },
            .{ .name = "hashed_bytes_skipped", .unit = "bytes", .dir = .higher_is_better, .path = &.{"hashed_bytes_skipped"} },
        };
        var metrics: std.ArrayList(MetricSeries) = .empty;
        for (specs) |sp| {
            const val = lookupPath(med, sp.path) orelse continue;
            const samples = try extractRunField(arena, runs, sp.path);
            try metrics.append(arena, .{
                .name = sp.name,
                .unit = sp.unit,
                .direction = sp.dir,
                .median = val,
                .samples = samples,
            });
        }
        return .{
            .kind = .harness,
            .engine = jsonString(obj, "engine"),
            .corpus = jsonString(obj, "corpus"),
            .commit = jsonString(obj, "git_commit"),
            .db_version = jsonU64(obj, "db_version"),
            .metrics = try metrics.toOwnedSlice(arena),
        };
    }

    if (obj.get("results")) |res_val| if (res_val == .array) {
        var metrics: std.ArrayList(MetricSeries) = .empty;
        for (res_val.array.items) |item| {
            if (item != .object) continue;
            const name = jsonString(item.object, "name");
            if (name.len == 0) continue;
            const med = lookupPath(item, &.{"median_ns"}) orelse lookupPath(item, &.{"mean_ns"}) orelse continue;
            try metrics.append(arena, .{
                .name = name,
                .unit = "ns",
                .direction = .lower_is_better,
                .median = med,
            });
        }
        return .{
            .kind = .kernel,
            .engine = "zav-kernel",
            .metrics = try metrics.toOwnedSlice(arena),
        };
    };

    return error.InvalidBenchmarkJson;
}

pub const CompareRow = struct {
    name: []const u8,
    unit: []const u8,
    direction: MetricDirection,
    baseline: f64,
    candidate: f64,
    delta_pct: f64,
    ratio: f64,
    regressed: bool,
    mw: ?MannWhitney,
};

pub const CompareOptions = struct {
    json: bool = false,
    /// Optional regression threshold in percent (e.g. 10.0 flags >10% regression).
    threshold_pct: ?f64 = null,
};

pub const CompareSummary = struct {
    rows: []CompareRow,
    regressions: usize,
};

/// Compare `baseline` (A) against `candidate` (B) across all shared metrics.
pub fn compareReports(arena: std.mem.Allocator, a: BenchmarkReport, b: BenchmarkReport, threshold_pct: ?f64) !CompareSummary {
    var rows: std.ArrayList(CompareRow) = .empty;
    var regressions: usize = 0;
    for (a.metrics) |ma| {
        const mb = for (b.metrics) |x| {
            if (std.mem.eql(u8, x.name, ma.name)) break x;
        } else continue;
        const delta_pct: f64 = if (ma.median == 0.0)
            (if (mb.median == 0.0) 0.0 else 100.0)
        else
            ((mb.median - ma.median) / ma.median) * 100.0;
        const ratio: f64 = if (ma.median == 0.0) 1.0 else mb.median / ma.median;
        const mw = mannWhitneyU(ma.samples, mb.samples);
        var regressed = false;
        if (threshold_pct) |thr| {
            regressed = switch (ma.direction) {
                .higher_is_better => delta_pct < -thr,
                .lower_is_better => delta_pct > thr,
            };
            if (regressed) regressions += 1;
        }
        try rows.append(arena, .{
            .name = ma.name,
            .unit = ma.unit,
            .direction = ma.direction,
            .baseline = ma.median,
            .candidate = mb.median,
            .delta_pct = delta_pct,
            .ratio = ratio,
            .regressed = regressed,
            .mw = mw,
        });
    }
    return .{ .rows = try rows.toOwnedSlice(arena), .regressions = regressions };
}

pub fn writeComparison(out: *std.Io.Writer, a: BenchmarkReport, b: BenchmarkReport, summary: CompareSummary, opts: CompareOptions) !void {
    if (opts.json) {
        try out.writeAll("{\"baseline\":{\"engine\":");
        try writeJsonString(out, a.engine);
        try out.writeAll(",\"corpus\":");
        try writeJsonString(out, a.corpus);
        try out.writeAll(",\"commit\":");
        try writeJsonString(out, a.commit);
        try out.print(",\"db_version\":{d}}},\"candidate\":{{\"engine\":", .{a.db_version});
        try writeJsonString(out, b.engine);
        try out.writeAll(",\"corpus\":");
        try writeJsonString(out, b.corpus);
        try out.writeAll(",\"commit\":");
        try writeJsonString(out, b.commit);
        try out.print(",\"db_version\":{d}}},\"regressions\":{d},\"metrics\":[", .{ b.db_version, summary.regressions });
        for (summary.rows, 0..) |r, i| {
            if (i > 0) try out.writeByte(',');
            try out.writeAll("{\"name\":");
            try writeJsonString(out, r.name);
            try out.writeAll(",\"unit\":");
            try writeJsonString(out, r.unit);
            try out.print(",\"baseline\":{d:.4},\"candidate\":{d:.4},\"delta_pct\":{d:.2},\"ratio\":{d:.4},\"regressed\":{}", .{
                r.baseline, r.candidate, r.delta_pct, r.ratio, r.regressed,
            });
            if (r.mw) |mw| {
                try out.print(",\"mann_whitney_u\":{d:.2},\"p_value\":{d:.4},\"significant\":{}", .{ mw.u, mw.p_value, mw.significant });
            }
            try out.writeByte('}');
        }
        try out.writeAll("]}\n");
        return;
    }

    try out.print("Comparing baseline ({s}, corpus={s}, commit={s}) vs candidate ({s}, corpus={s}, commit={s})\n\n", .{
        if (a.engine.len > 0) a.engine else "a",
        if (a.corpus.len > 0) a.corpus else "-",
        if (a.commit.len > 0) a.commit else "-",
        if (b.engine.len > 0) b.engine else "b",
        if (b.corpus.len > 0) b.corpus else "-",
        if (b.commit.len > 0) b.commit else "-",
    });
    try out.print("{s:<28} {s:>14} {s:>14} {s:>10} {s:>8} {s:>10}\n", .{ "metric", "baseline", "candidate", "delta", "ratio", "MW p-val" });
    try out.print("{s:-<28} {s:->14} {s:->14} {s:->10} {s:->8} {s:->10}\n", .{ "", "", "", "", "", "" });
    for (summary.rows) |r| {
        var pbuf: [24]u8 = undefined;
        const pstr = if (r.mw) |mw|
            std.fmt.bufPrint(&pbuf, "{d:.4}{s}", .{ mw.p_value, if (mw.significant) "*" else "" }) catch "-"
        else
            "-";
        var dbuf: [24]u8 = undefined;
        const dstr = std.fmt.bufPrint(&dbuf, "{s}{d:.2}%", .{ if (r.delta_pct >= 0) "+" else "", r.delta_pct }) catch "-";
        try out.print("{s:<28} {d:>14.2} {d:>14.2} {s:>10} {d:>7.2}x {s:>10}{s}\n", .{
            r.name,
            r.baseline,
            r.candidate,
            dstr,
            r.ratio,
            pstr,
            if (r.regressed) " REGRESSED" else "",
        });
    }
    if (opts.threshold_pct) |thr| {
        try out.print("\nThreshold: {d:.1}%, regressions: {d}\n", .{ thr, summary.regressions });
    }
}

fn writeJsonString(out: *std.Io.Writer, s: []const u8) !void {
    try out.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try out.writeAll("\\\""),
        '\\' => try out.writeAll("\\\\"),
        '\n' => try out.writeAll("\\n"),
        '\r' => try out.writeAll("\\r"),
        '\t' => try out.writeAll("\\t"),
        else => try out.writeByte(c),
    };
    try out.writeByte('"');
}

const testing = std.testing;

test "mannWhitneyU distinguishes separated distributions and ignores identical ones" {
    const a = [_]f64{ 10, 11, 12, 13, 14 };
    const b = [_]f64{ 50, 51, 52, 53, 54 };
    const sep = mannWhitneyU(&a, &b).?;
    try testing.expectEqual(@as(f64, 0.0), sep.u);
    try testing.expect(sep.p_value < 0.02);
    try testing.expect(sep.significant);

    const same = mannWhitneyU(&a, &a).?;
    try testing.expect(same.p_value > 0.5);
    try testing.expect(!same.significant);

    try testing.expect(mannWhitneyU(&.{1.0}, &b) == null);
}

test "parseReport and compareReports compare daemon harness JSON files with Mann-Whitney p-values" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();

    const a_json =
        \\{
        \\  "engine": "clamd",
        \\  "corpus": "B1",
        \\  "git_commit": "aaa1111",
        \\  "db_version": 28197,
        \\  "runs": [
        \\    {"files_per_sec": 100.0, "mb_per_sec": 40.0, "memory_bytes": {"idle_phys_footprint": 1200000000}},
        \\    {"files_per_sec": 102.0, "mb_per_sec": 41.0, "memory_bytes": {"idle_phys_footprint": 1210000000}},
        \\    {"files_per_sec": 101.0, "mb_per_sec": 40.5, "memory_bytes": {"idle_phys_footprint": 1205000000}},
        \\    {"files_per_sec": 99.0, "mb_per_sec": 39.5, "memory_bytes": {"idle_phys_footprint": 1202000000}},
        \\    {"files_per_sec": 103.0, "mb_per_sec": 41.5, "memory_bytes": {"idle_phys_footprint": 1208000000}}
        \\  ],
        \\  "median": {
        \\    "files_per_sec": 101.0,
        \\    "mb_per_sec": 40.5,
        \\    "memory_bytes": {"idle_phys_footprint": 1205000000}
        \\  }
        \\}
    ;
    const b_json =
        \\{
        \\  "engine": "zavd",
        \\  "corpus": "B1",
        \\  "git_commit": "bbb2222",
        \\  "db_version": 28197,
        \\  "runs": [
        \\    {"files_per_sec": 500.0, "mb_per_sec": 220.0, "memory_bytes": {"idle_phys_footprint": 90000000}},
        \\    {"files_per_sec": 510.0, "mb_per_sec": 225.0, "memory_bytes": {"idle_phys_footprint": 91000000}},
        \\    {"files_per_sec": 505.0, "mb_per_sec": 222.0, "memory_bytes": {"idle_phys_footprint": 90500000}},
        \\    {"files_per_sec": 495.0, "mb_per_sec": 218.0, "memory_bytes": {"idle_phys_footprint": 90200000}},
        \\    {"files_per_sec": 515.0, "mb_per_sec": 228.0, "memory_bytes": {"idle_phys_footprint": 90800000}}
        \\  ],
        \\  "median": {
        \\    "files_per_sec": 505.0,
        \\    "mb_per_sec": 222.0,
        \\    "memory_bytes": {"idle_phys_footprint": 90500000}
        \\  }
        \\}
    ;

    const ra = try parseReport(al, a_json);
    const rb = try parseReport(al, b_json);
    const summary = try compareReports(al, ra, rb, 5.0);
    try testing.expectEqual(@as(usize, 3), summary.rows.len);
    try testing.expectEqual(@as(usize, 0), summary.regressions);
    try testing.expect(summary.rows[0].mw.?.significant);
    try testing.expectApproxEqAbs(@as(f64, 5.0), summary.rows[0].ratio, 0.01);

    var buf: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeComparison(&w, ra, rb, summary, .{ .json = true });
    const out = w.buffered();
    try testing.expect(std.mem.indexOf(u8, out, "\"files_per_sec\"") != null);
    try testing.expect(std.mem.indexOf(u8, out, "\"significant\":true") != null);
}
