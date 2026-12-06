//! Delta database compiler (P6.05): emits standard `.zavdb` delta blobs containing only
//! signatures added or modified between database version `v` and `v'`, plus the new version's
//! file-typing magics (`.ftm`) and allowlists (`.fp`/`.sfp`/`.ign2`) so delta rescans agree
//! with full scans on every previously-clean file.
//!
//! Soundness:
//! - Removed signatures and new false-positive entries cannot turn a clean file into an infected
//!   one, so omitting removed rules is sound.
//! - Logical signatures (`.ldb`) whose subsignatures or expression changed differ verbatim from
//!   the previous version and are therefore emitted in full.
//! - Delta blobs use the exact same `.zavdb` container and loader as full databases.
const std = @import("std");
const Io = std.Io;
const compiler_mod = @import("compiler.zig");
const writer_mod = @import("../db/writer.zig");

const Allocator = std.mem.Allocator;

/// Default retention window for delta blobs on disk (7 days of daily database versions).
pub const default_retention_days: u32 = 7;

pub const SourceFile = struct {
    name: []const u8,
    content: []const u8,
};

pub const DeltaStats = struct {
    from_version: u64,
    to_version: u64,
    lines_old: usize = 0,
    lines_new: usize = 0,
    lines_added: usize = 0,
    write_stats: compiler_mod.Compiler.Summary = undefined,
};

/// Canonical filename for a delta database blob (`delta-<from>-to-<to>.zavdb`).
pub fn deltaFileName(buf: []u8, from_version: u64, to_version: u64) ![]const u8 {
    return std.fmt.bufPrint(buf, "delta-{d}-to-{d}.zavdb", .{ from_version, to_version });
}

/// Parse `delta-<from>-to-<to>.zavdb` filenames. Returns null for unrelated names.
pub fn parseDeltaFileName(name: []const u8) ?struct { from: u64, to: u64 } {
    if (!std.mem.startsWith(u8, name, "delta-") or !std.mem.endsWith(u8, name, ".zavdb")) return null;
    const mid = name["delta-".len .. name.len - ".zavdb".len];
    const sep = std.mem.indexOf(u8, mid, "-to-") orelse return null;
    const from = std.fmt.parseInt(u64, mid[0..sep], 10) catch return null;
    const to = std.fmt.parseInt(u64, mid[sep + "-to-".len ..], 10) catch return null;
    if (to <= from) return null;
    return .{ .from = from, .to = to };
}

fn hasExt(name: []const u8, ext: []const u8) bool {
    return std.mem.endsWith(u8, name, ext);
}

fn isLineDiffable(name: []const u8) bool {
    return hasExt(name, ".hdb") or
        hasExt(name, ".hsb") or
        hasExt(name, ".mdb") or
        hasExt(name, ".msb") or
        hasExt(name, ".imp") or
        hasExt(name, ".ndb") or
        hasExt(name, ".ldb") or
        hasExt(name, ".cdb");
}

fn isContextFile(name: []const u8) bool {
    return hasExt(name, ".ftm") or
        hasExt(name, ".fp") or
        hasExt(name, ".sfp") or
        hasExt(name, ".ign2") or
        hasExt(name, ".ign");
}

fn isYaraFile(name: []const u8) bool {
    return hasExt(name, ".yar") or hasExt(name, ".yara");
}

fn trimLine(raw: []const u8) []const u8 {
    return std.mem.trim(u8, raw, " \t\r");
}

/// Compile a delta `.zavdb` from `old_sources` (version `from_version`) to `new_sources`
/// (version `to_version`) and write it to `dir/out_path`.
pub fn buildDelta(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    out_path: []const u8,
    from_version: u64,
    to_version: u64,
    old_sources: []const SourceFile,
    new_sources: []const SourceFile,
    write_opts: ?writer_mod.Options,
) !DeltaStats {
    var stats: DeltaStats = .{
        .from_version = from_version,
        .to_version = to_version,
    };

    // Index all existing lines by (ext_hash, line) so additions and modified rules (including
    // logical signatures whose subsignatures changed) are detected verbatim.
    var old_lines: std.StringHashMap(void) = .init(gpa);
    defer old_lines.deinit();

    var old_yara_hashes: std.AutoHashMap(u64, void) = .init(gpa);
    defer old_yara_hashes.deinit();

    for (old_sources) |src| {
        if (isLineDiffable(src.name)) {
            var it = std.mem.splitScalar(u8, src.content, '\n');
            while (it.next()) |raw| {
                const line = trimLine(raw);
                if (line.len == 0 or line[0] == '#') continue;
                stats.lines_old += 1;
                try old_lines.put(line, {});
            }
        } else if (isYaraFile(src.name)) {
            try old_yara_hashes.put(std.hash.XxHash3.hash(0, src.content), {});
        }
    }

    var comp = compiler_mod.Compiler.init(gpa);
    defer comp.deinit();

    // 1. Add ignore lists and allowlists / file-typing magics from the target version first so
    //    `Compiler`'s late-ignore-list invariant holds and typing/FPs match the full v' DB.
    for (new_sources) |src| {
        if (hasExt(src.name, ".ign2") or hasExt(src.name, ".ign")) {
            try comp.addFile(src.name, src.content);
        }
    }
    for (new_sources) |src| {
        if (isContextFile(src.name) and !hasExt(src.name, ".ign2") and !hasExt(src.name, ".ign")) {
            try comp.addFile(src.name, src.content);
        }
    }

    // 2. Emit only added or modified signature lines.
    var diff_buf: std.ArrayList(u8) = .empty;
    defer diff_buf.deinit(gpa);

    for (new_sources) |src| {
        if (isLineDiffable(src.name)) {
            diff_buf.clearRetainingCapacity();
            var it = std.mem.splitScalar(u8, src.content, '\n');
            while (it.next()) |raw| {
                const line = trimLine(raw);
                if (line.len == 0 or line[0] == '#') continue;
                stats.lines_new += 1;
                if (!old_lines.contains(line)) {
                    try diff_buf.appendSlice(gpa, line);
                    try diff_buf.append(gpa, '\n');
                    stats.lines_added += 1;
                }
            }
            if (diff_buf.items.len > 0) {
                try comp.addFile(src.name, diff_buf.items);
            }
        } else if (isYaraFile(src.name)) {
            const h = std.hash.XxHash3.hash(0, src.content);
            if (!old_yara_hashes.contains(h)) {
                try comp.addFile(src.name, src.content);
                stats.lines_added += 1;
            }
        }
    }

    var opts: writer_mod.Options = write_opts orelse .{ .db_version = to_version };
    opts.db_version = to_version;
    stats.write_stats = try comp.write(io, dir, out_path, opts);
    return stats;
}

/// Remove delta files whose `to_version` falls outside the retention window
/// `[latest_version -| keep_versions, latest_version]`. Default keeps 7 daily versions.
pub fn pruneOldDeltas(io: Io, dir: Io.Dir, latest_version: u64, keep_versions: u64) !usize {
    const min_to = latest_version -| keep_versions;
    var removed: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const parsed = parseDeltaFileName(entry.name) orelse continue;
        if (parsed.to <= min_to) {
            dir.deleteFile(io, entry.name) catch continue;
            removed += 1;
        }
    }
    return removed;
}

test "delta compiler emits only added and modified signatures and prunes old versions" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const old_ndb =
        \\Old.Sig.One:0:*:4141414141414141
        \\Old.Sig.Removed:0:*:4242424242424242
        \\
    ;
    const new_ndb =
        \\Old.Sig.One:0:*:4141414141414141
        \\New.Sig.Added:0:*:4343434343434343
        \\
    ;
    const old_ldb = "Log.Changed;Engine:81-255,Target:0;0&1;44444444;45454545\n";
    const new_ldb = "Log.Changed;Engine:81-255,Target:0;0&1;44444444;46464646\n";

    var name_buf: [64]u8 = undefined;
    const fname = try deltaFileName(&name_buf, 10, 11);
    try std.testing.expectEqualStrings("delta-10-to-11.zavdb", fname);
    const parsed = parseDeltaFileName(fname).?;
    try std.testing.expectEqual(@as(u64, 10), parsed.from);
    try std.testing.expectEqual(@as(u64, 11), parsed.to);

    const stats = try buildDelta(
        gpa,
        io,
        tmp.dir,
        fname,
        10,
        11,
        &.{
            .{ .name = "base.ndb", .content = old_ndb },
            .{ .name = "base.ldb", .content = old_ldb },
        },
        &.{
            .{ .name = "base.ndb", .content = new_ndb },
            .{ .name = "base.ldb", .content = new_ldb },
        },
        null,
    );
    try std.testing.expectEqual(@as(usize, 2), stats.lines_added); // New.Sig.Added + modified Log.Changed

    // Create older delta files and verify 7-version retention pruning.
    try tmp.dir.writeFile(io, .{ .sub_path = "delta-1-to-2.zavdb", .data = "old" });
    try tmp.dir.writeFile(io, .{ .sub_path = "delta-3-to-4.zavdb", .data = "old" });
    try tmp.dir.writeFile(io, .{ .sub_path = "delta-9-to-10.zavdb", .data = "recent" });
    const pruned = try pruneOldDeltas(io, tmp.dir, 11, default_retention_days);
    try std.testing.expectEqual(@as(usize, 2), pruned);
    // Recent deltas (to=10, to=11) remain.
    _ = try tmp.dir.statFile(io, "delta-9-to-10.zavdb", .{});
    _ = try tmp.dir.statFile(io, "delta-10-to-11.zavdb", .{});
}
