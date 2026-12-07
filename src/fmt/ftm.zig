//! File typing with a database's type magics (`.ftm`), reproducing the types `clamscan 1.5.4`
//! reports in its `--gen-json` metadata. The rules were derived black-box from clamscan's output
//! on generated inputs (docs/clean-room.md, "File typing"); no ClamAV source was used.
//!
//! Typing runs in stages:
//!
//! 1. Fixed magics (`.ftm` type 0, byte comparisons at an offset). When several match, the one
//!    that comes last in the database wins.
//! 2. Without one, the first 1024 bytes decide between text and binary data (`textType`).
//! 3. Text and binary data (and GIF, for HTML only) are re-typed by the body magics (`.ftm`
//!    type 1) found in the first 1024 bytes, or at their own offsets for anchored ones, combined
//!    in file order by `Combiner`.
//! 4. Over the whole file, a disk image magic (ISO 9660 anywhere, UDF and DMG at their offsets)
//!    re-types almost anything; XDP and MHTML anywhere re-type text and binary data; HTML
//!    anywhere re-types ASCII text.
//!
//! FTM_TRIE layout (written by compile/ftm_build.zig): an `FtmHeader`, then `group_count`
//! `FtmGroup`s (one trie root per fixed offset), `node_count` `FtmNode`s, `edge_count`
//! `FtmEdge`s and `entry_count` `FtmEntry`s, all little-endian and 4-byte aligned.
const std = @import("std");
const ir = @import("../compile/ir.zig");
const prog = @import("../match/prog.zig");
const vm = @import("../match/verify_vm.zig");
const types = @import("types.zig");
const subtype = @import("subtype.zig");

pub const FtmHeader = extern struct {
    magic: [4]u8 = "FTMT".*,
    version: u32 = 1,
    group_count: u32,
    node_count: u32,
    edge_count: u32,
    entry_count: u32,
    _reserved: [8]u8 = @splat(0),
};

pub const FtmGroup = extern struct { offset: u32, root: u32 };

pub const FtmNode = extern struct {
    first_edge: u32,
    edge_count: u16,
    /// 1 + the index of the first entry ending at this node, 0 for none.
    entry: u16,
};

pub const FtmEdge = extern struct {
    byte: u8,
    _pad: [3]u8 = @splat(0),
    child: u32,
};

pub const any_offset: u32 = 0xffff_ffff;
pub const no_prog: u32 = 0xffff_ffff;

pub const FtmEntry = extern struct {
    kind: ir.MagicKind,
    _pad: u8 = 0,
    rtype: u16,
    type: u16,
    magic_len: u16,
    /// 1 + the index of the next entry ending at the same node, 0 for none.
    next: u32 = 0,
    /// Index of the body program in SUBSIG_PROG variant 1 (body kind), else `no_prog`.
    prog: u32 = no_prog,
    offset: u32,
    _reserved: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(FtmHeader) == 32);
    std.debug.assert(@sizeOf(FtmGroup) == 8);
    std.debug.assert(@sizeOf(FtmNode) == 8);
    std.debug.assert(@sizeOf(FtmEdge) == 8);
    std.debug.assert(@sizeOf(FtmEntry) == 24);
}

pub const Ftm = struct {
    groups: []const FtmGroup,
    nodes: []const FtmNode,
    edges: []const FtmEdge,
    entries: []const FtmEntry,
    programs: ?prog.Programs,
    body: BodyIndex = .{},

    pub const Error = error{BadFtm};

    pub fn init(section: []const u8, programs: ?prog.Programs) Error!Ftm {
        if (section.len < @sizeOf(FtmHeader) or @intFromPtr(section.ptr) % 4 != 0) return error.BadFtm;
        const h: *align(1) const FtmHeader = @ptrCast(section.ptr);
        if (!std.mem.eql(u8, &h.magic, "FTMT") or h.version != 1) return error.BadFtm;
        var off: usize = @sizeOf(FtmHeader);
        const groups = try take(FtmGroup, section, &off, h.group_count);
        const nodes = try take(FtmNode, section, &off, h.node_count);
        const edges = try take(FtmEdge, section, &off, h.edge_count);
        const entries = try take(FtmEntry, section, &off, h.entry_count);
        for (groups) |g| if (g.root >= nodes.len) return error.BadFtm;
        for (nodes) |n| {
            if (@as(u64, n.first_edge) + n.edge_count > edges.len) return error.BadFtm;
            if (n.entry > entries.len) return error.BadFtm;
        }
        for (edges) |e| if (e.child >= nodes.len) return error.BadFtm;
        for (entries) |e| {
            if (e.next > entries.len) return error.BadFtm;
            if (e.prog != no_prog) {
                const p = programs orelse return error.BadFtm;
                if (e.prog >= p.count()) return error.BadFtm;
            }
        }
        var f: Ftm = .{ .groups = groups, .nodes = nodes, .edges = edges, .entries = entries, .programs = programs };
        f.body = BodyIndex.build(entries, programs);
        return f;
    }

    fn take(comptime T: type, section: []const u8, off: *usize, count: u32) Error![]const T {
        const bytes = std.math.mul(usize, count, @sizeOf(T)) catch return error.BadFtm;
        if (bytes > section.len - off.*) return error.BadFtm;
        const ptr: [*]const T = @ptrCast(@alignCast(section.ptr + off.*));
        off.* += bytes;
        return ptr[0..count];
    }
};

const max_tracked_entries = 512;
const max_index_nodes = 1024;
const bucket_count = 256;
const max_list_entries = 128;
const max_simd_first = 8;

const BodyNode = struct {
    pair: u16,
    entry: u16,
    next: u16,
};

/// Single-pass 2-byte pair index over unanchored `.ftm` body magics, built once on `Ftm.init`.
/// Zero heap allocations during `classify` or `hasBodyMagic`.
const BodyIndex = struct {
    /// 8 KiB L1-resident bitmap over all indexed unanchored body magics' 2-byte anchor prefixes.
    all_bits: [1024]u64 = @splat(0),
    /// 8 KiB L1-resident bitmap over indexed stage-4 non-ASCII magics (disk images, XDP, MHTML).
    s4_bits: [1024]u64 = @splat(0),
    /// 1-based head index into `nodes` per pair hash bucket (0 = empty).
    buckets: [bucket_count]u16 = @splat(0),
    nodes: [max_index_nodes]BodyNode = undefined,
    node_count: u16 = 0,
    /// Anchored body entries (offset != any), verified in O(1) at their own offset window.
    anchored: [max_list_entries]u16 = undefined,
    anchored_len: u16 = 0,
    /// Unanchored body entries that cannot be 2-byte indexed (no anchor, < 2 bytes, or full).
    fallback: [max_list_entries]u16 = undefined,
    fallback_len: u16 = 0,
    /// Distinct first bytes of indexed stage-4 non-ASCII entries (`<= max_simd_first` enables SIMD).
    s4_first: [max_simd_first]u8 = @splat(0),
    s4_first_count: u8 = 0,
    s4_indexed_count: u16 = 0,
    all_indexed_count: u16 = 0,
    /// First entry index outside the tracked bitset (`>= max_tracked_entries` or list overflow).
    overflow_start: u32 = max_tracked_entries,

    inline fn pairBucket(pair: u16) usize {
        const lo: u8 = @truncate(pair);
        const hi: u8 = @truncate(pair >> 8);
        return @as(usize, lo ^ (hi *% 31));
    }

    inline fn setBit(bits: *[1024]u64, pair: u16) void {
        bits[pair >> 6] |= @as(u64, 1) << @intCast(pair & 63);
    }

    inline fn testBit(bits: *const [1024]u64, pair: u16) bool {
        return (bits[pair >> 6] >> @intCast(pair & 63)) & 1 != 0;
    }

    fn addS4First(idx: *BodyIndex, b: u8) void {
        if (idx.s4_first_count > max_simd_first) return;
        for (idx.s4_first[0..idx.s4_first_count]) |existing| {
            if (existing == b) return;
        }
        if (idx.s4_first_count == max_simd_first) {
            idx.s4_first_count = max_simd_first + 1;
            return;
        }
        idx.s4_first[idx.s4_first_count] = b;
        idx.s4_first_count += 1;
    }

    fn build(entries: []const FtmEntry, programs: ?prog.Programs) BodyIndex {
        var idx: BodyIndex = .{};
        const progs = programs orelse return idx;
        for (entries, 0..) |e, i| {
            if (e.kind != .body or e.prog == no_prog) continue;
            if (i >= max_tracked_entries) {
                idx.overflow_start = @min(idx.overflow_start, @as(u32, @intCast(i)));
                break;
            }
            const ei: u16 = @intCast(i);
            const p = progs.get(e.prog);
            if (p.offset().kind != .any) {
                if (idx.anchored_len < max_list_entries) {
                    idx.anchored[idx.anchored_len] = ei;
                    idx.anchored_len += 1;
                } else {
                    idx.overflow_start = @min(idx.overflow_start, @as(u32, @intCast(i)));
                    break;
                }
                continue;
            }
            const can_index = blk: {
                if (p.header.anchor_op == prog.no_anchor) break :blk false;
                const o = p.pattern.ops[p.header.anchor_op];
                const lit = p.pattern.bytes(o);
                if (lit.len < 2) break :blk false;
                const nocase = o.flags & ir.op_nocase != 0;
                const c0: usize = if (nocase and std.ascii.isAlphabetic(lit[0])) 2 else 1;
                const c1: usize = if (nocase and std.ascii.isAlphabetic(lit[1])) 2 else 1;
                if (@as(usize, idx.node_count) + c0 * c1 > max_index_nodes) break :blk false;

                const b0s = [2]u8{
                    if (c0 == 2) std.ascii.toLower(lit[0]) else lit[0],
                    if (c0 == 2) std.ascii.toUpper(lit[0]) else lit[0],
                };
                const b1s = [2]u8{
                    if (c1 == 2) std.ascii.toLower(lit[1]) else lit[1],
                    if (c1 == 2) std.ascii.toUpper(lit[1]) else lit[1],
                };
                const t = entryType(e);
                const is_s4 = isWholeFileType(t) or ((t == .xdp or t == .mhtml) and e.offset == any_offset);
                for (b0s[0..c0]) |b0| {
                    if (is_s4) idx.addS4First(b0);
                    for (b1s[0..c1]) |b1| {
                        const pair: u16 = @as(u16, b0) | (@as(u16, b1) << 8);
                        setBit(&idx.all_bits, pair);
                        if (is_s4) setBit(&idx.s4_bits, pair);
                        const bkt = pairBucket(pair);
                        const slot = idx.node_count;
                        idx.nodes[slot] = .{ .pair = pair, .entry = ei, .next = idx.buckets[bkt] };
                        idx.node_count += 1;
                        idx.buckets[bkt] = idx.node_count;
                    }
                }
                idx.all_indexed_count += 1;
                if (is_s4) idx.s4_indexed_count += 1;
                break :blk true;
            };
            if (!can_index) {
                if (idx.fallback_len < max_list_entries) {
                    idx.fallback[idx.fallback_len] = ei;
                    idx.fallback_len += 1;
                } else {
                    idx.overflow_start = @min(idx.overflow_start, @as(u32, @intCast(i)));
                    break;
                }
            }
        }
        return idx;
    }
};

pub const Trigger = struct { type: types.ClType, offset: usize };
pub const max_triggers = 16;

pub const Classification = struct {
    type: types.ClType,
    /// A fixed magic decided the base type (stage 1).
    by_magic: bool,
    /// The type before stage 3's body magics re-typed the object, when they did.
    retyped_from: ?types.ClType = null,
    /// The type before stage 4's whole-file magics (disk image, document, or far ASCII
    /// HTML/MAIL) re-typed the object, when they did.
    stage4_from: ?types.ClType = null,
    /// Body magics found in the first 1024 bytes, in file order (at most `max_triggers`).
    triggers: [max_triggers]Trigger = undefined,
    trigger_count: u8 = 0,

    pub fn embedded(c: *const Classification) []const Trigger {
        return c.triggers[0..c.trigger_count];
    }

    fn addTrigger(c: *Classification, t: Trigger) void {
        if (c.trigger_count == max_triggers) return;
        c.triggers[c.trigger_count] = t;
        c.trigger_count += 1;
    }
};

pub const Options = struct {
    /// Type partitions (`.ftm` type 4) instead of files.
    partitions: bool = false,
    /// Size of the whole object when `data` is only its head. The whole-file stage (4) and
    /// EOF-anchored magics run only when `data` is the whole object.
    file_size: ?u64 = null,
};

/// The bytes the text test and unanchored body magics look at.
pub const head_window = 1024;

fn isTextByte(b: u8) bool {
    return switch (b) {
        0x07, 0x08, 0x09, 0x0a, 0x0c, 0x0d, 0x1b => true,
        0x20...0x7e => true,
        0x80...0xff => true,
        else => false,
    };
}

/// Text or binary data, from the first 1024 bytes. Observed rules: every byte printable ASCII,
/// one of BEL BS TAB LF FF CR ESC, or 0x80 and up makes ASCII text; otherwise a byte order mark
/// FF FE makes UTF-16LE and FE FF UTF-16BE; otherwise the data is UTF-16BE unless a 16-bit
/// big-endian unit after the first is FFFE or a control code below 0x80 that ASCII text may
/// not contain, which makes binary data. A trailing odd byte is not looked at.
pub fn textType(head: []const u8) types.ClType {
    const h = head[0..@min(head.len, head_window)];
    for (h) |b| {
        if (!isTextByte(b)) break;
    } else return .text_ascii;
    if (h.len >= 2) {
        if (h[0] == 0xff and h[1] == 0xfe) return .text_utf16le;
        if (h[0] == 0xfe and h[1] == 0xff) return .text_utf16be;
    }
    var i: usize = 2;
    while (i + 1 < h.len) : (i += 2) {
        const u = @as(u16, h[i]) << 8 | h[i + 1];
        if (u == 0xfffe) return .binary_data;
        if (u < 0x80 and !isTextByte(@intCast(u))) return .binary_data;
    }
    return .text_utf16be;
}

pub fn isText(t: types.ClType) bool {
    return switch (t) {
        .text_ascii, .text_utf8, .text_utf16le, .text_utf16be => true,
        else => false,
    };
}

/// Types stage 3 re-types.
fn retypable(t: types.ClType) bool {
    return isText(t) or t == .binary_data;
}

/// How a body magic found in the head combines with what was found before it (stage 3). The
/// classes and the order of the low ones were measured pairwise: every pair of embedded types,
/// in both orders, in text and in binary data.
const Class = enum {
    /// Not part of stage 3 (whole-file types, or types stage 3 never yields).
    none,
    /// Ranked: a later one replaces an earlier one only when it ranks higher.
    low,
    /// Self-extractor markers: they leave the base type, and cancel low types and executables.
    sfx,
    /// MSEXE: replaced by anything found after it.
    exe,
    /// AUTOIT, NULSFT, ISHIELD_MSI: replaced by anything but low types.
    installer,
    /// XDP, MHTML: replaced by executables, installers and each other.
    document,
    /// IGNORED: never replaced.
    top,
    /// A UDF magic inside the head, not at its start: replaces anything but IGNORED.
    disk,
};

fn classOf(m: Match) Class {
    if (m.type == .udf) return if (m.start == 0) .low else .disk;
    // Measured: an XDP or MHTML magic at the very start combines like an installer.
    if (m.start == 0 and (m.type == .xdp or m.type == .mhtml)) return .installer;
    return switch (m.type) {
        .zipsfx, .rarsfx, .arjsfx, .cabsfx, .@"7zsfx" => .sfx,
        .msexe => .exe,
        .autoit, .nulsft, .ishield_msi => .installer,
        .xdp, .mhtml => .document,
        .ignored => .top,
        .iso9660, .udf, .dmg => .none,
        else => .low,
    };
}

fn lowRank(t: types.ClType) u8 {
    return switch (t) {
        .udf => 8,
        .sis, .macho_unibin => 1,
        .pdf => 2,
        .java, .python_compiled, .lha_lzh => 3,
        .mbr => 4,
        .html => 5,
        .mail => 6,
        .xml_xl, .xml_word, .xml_hwp, .apm => 7,
        else => 3,
    };
}

/// Stage 3: feed the head's body-magic matches in file order.
const Combiner = struct {
    cur: ?Match = null,
    /// The first of a run of XDP/MHTML matches that replaced each other: a self-extractor
    /// marker after the run brings it back (observed with two and three document magics
    /// and a marker).
    first_doc: ?Match = null,

    fn add(c: *Combiner, m: Match) void {
        const new = classOf(m);
        if (new == .none) return;
        if (c.cur) |cur| {
            if (classOf(cur) == .document) {
                if (new == .sfx) {
                    if (c.first_doc) |f| c.cur = f;
                    return;
                }
                if (new == .document) {
                    if (c.first_doc == null) c.first_doc = cur;
                } else if (new == .exe or new == .installer or new == .top or new == .disk) {
                    // Only a match that replaces the document ends the run (a MAIL match
                    // between two document magics does not).
                    c.first_doc = null;
                }
            }
        }
        const cur = c.cur orelse {
            c.cur = m;
            return;
        };
        const replace = switch (classOf(cur)) {
            .none => true,
            .low => new != .low or lowRank(m.type) > lowRank(cur.type),
            .sfx, .installer => new != .low,
            .exe => true,
            .document => new == .exe or new == .installer or new == .document or new == .top or new == .disk,
            .top => false,
            .disk => new == .top,
        };
        if (replace) c.cur = m;
    }

    /// The re-typed type, or null to keep the base type.
    fn result(c: Combiner) ?types.ClType {
        const m = c.cur orelse return null;
        return if (classOf(m) == .sfx) null else m.type;
    }
};

/// Stage 4 disk images: which types they do not replace.
fn diskReplaces(disk: types.ClType, cur: types.ClType) bool {
    switch (cur) {
        .html, .gz, .ignored, .zip, .tnef, .posix_tar, .cpio_old, .xz => return false,
        .msexe, .elf, .macho => return disk != .dmg,
        else => return true,
    }
}

const max_matches = 256;
/// Matches one body magic contributes to the whole-file stage, and all of them together.
const max_entry_matches = 64;
const max_file_matches = 2048;

const Match = struct { start: usize, end: usize, type: types.ClType, entry: u32 };

/// File order is the order in which matches end.
fn lessMatch(_: void, a: Match, b: Match) bool {
    if (a.end != b.end) return a.end < b.end;
    if (a.start != b.start) return a.start < b.start;
    return a.entry < b.entry;
}

fn entryType(e: FtmEntry) types.ClType {
    return @fromBackingInt(e.type);
}

/// Stage 1: the last fixed magic in database order that matches, if any.
fn fixedType(f: *const Ftm, data: []const u8, kind: ir.MagicKind) ?types.ClType {
    var best: ?u32 = null;
    for (f.groups) |g| {
        if (g.offset >= data.len) continue;
        var node = f.nodes[g.root];
        var pos: usize = g.offset;
        while (true) {
            var e: u32 = node.entry;
            while (e != 0) {
                const entry = f.entries[e - 1];
                if (entry.kind == kind and (best == null or e - 1 > best.?)) best = e - 1;
                e = entry.next;
            }
            if (pos >= data.len or node.edge_count == 0) break;
            const edges = f.edges[node.first_edge..][0..node.edge_count];
            const b = data[pos];
            const next = for (edges) |edge| {
                if (edge.byte == b) break edge.child;
            } else break;
            node = f.nodes[next];
            pos += 1;
        }
    }
    const i = best orelse return null;
    return entryType(f.entries[i]);
}

/// Every match of body magic `entry` in `data` starting from `start_pos` (bounded), appended to `out`.
fn bodyMatchesFrom(f: *const Ftm, entry_index: u32, data: []const u8, size: u64, start_pos: usize, budget: *vm.Budget, out: []Match, n: *usize) void {
    const e = f.entries[entry_index];
    const progs = f.programs orelse return;
    const p = progs.get(e.prog);
    var scanner = vm.Scanner.init(p, data, .{ .size = size }, budget);
    if (start_pos > scanner.pos) scanner.pos = start_pos;
    while (n.* < out.len) {
        const m = (scanner.next() catch return) orelse return;
        out[n.*] = .{ .start = m.start, .end = m.end, .type = entryType(e), .entry = entry_index };
        n.* += 1;
    }
}

const StageFilter = union(enum) {
    stage3: struct { all: bool, gif: bool },
    stage4: struct { ascii: bool, retypable_cur: bool },
    only_type: types.ClType,

    inline fn accepts(flt: StageFilter, e: FtmEntry) bool {
        const t = entryType(e);
        return switch (flt) {
            .stage3 => |s| blk: {
                if (t == .iso9660 or t == .dmg) break :blk false;
                break :blk s.all or t == .ignored or (s.gif and (t == .html or t == .udf));
            },
            .stage4 => |s| blk: {
                const doc = (t == .xdp or t == .mhtml) and e.offset == any_offset;
                break :blk isWholeFileType(t) or (doc and s.retypable_cur) or (s.ascii and !doc and t != .xdp and t != .mhtml);
            },
            .only_type => |want| t == want,
        };
    }
};

const TriggerSet = struct {
    bits: [max_tracked_entries / 64]u64 = @splat(0),
    first_pos: [max_tracked_entries]usize = @splat(0),

    inline fn mark(ts: *TriggerSet, ei: usize, pos: usize) void {
        ts.bits[ei >> 6] |= @as(u64, 1) << @intCast(ei & 63);
        ts.first_pos[ei] = pos;
    }

    inline fn isMarked(ts: *const TriggerSet, ei: usize) bool {
        return (ts.bits[ei >> 6] >> @intCast(ei & 63)) & 1 != 0;
    }
};

fn checkPair(
    f: *const Ftm,
    data: []const u8,
    pos: usize,
    pair: u16,
    filter: StageFilter,
    ts: *TriggerSet,
) void {
    const progs = f.programs orelse return;
    var node_idx = f.body.buckets[BodyIndex.pairBucket(pair)];
    while (node_idx != 0) {
        const node = f.body.nodes[node_idx - 1];
        node_idx = node.next;
        if (node.pair != pair) continue;
        const ei: usize = node.entry;
        if (ts.isMarked(ei)) continue;
        const e = f.entries[ei];
        if (!filter.accepts(e)) continue;
        const p = progs.get(e.prog);
        if (pos < p.header.anchor_delta) continue;
        const o = p.pattern.ops[p.header.anchor_op];
        const lit = p.pattern.bytes(o);
        if (pos + lit.len > data.len) continue;
        if (lit.len > 2) {
            const tail_want = lit[2..];
            const tail_got = data[pos + 2 ..][0..tail_want.len];
            if (o.flags & ir.op_nocase != 0) {
                if (!std.ascii.eqlIgnoreCase(tail_want, tail_got)) continue;
            } else if (!std.mem.eql(u8, tail_want, tail_got)) continue;
        }
        ts.mark(ei, pos);
    }
}

/// Single pass over `data` marking every eligible body magic whose anchor literal appears, plus
/// anchored and fallback entries. Entries are then verified in ascending index order.
fn collectTriggered(f: *const Ftm, data: []const u8, filter: StageFilter, use_s4_only: bool, ts: *TriggerSet) void {
    ts.bits = @splat(0);
    const b = &f.body;
    for (b.anchored[0..b.anchored_len]) |ei| {
        if (filter.accepts(f.entries[ei])) ts.mark(ei, 0);
    }
    for (b.fallback[0..b.fallback_len]) |ei| {
        if (filter.accepts(f.entries[ei])) ts.mark(ei, 0);
    }

    if (data.len < 2) return;
    const indexed_count = if (use_s4_only) b.s4_indexed_count else b.all_indexed_count;
    if (indexed_count == 0) return;

    const bits = if (use_s4_only) &b.s4_bits else &b.all_bits;
    if (use_s4_only and b.s4_first_count > 0 and b.s4_first_count <= max_simd_first) {
        const V = @Vector(16, u8);
        const len = data.len;
        const nfirst = b.s4_first_count;
        var pos: usize = 0;
        while (pos + 16 <= len) : (pos += 16) {
            const chunk: V = data[pos..][0..16].*;
            var hit: @Vector(16, bool) = chunk == @as(V, @splat(b.s4_first[0]));
            var k: usize = 1;
            while (k < nfirst) : (k += 1) {
                hit = hit | (chunk == @as(V, @splat(b.s4_first[k])));
            }
            var mask: u16 = @bitCast(hit);
            while (mask != 0) {
                const bit = @ctz(mask);
                mask &= mask - 1;
                const at = pos + bit;
                if (at + 1 < len) {
                    const pair: u16 = @as(u16, data[at]) | (@as(u16, data[at + 1]) << 8);
                    if (BodyIndex.testBit(bits, pair)) {
                        checkPair(f, data, at, pair, filter, ts);
                    }
                }
            }
        }
        while (pos + 1 < len) : (pos += 1) {
            const pair: u16 = @as(u16, data[pos]) | (@as(u16, data[pos + 1]) << 8);
            if (BodyIndex.testBit(bits, pair)) {
                checkPair(f, data, pos, pair, filter, ts);
            }
        }
        return;
    }

    var pos: usize = 0;
    const limit = data.len - 1;
    while (pos < limit) : (pos += 1) {
        const pair: u16 = @as(u16, data[pos]) | (@as(u16, data[pos + 1]) << 8);
        if (BodyIndex.testBit(bits, pair)) {
            checkPair(f, data, pos, pair, filter, ts);
        }
    }
}

/// Whether a body magic of type `t` matches anywhere in `data`.
pub fn hasBodyMagic(f: *const Ftm, data: []const u8, t: types.ClType, budget: *vm.Budget) bool {
    const filter: StageFilter = .{ .only_type = t };
    var ts: TriggerSet = .{};
    collectTriggered(f, data, filter, false, &ts);
    for (ts.bits, 0..) |word_init, wi| {
        var word = word_init;
        while (word != 0) {
            const bit = @ctz(word);
            word &= word - 1;
            const ei: u32 = @intCast(wi * 64 + bit);
            var buf: [1]Match = undefined;
            var n: usize = 0;
            bodyMatchesFrom(f, ei, data, data.len, ts.first_pos[ei], budget, &buf, &n);
            if (n > 0) return true;
        }
    }
    var i: u32 = f.body.overflow_start;
    while (i < f.entries.len) : (i += 1) {
        const e = f.entries[i];
        if (e.kind != .body or e.prog == no_prog or !filter.accepts(e)) continue;
        var buf: [1]Match = undefined;
        var n: usize = 0;
        bodyMatchesFrom(f, i, data, data.len, 0, budget, &buf, &n);
        if (n > 0) return true;
    }
    return false;
}

fn isWholeFileType(t: types.ClType) bool {
    return switch (t) {
        .iso9660, .udf, .dmg => true,
        else => false,
    };
}

/// Type `data` (the whole object, or its head with `options.file_size` set).
pub fn classify(f: *const Ftm, data: []const u8, options: Options, budget: *vm.Budget) Classification {
    if (options.partitions) {
        if (fixedType(f, data, .partition)) |t| return .{ .type = t, .by_magic = true };
    }
    var c: Classification = .{ .type = undefined, .by_magic = false };
    if (fixedType(f, data, .bytes)) |t| {
        c.type = t;
        c.by_magic = true;
    } else c.type = textType(data);
    switch (c.type) {
        .msole2 => if (subtype.ole2Type(data)) |t| {
            c.type = t;
        },
        .zip => if (subtype.zipType(data)) |t| {
            c.type = t;
        },
        .binary_data => if (subtype.isOldTar(data)) {
            c.type = .old_tar;
        },
        else => {},
    }
    const whole = options.file_size == null or options.file_size.? == data.len;
    const size: u64 = options.file_size orelse data.len;
    const head = data[0..@min(data.len, head_window)];

    // Stage 3: body magics that lie wholly in the head. An IGNORED one there also stops the
    // whole-file stage, whatever the base type.
    var ignored = false;
    var stage3_all = false;
    var ts: TriggerSet = .{};
    {
        var buf: [max_matches]Match = undefined;
        var n: usize = 0;
        const all = retypable(c.type);
        const gif = c.type == .gif;
        stage3_all = all or gif;
        const s3_filter: StageFilter = .{ .stage3 = .{ .all = all, .gif = gif } };
        collectTriggered(f, head, s3_filter, false, &ts);
        for (ts.bits, 0..) |word_init, wi| {
            var word = word_init;
            while (word != 0) {
                const bit = @ctz(word);
                word &= word - 1;
                const ei: u32 = @intCast(wi * 64 + bit);
                bodyMatchesFrom(f, ei, head, head.len, ts.first_pos[ei], budget, &buf, &n);
            }
        }
        var oi: u32 = f.body.overflow_start;
        while (oi < f.entries.len) : (oi += 1) {
            const e = f.entries[oi];
            if (e.kind != .body or e.prog == no_prog or !s3_filter.accepts(e)) continue;
            bodyMatchesFrom(f, oi, head, head.len, 0, budget, &buf, &n);
        }
        const matches = buf[0..n];
        std.mem.sort(Match, matches, {}, lessMatch);
        var comb: Combiner = .{};
        for (matches) |m| {
            if (m.type == .ignored) ignored = true;
            if (!all and m.type == .ignored) continue;
            c.addTrigger(.{ .type = m.type, .offset = m.start });
            comb.add(m);
        }
        if (comb.result()) |t| {
            if (t != c.type) c.retyped_from = c.type;
            c.type = t;
        }
    }
    if (!whole or ignored) return c;
    const head_udf_done = stage3_all;

    // Stage 4, whole file: disk images (the last one in the file), then XDP or MHTML (the first
    // one) for text and binary data, then for ASCII text the stage 3 combination over every
    // body magic in the file, when it yields HTML or MAIL.
    var disk: ?Match = null;
    var document: ?Match = null;
    const ascii = c.type == .text_ascii;
    var many: [max_file_matches]Match = undefined;
    var many_n: usize = 0;
    var buf: [max_entry_matches]Match = undefined;
    const s4_filter: StageFilter = .{ .stage4 = .{ .ascii = ascii, .retypable_cur = retypable(c.type) } };
    collectTriggered(f, data, s4_filter, !ascii, &ts);
    for (ts.bits, 0..) |word_init, wi| {
        var word = word_init;
        while (word != 0) {
            const bit = @ctz(word);
            word &= word - 1;
            const ei: u32 = @intCast(wi * 64 + bit);
            const e = f.entries[ei];
            const t = entryType(e);
            const doc = (t == .xdp or t == .mhtml) and e.offset == any_offset;
            var n: usize = 0;
            bodyMatchesFrom(f, ei, data, size, ts.first_pos[ei], budget, &buf, &n);
            for (buf[0..n]) |m| {
                if (isWholeFileType(t) or doc) {
                    if (m.start == 0 and t != .iso9660 and t != .dmg) continue;
                    if (m.end <= head_window and head_udf_done and t != .iso9660 and t != .dmg) continue;
                }
                if (isWholeFileType(t)) {
                    if (disk == null or m.start >= disk.?.start) disk = m;
                } else if (doc) {
                    if (document == null or m.start < document.?.start) document = m;
                } else if (many_n < many.len) {
                    many[many_n] = m;
                    many_n += 1;
                }
            }
        }
    }
    var oi: u32 = f.body.overflow_start;
    while (oi < f.entries.len) : (oi += 1) {
        const e = f.entries[oi];
        if (e.kind != .body or e.prog == no_prog or !s4_filter.accepts(e)) continue;
        const t = entryType(e);
        const doc = (t == .xdp or t == .mhtml) and e.offset == any_offset;
        var n: usize = 0;
        bodyMatchesFrom(f, oi, data, size, 0, budget, &buf, &n);
        for (buf[0..n]) |m| {
            if (isWholeFileType(t) or doc) {
                if (m.start == 0 and t != .iso9660 and t != .dmg) continue;
                if (m.end <= head_window and head_udf_done and t != .iso9660 and t != .dmg) continue;
            }
            if (isWholeFileType(t)) {
                if (disk == null or m.start >= disk.?.start) disk = m;
            } else if (doc) {
                if (document == null or m.start < document.?.start) document = m;
            } else if (many_n < many.len) {
                many[many_n] = m;
                many_n += 1;
            }
        }
    }
    if (disk) |d| {
        const prev = if (c.type == .html and c.retyped_from == .gif) types.ClType.gif else c.type;
        if (diskReplaces(d.type, prev)) {
            if (d.type != prev) c.stage4_from = prev;
            c.type = d.type;
            return c;
        }
    }
    if (document) |d| {
        if (d.type != c.type) c.stage4_from = c.type;
        c.type = d.type;
        return c;
    }
    if (ascii) {
        const matches = many[0..many_n];
        std.mem.sort(Match, matches, {}, lessMatch);
        var comb: Combiner = .{};
        for (matches) |m| comb.add(m);
        if (comb.result()) |t| {
            if (t == .html or t == .mail) {
                if (t != c.type) c.stage4_from = c.type;
                c.type = t;
            }
        }
    }
    return c;
}

test "ftm single-pass body matcher matches per-entry reference across all stages" {
    const gpa = std.testing.allocator;
    const ftm_parse = @import("../compile/ftm.zig");
    const ftm_build = @import("../compile/ftm_build.zig");
    const prog_build = @import("../compile/prog_build.zig");

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const ftm_text =
        \\0:0:474946383961:GIF89a:CL_TYPE_ANY:CL_TYPE_GIF
        \\0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE
        \\1:*:3c68746d6c:HTML tag:CL_TYPE_TEXT_ASCII:CL_TYPE_HTML
        \\1:*:3c736372697074:Script tag:CL_TYPE_TEXT_ASCII:CL_TYPE_HTML
        \\1:*:4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
        \\1:*:3c7864703a786470:XDP doc:CL_TYPE_ANY:CL_TYPE_XDP
        \\1:*:4d494d452d56657273696f6e3a:MHTML doc:CL_TYPE_ANY:CL_TYPE_MHTML
        \\1:32769:4245413031:UDF anchored:CL_TYPE_ANY:CL_TYPE_UDF
        \\1:*:255044462d:PDF magic:CL_TYPE_ANY:CL_TYPE_PDF
        \\1:*:49474e4f52454d45:Ignored magic:CL_TYPE_ANY:CL_TYPE_IGNORED
        \\
    ;

    var rules: std.ArrayList(ir.FtmRule) = .empty;
    var rejected: std.ArrayList(ir.Rejection) = .empty;
    try ftm_parse.parse(a, a, "test.ftm", ftm_text, .{ .rules = &rules, .rejected = &rejected });
    try std.testing.expectEqual(@as(usize, 0), rejected.items.len);

    const built = try ftm_build.build(a, rules.items);
    const trie = try a.alignedAlloc(u8, .@"4", built.trie.len);
    @memcpy(trie, built.trie);
    const prog_bytes = try prog_build.build(a, built.programs);
    const prog_aligned = try a.alignedAlloc(u8, .@"4", prog_bytes.len);
    @memcpy(prog_aligned, prog_bytes);
    const programs = try prog.Programs.init(prog_aligned);

    const f = try Ftm.init(trie, programs);
    try std.testing.expect(f.body.all_indexed_count >= 7);
    try std.testing.expect(f.body.anchored_len == 1);
    try std.testing.expect(f.body.s4_first_count <= max_simd_first);

    // 1. ASCII text with HTML past 1024 bytes (stage 4 ASCII single pass).
    var html_late: [2048]u8 = @splat(' ');
    @memcpy(html_late[1500..][0..5], "<html");
    var b1: vm.Budget = .{};
    const c_html = classify(&f, &html_late, .{}, &b1);
    try std.testing.expectEqual(types.ClType.html, c_html.type);

    // 2. Binary file with ISO9660 past 4 KiB (stage 4 non-ASCII SIMD single pass).
    var iso_bin: [8192]u8 = @splat(0);
    @memcpy(iso_bin[5000..][0..5], "CD001");
    var b2: vm.Budget = .{};
    const c_iso = classify(&f, &iso_bin, .{}, &b2);
    try std.testing.expectEqual(types.ClType.iso9660, c_iso.type);

    // 3. Binary file with anchored UDF at 32769.
    const udf_bin = try a.alloc(u8, 40000);
    @memset(udf_bin, 0);
    @memcpy(udf_bin[32769..][0..5], "BEA01");
    var b3: vm.Budget = .{};
    const c_udf = classify(&f, udf_bin, .{}, &b3);
    try std.testing.expectEqual(types.ClType.udf, c_udf.type);

    // 4. GIF containing <script past head (hasBodyMagic single pass).
    var gif_html: [2048]u8 = @splat(0);
    @memcpy(gif_html[0..6], "GIF89a");
    @memcpy(gif_html[1600..][0..7], "<script");
    var b4: vm.Budget = .{};
    try std.testing.expect(hasBodyMagic(&f, &gif_html, .html, &b4));
    try std.testing.expect(!hasBodyMagic(&f, &iso_bin, .html, &b4));

    // 5. Stage 3 IGNORED stops stage 4 ISO9660.
    var ignored_iso: [4096]u8 = @splat('x');
    @memcpy(ignored_iso[100..][0..8], "IGNOREME");
    @memcpy(ignored_iso[2000..][0..5], "CD001");
    var b5: vm.Budget = .{};
    const c_ign = classify(&f, &ignored_iso, .{}, &b5);
    try std.testing.expectEqual(types.ClType.ignored, c_ign.type);

    // 6. Binary file with XDP past head (stage 4 document).
    var xdp_bin: [4096]u8 = @splat(0);
    @memcpy(xdp_bin[2500..][0..8], "<xdp:xdp");
    var b6: vm.Budget = .{};
    const c_xdp = classify(&f, &xdp_bin, .{}, &b6);
    try std.testing.expectEqual(types.ClType.xdp, c_xdp.type);
}
