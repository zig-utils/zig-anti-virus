//! Stage one and two of the byte-pattern scan (docs/DESIGN.md 3.4 and 5): the PREFILTER and
//! ATOM_TABLE of each partition, and the scan that turns a buffer into candidate (program,
//! anchor start) pairs for the verify VM.
//!
//! All partitions share one PREFILTER section, so a database with every target type stays
//! well inside the section table:
//!
//!     Directory (64 bytes)    magic "PFDR", version, partition count
//!     refs: [partition count]PartitionRef (16 bytes)   {filters offset, length, table offset, length}
//!     regions, each 64-byte aligned: a partition's PREFILTER, then its ATOM_TABLE
//!
//! A partition with no reference (zero lengths) has no searched program of its own target and
//! is scanned with partition 0. Every partition refers to the same ATOM_TABLE region: its
//! entries carry their program's target, and stage two keeps a partition's own and type 0's.
//!
//! PREFILTER[p], little-endian, offsets from the region start:
//!
//!     Header (64 bytes)     magic "PFLT", version, partition, filter count, seed, short list
//!     filters: [count]FilterRef (16 bytes)   {stride, q, blob offset, blob length}
//!     short:   [short_count]u32   programs with no atom, found by the reference scanner
//!     gate:    [65536]u8          which stride-one filters hold grams starting with two bytes
//!     blobs:   zig-regex `literals.Sbbf` blobs, each 64-byte aligned
//!
//! Each filter (stride 8, 4, 3, 2 or 1) is a split-block Bloom filter over the `q`-byte grams (4, or 3 or 2 for tier D) at
//! offsets `0 .. stride - 1` of every atom of its tier, so sampling every `stride`-th position
//! cannot miss an atom (zig-regex `literals.sbbf`). Every filter of a partition shares one hash
//! seed: one hash per position serves all of them. Partition k >= 1 holds the atoms of its own
//! programs and of type 0, so a file is scanned once.
//!
//! ATOM_TABLE[p]:
//!
//!     Header (32 bytes)     magic "ATOM", version 2, slot count (a power of two), entry count
//!     slots:   [slot_count]Slot (8 bytes)    {key, first entry}, linear probing, at most half full
//!     entries: [entry_count]Entry (32 bytes) {program, back, rel, stride, q, flags, value, mask}
//!
//! A slot's key is an atom's first gram (shorter grams zero-extended); its entries follow one
//! another up to the one flagged `last`. A filter hit at position `pos` of a filter with stride
//! s means an atom may start at `pos - k` for some k below s: stage two reads the gram there,
//! probes the table, and for each entry of the same stride and gram length compares one masked
//! 8-byte window of the anchor part (`rel`, `value`, `mask`: the bytes after the key gram, or a
//! window elsewhere in the part that says more) before handing `pos - k - back` (the anchor
//! part's start) to the verifier. The window sits in the entry itself, so walking a chain reads
//! the entries in order and the data near the candidate, nothing else (version 1 kept the
//! wider windows in a separate array, one dependent load per entry of a chain).
//! An atom occurrence is reported by exactly one sampled position of its own filter, so no
//! candidate is produced twice.
const std = @import("std");
const regex = @import("regex");
const sbbf = regex.literals.sbbf;
const prog = @import("prog.zig");

pub const Header = extern struct {
    magic: [4]u8 = "PFLT".*,
    version: u32 = 1,
    partition: u8,
    filter_count: u8,
    _pad: u16 = 0,
    seed: u32,
    short_off: u32,
    short_count: u32,
    /// Offset of the stride-one gate, 0 for none: one byte per possible first two bytes of a
    /// gram, saying which stride-one filters hold a gram starting with them (`gate_s1`,
    /// `gate_q3`, `gate_q2`), so the many positions whose two bytes start no such gram skip
    /// those filters' block tests and the rest test only the filters that can hold them.
    gate_off: u32 = 0,
    _reserved: [36]u8 = @splat(0),
};

pub const FilterRef = extern struct {
    stride: u8,
    q: u8,
    _pad: u16 = 0,
    off: u32,
    len: u32,
    /// Atoms (programs, counting case variants once) in the filter.
    atoms: u32,
};

pub const TableHeader = extern struct {
    magic: [4]u8 = "ATOM".*,
    version: u32 = table_version,
    slot_count: u32,
    entry_count: u32,
    _reserved: [16]u8 = @splat(0),
};

pub const table_version = 2;

pub const empty_slot: u32 = 0xffff_ffff;
pub const gate_len = kernel.gate_len;
pub const gate_s1 = kernel.gate_s1;
pub const gate_q3 = kernel.gate_q3;
pub const gate_q2 = kernel.gate_q2;

pub const Slot = extern struct {
    key: u32,
    first: u32,
};

pub const entry_last: u8 = 1 << 0;
/// The window compares ASCII case-insensitively (`value` holds lowercase bytes).
pub const entry_nocase: u8 = 1 << 1;
/// The program's target type sits in the top four bits: the table is shared by every
/// partition, and a partition keeps entries of its own target and of type 0.
pub const entry_target_shift = 4;
const entry_known_flags: u8 = entry_last | entry_nocase | 0xf0;

pub const Entry = extern struct {
    prog: u32,
    /// Distance from the atom's first byte back to the anchor part's start.
    back: u32,
    /// Where the 8-byte window starts, from the anchor part's start.
    rel: u32,
    stride: u8,
    q: u8,
    flags: u8,
    _pad: u8 = 0,
    /// The window's bytes where `mask` is set, little-endian; mask 0 compares nothing.
    value: u64,
    mask: u64,
};

comptime {
    std.debug.assert(@sizeOf(Header) == 64);
    std.debug.assert(@sizeOf(FilterRef) == 16);
    std.debug.assert(@sizeOf(TableHeader) == 32);
    std.debug.assert(@sizeOf(Slot) == 8);
    std.debug.assert(@sizeOf(Entry) == 32);
}

pub const Directory = extern struct {
    magic: [4]u8 = "PFDR".*,
    version: u32 = 1,
    partition_count: u32,
    _reserved: [52]u8 = @splat(0),
};

pub const PartitionRef = extern struct {
    filters_off: u32 = 0,
    filters_len: u32 = 0,
    table_off: u32 = 0,
    table_len: u32 = 0,
};

comptime {
    std.debug.assert(@sizeOf(Directory) == 64);
    std.debug.assert(@sizeOf(PartitionRef) == 16);
}

pub const partitions = 15;

/// Every partition of a PREFILTER section, validated.
pub fn loadAll(section: []const u8, programs: prog.Programs) Error![partitions]?Partition {
    var out: [partitions]?Partition = @splat(null);
    if (section.len < @sizeOf(Directory) or @intFromPtr(section.ptr) % 64 != 0) return error.BadPrefilter;
    const d: *const Directory = @ptrCast(@alignCast(section.ptr));
    if (!std.mem.eql(u8, &d.magic, "PFDR") or d.version != 1 or d.partition_count > partitions) return error.BadPrefilter;
    const refs_end = @sizeOf(Directory) + @as(usize, d.partition_count) * @sizeOf(PartitionRef);
    if (refs_end > section.len) return error.BadPrefilter;
    const refs = std.mem.bytesAsSlice(PartitionRef, section[@sizeOf(Directory)..refs_end]);
    for (refs, 0..) |r, p| {
        if (r.filters_len == 0) continue;
        if (@as(u64, r.filters_off) + r.filters_len > section.len or @as(u64, r.table_off) + r.table_len > section.len) return error.BadPrefilter;
        if (r.filters_off % 64 != 0 or r.table_off % 64 != 0) return error.BadPrefilter;
        // Every partition refers to one table: it is validated once.
        var shared: ?*const Partition = null;
        for (out[0..p], refs[0..p]) |*prev, pr| {
            if (prev.* != null and pr.table_off == r.table_off and pr.table_len == r.table_len) shared = &prev.*.?;
        }
        out[p] = try Partition.init(section[r.filters_off..][0..r.filters_len], section[r.table_off..][0..r.table_len], programs, shared);
        if (out[p].?.partition != p) return error.BadPrefilter;
    }
    return out;
}

pub const max_filters = 7;

pub const Filter = struct {
    stride: u8,
    q: u8,
    atoms: u32,
    sbbf: sbbf.Sbbf,
};

pub const Error = error{BadPrefilter};

/// One partition's filters and atom table, viewed in place.
pub const Partition = struct {
    partition: u8,
    seed: u32,
    filters: [max_filters]Filter,
    filter_count: usize,
    short: []align(1) const u32,
    /// The stride-one gate (see `Header.gate_off`), empty when no stride-one filter exists.
    gate: []const u8,
    slots: []const Slot,
    entries: []const Entry,

    /// View a partition's PREFILTER region and the ATOM_TABLE region, or reuse the table an
    /// earlier partition already validated (`shared`).
    pub fn init(pf_bytes: []const u8, table_bytes: []const u8, programs: prog.Programs, shared: ?*const Partition) Error!Partition {
        if (pf_bytes.len < @sizeOf(Header) or @intFromPtr(pf_bytes.ptr) % 64 != 0) return error.BadPrefilter;
        const h: *const Header = @ptrCast(@alignCast(pf_bytes.ptr));
        if (!std.mem.eql(u8, &h.magic, "PFLT") or h.version != 1 or h.filter_count > max_filters) return error.BadPrefilter;
        var part: Partition = .{
            .partition = h.partition,
            .seed = h.seed,
            .filters = undefined,
            .filter_count = h.filter_count,
            .short = &.{},
            .gate = &.{},
            .slots = &.{},
            .entries = &.{},
        };
        const refs_end = @sizeOf(Header) + @as(usize, h.filter_count) * @sizeOf(FilterRef);
        if (refs_end > pf_bytes.len) return error.BadPrefilter;
        const refs = std.mem.bytesAsSlice(FilterRef, pf_bytes[@sizeOf(Header)..refs_end]);
        for (refs, 0..) |r, i| {
            const ok_stride = (r.q == 4 and (r.stride == 1 or r.stride == 2 or r.stride == 3 or r.stride == 4 or r.stride == 8)) or ((r.q == 3 or r.q == 2) and r.stride == 1);
            if (!ok_stride or r.off % 64 != 0 or @as(u64, r.off) + r.len > pf_bytes.len) return error.BadPrefilter;
            const f = sbbf.Sbbf.load(pf_bytes[r.off..][0..r.len]) catch return error.BadPrefilter;
            if (f.seed != h.seed or f.stride != r.stride) return error.BadPrefilter;
            for (refs[0..i]) |prev| if (prev.stride == r.stride and prev.q == r.q) return error.BadPrefilter;
            part.filters[i] = .{ .stride = r.stride, .q = r.q, .atoms = r.atoms, .sbbf = f };
        }
        if (@as(u64, h.short_off) + @as(u64, h.short_count) * 4 > pf_bytes.len) return error.BadPrefilter;
        part.short = std.mem.bytesAsSlice(u32, pf_bytes[h.short_off..][0 .. @as(usize, h.short_count) * 4]);
        for (part.short) |i| if (i >= programs.count()) return error.BadPrefilter;
        var stride_one = false;
        for (part.filters[0..part.filter_count]) |f| stride_one = stride_one or f.stride == 1;
        if (stride_one) {
            if (h.gate_off == 0 or h.gate_off % 64 != 0 or @as(u64, h.gate_off) + gate_len > pf_bytes.len) return error.BadPrefilter;
            part.gate = pf_bytes[h.gate_off..][0..gate_len];
        } else if (h.gate_off != 0) return error.BadPrefilter;

        if (shared) |t| {
            part.slots = t.slots;
            part.entries = t.entries;
            return part;
        }
        try part.initTable(table_bytes, programs);
        return part;
    }

    /// Validate and view the ATOM_TABLE region.
    fn initTable(part: *Partition, table_bytes: []const u8, programs: prog.Programs) Error!void {
        if (table_bytes.len < @sizeOf(TableHeader) or @intFromPtr(table_bytes.ptr) % 8 != 0) return error.BadPrefilter;
        const th: *const TableHeader = @ptrCast(@alignCast(table_bytes.ptr));
        if (!std.mem.eql(u8, &th.magic, "ATOM") or th.version != table_version) return error.BadPrefilter;
        if (th.slot_count == 0 or !std.math.isPowerOfTwo(th.slot_count)) return error.BadPrefilter;
        const slots_end = @sizeOf(TableHeader) + @as(u64, th.slot_count) * @sizeOf(Slot);
        const entries_end = slots_end + @as(u64, th.entry_count) * @sizeOf(Entry);
        if (entries_end > table_bytes.len or slots_end % 8 != 0) return error.BadPrefilter;
        const slot_ptr: [*]const Slot = @ptrCast(@alignCast(table_bytes.ptr + @sizeOf(TableHeader)));
        const entry_ptr: [*]const Entry = @ptrCast(@alignCast(table_bytes.ptr + slots_end));
        part.slots = slot_ptr[0..th.slot_count];
        part.entries = entry_ptr[0..th.entry_count];
        // Every chain stays inside the entries and ends; every program exists and carries the
        // atom the entry claims. A corrupt table is refused rather than half used.
        var free: usize = 0;
        for (part.slots) |s| {
            if (s.first == empty_slot) {
                free += 1;
                continue;
            }
            var e = s.first;
            while (true) : (e += 1) {
                if (e >= part.entries.len) return error.BadPrefilter;
                const entry = part.entries[e];
                if (entry.prog >= programs.count() or entry.flags & ~entry_known_flags != 0 or entry.value & ~entry.mask != 0) return error.BadPrefilter;
                // Entries of filters this partition lacks belong to other partitions.
                const ok = (entry.q == 4 and (entry.stride == 1 or entry.stride == 2 or entry.stride == 3 or entry.stride == 4 or entry.stride == 8)) or ((entry.q == 3 or entry.q == 2) and entry.stride == 1);
                if (!ok or entry.flags >> entry_target_shift > 14) return error.BadPrefilter;
                if (entry.flags & entry_last != 0) break;
            }
        }
        if (free == 0) return error.BadPrefilter;
    }

    /// The first entry for `key`, or null.
    pub inline fn lookup(part: *const Partition, key: u32) ?u32 {
        const mask = part.slots.len - 1;
        var i = slotOf(key, part.slots.len);
        while (true) : (i = (i + 1) & mask) {
            const s = part.slots[i];
            if (s.first == empty_slot) return null;
            if (s.key == key) return s.first;
        }
    }
};

/// Print each partition's filters (size, grams, bits per gram, share of bits set, expected
/// false-positive rate) and the shared atom table's load, for `zav info` and E2.
pub fn describe(parts: *const [partitions]?Partition, w: *std.Io.Writer) !void {
    var table_done = false;
    for (parts, 0..) |slot, p| {
        const part = slot orelse continue;
        if (!table_done) {
            table_done = true;
            var used: usize = 0;
            for (part.slots) |sl| used += @intFromBool(sl.first != empty_slot);
            try w.print("  atom table   {d} slots ({d:.1}% used), {d} entries, {d} bytes\n", .{
                part.slots.len,
                100 * @as(f64, @floatFromInt(used)) / @as(f64, @floatFromInt(part.slots.len)),
                part.entries.len,
                part.slots.len * @sizeOf(Slot) + part.entries.len * @sizeOf(Entry),
            });
        }
        try w.print("  partition {d:<2} {d} programs without an atom{s}\n", .{ p, part.short.len, if (part.gate.len > 0) ", stride-one gate" else "" });
        for (part.filters[0..part.filter_count]) |f| {
            var set: u64 = 0;
            for (f.sbbf.blocks) |b| for (b) |word| {
                set += @popCount(word);
            };
            const bits = f.sbbf.blocks.len * 256;
            try w.print("    stride {d} q {d}: {d} atoms, {d} grams, {d} bytes, {d:.1} bits/gram, {d:.1}% bits set, expected FPR {d:.3}%\n", .{
                f.stride,                                                           f.q,
                f.atoms,                                                            f.sbbf.num_keys,
                f.sbbf.blocks.len * 32,                                             @as(f64, @floatFromInt(bits)) / @as(f64, @floatFromInt(@max(f.sbbf.num_keys, 1))),
                100 * @as(f64, @floatFromInt(set)) / @as(f64, @floatFromInt(bits)), f.sbbf.expectedFalsePositiveRate() * 100,
            });
        }
    }
}

/// The home slot of `key` in a table of `n` slots (a power of two).
pub inline fn slotOf(key: u32, n: usize) usize {
    const h = (@as(u64, key) *% 0x9E37_79B9_7F4A_7C15) >> 32;
    return @intCast(h & (n - 1));
}

pub const load4 = kernel.load4;

/// ASCII lowercase on all eight bytes at once: bytes in 'A'..'Z' get 0x20 added.
inline fn fold8(x: u64) u64 {
    const v: @Vector(8, u8) = @bitCast(x);
    const upper = (v >= @as(@Vector(8, u8), @splat('A'))) & (v <= @as(@Vector(8, u8), @splat('Z')));
    return @bitCast(v | @select(u8, upper, @as(@Vector(8, u8), @splat(0x20)), @as(@Vector(8, u8), @splat(0))));
}

/// Whether the entry's window, read from the anchor part starting at `part_start`, matches.
/// A window running past the data's end is compared on the bytes that exist; a set mask byte
/// beyond the end cannot be decided here, so the verifier decides.
inline fn windowMatches(e: Entry, data: []const u8, part_start: usize) bool {
    const at = part_start + e.rel;
    var got: u64 = undefined;
    if (at + 8 <= data.len) {
        got = std.mem.readInt(u64, data[at..][0..8], .little);
    } else {
        if (at >= data.len) return true;
        var buf: [8]u8 = @splat(0);
        @memcpy(buf[0 .. data.len - at], data[at..]);
        const have: u64 = (@as(u64, 1) << @intCast(8 * (data.len - at))) - 1;
        if (e.mask & ~have != 0) return true;
        got = std.mem.readInt(u64, &buf, .little);
    }
    if (e.flags & entry_nocase != 0) got = fold8(got);
    return got & e.mask == e.value;
}

/// A candidate from stage one: a sampled position and the filter that fired.
pub const Candidate = kernel.Candidate;

/// Candidates per stage-two batch (8 KiB on the scanning thread's stack).
pub const ring_len = kernel.ring_len;

/// Counters for E2 and E3.
pub const Stats = struct {
    /// Positions where some filter fired.
    candidates: u64 = 0,
    /// Atom table probes in stage two.
    probes: u64 = 0,
    /// Probes whose key has a slot, and the entries those slots chain to.
    slot_hits: u64 = 0,
    entries_read: u64 = 0,
    /// Entries read and dropped: another filter kind, another target, the extension or check.
    drop_kind: u64 = 0,
    drop_target: u64 = 0,
    drop_ext: u64 = 0,
    /// Entries read per chain, indexed by the chain's first entry (diagnostics).
    per_chain: ?[]u32 = null,
    /// Entries whose extension bytes matched (handed to the verifier).
    verifies: u64 = 0,
    /// Deferred programs searched in the second pass.
    deferred: u64 = 0,
    /// Passes of the deferred search over a file, and the positions it probed.
    deferred_runs: u64 = 0,
    deferred_probes: u64 = 0,
    /// Verifies the deferred pass handed to the verifier.
    deferred_verifies: u64 = 0,
    /// Verifies per program, when a benchmark wants to see which atoms fire.
    per_prog: ?[]u32 = null,
    /// Whole-buffer scanner runs per program (no atom, or deferred and not batched).
    per_prog_scans: ?[]u32 = null,
    /// Whole-buffer scanner runs.
    scans: u64 = 0,
    /// Verify calls that ran out of their own step budget, per program.
    per_prog_exhausted: ?[]u32 = null,
    /// Candidates and probes by filter kind: stride 8, 4, 3, 2, 1 (4-byte grams), 3-gram, 2-gram.
    by_kind: [7]struct { candidates: u64 = 0, probes: u64 = 0, verifies: u64 = 0 } = @splat(.{}),
    /// When set, the candidates handed to the verifier's sink, in order, up to its length;
    /// `traced` counts them all. Tests compare candidate orders with it.
    trace: ?[]Traced = null,
    traced: usize = 0,

    pub const Traced = struct { prog: u32, at: usize };

    pub fn record(s: *Stats, prog_index: u32, at: usize) void {
        if (s.trace) |t| if (s.traced < t.len) {
            t[s.traced] = .{ .prog = prog_index, .at = at };
        };
        s.traced += 1;
    }
};

/// Run stages one and two over the positions `start .. end` of `data`, calling
/// `sink.candidate(prog_index, anchor_start)` for every surviving candidate; it returns false to
/// stop the scan. Grams and windows read past `end` freely, and positions are indices into
/// `data`. The ring is drained when it fills and at `end`. Returns where the next range resumes
/// (`end`, or past it by less than a vector step), or null when the sink stopped the scan.
/// `ring` is caller scratch. `scan(part, data, 0, data.len, ..)` is the whole buffer.
pub fn scan(part: *const Partition, data: []const u8, start: usize, end: usize, ring: *[ring_len]Candidate, sink: anytype, stats: ?*Stats) ?usize {
    var pos = start;
    while (pos < end) {
        const n, const next = stage1(part, data, pos, end, ring);
        pos = next;
        if (stats) |s| s.candidates += n;
        if (!stage2(part, data, ring[0..n], sink, stats)) return null;
    }
    return pos;
}

/// Stage one from `start` until the ring is nearly full or the range `.. end` is done: the
/// candidates written and where to resume (see `scan`).
pub fn stage1(part: *const Partition, data: []const u8, start: usize, end: usize, ring: *[ring_len]Candidate) struct { usize, usize } {
    return stage1With(activeKernel().run, part, data, start, end, ring);
}

/// Stage one through a given kernel variant (benchmarks and the kernel test pick each one).
pub fn stage1With(run: kernel.Fn, part: *const Partition, data: []const u8, start: usize, end: usize, ring: *[ring_len]Candidate) struct { usize, usize } {
    var args: kernel.Args = .{
        .blocks = @splat(.{ .ptr = &kernel.no_blocks, .len = 1 }),
        .idx = @splat(0),
        .present = @splat(false),
        .seed = part.seed,
        .gate = if (part.gate.len > 0) part.gate.ptr else undefined,
        .data = data.ptr,
        .data_len = data.len,
        .start = start,
        .end = end,
        .ring = ring,
    };
    for (part.filters[0..part.filter_count], 0..) |f, i| {
        const k = kernel.kindOf(f.stride, f.q);
        args.idx[k] = @intCast(i);
        args.present[k] = true;
        args.blocks[k] = .{ .ptr = f.sbbf.blocks.ptr, .len = f.sbbf.blocks.len };
    }
    var out: kernel.Result = undefined;
    run(&args, &out);
    return .{ out.n, out.next };
}

const kernel = @import("stage1.zig");
const variants = @import("../hash/variants.zig");
const hash_dispatch = @import("../hash/dispatch.zig");
const arch = @import("../simd/arch.zig");
const builtin = @import("builtin");

/// One CPU variant of the stage-one kernel (build.zig compiles stage1.zig once per entry of
/// src/hash/variants.zig and links each as `zav_stage1_<name>`).
pub const Kernel = struct {
    name: []const u8,
    requires: variants.Requirement,
    run: kernel.Fn,
};

const specs = variants.forArch(builtin.cpu.arch);

/// Every linked variant, best first; the kernel compiled into the engine where none are built.
pub const kernels: []const Kernel = if (specs.len == 0) &.{.{ .name = "portable", .requires = .none, .run = &kernel.runArgs }} else blk: {
    var list: [specs.len]Kernel = undefined;
    for (specs, &list) |spec, *k| k.* = .{
        .name = spec.name,
        .requires = spec.requires,
        .run = @extern(kernel.Fn, .{ .name = "zav_stage1_" ++ spec.name }),
    };
    const final = list;
    break :blk &final;
};

var active_kernel: std.atomic.Value(?*const Kernel) = .init(null);

/// The best stage-one variant for the running CPU, detected on first use.
pub fn activeKernel() *const Kernel {
    if (active_kernel.load(.acquire)) |k| return k;
    const f = arch.detect();
    const k = for (kernels) |*k| {
        if (hash_dispatch.supports(f, k.requires)) break k;
    } else unreachable;
    active_kernel.store(k, .release);
    return k;
}

/// The linked variants the running CPU can execute.
pub fn runnableKernels(out: *[8]*const Kernel) []*const Kernel {
    const f = arch.detect();
    var n: usize = 0;
    for (kernels) |*k| if (hash_dispatch.supports(f, k.requires) and n < out.len) {
        out[n] = k;
        n += 1;
    };
    return out[0..n];
}

/// Candidates between a slot prefetch and its probe.
pub const prefetch_ahead = 12;

inline fn prefetchSlots(part: *const Partition, data: []const u8, c: Candidate) void {
    const f = part.filters[c.filter];
    const pos: usize = c.pos;
    if (pos < 8 or pos + 4 > data.len) return;
    // The sampled gram's position and the one or two before it (strides 1 to 3); stride 4 and
    // 8 filters prefetch their first three offsets.
    const w = std.mem.readInt(u64, data[pos - 4 ..][0..8], .little) >> 8;
    const mask: u32 = switch (f.q) {
        4 => 0xffff_ffff,
        3 => 0xff_ffff,
        else => 0xffff,
    };
    const n = @min(f.stride, 3);
    inline for (0..3) |k| if (k < n) {
        const key: u32 = @as(u32, @truncate(w >> @intCast(8 * (3 - k)))) & mask;
        @prefetch(&part.slots[slotOf(key, part.slots.len)], .{});
    };
}

/// Stage two over a batch of candidates.
pub fn stage2(part: *const Partition, data: []const u8, cands: []const Candidate, sink: anytype, stats: ?*Stats) bool {
    return stage2Ahead(prefetch_ahead, part, data, cands, sink, stats);
}

/// `stage2` with the slots of the candidate `ahead` places on prefetched (0: none). Only the
/// timing depends on `ahead`; the pipeline bench sweeps it (bench/pipeline.zig).
pub fn stage2Ahead(comptime ahead: usize, part: *const Partition, data: []const u8, cands: []const Candidate, sink: anytype, stats: ?*Stats) bool {
    for (cands, 0..) |c, ci| {
        // The slots a later candidate will probe, requested now: probes are independent, but a
        // probe's found-or-not branch mispredicts often enough to stall the loads behind it.
        if (ahead > 0 and ci + ahead < cands.len) prefetchSlots(part, data, cands[ci + ahead]);
        const f = part.filters[c.filter];
        const pos: usize = c.pos;
        const kind: usize = switch (f.q) {
            4 => switch (f.stride) {
                8 => 0,
                4 => 1,
                3 => 2,
                2 => 3,
                else => 4,
            },
            3 => 5,
            else => 6,
        };
        if (stats) |s| s.by_kind[kind].candidates += 1;
        var k: usize = 0;
        while (k < f.stride and k <= pos) : (k += 1) {
            const start = pos - k;
            if (start + f.q > data.len) continue;
            const key = switch (f.q) {
                4 => load4(data, start),
                3 => @as(u32, data[start]) | @as(u32, data[start + 1]) << 8 | @as(u32, data[start + 2]) << 16,
                else => @as(u32, data[start]) | @as(u32, data[start + 1]) << 8,
            };
            if (stats) |s| {
                s.probes += 1;
                s.by_kind[kind].probes += 1;
            }
            var e = part.lookup(key) orelse continue;
            if (stats) |s| {
                s.slot_hits += 1;
                if (s.per_chain) |pc| {
                    var x = e;
                    while (part.entries[x].flags & entry_last == 0) x += 1;
                    pc[e] +|= @intCast(x - e + 1);
                }
            }
            while (true) : (e += 1) {
                const entry = part.entries[e];
                if (stats) |s| {
                    s.entries_read += 1;
                    const tg = entry.flags >> entry_target_shift;
                    if (entry.stride != f.stride or entry.q != f.q) {
                        s.drop_kind += 1;
                    } else if (!(tg == 0 or tg == part.partition)) {
                        s.drop_target += 1;
                    } else s.drop_ext += 1;
                }
                const target = entry.flags >> entry_target_shift;
                if (entry.stride == f.stride and entry.q == f.q and entry.back <= start and
                    (target == 0 or target == part.partition) and windowMatches(entry, data, start - entry.back))
                {
                    if (stats) |s| {
                        s.verifies += 1;
                        s.by_kind[kind].verifies += 1;
                        if (s.per_prog) |pp| pp[entry.prog] +|= 1;
                    }
                    if (!sink.candidate(entry.prog, start - entry.back)) return false;
                }
                if (entry.flags & entry_last != 0) break;
            }
        }
    }
    return true;
}

/// The stage-one reference: every position, every filter its stride samples, the filter's own
/// membership test behind the gate the kernel uses. The kernel must return exactly these.
pub fn stage1Reference(part: *const Partition, data: []const u8, out: *std.ArrayList(Candidate), gpa: std.mem.Allocator) !void {
    for (0..data.len) |pos| {
        for (part.filters[0..part.filter_count], 0..) |f, fi| {
            if (pos % f.stride != 0 or pos + f.q > data.len) continue;
            if (f.q == 4 and pos + 4 > data.len) continue;
            var g: u32 = 0;
            for (0..f.q) |k| g |= @as(u32, data[pos + k]) << @intCast(8 * k);
            if (f.stride == 1) {
                if (pos + 2 > data.len) continue;
                const two = std.mem.readInt(u16, data[pos..][0..2], .little);
                const bit: u8 = switch (f.q) {
                    4 => gate_s1,
                    3 => gate_q3,
                    else => gate_q2,
                };
                if (part.gate[two] & bit == 0) continue;
            }
            if (f.sbbf.contains(g)) try out.append(gpa, .{ .pos = @intCast(pos), .filter = @intCast(fi) });
        }
    }
}

const testing = std.testing;

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    programs: prog.Programs,
    part: Partition,

    fn deinit(f: *Fixture) void {
        f.arena.deinit();
    }
};

/// Programs for `hexes` (all type 0, searched, atoms chosen by the default model), and
/// partition 0 built over them.
fn fixture(hexes: []const []const u8) !Fixture {
    return fixtureCosts(hexes, .{});
}

fn fixtureCosts(hexes: []const []const u8, costs: @import("../compile/atoms.zig").Costs) !Fixture {
    const zc = struct {
        const hexsig = @import("../compile/hexsig.zig");
        const prog_build = @import("../compile/prog_build.zig");
        const atoms = @import("../compile/atoms.zig");
        const gm = @import("../compile/gram_model.zig");
        const prefilter_build = @import("../compile/prefilter_build.zig");
    };
    var f: Fixture = .{ .arena = .init(testing.allocator), .programs = undefined, .part = undefined };
    errdefer f.arena.deinit();
    const a = f.arena.allocator();
    var inputs: std.ArrayList(zc.prog_build.Input) = .empty;
    for (hexes, 0..) |hex, i| {
        var diag: zc.hexsig.Diag = .{};
        try inputs.append(a, .{ .pattern = try zc.hexsig.parse(a, hex, &diag), .sig = @intCast(i) });
    }
    const planned = try zc.atoms.plan(a, zc.gm.Model.default(), costs, inputs.items, &.{}, null);
    var w = zc.prog_build.Writer.init(a, null);
    for (inputs.items, planned) |*in, p| {
        in.atom = p.atom(in.offset.kind);
        _ = try w.add(in.*);
    }
    const bytes = try w.finish();
    const image = try a.alignedAlloc(u8, .@"64", bytes.len);
    @memcpy(image, bytes);
    f.programs = try .init(image);
    const section = (try zc.prefilter_build.buildAll(a, f.programs, w.atoms.items, .{})).?;
    const all = try loadAll(section, f.programs);
    f.part = all[0].?;
    return f;
}

/// Bytes the program matches (shortest gaps, first alternatives, random filler) and where its
/// anchor part starts in them.
fn sampleOf(a: std.mem.Allocator, p: prog.Program, r: std.Random) !struct { []const u8, usize } {
    var out: std.ArrayList(u8) = .empty;
    var part: usize = 0;
    var anchor_start: usize = 0;
    for (p.pattern.ops) |o| {
        switch (o.code) {
            .lit => try out.appendSlice(a, p.pattern.bytes(o)),
            .masked => for (p.pattern.bytes(o), p.pattern.masks(o)) |v, m| {
                try out.append(a, (r.int(u8) & ~m) | (v & m));
            },
            .gapf => for (0..o.a) |_| try out.append(a, r.int(u8)),
            .alt => for (p.pattern.altOps(p.pattern.alternatives(o)[0])) |x| switch (x.code) {
                .lit => try out.appendSlice(a, p.pattern.bytes(x)),
                .masked => try out.appendSlice(a, p.pattern.bytes(x)),
                else => for (0..x.a) |_| try out.append(a, r.int(u8)),
            },
            .bound => try out.append(a, ' '),
            .part_end => {
                for (0..o.a) |_| try out.append(a, r.int(u8));
                part += 1;
                if (part == p.header.anchor_part) anchor_start = out.items.len;
            },
            else => return error.Unsupported,
        }
    }
    return .{ out.items, anchor_start };
}

const Collect = struct {
    gpa: std.mem.Allocator,
    got: std.ArrayList([2]usize) = .empty,

    pub fn candidate(c: *Collect, prog_index: u32, anchor_start: usize) bool {
        c.got.append(c.gpa, .{ prog_index, anchor_start }) catch return false;
        return true;
    }
};

test "every planted atom is found: tiers A to D, nocase, wide, the end of the data" {
    const hexes = [_][]const u8{
        "13a7c95be2f1408d77e3b1aa", // tier A
        "5be2f1408d77e3", // tier B
        "c95be2f1", // tier C
        "ff25a4{3}0000000000000000", // a 3-byte atom beats zeros
        "8185??f?ffff{4}81ad", // only 2-byte literals
        "6576616c28756e65736361706528", // text, stride 8
        // Public main/daily body patterns promoted to four-byte atoms by bounded expansion.
        "81c5????????31(28|29|1a|2b|2e|2f)81ed{-20}3b(c5|cd|d5|dd|f5|fd)0f82??ffffff",
        "8d??????5?6a015?ffd?83??????0175??5?ff15",
    };
    var f = try fixture(&hexes);
    defer f.deinit();
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    var data: [1 << 16]u8 = undefined;
    r.bytes(&data);
    // Plant a match of each program at many offsets, including the very end, and remember
    // where its anchor part starts.
    var planted: std.ArrayList(struct { prog: usize, at: usize, sample: []const u8, anchor_start: usize }) = .empty;
    defer planted.deinit(testing.allocator);
    var sample_arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer sample_arena.deinit();
    for (0..f.programs.count()) |pi| {
        const p = f.programs.get(pi);
        const sample, const part_start = try sampleOf(sample_arena.allocator(), p, r);
        for (0..40) |n| {
            const at = if (n == 0) data.len - sample.len else r.uintLessThan(usize, data.len - sample.len - 64) + 32;
            @memcpy(data[at..][0..sample.len], sample);
            try planted.append(testing.allocator, .{ .prog = pi, .at = at, .sample = sample, .anchor_start = at + part_start });
        }
    }
    var c: Collect = .{ .gpa = testing.allocator };
    defer c.got.deinit(testing.allocator);
    var ring: [ring_len]Candidate = undefined;
    _ = scan(&f.part, &data, 0, data.len, &ring, &c, null);
    for (planted.items) |want| {
        // Overwritten by a later plant: no longer there.
        if (!std.mem.eql(u8, data[want.at..][0..want.sample.len], want.sample)) continue;
        var found = false;
        for (c.got.items) |g| found = found or (g[0] == want.prog and g[1] == want.anchor_start);
        if (!found) {
            std.debug.print("missed program {d} at {d}\n", .{ want.prog, want.at });
            return error.TestUnexpectedResult;
        }
    }
}

test "stage two hands the verifier the same candidates in the same order at every prefetch distance" {
    var f = try fixture(&.{ "13a7c95be2f1408d77e3b1aa", "5be2f1408d77e3", "c95be2f1", "8185??f?ffff{4}81ad" });
    defer f.deinit();
    var prng = std.Random.DefaultPrng.init(11);
    const r = prng.random();
    var data: [1 << 16]u8 = undefined;
    r.bytes(&data);
    // Plants, the last one at the very end, so a batch's last candidate is often a match.
    var planted: std.ArrayList(struct { prog: usize, at: usize, sample: []const u8, anchor_start: usize }) = .empty;
    defer planted.deinit(testing.allocator);
    var sample_arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer sample_arena.deinit();
    for (0..f.programs.count()) |pi| {
        const sample, const part_start = try sampleOf(sample_arena.allocator(), f.programs.get(pi), r);
        for (0..64) |_| {
            const at = r.uintLessThan(usize, data.len - sample.len);
            @memcpy(data[at..][0..sample.len], sample);
            try planted.append(testing.allocator, .{ .prog = pi, .at = at, .sample = sample, .anchor_start = at + part_start });
        }
    }
    const last = f.programs.get(0);
    const end_sample, const end_part = try sampleOf(sample_arena.allocator(), last, r);
    @memcpy(data[data.len - end_sample.len ..], end_sample);
    try planted.append(testing.allocator, .{ .prog = 0, .at = data.len - end_sample.len, .sample = end_sample, .anchor_start = data.len - end_sample.len + end_part });

    // The oracle feeds stage two one candidate at a time: every candidate is a whole batch, the
    // first and the last of it, with nothing to prefetch, so batch bounds and prefetch play no part.
    var ring: [ring_len]Candidate = undefined;
    var want: Collect = .{ .gpa = testing.allocator };
    defer want.got.deinit(testing.allocator);
    var pos: usize = 0;
    while (pos < data.len) {
        const n, const next = stage1(&f.part, &data, pos, data.len, &ring);
        pos = next;
        for (ring[0..n]) |*c| try testing.expect(stage2(&f.part, &data, c[0..1], &want, null));
    }
    try testing.expect(want.got.items.len >= 64);
    for (planted.items) |p| {
        // Overwritten by a later plant: no longer there.
        if (!std.mem.eql(u8, data[p.at..][0..p.sample.len], p.sample)) continue;
        var found = false;
        for (want.got.items) |g| found = found or (g[0] == p.prog and g[1] == p.anchor_start);
        try testing.expect(found);
    }

    var got: Collect = .{ .gpa = testing.allocator };
    defer got.got.deinit(testing.allocator);
    inline for (.{ 0, 1, 8, prefetch_ahead, 64, ring_len }) |ahead| {
        got.got.clearRetainingCapacity();
        pos = 0;
        while (pos < data.len) {
            const n, const next = stage1(&f.part, &data, pos, data.len, &ring);
            pos = next;
            try testing.expect(stage2Ahead(ahead, &f.part, &data, ring[0..n], &got, null));
        }
        try testing.expectEqualSlices([2]usize, want.got.items, got.got.items);
    }
    // And production's entry point, batched.
    got.got.clearRetainingCapacity();
    pos = 0;
    while (pos < data.len) {
        const n, const next = stage1(&f.part, &data, pos, data.len, &ring);
        pos = next;
        try testing.expect(stage2(&f.part, &data, ring[0..n], &got, null));
    }
    try testing.expectEqualSlices([2]usize, want.got.items, got.got.items);
}

test "the kernel and the scalar reference return the same candidates" {
    // Every sampled stride the format allows, alone and together, with the gated filters.
    const sets = [_][]const u8{ &.{3}, &.{ 8, 4 }, &.{2}, &.{ 8, 4, 3, 2 }, &.{8} };
    for (sets) |set| try kernelMatchesReference(set);
}

test "bounded short-atom variants preserve every masked and alternative match" {
    const vm = @import("verify_vm.zig");
    // Public ClamAV pattern syntax. Force four-byte selection so every variant's filter,
    // table entry, part-relative back offset and VM confirmation are exercised together.
    var f = try fixtureCosts(&.{ "31a?81ed", "31(28|29|1a|2b|2e|2f)81ed", "4142*31a?81ed", "4142*e8??31a?81ed", "4142*(B)31a?81ed", "4142*(L)31a?81ed", "4142*(W)31a?81ed" }, .{ .q3_penalty = 100, .q2_penalty = 100, .gate_ns = 0 });
    defer f.deinit();
    var ring: [ring_len]Candidate = undefined;
    var c: Collect = .{ .gpa = testing.allocator };
    defer c.got.deinit(testing.allocator);
    // All possible byte values, odd alignments and an atom ending exactly at the buffer end.
    for (0..256) |n| for ([_]usize{ 17, 18, 63, 125 }) |at| for ([_]u8{ ' ', '\n' }) |boundary| {
        var data: [129]u8 = @splat(0x55);
        @memcpy(data[0..2], "AB");
        data[at - 2] = 0xe8;
        data[at - 1] = boundary;
        @memcpy(data[at..][0..4], &[_]u8{ 0x31, @intCast(n), 0x81, 0xed });
        c.got.clearRetainingCapacity();
        _ = scan(&f.part, &data, 0, data.len, &ring, &c, null);
        for (0..f.programs.count()) |pi| {
            const program = f.programs.get(pi);
            var reference_budget: vm.Budget = .{};
            var reference = vm.Scanner.init(program, &data, .{ .size = data.len }, &reference_budget);
            const expected = try reference.next();
            var filtered: ?vm.Match = null;
            var filtered_budget: vm.Budget = .{};
            for (c.got.items) |candidate| {
                if (candidate[0] != pi) continue;
                if (try vm.verify(program, &data, vm.startWindow(program.offset(), .{ .size = data.len }).?, candidate[1], &filtered_budget)) |match| {
                    filtered = match;
                    break;
                }
            }
            try testing.expectEqualDeep(expected, filtered);
        }
    };
}

fn kernelMatchesReference(sampled: []const u8) !void {
    const hexes = [_][]const u8{ "13a7c95be2f1408d77e3b1aa", "5be2f1408d77e3", "c95be2f1", "ff25a4{3}0000000000000000", "8185??f?ffff{4}81ad", "4142434445464748494a4b", "000000ff", "73a7c95be2", "31a?81ed", "31(28|29|1a|2b|2e|2f)81ed" };
    var f = try fixtureCosts(&hexes, .{ .sampled = sampled });
    defer f.deinit();
    var prng = std.Random.DefaultPrng.init(11);
    const r = prng.random();
    const data = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(data);
    // Random bytes, runs of zeros, and text-like stretches, so every filter fires.
    r.bytes(data);
    for (0..200) |_| {
        const at = r.uintLessThan(usize, data.len - 300);
        switch (r.uintLessThan(u8, 3)) {
            0 => @memset(data[at..][0..256], 0),
            1 => for (data[at..][0..256]) |*b| {
                b.* = 'a' + r.uintLessThan(u8, 26);
            },
            else => @memcpy(data[at..][0..4], "\xc9\x5b\xe2\xf1"),
        }
    }
    var want: std.ArrayList(Candidate) = .empty;
    defer want.deinit(testing.allocator);
    try stage1Reference(&f.part, data, &want, testing.allocator);
    var got: std.ArrayList(Candidate) = .empty;
    defer got.deinit(testing.allocator);
    var ring: [ring_len]Candidate = undefined;
    // Odd slices too, so unaligned starts and the scalar tail are covered.
    for ([_]usize{ 0, 1, 7, 16, 31 }) |skip| {
        got.clearRetainingCapacity();
        want.clearRetainingCapacity();
        try stage1Reference(&f.part, data[skip..], &want, testing.allocator);
        const lt = struct {
            fn less(_: void, a: Candidate, b: Candidate) bool {
                return @as(u64, @bitCast(a)) < @as(u64, @bitCast(b));
            }
        }.less;
        std.mem.sort(Candidate, want.items, {}, lt);
        // Every CPU variant the machine can run (CI runs this on x86-64-v3 and aarch64).
        var buf: [8]*const Kernel = undefined;
        for (runnableKernels(&buf)) |k| {
            got.clearRetainingCapacity();
            var pos: usize = 0;
            while (pos < data.len - skip) {
                const n, const next = stage1With(k.run, &f.part, data[skip..], pos, data.len - skip, &ring);
                try got.appendSlice(testing.allocator, ring[0..n]);
                pos = next;
            }
            std.mem.sort(Candidate, got.items, {}, lt);
            testing.expectEqualSlices(u64, @ptrCast(want.items), @ptrCast(got.items)) catch |err| {
                std.debug.print("variant {s}, strides {any}, skip {d}\n", .{ k.name, sampled, skip });
                return err;
            };
        }
    }
}

test "stage one over consecutive ranges tests every position once, on every kernel" {
    // P6.03: ranges end at random absolute positions (64 KiB boundaries and arbitrary ones,
    // some a byte long), each resumed where the last call said, even past its end. Every
    // range's candidates lie between its resume points, and together they are the whole
    // run's: none missing, none twice.
    const hexes = [_][]const u8{ "13a7c95be2f1408d77e3b1aa", "5be2f1408d77e3", "c95be2f1", "ff25a4{3}0000000000000000", "8185??f?ffff{4}81ad", "4142434445464748494a4b", "000000ff", "73a7c95be2", "31a?81ed", "31(28|29|1a|2b|2e|2f)81ed" };
    const sets = [_][]const u8{ &.{3}, &.{ 8, 4 }, &.{ 8, 4, 3, 2 } };
    var prng = std.Random.DefaultPrng.init(23);
    const r = prng.random();
    const data = try testing.allocator.alloc(u8, (5 << 16) + 37);
    defer testing.allocator.free(data);
    r.bytes(data);
    for (0..400) |_| {
        const at = r.uintLessThan(usize, data.len - 300);
        switch (r.uintLessThan(u8, 3)) {
            0 => @memset(data[at..][0..256], 0),
            1 => for (data[at..][0..256]) |*b| {
                b.* = 'a' + r.uintLessThan(u8, 26);
            },
            else => @memcpy(data[at..][0..12], "\x13\xa7\xc9\x5b\xe2\xf1\x40\x8d\x77\xe3\xb1\xaa"),
        }
    }
    const lt = struct {
        fn less(_: void, a: Candidate, b: Candidate) bool {
            return @as(u64, @bitCast(a)) < @as(u64, @bitCast(b));
        }
    }.less;
    var want: std.ArrayList(Candidate) = .empty;
    defer want.deinit(testing.allocator);
    var got: std.ArrayList(Candidate) = .empty;
    defer got.deinit(testing.allocator);
    var ends: std.ArrayList(usize) = .empty;
    defer ends.deinit(testing.allocator);
    var ring: [ring_len]Candidate = undefined;
    for (sets) |set| {
        var f = try fixtureCosts(&hexes, .{ .sampled = set });
        defer f.deinit();
        want.clearRetainingCapacity();
        try stage1Reference(&f.part, data, &want, testing.allocator);
        std.mem.sort(Candidate, want.items, {}, lt);
        var buf: [8]*const Kernel = undefined;
        for (runnableKernels(&buf)) |k| for (0..6) |round| {
            // The range ends: every 64 KiB boundary, positions next to them, arbitrary ones,
            // and runs of one-byte ranges.
            ends.clearRetainingCapacity();
            var b: usize = 1 << 16;
            while (b < data.len) : (b += 1 << 16) try ends.append(testing.allocator, b);
            for (0..40) |_| {
                const at = r.uintLessThan(usize, data.len);
                try ends.append(testing.allocator, at);
                if (round % 2 == 1) for (0..r.uintLessThan(usize, 64)) |x| try ends.append(testing.allocator, @min(at + x + 1, data.len));
            }
            try ends.append(testing.allocator, data.len);
            std.mem.sort(usize, ends.items, {}, std.sort.asc(usize));
            got.clearRetainingCapacity();
            var pos: usize = 0;
            for (ends.items) |end| {
                while (pos < end) {
                    const n, const next = stage1With(k.run, &f.part, data, pos, end, &ring);
                    try testing.expect(next > pos);
                    for (ring[0..n]) |c| try testing.expect(c.pos >= pos and c.pos < next);
                    try got.appendSlice(testing.allocator, ring[0..n]);
                    pos = next;
                }
                // A vector step that starts below the end finishes: past it by less than one.
                try testing.expect(pos < end + 48);
            }
            try testing.expectEqual(data.len, pos);
            std.mem.sort(Candidate, got.items, {}, lt);
            testing.expectEqualSlices(u64, @ptrCast(want.items), @ptrCast(got.items)) catch |err| {
                std.debug.print("variant {s}, strides {any}, round {d}\n", .{ k.name, set, round });
                return err;
            };
        };
    }
}

test "false-positive rate on random data is within twice the theoretical rate" {
    // Many random tier-A atoms make a filter of realistic size.
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var prng = std.Random.DefaultPrng.init(5);
    const r = prng.random();
    const hexes = try a.alloc([]const u8, 20000);
    for (hexes) |*h| {
        var raw: [12]u8 = undefined;
        r.bytes(&raw);
        h.* = try std.fmt.allocPrint(a, "{x}", .{raw});
    }
    var f = try fixture(hexes);
    defer f.deinit();
    const data = try a.alloc(u8, 1 << 22);
    r.bytes(data);
    var ring: [ring_len]Candidate = undefined;
    var checked: usize = 0;
    for (f.part.filters[0..f.part.filter_count], 0..) |filt, fi| {
        if (filt.stride == 1) continue;
        checked += 1;
        var hits: u64 = 0;
        var tested: u64 = 0;
        var pos: usize = 0;
        while (pos < data.len) {
            const n, const next = stage1(&f.part, data, pos, data.len, &ring);
            for (ring[0..n]) |c| hits += @intFromBool(c.filter == fi);
            pos = next;
        }
        tested = data.len / filt.stride;
        const rate = @as(f64, @floatFromInt(hits)) / @as(f64, @floatFromInt(tested));
        const theory = filt.sbbf.expectedFalsePositiveRate();
        try testing.expect(rate <= 2 * theory);
        try testing.expect(rate >= theory / 2);
    }
    try testing.expect(checked > 0);
}
