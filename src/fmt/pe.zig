//! PE/COFF, written from Microsoft's PE Format specification: DOS stub, NT headers, the PE32 and
//! PE32+ optional headers, the section table, entry point mapping, the import table and the
//! resource tree. Every field is untrusted; every read is bounds-checked against the file and
//! damage becomes a `malformed` notice or an anomaly flag, never a crash.
//!
//! What the matcher gets: entry point (RVA and file offset), sections with their file ranges
//! (for EP- and section-relative offsets and .mdb/.msb section hashes), the import hash used by
//! .imp signatures, and the overlay. Overlay data and resources whose bytes start with a known
//! container or executable format are scanned as children; plain data is already covered by the
//! file's own raw scan.
const std = @import("std");
const container = @import("../engine/container.zig");
const Source = @import("../engine/source.zig").Source;
const multihash = @import("../hash/multihash.zig");
const detect = @import("detect.zig");
const heuristics = @import("../engine/heuristics.zig");
const Walker = container.Walker;
const Io = std.Io;

/// Section headers kept in `Info.sections`. Windows loads files with far more than the 96
/// sections older loaders took (NumberOfSections is a u16); past the cap the headers are still
/// read, without being kept, for what libclamav takes from them: the section count, the last
/// section (SL), the entry point's section and header damage.
pub const max_sections = 1024;
pub const max_import_descriptors = 4096;
pub const max_imports = 65536;
pub const max_resources = 4096;
const max_name = 256;

pub const Error = error{ NotPe, Truncated, BadHeader } || Source.ReadError;

pub const Section = struct {
    name: [8]u8,
    va: u32,
    vsize: u32,
    /// File range, with the loader's alignment applied (raw offset rounded down to 512 when the
    /// file alignment is at least 512, size rounded up to the file alignment) and cut at EOF.
    raw_off: u64,
    raw_size: u64,
    /// SizeOfRawData as stored (what .mdb/.msb signatures are keyed on).
    stored_raw_size: u32,
    characteristics: u32,

    pub const exec: u32 = 0x20000000;
    pub const write: u32 = 0x80000000;
    pub const code: u32 = 0x00000020;

    pub fn nameSlice(s: *const Section) []const u8 {
        return s.name[0 .. std.mem.indexOfScalar(u8, &s.name, 0) orelse 8];
    }
};

pub const DataDir = struct { rva: u32 = 0, size: u32 = 0 };

pub const Anomalies = packed struct(u16) {
    ep_outside_sections: bool = false,
    sections_overlap: bool = false,
    write_exec_section: bool = false,
    raw_beyond_eof: bool = false,
    section_table_truncated: bool = false,
    zero_sections: bool = false,
    bad_alignment: bool = false,
    headers_overlap_sections: bool = false,
    /// A section's VirtualAddress or VirtualSize has its top bit set.
    section_sign_bit: bool = false,
    _: u7 = 0,
};

pub const Info = struct {
    pe_offset: u32,
    is64: bool,
    machine: u16,
    /// NumberOfSections as stored.
    nsections: u16,
    characteristics: u16,
    ep_rva: u32,
    ep_offset: ?u64,
    image_base: u64,
    section_align: u32,
    file_align: u32,
    size_of_image: u32,
    size_of_headers: u32,
    dirs: [16]DataDir,
    sections: []Section,
    /// The last section header when NumberOfSections is over `max_sections` (and the table is
    /// whole): what SL and NumberOfSections see beyond the kept headers.
    last_section: ?Section = null,
    /// The entry point EP-relative signatures resolve against (`matchEntryPoint`).
    match_ep: ?u64 = null,
    /// Where data the loader never maps begins (end of the last section's raw data).
    overlay_off: u64,
    file_size: u64,
    anomalies: Anomalies,

    /// Whether libclamav fails to read the headers, so that only absolute offsets resolve
    /// (verify_vm.FileInfo.broken_exe): no sections ("Invalid NumberOfSections (0)"), an entry
    /// point neither the header area nor a section maps (`matchEntryPoint`), a section table
    /// past the end of the file, or a section address or size with its top bit set.
    pub fn matchBroken(info: *const Info) bool {
        return info.nsections == 0 or info.match_ep == null or info.anomalies.section_table_truncated or info.anomalies.section_sign_bit;
    }

    /// The entry point EP-relative signatures resolve against, as libclamav 1.5.4 does
    /// (black-box, offsets-real.case): an RVA below SizeOfHeaders rounded up to a multiple of
    /// SectionAlignment is its own file offset, ahead of any section that claims it, when it
    /// is inside the file; else the first section whose raw data holds it maps it (sections
    /// past `max_sections` included); else null, and null with no sections at all. It is also
    /// the entry point `clamscan --debug` prints. `ep_offset` stays the loader's view.
    pub fn matchEntryPoint(info: *const Info) ?u64 {
        return info.match_ep;
    }

    fn headerArea(info: *const Info) u64 {
        const soh: u64 = info.size_of_headers;
        const sa: u64 = info.section_align;
        if (sa == 0) return soh;
        return (std.math.divCeil(u64, soh, sa) catch unreachable) * sa;
    }

    fn sectionOffset(s: Section, rva: u64) ?u64 {
        if (s.raw_size != 0 and rva >= s.va and rva - s.va < s.raw_size) return s.raw_off + (rva - s.va);
        return null;
    }

    /// File offset of an RVA, or null when no section (or the headers) contain it.
    pub fn rvaToOffset(info: *const Info, rva: u64) ?u64 {
        if (rva < info.size_of_headers and rva < info.file_size) {
            // Inside the headers, unless a section claims it.
            for (info.sections) |s| if (s.va != 0 and rva >= s.va) break else {
                return rva;
            };
        }
        for (info.sections) |s| {
            const span = @max(s.raw_size, 0);
            if (span != 0 and rva >= s.va and rva - s.va < span) return s.raw_off + (rva - s.va);
        }
        return null;
    }

    pub fn dir(info: *const Info, i: usize) DataDir {
        return info.dirs[i];
    }
};

pub const dir_export = 0;
pub const dir_import = 1;
pub const dir_resource = 2;
pub const dir_security = 4;

fn alignmentValid(a: u32) bool {
    return a != 0 and std.math.isPowerOfTwo(a);
}

/// Parse headers and the section table. `sections` is caller storage (`max_sections` entries
/// is always enough).
pub fn parse(io: Io, src: Source, sections: []Section) Error!Info {
    const file_size = src.len() orelse return error.NotPe;
    var dos: [64]u8 = undefined;
    src.readAllAt(io, 0, &dos) catch return error.Truncated;
    if (!std.mem.eql(u8, dos[0..2], "MZ")) return error.NotPe;
    const pe_off = std.mem.readInt(u32, dos[0x3c..0x40], .little);
    if (pe_off > file_size or file_size - pe_off < 24) return error.NotPe;
    var nt: [24]u8 = undefined;
    src.readAllAt(io, pe_off, &nt) catch return error.NotPe;
    if (!std.mem.eql(u8, nt[0..4], "PE\x00\x00")) return error.NotPe;
    const machine = std.mem.readInt(u16, nt[4..6], .little);
    const nsections = std.mem.readInt(u16, nt[6..8], .little);
    const opt_size = std.mem.readInt(u16, nt[20..22], .little);
    const characteristics = std.mem.readInt(u16, nt[22..24], .little);
    const opt_off: u64 = @as(u64, pe_off) + 24;

    var opt: [240]u8 = @splat(0);
    const opt_read = @min(@as(usize, opt_size), opt.len);
    const got = src.readAt(io, opt_off, opt[0..opt_read]) catch return error.Truncated;
    if (got < 2) return error.Truncated;
    const magic = std.mem.readInt(u16, opt[0..2], .little);
    // libclamav does not check the magic: a file with another one (0x107, a ROM image) still
    // has its entry point and sections (black-box). The fields that matter there sit at the
    // same offsets in both layouts; any magic but PE32+'s reads as PE32.
    const is64 = magic == 0x20b;
    const rd32 = struct {
        fn f(b: []const u8, off: usize) u32 {
            return std.mem.readInt(u32, b[off..][0..4], .little);
        }
    }.f;
    var info: Info = .{
        .pe_offset = pe_off,
        .is64 = is64,
        .machine = machine,
        .nsections = nsections,
        .characteristics = characteristics,
        .ep_rva = rd32(&opt, 16),
        .ep_offset = null,
        .image_base = if (is64) std.mem.readInt(u64, opt[24..32], .little) else rd32(&opt, 28),
        .section_align = rd32(&opt, 32),
        .file_align = rd32(&opt, 36),
        .size_of_image = rd32(&opt, 56),
        .size_of_headers = rd32(&opt, 60),
        .dirs = @splat(.{}),
        .sections = sections[0..0],
        .overlay_off = 0,
        .file_size = file_size,
        .anomalies = .{},
    };
    const ndirs_off: usize = if (is64) 108 else 92;
    const dirs_off: usize = ndirs_off + 4;
    const ndirs = @min(rd32(&opt, ndirs_off), 16);
    for (0..ndirs) |i| {
        const o = dirs_off + i * 8;
        if (o + 8 > opt_read) break;
        info.dirs[i] = .{ .rva = rd32(&opt, o), .size = rd32(&opt, o + 4) };
    }
    if (!alignmentValid(info.file_align) or !alignmentValid(info.section_align) or info.file_align > info.section_align)
        info.anomalies.bad_alignment = true;

    // Section table.
    if (nsections == 0) info.anomalies.zero_sections = true;
    const table_off = opt_off + opt_size;
    const n = @min(@as(usize, nsections), sections.len);
    var raw_align: u64 = 1;
    if (alignmentValid(info.file_align) and info.file_align >= 0x200) raw_align = 0x200;
    const size_align: u64 = if (alignmentValid(info.file_align) and info.file_align <= 0x10000) info.file_align else 1;
    var count: usize = 0;
    var last_end: u64 = 0;
    // The entry point through the section table, as the match sees it: past the kept headers.
    var ep_beyond: ?u64 = null;
    for (0..nsections) |i| {
        var sh: [40]u8 = undefined;
        src.readAllAt(io, table_off + i * 40, &sh) catch {
            info.anomalies.section_table_truncated = true;
            break;
        };
        var s: Section = .{
            .name = sh[0..8].*,
            .vsize = rd32(&sh, 8),
            .va = rd32(&sh, 12),
            .stored_raw_size = rd32(&sh, 16),
            .raw_off = rd32(&sh, 20) / raw_align * raw_align,
            .raw_size = 0,
            .characteristics = rd32(&sh, 36),
        };
        const aligned_size = std.mem.alignForward(u64, s.stored_raw_size, size_align);
        s.raw_size = if (s.raw_off >= file_size) 0 else @min(aligned_size, file_size - s.raw_off);
        if ((s.va | s.vsize) & 0x80000000 != 0) info.anomalies.section_sign_bit = true;
        if (i >= n) {
            // Past the cap: only what the match takes from it.
            if (ep_beyond == null) ep_beyond = Info.sectionOffset(s, info.ep_rva);
            if (i == nsections - 1) info.last_section = s;
            continue;
        }
        if (s.raw_off > file_size or aligned_size > file_size - s.raw_off) info.anomalies.raw_beyond_eof = true;
        if (s.characteristics & Section.exec != 0 and s.characteristics & Section.write != 0) info.anomalies.write_exec_section = true;
        if (s.raw_size != 0 and s.raw_off < info.size_of_headers and s.raw_off < table_off + n * 40) info.anomalies.headers_overlap_sections = true;
        if (s.raw_size != 0) last_end = @max(last_end, s.raw_off + s.raw_size);
        sections[count] = s;
        count += 1;
    }
    info.sections = sections[0..count];
    if (info.anomalies.section_table_truncated) info.last_section = null;
    // Overlapping raw ranges (quadratic in a capped count; real files have a handful).
    outer: for (info.sections, 0..) |a, i| {
        if (a.raw_size == 0) continue;
        for (info.sections[i + 1 ..]) |b| {
            if (b.raw_size == 0) continue;
            if (a.raw_off < b.raw_off + b.raw_size and b.raw_off < a.raw_off + a.raw_size) {
                info.anomalies.sections_overlap = true;
                break :outer;
            }
        }
    }
    const headers_end = @min(@max(@as(u64, info.size_of_headers), table_off + count * 40), file_size);
    info.overlay_off = @max(last_end, headers_end);
    info.ep_offset = info.rvaToOffset(info.ep_rva);
    if (info.ep_offset == null or !inSection(&info, info.ep_rva)) info.anomalies.ep_outside_sections = true;
    info.match_ep = blk: {
        if (nsections == 0) break :blk null;
        const rva: u64 = info.ep_rva;
        if (rva < info.headerArea() and rva < file_size) break :blk rva;
        for (info.sections) |sec| if (Info.sectionOffset(sec, rva)) |o| break :blk o;
        break :blk ep_beyond;
    };
    return info;
}

fn inSection(info: *const Info, rva: u32) bool {
    for (info.sections) |s| {
        const span = @max(s.vsize, @as(u32, @intCast(@min(s.raw_size, std.math.maxInt(u32)))));
        if (rva >= s.va and rva - s.va < span) return true;
    }
    return false;
}

/// The import hash .imp signatures match: MD5 over "dll.function" entries, lowercased, the DLL
/// name without a .dll/.ocx/.sys extension, joined by commas in table order; size is the length
/// of that string. Ordinal imports appear as "ord<number>". Null when there is no import table.
/// `capped`: the digest covers only the entries before a cap (limits.Event.import_cap). It is
/// set when a function past `max_imports` would have been hashed (an ordinal, or a name that
/// reads), and when any non-zero descriptor follows the first `max_import_descriptors`: one that
/// would itself be skipped may still precede one that would not, and the read stops there.
pub const ImportHash = struct { md5: [16]u8, size: u64, functions: u32, capped: bool = false };

pub fn importHash(io: Io, src: Source, info: *const Info) ?ImportHash {
    const d = info.dirs[dir_import];
    if (d.rva == 0) return null;
    var off = info.rvaToOffset(d.rva) orelse return null;
    var md5 = std.crypto.hash.Md5.init(.{});
    var size: u64 = 0;
    var functions: u32 = 0;
    var descriptors: usize = 0;
    var capped = false;
    // Each cap is checked after the entry past it is read, so a table that ends exactly at the
    // cap is whole; the entries hashed are the same either way. The function cap is checked once
    // that entry has resolved, so a list that would have ended there is whole too.
    while (true) : (descriptors += 1) {
        var desc: [20]u8 = undefined;
        src.readAllAt(io, off, &desc) catch break;
        off += 20;
        if (std.mem.allEqual(u8, &desc, 0)) break;
        if (descriptors == max_import_descriptors) {
            capped = true;
            break;
        }
        const oft = std.mem.readInt(u32, desc[0..4], .little);
        const name_rva = std.mem.readInt(u32, desc[12..16], .little);
        const ft = std.mem.readInt(u32, desc[16..20], .little);
        var dll_buf: [max_name]u8 = undefined;
        var dll = readString(io, src, info, name_rva, &dll_buf) orelse continue;
        for (dll) |*c| c.* = std.ascii.toLower(c.*);
        for ([_][]const u8{ ".dll", ".ocx", ".sys" }) |ext| {
            if (std.mem.endsWith(u8, dll, ext)) {
                dll = dll[0 .. dll.len - ext.len];
                break;
            }
        }
        const thunks_rva = if (oft != 0) oft else ft;
        var t_off = info.rvaToOffset(thunks_rva) orelse continue;
        const thunk_len: u64 = if (info.is64) 8 else 4;
        while (true) {
            var tb: [8]u8 = @splat(0);
            src.readAllAt(io, t_off, tb[0..@intCast(thunk_len)]) catch break;
            t_off += thunk_len;
            const thunk = std.mem.readInt(u64, &tb, .little);
            if (thunk == 0) break;
            const ordinal_flag: u64 = if (info.is64) 1 << 63 else 1 << 31;
            var fn_buf: [max_name + 16]u8 = undefined;
            var func: []u8 = undefined;
            if (thunk & ordinal_flag != 0) {
                func = std.fmt.bufPrint(&fn_buf, "ord{d}", .{thunk & 0xffff}) catch unreachable;
            } else {
                // Hint (2 bytes), then the name.
                func = readString(io, src, info, @intCast((thunk & 0x7fffffff) + 2), fn_buf[0..max_name]) orelse break;
            }
            if (functions == max_imports) {
                capped = true;
                break;
            }
            for (func) |*c| c.* = std.ascii.toLower(c.*);
            if (size != 0) md5.update(",");
            md5.update(dll);
            md5.update(".");
            md5.update(func);
            size += @as(u64, @intFromBool(size != 0)) + dll.len + 1 + func.len;
            functions += 1;
        }
    }
    if (functions == 0) return null;
    var out: ImportHash = .{ .md5 = undefined, .size = size, .functions = functions, .capped = capped };
    md5.final(&out.md5);
    return out;
}

fn readString(io: Io, src: Source, info: *const Info, rva: u64, buf: []u8) ?[]u8 {
    const off = info.rvaToOffset(rva) orelse return null;
    const n = src.readAt(io, off, buf) catch return null;
    const end = std.mem.indexOfScalar(u8, buf[0..n], 0) orelse return null;
    if (end == 0) return null;
    return buf[0..end];
}

/// Scan a PE: parse it, report damage, and recurse into an overlay or resources that hold
/// another container or executable. The raw bytes were already fed by the dispatcher.
pub fn walk(w: *Walker, src: Source) container.Error!void {
    const sections = w.alloc(Section, max_sections) orelse return;
    const info = parse(w.io, src, sections) catch |e| {
        return switch (e) {
            error.NotPe => {}, // an MZ file that is not PE (DOS executable)
            else => w.notice(.malformed, "pe: headers"),
        };
    };
    if (info.anomalies.section_table_truncated or info.anomalies.raw_beyond_eof) w.notice(.malformed, "pe: section data beyond end of file");
    heuristics.reportAll(w, &.{
        .{ info.anomalies.ep_outside_sections, .pe_entry_outside_sections },
        .{ info.anomalies.write_exec_section, .pe_write_exec_section },
        .{ info.anomalies.sections_overlap, .pe_overlapping_sections },
    });
    try resources(w, src, &info);
    if (info.overlay_off < info.file_size) {
        const overlay = src.slice(info.overlay_off, info.file_size - info.overlay_off) catch return;
        if (worthRecursing(w, overlay)) try w.child("overlay", overlay, .slice);
    }
}

/// Only regions that start with a container or executable format become children.
fn worthRecursing(w: *Walker, region: Source) bool {
    var head: [detect.head_len]u8 = undefined;
    const n = region.readAt(w.io, 0, &head) catch return false;
    return switch (detect.detect(head[0..n])) {
        .binary, .text, .html => false,
        else => true,
    };
}

/// Walk the resource tree (type / name / language) to its data entries. Depth is capped at 3
/// levels and the entry count at `max_resources`, which also defeats directory loops.
fn resources(w: *Walker, src: Source, info: *const Info) container.Error!void {
    const d = info.dirs[dir_resource];
    if (d.rva == 0) return;
    const base = info.rvaToOffset(d.rva) orelse return;
    var budget: usize = max_resources;
    var ids: [3]u32 = @splat(0);
    try resourceDir(w, src, info, base, 0, 0, &budget, &ids);
}

fn resourceDir(w: *Walker, src: Source, info: *const Info, base: u64, rel: u64, depth: u8, budget: *usize, ids: *[3]u32) container.Error!void {
    var hdr: [16]u8 = undefined;
    src.readAllAt(w.io, base + rel, &hdr) catch return;
    const count = @as(u32, std.mem.readInt(u16, hdr[12..14], .little)) + std.mem.readInt(u16, hdr[14..16], .little);
    for (0..count) |i| {
        if (budget.* == 0) return;
        budget.* -= 1;
        var e: [8]u8 = undefined;
        src.readAllAt(w.io, base + rel + 16 + i * 8, &e) catch return;
        const id = std.mem.readInt(u32, e[0..4], .little);
        const target = std.mem.readInt(u32, e[4..8], .little);
        ids[@min(depth, 2)] = if (id & 0x80000000 != 0) 0xffffffff else id;
        if (target & 0x80000000 != 0) {
            if (depth >= 2) continue;
            try resourceDir(w, src, info, base, target & 0x7fffffff, depth + 1, budget, ids);
            continue;
        }
        var leaf: [16]u8 = undefined;
        src.readAllAt(w.io, base + target, &leaf) catch continue;
        const data_rva = std.mem.readInt(u32, leaf[0..4], .little);
        const size = std.mem.readInt(u32, leaf[4..8], .little);
        const off = info.rvaToOffset(data_rva) orelse continue;
        if (size == 0 or off >= info.file_size) continue;
        const region = src.slice(off, @min(size, info.file_size - off)) catch continue;
        if (!worthRecursing(w, region)) continue;
        var name_buf: [64]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "resource/{d}/{d}/{d}", .{ ids[0], ids[1], ids[2] }) catch "resource";
        try w.child(name, region, .slice);
    }
}

/// Section hashes for .mdb/.msb: the digest of each section's stored raw data, computed only
/// when `want(stored size)` says some signature has that size. `block` is caller scratch.
pub fn sectionDigest(io: Io, src: Source, s: *const Section, comptime Hash: type, block: []u8) ?[Hash.digest_length]u8 {
    const len = @min(@as(u64, s.stored_raw_size), s.raw_size);
    if (len != s.stored_raw_size) return null; // truncated: no exact digest exists
    var h = Hash.init(.{});
    var off: u64 = 0;
    while (off < len) {
        const want = @min(block.len, len - off);
        src.readAllAt(io, s.raw_off + off, block[0..@intCast(want)]) catch return null;
        h.update(block[0..@intCast(want)]);
        off += want;
    }
    var out: [Hash.digest_length]u8 = undefined;
    h.final(&out);
    return out;
}

/// `sectionDigest` for a PE whose bytes are resident (`view` is the whole file): every algorithm
/// in `algos` over the section's stored raw data in one fused pass, with no copy. Null when the
/// data is cut by the end of the file, as there.
pub fn sectionDigestBytes(view: []const u8, s: *const Section, algos: multihash.Set) ?multihash.Digests {
    const len = @min(@as(u64, s.stored_raw_size), s.raw_size);
    if (len != s.stored_raw_size) return null; // truncated: no exact digest exists
    var m = multihash.Multihash.init(algos, .{});
    if (len != 0) {
        if (s.raw_off > view.len or len > view.len - s.raw_off) return null;
        m.update(view[@intCast(s.raw_off)..][0..@intCast(len)]);
    }
    return m.final();
}

const fixtures = @import("fixtures/fixtures.zig");

/// Test support: pe32.exe's headers with one section at RVA 0x1000 holding an import table of
/// `descriptors` descriptors, each naming a.dll and the same list of `functions` ordinal
/// imports (#1). Its import string is "a.ord1" for every function hashed, comma-joined.
pub fn testImportPe(gpa: std.mem.Allocator, descriptors: usize, functions: usize) ![]u8 {
    const pe32 = fixtures.exes[0].bytes;
    const opt = 0x98;
    const table = 0x178;
    const name_rel = std.mem.alignForward(usize, (descriptors + 1) * 20, 16);
    const thunks_rel = name_rel + 16;
    const data_len = thunks_rel + (functions + 1) * 4;
    const raw_len = std.mem.alignForward(usize, data_len, 0x200);
    const bytes = try gpa.alloc(u8, 0x200 + raw_len);
    @memset(bytes, 0);
    @memcpy(bytes[0..table], pe32[0..table]);
    std.mem.writeInt(u16, bytes[0x80 + 6 ..][0..2], 1, .little);
    std.mem.writeInt(u32, bytes[opt + 16 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, bytes[opt + 104 ..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, bytes[opt + 108 ..][0..4], @intCast((descriptors + 1) * 20), .little);
    const h = bytes[table..][0..40];
    @memcpy(h[0..6], ".idata");
    std.mem.writeInt(u32, h[8..12], @intCast(raw_len), .little);
    std.mem.writeInt(u32, h[12..16], 0x1000, .little);
    std.mem.writeInt(u32, h[16..20], @intCast(raw_len), .little);
    std.mem.writeInt(u32, h[20..24], 0x200, .little);
    const data = bytes[0x200..];
    for (0..descriptors) |i| {
        const d = data[i * 20 ..][0..20];
        std.mem.writeInt(u32, d[0..4], @intCast(0x1000 + thunks_rel), .little);
        std.mem.writeInt(u32, d[12..16], @intCast(0x1000 + name_rel), .little);
        std.mem.writeInt(u32, d[16..20], @intCast(0x1000 + thunks_rel), .little);
    }
    @memcpy(data[name_rel..][0..5], "a.dll");
    for (0..functions) |i| std.mem.writeInt(u32, data[thunks_rel + i * 4 ..][0..4], 0x80000001, .little);
    return bytes;
}

test "PE fixtures: entry point, sections, import hash, anomalies" {
    var sections: [max_sections]Section = undefined;
    for (fixtures.exes) |e| {
        if (!std.mem.endsWith(u8, e.name, ".exe")) continue;
        const src: Source = .{ .memory = e.bytes };
        const info = try parse(std.testing.io, src, &sections);
        try std.testing.expectEqual(e.entry, info.ep_offset);
        if (!e.malformed) try std.testing.expectEqual(e.sections, info.sections.len);
        if (e.imphash.len != 0) {
            const ih = importHash(std.testing.io, src, &info) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(e.imphash, &std.fmt.bytesToHex(ih.md5, .lower));
            try std.testing.expectEqual(e.impsize, ih.size);
            try std.testing.expectEqual(@as(u32, 2), ih.functions);
        }
        if (e.malformed) continue;
        const a = info.anomalies;
        try std.testing.expectEqual(std.mem.eql(u8, e.name, "pe-ep-outside.exe"), a.ep_outside_sections);
        try std.testing.expectEqual(std.mem.eql(u8, e.name, "pe-wx.exe"), a.write_exec_section);
        try std.testing.expectEqual(std.mem.eql(u8, e.name, "pe-overlap.exe"), a.sections_overlap);
    }
    const pe32 = fixtures.exes[0];
    const info = try parse(std.testing.io, .{ .memory = pe32.bytes }, &sections);
    try std.testing.expect(!info.is64);
    try std.testing.expectEqualStrings(".rdata", info.sections[1].nameSlice());
    try std.testing.expectEqual(@as(u64, 0x400), info.sections[1].raw_off);
    try std.testing.expectEqual(@as(u64, 0x1010), info.ep_rva);
    try std.testing.expectEqual(@as(u64, 0x400000), info.image_base);
    try std.testing.expect(info.overlay_off < pe32.bytes.len);
}

test "sectionDigestBytes equals sectionDigest on the PE fixtures" {
    var sections: [max_sections]Section = undefined;
    var block: [1000]u8 = undefined;
    var checked: usize = 0;
    for (fixtures.exes) |e| {
        const info = parse(std.testing.io, .{ .memory = e.bytes }, &sections) catch continue;
        for (info.sections) |*s| {
            const fused = sectionDigestBytes(e.bytes, s, .full);
            const md5 = sectionDigest(std.testing.io, .{ .memory = e.bytes }, s, std.crypto.hash.Md5, &block);
            const sha1 = sectionDigest(std.testing.io, .{ .memory = e.bytes }, s, std.crypto.hash.Sha1, &block);
            const sha256 = sectionDigest(std.testing.io, .{ .memory = e.bytes }, s, std.crypto.hash.sha2.Sha256, &block);
            try std.testing.expectEqual(md5 == null, fused == null);
            try std.testing.expectEqual(sha1 == null, fused == null);
            try std.testing.expectEqual(sha256 == null, fused == null);
            const d = fused orelse continue;
            try std.testing.expect(d.computed.eql(.full));
            try std.testing.expectEqualSlices(u8, &md5.?, &d.md5);
            try std.testing.expectEqualSlices(u8, &sha1.?, &d.sha1);
            try std.testing.expectEqualSlices(u8, &sha256.?, &d.sha256);
            // One algorithm alone is the same digest.
            const one = sectionDigestBytes(e.bytes, s, .initOne(.sha1)).?;
            try std.testing.expect(one.computed.eql(.initOne(.sha1)));
            try std.testing.expectEqualSlices(u8, &sha1.?, &one.sha1);
            checked += 1;
        }
    }
    try std.testing.expect(checked >= 4);
}

test "an import table past either cap is hashed up to the cap and flagged" {
    const gpa = std.testing.allocator;
    var sections: [max_sections]Section = undefined;
    const ord = "a.ord1";
    for ([_]struct { descriptors: usize, functions: usize, hashed: usize, capped: bool }{
        .{ .descriptors = 1, .functions = 3, .hashed = 3, .capped = false },
        .{ .descriptors = 1, .functions = max_imports, .hashed = max_imports, .capped = false },
        .{ .descriptors = 1, .functions = max_imports + 1, .hashed = max_imports, .capped = true },
        .{ .descriptors = max_import_descriptors, .functions = 1, .hashed = max_import_descriptors, .capped = false },
        .{ .descriptors = max_import_descriptors + 1, .functions = 1, .hashed = max_import_descriptors, .capped = true },
    }) |c| {
        const bytes = try testImportPe(gpa, c.descriptors, c.functions);
        defer gpa.free(bytes);
        const src: Source = .{ .memory = bytes };
        const info = try parse(std.testing.io, src, &sections);
        const ih = importHash(std.testing.io, src, &info) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(c.capped, ih.capped);
        try std.testing.expectEqual(@as(u32, @intCast(c.hashed)), ih.functions);
        try std.testing.expectEqual(@as(u64, c.hashed * (ord.len + 1) - 1), ih.size);
        // The digest is of the entries before the cap, as before the flag existed.
        var md5 = std.crypto.hash.Md5.init(.{});
        for (0..c.hashed) |i| {
            if (i != 0) md5.update(",");
            md5.update(ord);
        }
        var want: [16]u8 = undefined;
        md5.final(&want);
        try std.testing.expectEqual(want, ih.md5);
    }
}

test "an import entry past a cap flags the hash only when it could have been hashed" {
    const gpa = std.testing.allocator;
    var sections: [max_sections]Section = undefined;
    const bytes = try testImportPe(gpa, 1, max_imports + 1);
    defer gpa.free(bytes);
    const data = bytes[0x200..];
    const thunks_rel = std.mem.readInt(u32, data[0..4], .little) - 0x1000;
    const name_rel = std.mem.readInt(u32, data[12..16], .little) - 0x1000;
    const past = data[thunks_rel + max_imports * 4 ..][0..4];
    // A name thunk past the function cap whose hint/name maps nowhere: the list ends there with
    // or without the cap, so the hash is whole. One whose name reads ("a.dll") is cut by the cap.
    for ([_]struct { thunk: u32, capped: bool }{
        .{ .thunk = 0x7ff00000, .capped = false },
        .{ .thunk = @intCast(0x1000 + name_rel - 2), .capped = true },
    }) |c| {
        std.mem.writeInt(u32, past, c.thunk, .little);
        const src: Source = .{ .memory = bytes };
        const info = try parse(std.testing.io, src, &sections);
        const ih = importHash(std.testing.io, src, &info).?;
        try std.testing.expectEqual(c.capped, ih.capped);
        try std.testing.expectEqual(@as(u32, max_imports), ih.functions);
    }

    // A descriptor past the descriptor cap flags it even when that one would be skipped: what
    // follows it is not read.
    const many = try testImportPe(gpa, max_import_descriptors + 1, 1);
    defer gpa.free(many);
    std.mem.writeInt(u32, many[0x200 + max_import_descriptors * 20 + 12 ..][0..4], 0x7ff00000, .little);
    const info = try parse(std.testing.io, .{ .memory = many }, &sections);
    const ih = importHash(std.testing.io, .{ .memory = many }, &info).?;
    try std.testing.expect(ih.capped);
    try std.testing.expectEqual(@as(u32, max_import_descriptors), ih.functions);
}

test "header damage that leaves EP- and section-relative signatures unresolved" {
    var sections: [max_sections]Section = undefined;
    for (fixtures.exes) |e| {
        if (!std.mem.endsWith(u8, e.name, ".exe")) continue;
        const info = try parse(std.testing.io, .{ .memory = e.bytes }, &sections);
        const broken = std.mem.eql(u8, e.name, "pe-ep-outside.exe") or std.mem.eql(u8, e.name, "pe-many-sections.exe");
        std.testing.expectEqual(broken, info.matchBroken()) catch |err| {
            std.debug.print("{s}\n", .{e.name});
            return err;
        };
    }
    // pe32.exe with the last section's VirtualAddress or VirtualSize at 2^31: broken. A raw
    // size or offset with that bit is a section past the end of the file, which is not.
    const pe32 = fixtures.exes[0].bytes;
    var buf: [4096]u8 = undefined;
    const pe_off = std.mem.readInt(u32, pe32[0x3c..0x40], .little);
    const table = pe_off + 24 + std.mem.readInt(u16, pe32[pe_off + 20 ..][0..2], .little);
    const last = table + 40 * 2;
    for ([_]struct { usize, u32, bool }{
        .{ last + 8, 0x80000000, true },
        .{ last + 12, 0x80003000, true },
        .{ last + 8, 0x7fffffff, false },
        .{ last + 16, 0x80000000, false },
        .{ last + 20, 0x80000000, false },
    }) |c| {
        const bytes = buf[0..pe32.len];
        @memcpy(bytes, pe32);
        std.mem.writeInt(u32, bytes[c[0]..][0..4], c[1], .little);
        const info = try parse(std.testing.io, .{ .memory = bytes }, &sections);
        try std.testing.expectEqual(c[2], info.matchBroken());
    }
}

test "the entry point EP-relative signatures see: the header area, then the sections" {
    var sections: [max_sections]Section = undefined;
    // pe32.exe (SizeOfHeaders 0x200, SectionAlignment 0x1000, .text at RVA 0x1000 from file
    // offset 0x200, .rdata at 0x2000 from 0x400) padded to 0x2000 bytes.
    const pe32 = fixtures.exes[0].bytes;
    var buf: [0x2000]u8 = @splat(0);
    @memcpy(buf[0..pe32.len], pe32);
    const opt = 0x98;
    // An RVA below SizeOfHeaders rounded up to SectionAlignment is its own file offset when it
    // is inside the file (clamscan 1.5.4, offsets-real.case); at or past the end, or with no
    // header area (SizeOfHeaders 0), nothing maps it unless a section does.
    const T = struct { soh: u32, ep: u32, size: usize, want: ?u64 };
    for ([_]T{
        .{ .soh = 0x200, .ep = 0x1010, .size = 0x2000, .want = 0x210 },
        .{ .soh = 0x200, .ep = 0x200, .size = 0x2000, .want = 0x200 },
        .{ .soh = 0x200, .ep = 0x7ff, .size = 0x2000, .want = 0x7ff },
        .{ .soh = 0x200, .ep = 0x7ff, .size = 0x800, .want = 0x7ff },
        .{ .soh = 0x200, .ep = 0x900, .size = 0x800, .want = null },
        .{ .soh = 0x200, .ep = 0x800, .size = 0x800, .want = null },
        .{ .soh = 0x0, .ep = 0x300, .size = 0x2000, .want = null },
        // Headers over the first section: the header area wins up to 0x2000.
        .{ .soh = 0x1200, .ep = 0x1010, .size = 0x2000, .want = 0x1010 },
        .{ .soh = 0x1200, .ep = 0x1ff0, .size = 0x2000, .want = 0x1ff0 },
        .{ .soh = 0x1200, .ep = 0x2010, .size = 0x2000, .want = 0x410 },
    }) |c| {
        var bytes = buf;
        std.mem.writeInt(u32, bytes[opt + 60 ..][0..4], c.soh, .little);
        std.mem.writeInt(u32, bytes[opt + 16 ..][0..4], c.ep, .little);
        const info = try parse(std.testing.io, .{ .memory = bytes[0..c.size] }, &sections);
        std.testing.expectEqual(c.want, info.matchEntryPoint()) catch |err| {
            std.debug.print("SizeOfHeaders {x}, entry point {x}, {x} bytes\n", .{ c.soh, c.ep, c.size });
            return err;
        };
        try std.testing.expectEqual(c.want == null, info.matchBroken());
    }
    // No sections at all: unreadable, though the header area maps the entry point.
    var none = buf;
    std.mem.writeInt(u16, none[0x80 + 6 ..][0..2], 0, .little);
    std.mem.writeInt(u32, none[opt + 16 ..][0..4], 0x100, .little);
    try std.testing.expect((try parse(std.testing.io, .{ .memory = &none }, &sections)).matchBroken());
    // An optional header magic other than PE32's or PE32+'s still has its layout read.
    var rom = buf;
    std.mem.writeInt(u16, rom[opt..][0..2], 0x107, .little);
    const info = try parse(std.testing.io, .{ .memory = &rom }, &sections);
    try std.testing.expectEqual(@as(?u64, 0x210), info.matchEntryPoint());
    try std.testing.expectEqual(@as(usize, 3), info.sections.len);
}

test "section headers past max_sections: the count, the last one and the entry point" {
    const gpa = std.testing.allocator;
    var sections: [max_sections]Section = undefined;
    const pe32 = fixtures.exes[0].bytes;
    const pe_off = 0x80;
    const table = 0x178;
    const n = 1100;
    const data_off = 0xb000;
    const bytes = try gpa.alloc(u8, data_off + 0x600);
    defer gpa.free(bytes);
    @memset(bytes, 0);
    @memcpy(bytes[0..table], pe32[0..table]);
    std.mem.writeInt(u16, bytes[pe_off + 6 ..][0..2], n, .little);
    std.mem.writeInt(u32, bytes[0x98 + 16 ..][0..4], 0x9010, .little);
    for (0..n) |i| {
        const h = bytes[table + 40 * i ..][0..40];
        // Every section is .text (RVA 0x1000) but section 1050 (RVA 0x9000, raw 0xb400) and the
        // last (raw 0xb200).
        const va: u32 = if (i == 1050) 0x9000 else 0x1000;
        const raw: u32 = if (i == 1050) data_off + 0x400 else if (i == n - 1) data_off + 0x200 else data_off;
        std.mem.writeInt(u32, h[8..12], 0x200, .little);
        std.mem.writeInt(u32, h[12..16], va, .little);
        std.mem.writeInt(u32, h[16..20], 0x200, .little);
        std.mem.writeInt(u32, h[20..24], raw, .little);
    }
    const info = try parse(std.testing.io, .{ .memory = bytes }, &sections);
    try std.testing.expectEqual(@as(usize, max_sections), info.sections.len);
    try std.testing.expectEqual(@as(u16, n), info.nsections);
    try std.testing.expectEqual(@as(u64, data_off + 0x200), info.last_section.?.raw_off);
    try std.testing.expectEqual(@as(?u64, data_off + 0x410), info.matchEntryPoint());
    try std.testing.expect(!info.matchBroken());
    // The same table cut by the end of the file: unreadable, as at any length.
    const cut = try parse(std.testing.io, .{ .memory = bytes[0 .. table + 40 * 1060] }, &sections);
    try std.testing.expect(cut.matchBroken());
    try std.testing.expect(cut.last_section == null);
}

test "not PE: a DOS executable and garbage" {
    var sections: [8]Section = undefined;
    var dos: [64]u8 = @splat(0);
    @memcpy(dos[0..2], "MZ");
    try std.testing.expectError(error.NotPe, parse(std.testing.io, .{ .memory = &dos }, &sections));
    try std.testing.expectError(error.Truncated, parse(std.testing.io, .{ .memory = "MZ" }, &sections));
}
