//! ELF, written from the System V ABI generic ELF specification: 32- and 64-bit, either byte
//! order; the file header, program headers and section headers. The entry point maps to a file
//! offset through the PT_LOAD segment containing it (or, for files without segments, an
//! allocated section). Counts are capped, every range is checked against the file, and damage
//! becomes a malformed notice or an anomaly flag for the heuristics.
const std = @import("std");
const Io = std.Io;
const container = @import("../engine/container.zig");
const Source = @import("../engine/source.zig").Source;
const Walker = container.Walker;
const heuristics = @import("../engine/heuristics.zig");

pub const max_headers = 4096;

pub const Error = error{ NotElf, Truncated, BadHeader };

pub const Segment = struct {
    type: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,

    pub const load: u32 = 1;
    pub const x: u32 = 1;
    pub const w: u32 = 2;
};

pub const Section = struct {
    name_off: u32,
    type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,

    pub const alloc: u64 = 2;
    pub const nobits: u32 = 8;
};

pub const Anomalies = packed struct(u8) {
    ep_outside_segments: bool = false,
    write_exec_segment: bool = false,
    data_beyond_eof: bool = false,
    headers_truncated: bool = false,
    /// e_phentsize (with program headers) or e_shentsize (always) is not the size of a header
    /// of this class.
    bad_entry_size: bool = false,
    /// The e_phentsize half of `bad_entry_size`: libclamav then reads no entry point at all.
    bad_ph_entry_size: bool = false,
    _: u2 = 0,
};

pub const Info = struct {
    is64: bool,
    endian: std.builtin.Endian,
    type: u16,
    machine: u16,
    entry: u64,
    ep_offset: ?u64,
    segments: []Segment,
    sections: []Section,
    anomalies: Anomalies,

    /// The entry point EP-relative signatures resolve against, as libclamav 1.5.4 does
    /// (black-box): the file's first byte when it has no program headers or a zero e_entry
    /// (whatever the sections say); else through the first program header of any type whose
    /// memory range (p_vaddr up to p_vaddr + p_memsz) holds e_entry, as p_offset + (e_entry -
    /// p_vaddr), even past p_filesz or the end of the file (a PT_NOTE, a .bss tail, the
    /// p_filesz 0 segments of an objcopy --only-keep-debug file); null when no header holds it.
    /// `ep_offset` stays the loader's view, through the bytes a PT_LOAD segment maps.
    pub fn matchEntryPoint(info: *const Info) ?u64 {
        if (info.entry == 0 or info.segments.len == 0) return 0;
        for (info.segments) |s| {
            if (info.entry < s.vaddr or info.entry - s.vaddr >= s.memsz) continue;
            return std.math.add(u64, s.offset, info.entry - s.vaddr) catch continue;
        }
        return null;
    }

    /// Whether libclamav fails to read the headers, so that only absolute offsets resolve
    /// (verify_vm.FileInfo.broken_exe): a program header entry size that is not the class's
    /// (with program headers), a section header entry size that is not the class's (even with
    /// no section headers, as llvm-objcopy --strip-sections leaves it: 0), headers past the end
    /// of the file, or an entry point no program header's memory range holds.
    pub fn matchBroken(info: *const Info) bool {
        return info.anomalies.headers_truncated or info.anomalies.bad_entry_size or info.matchEntryPoint() == null;
    }

    /// File offset of a virtual address, through PT_LOAD segments, then allocated sections.
    pub fn vaddrToOffset(info: *const Info, addr: u64) ?u64 {
        for (info.segments) |s| {
            if (s.type == Segment.load and addr >= s.vaddr and addr - s.vaddr < s.filesz) return s.offset + (addr - s.vaddr);
        }
        if (info.segments.len == 0) for (info.sections) |s| {
            if (s.flags & Section.alloc != 0 and s.type != Section.nobits and addr >= s.addr and addr - s.addr < s.size) return s.offset + (addr - s.addr);
        };
        return null;
    }
};

const Reader = struct {
    bytes: []const u8,
    endian: std.builtin.Endian,
    fn int(r: Reader, comptime T: type, off: usize) T {
        return std.mem.readInt(T, r.bytes[off..][0..@sizeOf(T)], r.endian);
    }
};

/// Parse an ELF file. `segments` and `sections` are caller storage (`max_headers` each is
/// always enough).
pub fn parse(io: Io, src: Source, segments: []Segment, sections: []Section) Error!Info {
    const file_size = src.len() orelse return error.NotElf;
    var hdr: [64]u8 = undefined;
    const got = src.readAt(io, 0, &hdr) catch return error.Truncated;
    if (got < 16 or !std.mem.eql(u8, hdr[0..4], "\x7fELF")) return error.NotElf;
    const is64 = switch (hdr[4]) {
        1 => false,
        2 => true,
        else => return error.BadHeader,
    };
    const endian: std.builtin.Endian = switch (hdr[5]) {
        1 => .little,
        2 => .big,
        else => return error.BadHeader,
    };
    if (got < @as(usize, if (is64) 64 else 52)) return error.Truncated;
    const r: Reader = .{ .bytes = &hdr, .endian = endian };
    var info: Info = .{
        .is64 = is64,
        .endian = endian,
        .type = r.int(u16, 16),
        .machine = r.int(u16, 18),
        .entry = if (is64) r.int(u64, 24) else r.int(u32, 24),
        .ep_offset = null,
        .segments = segments[0..0],
        .sections = sections[0..0],
        .anomalies = .{},
    };
    const phoff: u64 = if (is64) r.int(u64, 32) else r.int(u32, 28);
    const shoff: u64 = if (is64) r.int(u64, 40) else r.int(u32, 32);
    const phentsize = r.int(u16, if (is64) 54 else 42);
    const phnum = r.int(u16, if (is64) 56 else 44);
    const shentsize = r.int(u16, if (is64) 58 else 46);
    const shnum = r.int(u16, if (is64) 60 else 48);

    // Program headers.
    const ph_len: u16 = if (is64) 56 else 32;
    const sh_len: u16 = if (is64) 64 else 40;
    if (phnum != 0 and phentsize != ph_len) info.anomalies.bad_ph_entry_size = true;
    if (info.anomalies.bad_ph_entry_size or shentsize != sh_len) info.anomalies.bad_entry_size = true;
    if (phnum != 0 and phentsize >= ph_len) {
        const n = @min(phnum, segments.len);
        var count: usize = 0;
        for (0..n) |i| {
            var b: [56]u8 = undefined;
            const off = phoff +| @as(u64, i) * phentsize;
            src.readAllAt(io, off, b[0..ph_len]) catch {
                info.anomalies.headers_truncated = true;
                break;
            };
            const p: Reader = .{ .bytes = &b, .endian = endian };
            const s: Segment = if (is64) .{
                .type = p.int(u32, 0),
                .flags = p.int(u32, 4),
                .offset = p.int(u64, 8),
                .vaddr = p.int(u64, 16),
                .filesz = p.int(u64, 32),
                .memsz = p.int(u64, 40),
            } else .{
                .type = p.int(u32, 0),
                .offset = p.int(u32, 4),
                .vaddr = p.int(u32, 8),
                .filesz = p.int(u32, 16),
                .memsz = p.int(u32, 20),
                .flags = p.int(u32, 24),
            };
            if (s.type == Segment.load) {
                if (s.flags & Segment.x != 0 and s.flags & Segment.w != 0) info.anomalies.write_exec_segment = true;
                if (s.offset > file_size or s.filesz > file_size - s.offset) info.anomalies.data_beyond_eof = true;
            }
            segments[count] = s;
            count += 1;
        }
        info.segments = segments[0..count];
    }

    // Section headers.
    if (shnum != 0 and shentsize >= sh_len and shoff != 0) {
        const n = @min(shnum, sections.len);
        var count: usize = 0;
        for (0..n) |i| {
            var b: [64]u8 = undefined;
            const off = shoff +| @as(u64, i) * shentsize;
            src.readAllAt(io, off, b[0..sh_len]) catch {
                info.anomalies.headers_truncated = true;
                break;
            };
            const p: Reader = .{ .bytes = &b, .endian = endian };
            const s: Section = if (is64) .{
                .name_off = p.int(u32, 0),
                .type = p.int(u32, 4),
                .flags = p.int(u64, 8),
                .addr = p.int(u64, 16),
                .offset = p.int(u64, 24),
                .size = p.int(u64, 32),
            } else .{
                .name_off = p.int(u32, 0),
                .type = p.int(u32, 4),
                .flags = p.int(u32, 8),
                .addr = p.int(u32, 12),
                .offset = p.int(u32, 16),
                .size = p.int(u32, 20),
            };
            if (s.type != Section.nobits and (s.offset > file_size or s.size > file_size - s.offset)) info.anomalies.data_beyond_eof = true;
            sections[count] = s;
            count += 1;
        }
        info.sections = sections[0..count];
    }
    if (info.entry != 0) {
        info.ep_offset = info.vaddrToOffset(info.entry);
        if (info.ep_offset == null) info.anomalies.ep_outside_segments = true;
    }
    return info;
}

/// Scan an ELF: parse and report damage. ELF files carry no embedded children worth recursing
/// into; the matcher uses `Info` for EP- and section-relative offsets.
pub fn walk(w: *Walker, src: Source) container.Error!void {
    const segments = w.alloc(Segment, max_headers) orelse return;
    const sections = w.alloc(Section, max_headers) orelse return;
    const info = parse(w.io, src, segments, sections) catch return w.notice(.malformed, "elf: header");
    if (info.anomalies.headers_truncated or info.anomalies.data_beyond_eof) w.notice(.malformed, "elf: headers or data beyond end of file");
    heuristics.reportAll(w, &.{
        .{ info.anomalies.ep_outside_segments, .elf_entry_outside_segments },
        .{ info.anomalies.write_exec_segment, .elf_write_exec_segment },
    });
}

const fixtures = @import("fixtures/fixtures.zig");

test "ELF fixtures: entry point and headers" {
    var segments: [max_headers]Segment = undefined;
    var sections: [max_headers]Section = undefined;
    var seen: usize = 0;
    for (fixtures.exes) |e| {
        if (!std.mem.endsWith(u8, e.name, ".elf")) continue;
        seen += 1;
        const info = try parse(std.testing.io, .{ .memory = e.bytes }, &segments, &sections);
        std.testing.expectEqual(e.entry, info.ep_offset) catch |err| {
            std.debug.print("{s}\n", .{e.name});
            return err;
        };
        if (!e.malformed) try std.testing.expectEqual(e.sections, info.sections.len);
    }
    try std.testing.expect(seen >= 3);
}

test "the entry point and header damage as EP- and section-relative signatures see them" {
    var segments: [max_headers]Segment = undefined;
    var sections: [max_headers]Section = undefined;
    const Want = struct { name: []const u8, ep: ?u64, broken: bool };
    for ([_]Want{
        .{ .name = "x86_64.elf", .ep = 256, .broken = false },
        .{ .name = "i386-32.elf", .ep = 256, .broken = false },
        .{ .name = "ppc32-be.elf", .ep = 256, .broken = false },
        // No program headers: the first byte, although e_entry is 0 and no section maps it.
        .{ .name = "relocatable.elf", .ep = 0, .broken = false },
        .{ .name = "ep-outside.elf", .ep = null, .broken = true },
        .{ .name = "truncated.elf", .ep = 256, .broken = true },
    }) |want| {
        const e = for (fixtures.exes) |e| {
            if (std.mem.eql(u8, e.name, want.name)) break e;
        } else return error.TestUnexpectedResult;
        const info = try parse(std.testing.io, .{ .memory = e.bytes }, &segments, &sections);
        try std.testing.expectEqual(want.ep, info.matchEntryPoint());
        try std.testing.expectEqual(want.broken, info.matchBroken());
    }
    // Patched copies of x86_64.elf (ELF64 little-endian, two program and four section headers).
    const base = for (fixtures.exes) |e| {
        if (std.mem.eql(u8, e.name, "x86_64.elf")) break e.bytes;
    } else return error.TestUnexpectedResult;
    var buf: [4096]u8 = undefined;
    const Patch = struct { at: usize, value: u64, len: u8, ep: ?u64, broken: bool, at2: ?usize = null, value2: u64 = 0, len2: u8 = 2 };
    for ([_]Patch{
        // e_entry 0 with program headers: the first byte.
        .{ .at = 24, .value = 0, .len = 8, .ep = 0, .broken = false },
        // No program headers, e_entry inside .text: still the first byte.
        .{ .at = 56, .value = 0, .len = 2, .ep = 0, .broken = false },
        // e_phentsize or e_shentsize of another size.
        .{ .at = 54, .value = 64, .len = 2, .ep = 256, .broken = true },
        .{ .at = 54, .value = 8, .len = 2, .ep = 0, .broken = true },
        .{ .at = 58, .value = 40, .len = 2, .ep = 256, .broken = true },
        .{ .at = 58, .value = 72, .len = 2, .ep = 256, .broken = true },
        // No sections at all is fine; a section header table past the end is not.
        .{ .at = 60, .value = 0, .len = 2, .ep = 256, .broken = false },
        .{ .at = 40, .value = 0x100000, .len = 8, .ep = 256, .broken = true },
        // With no sections, e_shentsize still has to be the class's: llvm-objcopy
        // --strip-sections leaves 0 (and e_shnum and e_shoff 0).
        .{ .at = 60, .value = 0, .len = 2, .ep = 256, .broken = true, .at2 = 58, .value2 = 0 },
        .{ .at = 60, .value = 0, .len = 2, .ep = 256, .broken = true, .at2 = 58, .value2 = 40 },
        // The entry point through any program header whose memory range holds it: a PT_NOTE
        // (the first segment's type 4), a .bss tail past p_filesz, a p_filesz of 0 (an
        // objcopy --only-keep-debug file), and the second segment.
        .{ .at = 64, .value = 4, .len = 4, .ep = 256, .broken = false },
        .{ .at = 96, .value = 0x80, .len = 8, .ep = 256, .broken = false },
        .{ .at = 96, .value = 0, .len = 8, .ep = 256, .broken = false },
        .{ .at = 24, .value = 0x600280, .len = 8, .ep = 0x280, .broken = false },
        .{ .at = 24, .value = 0x6002f0, .len = 8, .ep = 0x2f0, .broken = false, .at2 = 0x78 + 32, .value2 = 0x10, .len2 = 8 },
        // In no header's memory range: unreadable.
        .{ .at = 24, .value = 0x600300, .len = 8, .ep = null, .broken = true },
    }) |c| {
        const bytes = buf[0..base.len];
        @memcpy(bytes, base);
        for ([_]struct { ?usize, u64, u8 }{ .{ c.at, c.value, c.len }, .{ c.at2, c.value2, c.len2 } }) |p| {
            const at = p[0] orelse continue;
            switch (p[2]) {
                2 => std.mem.writeInt(u16, bytes[at..][0..2], @intCast(p[1]), .little),
                4 => std.mem.writeInt(u32, bytes[at..][0..4], @intCast(p[1]), .little),
                else => std.mem.writeInt(u64, bytes[at..][0..8], p[1], .little),
            }
        }
        const info = try parse(std.testing.io, .{ .memory = bytes }, &segments, &sections);
        std.testing.expectEqual(c.ep, info.matchEntryPoint()) catch |err| {
            std.debug.print("patch at {d}\n", .{c.at});
            return err;
        };
        try std.testing.expectEqual(c.broken, info.matchBroken());
    }
}
