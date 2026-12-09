//! `zig build bytecode-census -- main.cvd daily.cvd bytecode.cvd`: which bytecode programs
//! (`.cbc`) detect something no other signature in the databases names (E0, docs/experiments/
//! E0-census.md, "Bytecode-only detections (static)"). Every CVD is verified first (MD5 and the
//! publisher's RSA signature), exactly as the census does.
//!
//! Two passes over the containers. The first reads every `.cbc` member and every `.ign2` list;
//! the second reads every other signature line through the compiler's own parsers (`hashsig`,
//! `ndb`, `ldb`, `cdb`), the PUA files (`.hdu`, `.ndu`, `.ldu`, ...) included, and matches its
//! name against the programs' names at four levels:
//!
//! - *name*: the program's name with its `BC.` prefix and its `.{...}` suffix list removed,
//!   against the whole signature name (`BC.Win.Trojan.X-1` and `Win.Trojan.X-1` are the same);
//! - *family*: both names cut by `ir.NameTokens` (the trailing `-N` or `-N-R` removed), so
//!   `Win.Trojan.X-1` and `Win.Trojan.X-2077-0` share the family `Win.Trojan.X`;
//! - *token*: the family's last dot-separated part, compared without case, so platform and
//!   category no longer matter (`Win.Trojan.X` and `Unix.Malware.x`). Generic tokens such as
//!   `Agent` match widely; this is a looser comparison, not a bound, because it misses names that
//!   carry the same CVE inside a longer family part;
//! - *cve*: the first `CVE_YYYY_N...` (or `CVE-YYYY-N...`) in the family, without case, so a
//!   program and a signature for the same CVE match whatever the rest of their names say. Names
//!   without a CVE number have no key at this level.
//!
//! A non-bytecode signature counts only when it would load in an engine at level 220: not
//! ignored by an `.ign2` entry (name, or name and line MD5) and inside its functionality-level
//! window. A line the parsers reject is counted as loading, under its name field (the first
//! field, or the third for hash lines). Whether ClamAV loads such a line is not checked; counting
//! it can only lower the unique counts. Matches that come only from PUA files, which a scanner
//! reports only with PUA detection on, are marked in the report.
//!
//! Per program it reports what the `.cbc` text exposes without running anything: the header's
//! numeric fields (format, kind, functionality levels), the trigger logical signature on the
//! second line (target type, container, engine range), and the API functions the program
//! imports, which say whether it can set a detection name (`setvirusname`), hands new data to
//! the scanner (`write`, `extract_new`), or reads the engine's level at run time
//! (`engine_functionality_level`, `engine_dconf_level`). The header's author field is decoded and
//! discarded.
//!
//! The report is Markdown on stdout and identical for identical inputs.
const std = @import("std");
const Io = std.Io;
const zav = @import("zav");
const compile = zav.compile;
const ir = compile.ir;
const cvd = compile.cvd;
const filters = compile.filters;
const hashsig = compile.hashsig;
const ndb = compile.ndb;
const ldb = compile.ldb;
const cdb = compile.cdb;

/// The engine level a signature must load at to count (the compiler's own, see filters.zig).
const engine_flevel = filters.engine_flevel;

const target_names = [_][]const u8{ "any", "PE", "OLE2", "HTML", "mail", "graphics", "ELF", "ASCII", "unused", "Mach-O", "PDF", "Flash", "Java" };

// ---------------------------------------------------------------------------------------------
// The .cbc text encoding

pub const DecodeError = error{BadEncoding};

/// Reads the bytecode text encoding as it appears in the databases: a number is one character
/// 0x60+n giving its nibble count n (0 to 16), then n characters 0x60+nibble, least significant
/// first; a string is `|`, a number giving its byte count, then two characters per byte, low
/// nibble first, usually ending in a NUL byte.
pub const Decoder = struct {
    text: []const u8,
    pos: usize = 0,

    pub fn number(d: *Decoder) DecodeError!u64 {
        if (d.pos >= d.text.len) return error.BadEncoding;
        const c = d.text[d.pos];
        if (c < 0x60 or c > 0x70) return error.BadEncoding;
        const n: usize = c - 0x60;
        if (d.text.len - d.pos - 1 < n) return error.BadEncoding;
        var v: u64 = 0;
        for (0..n) |k| {
            const ch = d.text[d.pos + 1 + k];
            if (ch < 0x60 or ch > 0x6f) return error.BadEncoding;
            v |= @as(u64, ch - 0x60) << @intCast(4 * k);
        }
        d.pos += 1 + n;
        return v;
    }

    /// Decodes a string into `out` and returns it without trailing NUL bytes.
    pub fn string(d: *Decoder, out: []u8) DecodeError![]const u8 {
        if (d.pos >= d.text.len or d.text[d.pos] != '|') return error.BadEncoding;
        d.pos += 1;
        const len = try d.number();
        if (len > out.len or (d.text.len - d.pos) / 2 < len) return error.BadEncoding;
        const n: usize = @intCast(len);
        for (0..n) |k| {
            const lo = d.text[d.pos + 2 * k];
            const hi = d.text[d.pos + 2 * k + 1];
            if (lo < 0x60 or lo > 0x6f or hi < 0x60 or hi > 0x6f) return error.BadEncoding;
            out[k] = (lo - 0x60) | ((hi - 0x60) << 4);
        }
        d.pos += 2 * n;
        return std.mem.trimEnd(u8, out[0..n], "\x00");
    }
};

/// The inverse of `Decoder`, for tests and fixtures.
pub fn encodeNumber(w: *Io.Writer, v: u64) !void {
    var n: u7 = 0;
    var rest = v;
    while (rest != 0) : (rest >>= 4) n += 1;
    try w.writeByte(0x60 + @as(u8, n));
    rest = v;
    for (0..n) |_| {
        try w.writeByte(0x60 + @as(u8, @intCast(rest & 0xf)));
        rest >>= 4;
    }
}

pub fn encodeString(w: *Io.Writer, s: []const u8) !void {
    try w.writeByte('|');
    try encodeNumber(w, s.len + 1);
    for (s) |b| try w.writeAll(&.{ 0x60 + (b & 0xf), 0x60 + (b >> 4) });
    try w.writeAll("``");
}

// ---------------------------------------------------------------------------------------------
// One program

pub const Trigger = struct {
    target: ?u8 = null,
    container: ?[]const u8 = null,
    engine_min: u16 = 0,
    engine_max: u16 = 0,
    icon_group: bool = false,
    subsigs: u32 = 0,
};

/// API functions whose import says something about what a program does.
pub const Imports = struct {
    setvirusname: bool = false,
    write: bool = false,
    extract_new: bool = false,
    pdf: bool = false,
    pe: bool = false,
    disasm: bool = false,
    file_find: bool = false,
    matchicon: bool = false,
    /// `engine_functionality_level`: the program can check the engine level at run time.
    flevel: bool = false,
    /// `engine_dconf_level`.
    dconf: bool = false,
    total: u32 = 0,

    fn note(i: *Imports, name: []const u8) void {
        i.total += 1;
        if (eql(name, "setvirusname")) i.setvirusname = true;
        if (eql(name, "write")) i.write = true;
        if (eql(name, "extract_new")) i.extract_new = true;
        if (std.mem.startsWith(u8, name, "pdf_")) i.pdf = true;
        if (eql(name, "get_pe_section") or eql(name, "pe_rawaddr")) i.pe = true;
        if (eql(name, "disasm_x86")) i.disasm = true;
        if (std.mem.startsWith(u8, name, "file_find")) i.file_find = true;
        if (eql(name, "matchicon")) i.matchicon = true;
        if (eql(name, "engine_functionality_level")) i.flevel = true;
        if (eql(name, "engine_dconf_level")) i.dconf = true;
    }
};

/// What a program can do, by its imports.
pub const Role = enum {
    /// Imports `setvirusname` and nothing that emits data.
    detects,
    /// Imports `setvirusname` and `write` or `extract_new`.
    detects_and_emits,
    /// Imports `write` or `extract_new` but not `setvirusname`: it hands data to the scanner.
    emits,
    /// Neither: whether it reports anything is not visible without running it.
    undetermined,

    pub fn of(i: Imports) Role {
        const emits_data = i.write or i.extract_new;
        if (i.setvirusname) return if (emits_data) .detects_and_emits else .detects;
        return if (emits_data) .emits else .undetermined;
    }
};

pub const Program = struct {
    /// Member name (`1234.cbc`).
    file: []const u8,
    format: u64,
    timestamp: u64,
    kind: u64,
    flevel_min: u64,
    flevel_max: u64,
    /// Name before any `.{...}` suffix list, as written (with `BC.`).
    name: []const u8,
    /// Entries in the `.{...}` suffix list, or null when there is none.
    variants: ?u32,
    trigger: ?Trigger,
    imports: Imports,

    /// Inside the window at `level`, by both the header and the trigger's Engine range.
    pub fn activeAt(p: Program, level: u16) bool {
        if (p.flevel_min != 0 and p.flevel_min > level) return false;
        if (p.flevel_max != 0 and p.flevel_max < level) return false;
        if (p.trigger) |t| {
            if (t.engine_min != 0 and t.engine_min > level) return false;
            if (t.engine_max != 0 and t.engine_max < level) return false;
        }
        return true;
    }

    pub fn role(p: Program) Role {
        return Role.of(p.imports);
    }
};

pub const ParseError = DecodeError || error{ NotBytecode, NoName, BadTrigger } || std.mem.Allocator.Error;

/// Parse a `.cbc` member. Slices in the result point into `text` or into `arena`.
pub fn parseProgram(arena: std.mem.Allocator, file: []const u8, text: []const u8) ParseError!Program {
    var lines = std.mem.splitScalar(u8, text, '\n');
    const first = std.mem.trimEnd(u8, lines.next() orelse return error.NotBytecode, "\r");
    if (!std.mem.startsWith(u8, first, "ClamBC")) return error.NotBytecode;
    var d: Decoder = .{ .text = first[6..] };
    var scratch: [4096]u8 = undefined;
    const format = try d.number();
    const timestamp = try d.number();
    _ = try d.string(&scratch); // author: decoded to stay in step, never kept
    _ = try d.number(); // target exclude
    const kind = try d.number();
    const flevel_min = try d.number();
    const flevel_max = try d.number();

    const second = std.mem.trimEnd(u8, lines.next() orelse return error.NoName, "\r");
    var fields = std.mem.splitScalar(u8, second, ';');
    const full_name = fields.first();
    if (full_name.len == 0) return error.NoName;
    var name = full_name;
    var variants: ?u32 = null;
    if (std.mem.indexOf(u8, full_name, ".{")) |brace| {
        if (!std.mem.endsWith(u8, full_name, "}")) return error.NoName;
        name = full_name[0..brace];
        const list = full_name[brace + 2 .. full_name.len - 1];
        variants = if (list.len == 0) 0 else @intCast(std.mem.count(u8, list, ",") + 1);
    }

    var trigger: ?Trigger = null;
    if (fields.next()) |tdb| {
        var t: Trigger = .{};
        var attrs = std.mem.splitScalar(u8, tdb, ',');
        while (attrs.next()) |attr| {
            const colon = std.mem.indexOfScalar(u8, attr, ':') orelse return error.BadTrigger;
            const field = attr[0..colon];
            const value = attr[colon + 1 ..];
            if (eql(field, "Target")) {
                t.target = std.fmt.parseInt(u8, value, 10) catch return error.BadTrigger;
            } else if (eql(field, "Container")) {
                t.container = value;
            } else if (eql(field, "Engine")) {
                const dash = std.mem.indexOfScalar(u8, value, '-') orelse return error.BadTrigger;
                t.engine_min = std.fmt.parseInt(u16, value[0..dash], 10) catch return error.BadTrigger;
                t.engine_max = std.fmt.parseInt(u16, value[dash + 1 ..], 10) catch return error.BadTrigger;
            } else if (std.mem.startsWith(u8, field, "IconGroup")) {
                t.icon_group = true;
            }
        }
        _ = fields.next() orelse return error.BadTrigger; // the logical expression
        while (fields.next()) |_| t.subsigs += 1;
        trigger = t;
    }

    // The import table is the first line after the name that starts with `E`: its strings
    // are the API function names.
    var imports: Imports = .{};
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0 or line[0] != 'E') continue;
        var i: usize = 1;
        while (std.mem.indexOfScalarPos(u8, line, i, '|')) |bar| {
            var e: Decoder = .{ .text = line, .pos = bar };
            const api = try e.string(&scratch);
            if (api.len != 0) imports.note(api);
            i = e.pos;
        }
        break;
    }

    return .{
        .file = try arena.dupe(u8, file),
        .format = format,
        .timestamp = timestamp,
        .kind = kind,
        .flevel_min = flevel_min,
        .flevel_max = flevel_max,
        .name = try arena.dupe(u8, name),
        .variants = variants,
        .trigger = if (trigger) |t| blk: {
            var owned = t;
            if (t.container) |c| owned.container = try arena.dupe(u8, c);
            break :blk owned;
        } else null,
        .imports = imports,
    };
}

// ---------------------------------------------------------------------------------------------
// Name keys

pub const Level = enum { name, family, token, cve };
const level_count = 4;
const levels = [_]Level{ .name, .family, .token, .cve };

/// A name without the bytecode `BC.` prefix.
pub fn stripped(name: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, name, "BC.")) name[3..] else name;
}

/// The first `CVE_YYYY_N...` or `CVE-YYYY-N...` (at least four digits after the year) in
/// `family`, as `cve_yyyy_n...` in `buf`, or "" when there is none.
pub fn cveOf(family: []const u8, buf: []u8) []const u8 {
    var i: usize = 0;
    while (i + 3 <= family.len) : (i += 1) {
        if (!std.ascii.eqlIgnoreCase(family[i .. i + 3], "cve")) continue;
        var j = i + 3;
        if (j >= family.len or (family[j] != '_' and family[j] != '-')) continue;
        j += 1;
        const year = j;
        while (j < family.len and std.ascii.isDigit(family[j])) j += 1;
        if (j - year != 4 or j >= family.len or (family[j] != '_' and family[j] != '-')) continue;
        const year_end = j;
        j += 1;
        const num = j;
        while (j < family.len and std.ascii.isDigit(family[j])) j += 1;
        if (j - num < 4) continue;
        return std.fmt.bufPrint(buf, "cve_{s}_{s}", .{ family[year..year_end], family[num..j] }) catch "";
    }
    return "";
}

/// The key of `name` at `level`, lowercased into `buf` for the token and CVE levels. Empty when
/// the name has no key at that level (a CVE level key without a CVE number).
pub fn key(level: Level, name: []const u8, buf: []u8) []const u8 {
    const plain = stripped(name);
    return switch (level) {
        .name => plain,
        .family => ir.NameTokens.parse(plain).family,
        .token => blk: {
            const family = ir.NameTokens.parse(plain).family;
            const dot = std.mem.lastIndexOfScalar(u8, family, '.');
            const last = if (dot) |i| family[i + 1 ..] else family;
            const n = @min(last.len, buf.len);
            break :blk std.ascii.lowerString(buf[0..n], last[0..n]);
        },
        .cve => cveOf(ir.NameTokens.parse(plain).family, buf),
    };
}

// ---------------------------------------------------------------------------------------------
// The census

const Match = struct {
    /// Signatures that load at the engine level.
    active: u64 = 0,
    /// Of `active`, those from PUA files (`.hdu`, `.ndu`, `.ldu`, ...).
    active_pua: u64 = 0,
    /// Signatures ignored by an .ign2 entry or outside their level window.
    inactive: u64 = 0,
    /// The first loading signature's name, for the report.
    example: ?[]const u8 = null,
};

pub const ContainerInfo = struct {
    path: []const u8,
    version: u32,
    signatures: u32,
    functionality_level: u32,
    build_time: []const u8,
};

pub const BytecodeCensus = struct {
    gpa: std.mem.Allocator,
    keep: std.heap.ArenaAllocator,
    scratch: std.heap.ArenaAllocator,
    containers: std.ArrayList(ContainerInfo) = .empty,
    programs: std.ArrayList(Program) = .empty,
    ignore_entries: std.ArrayList(filters.IgnoreEntry) = .empty,
    ignore: filters.Ignore = .{},
    /// Key -> slot in `matches`, per level.
    keys: [level_count]std.StringHashMapUnmanaged(u32) = @splat(.empty),
    matches: [level_count]std.ArrayList(Match) = @splat(.empty),
    /// Non-bytecode signatures read, and those that do not load at the engine level.
    signatures: u64 = 0,
    signatures_inactive: u64 = 0,
    signatures_unparsed: u64 = 0,
    /// Non-bytecode names that themselves start with `BC.`.
    bc_prefixed: u64 = 0,
    rejected_programs: u64 = 0,

    pub fn init(gpa: std.mem.Allocator) BytecodeCensus {
        return .{ .gpa = gpa, .keep = .init(gpa), .scratch = .init(gpa) };
    }

    pub fn deinit(c: *BytecodeCensus) void {
        c.containers.deinit(c.gpa);
        c.programs.deinit(c.gpa);
        c.ignore_entries.deinit(c.gpa);
        c.ignore.deinit(c.gpa);
        for (&c.keys) |*k| k.deinit(c.gpa);
        for (&c.matches) |*m| m.deinit(c.gpa);
        c.scratch.deinit();
        c.keep.deinit();
    }

    pub const Pass = enum { programs, signatures };

    /// Verify a CVD and read the members `pass` needs.
    pub fn addContainer(c: *BytecodeCensus, io: Io, dir: Io.Dir, sub_path: []const u8, pass: Pass) !void {
        const file = try dir.openFile(io, sub_path, .{});
        defer file.close(io);
        const keep = c.keep.allocator();
        const header_buf = try keep.create([cvd.header_len]u8);
        const header = try compile.compiler.verifyContainer(c.gpa, io, dir, sub_path, file, header_buf, .{});
        if (pass == .programs) try c.containers.append(c.gpa, .{
            .path = try keep.dupe(u8, std.fs.path.basename(sub_path)),
            .version = header.version,
            .signatures = header.signatures,
            .functionality_level = header.functionality_level,
            .build_time = header.build_time,
        });
        var buf: [64 * 1024]u8 = undefined;
        var r = file.reader(io, &buf);
        try r.seekTo(cvd.header_len);
        var visitor: Visitor = .{ .census = c, .pass = pass };
        try cvd.walk(c.gpa, header, &r.interface, .{}, &visitor);
    }

    const Visitor = struct {
        census: *BytecodeCensus,
        pass: Pass,

        pub fn member(v: *Visitor, name: []const u8, size: u64, reader: *Io.Reader) !void {
            const c = v.census;
            const ext = extension(name);
            switch (v.pass) {
                .programs => if (eql(ext, "cbc") or eql(ext, "ign2")) {
                    const text = try reader.allocRemaining(c.keep.allocator(), .limited(@intCast(size + 1)));
                    if (eql(ext, "cbc")) try c.addProgram(name, text) else try filters.parseIgnore(c.gpa, text, &c.ignore_entries);
                },
                .signatures => if (signatureKind(ext) != null) {
                    var lr = compile.lines.LineReader.init(c.gpa, reader);
                    defer lr.deinit();
                    while (try lr.next()) |raw| {
                        const line = std.mem.trimEnd(u8, raw, "\r \t");
                        if (line.len == 0 or line[0] == '#') continue;
                        defer _ = c.scratch.reset(.retain_capacity);
                        try c.addSignatureLine(ext, line);
                    }
                },
            }
        }
    };

    pub fn addProgram(c: *BytecodeCensus, file: []const u8, text: []const u8) !void {
        const p = parseProgram(c.keep.allocator(), file, text) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                c.rejected_programs += 1;
                return;
            },
        };
        try c.programs.append(c.gpa, p);
    }

    /// Sort the programs, index their keys and load the ignore lists. Call between the passes.
    pub fn index(c: *BytecodeCensus) !void {
        std.mem.sort(Program, c.programs.items, {}, lessByFile);
        c.ignore.deinit(c.gpa);
        c.ignore = try filters.Ignore.init(c.gpa, c.ignore_entries.items);
        var buf: [256]u8 = undefined;
        for (c.programs.items) |p| {
            for (0..level_count) |l| {
                const k = key(@fromBackingInt(@intCast(l)), p.name, &buf);
                if (k.len == 0) continue;
                const gop = try c.keys[l].getOrPut(c.gpa, k);
                if (!gop.found_existing) {
                    gop.key_ptr.* = try c.keep.allocator().dupe(u8, k);
                    gop.value_ptr.* = @intCast(c.matches[l].items.len);
                    try c.matches[l].append(c.gpa, .{});
                }
            }
        }
    }

    fn lessByFile(_: void, a: Program, b: Program) bool {
        return std.mem.order(u8, a.file, b.file) == .lt;
    }

    const SigKind = enum { hash, body, logical, container };

    fn signatureKind(ext: []const u8) ?SigKind {
        if (hashsig.formatFor(ext) != null) return .hash;
        if (eql(ext, "ndb") or eql(ext, "ndu")) return .body;
        if (eql(ext, "ldb") or eql(ext, "ldu")) return .logical;
        if (eql(ext, "cdb") or eql(ext, "cdu")) return .container;
        return null;
    }

    pub fn addSignatureLine(c: *BytecodeCensus, ext: []const u8, line: []const u8) !void {
        const arena = c.scratch.allocator();
        var column: u32 = 0;
        const Parsed = struct { name: []const u8, min: u16 = 0, max: u16 = 0 };
        const kind = signatureKind(ext) orelse return;
        const pua = if (kind == .hash) hashsig.formatFor(ext).?.pua else ext.len == 3 and ext[2] == 'u';
        const parsed: ?Parsed = switch (kind) {
            .hash => if (hashsig.parseLine(hashsig.formatFor(ext).?, line)) |r| .{ .name = r.name, .min = r.flevel_min, .max = r.flevel_max } else |_| null,
            .body => if (ndb.parseLine(arena, line, &column)) |r| .{ .name = r.name, .min = r.flevel_min, .max = r.flevel_max } else |_| null,
            .logical => if (ldb.parseLine(arena, line, &column)) |r| .{ .name = r.name, .min = r.flevel_min, .max = r.flevel_max } else |err| if (err == error.OutOfMemory) return error.OutOfMemory else null,
            .container => if (cdb.parseLine(arena, line, &column)) |r| .{ .name = r.name, .min = r.flevel_min, .max = r.flevel_max } else |err| if (err == error.OutOfMemory) return error.OutOfMemory else null,
        };
        // A rejected line is counted as loading (which can only lower the unique counts), under
        // its name field: the first field, or the third for hash lines.
        const sig: Parsed = parsed orelse blk: {
            c.signatures_unparsed += 1;
            const sep: u8 = if (kind == .logical) ';' else ':';
            if (kind == .hash) {
                var it = std.mem.splitScalar(u8, line, ':');
                _ = it.next();
                _ = it.next();
                break :blk .{ .name = it.next() orelse return };
            }
            break :blk .{ .name = line[0 .. std.mem.indexOfScalar(u8, line, sep) orelse line.len] };
        };
        try c.addSignature(sig.name, line, sig.min, sig.max, pua);
    }

    /// Count one non-bytecode signature against the programs' keys. `pua` marks a line from a PUA
    /// file.
    pub fn addSignature(c: *BytecodeCensus, name: []const u8, line: []const u8, flevel_min: u16, flevel_max: u16, pua: bool) !void {
        c.signatures += 1;
        if (std.mem.startsWith(u8, name, "BC.")) c.bc_prefixed += 1;
        const loads = filters.skipReasonFor(name, line, flevel_min, flevel_max, &c.ignore, engine_flevel) == null;
        if (!loads) c.signatures_inactive += 1;
        var buf: [256]u8 = undefined;
        for (0..level_count) |l| {
            const k = key(@fromBackingInt(@intCast(l)), name, &buf);
            if (k.len == 0) continue;
            const slot = c.keys[l].get(k) orelse continue;
            const m = &c.matches[l].items[slot];
            if (loads) {
                m.active += 1;
                if (pua) m.active_pua += 1;
                if (m.example == null) m.example = try c.keep.allocator().dupe(u8, name);
            } else m.inactive += 1;
        }
    }

    pub fn matchOf(c: *const BytecodeCensus, level: Level, p: Program) Match {
        var buf: [256]u8 = undefined;
        const l = @backingInt(level);
        const k = key(level, p.name, &buf);
        if (k.len == 0) return .{};
        const slot = c.keys[l].get(k) orelse return .{};
        return c.matches[l].items[slot];
    }

    // -----------------------------------------------------------------------------------------
    // Report

    pub fn render(c: *const BytecodeCensus, w: *Io.Writer) !void {
        try w.writeAll("# Bytecode-only detections (static)\n\n## Databases\n\n");
        try w.writeAll("| file | version | signatures | flevel | built |\n|---|---:|---:|---:|---|\n");
        const sorted = try c.gpa.dupe(ContainerInfo, c.containers.items);
        defer c.gpa.free(sorted);
        std.mem.sort(ContainerInfo, sorted, {}, struct {
            fn less(_: void, a: ContainerInfo, b: ContainerInfo) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.less);
        for (sorted) |ci| try w.print("| {s} | {d} | {d} | {d} | {s} |\n", .{ ci.path, ci.version, ci.signatures, ci.functionality_level, ci.build_time });

        try w.print("\nNon-bytecode signatures read: {d} ({d} do not load at level {d}: ignored or outside their level window; {d} rejected by the parsers and counted under their name field; {d} named `BC.`).\n", .{ c.signatures, c.signatures_inactive, engine_flevel, c.signatures_unparsed, c.bc_prefixed });
        try w.print("Bytecode programs: {d} parsed, {d} rejected. `.ign2` entries: {d}.\n", .{ c.programs.items.len, c.rejected_programs, c.ignore_entries.items.len });

        try w.writeAll("\n## Programs\n\n");
        try w.writeAll("Counts are loading non-bytecode signatures with the same key; `-` is none, `PUA` marks how many come from PUA files.\n\n");
        try w.writeAll("| file | name | fmt | kind | trigger | active | imports | role | same name | same family | same token | same CVE |\n");
        try w.writeAll("|---|---|---:|---:|---|---|---|---|---:|---:|---:|---:|\n");
        for (c.programs.items) |p| {
            try w.print("| {s} | {s}", .{ p.file, p.name });
            if (p.variants) |v| try w.print(" (+{d} suffixes)", .{v});
            try w.print(" | {d} | {d} | ", .{ p.format, p.kind });
            try writeTrigger(w, p.trigger);
            try w.print(" | {s} | ", .{if (p.activeAt(engine_flevel)) "yes" else "no"});
            try writeImports(w, p.imports);
            try w.print(" | {s}", .{@tagName(p.role())});
            for (levels) |level| {
                const m = c.matchOf(level, p);
                if (m.active == 0) try w.writeAll(" | -") else try w.print(" | {d}", .{m.active});
                if (m.active_pua != 0) try w.print(" (PUA {d})", .{m.active_pua});
            }
            try w.writeAll(" |\n");
        }

        try w.writeAll("\n## Summary\n\n");
        try c.summary(w, "all programs", false);
        try c.summary(w, "programs active at the engine level", true);

        try w.writeAll("\n## By kind (header field)\n\n");
        var kinds: std.AutoArrayHashMapUnmanaged(u64, [3]u32) = .empty;
        defer kinds.deinit(c.gpa);
        for (c.programs.items) |p| {
            const g = try kinds.getOrPut(c.gpa, p.kind);
            if (!g.found_existing) g.value_ptr.* = @splat(0);
            g.value_ptr[0] += 1;
            if (p.trigger != null) g.value_ptr[1] += 1;
            if (p.imports.setvirusname) g.value_ptr[2] += 1;
        }
        kinds.sort(struct {
            keys: []const u64,
            pub fn lessThan(s: @This(), a: usize, b: usize) bool {
                return s.keys[a] < s.keys[b];
            }
        }{ .keys = kinds.keys() });
        try w.writeAll("| kind | programs | with a trigger | importing setvirusname |\n|---:|---:|---:|---:|\n");
        for (kinds.keys(), kinds.values()) |k, v| try w.print("| {d} | {d} | {d} | {d} |\n", .{ k, v[0], v[1], v[2] });

        try w.writeAll("\n## Matches (first loading signature per key)\n\n");
        for (levels) |level| {
            try w.print("- {s}:", .{@tagName(level)});
            var any = false;
            for (c.programs.items) |p| {
                const m = c.matchOf(level, p);
                const ex = m.example orelse continue;
                try w.print("{s} {s} -> {s} ({d})", .{ if (any) ";" else "", p.file, ex, m.active });
                any = true;
            }
            if (!any) try w.writeAll(" none");
            try w.writeAll("\n");
        }
    }

    fn summary(c: *const BytecodeCensus, w: *Io.Writer, title: []const u8, active_only: bool) !void {
        var names: std.StringArrayHashMapUnmanaged(void) = .empty;
        defer names.deinit(c.gpa);
        var programs: u32 = 0;
        var roles: [4]u32 = @splat(0);
        var reads_flevel: u32 = 0;
        var reads_dconf: u32 = 0;
        for (c.programs.items) |p| {
            if (active_only and !p.activeAt(engine_flevel)) continue;
            programs += 1;
            roles[@backingInt(p.role())] += 1;
            if (p.imports.flevel) reads_flevel += 1;
            if (p.imports.dconf) reads_dconf += 1;
            try names.put(c.gpa, p.name, {});
        }
        try w.print("### {s}\n\n", .{title});
        try w.print("- programs: {d}, distinct names: {d}\n", .{ programs, names.count() });
        try w.print("- role by imports: detects {d}, detects_and_emits {d}, emits {d}, undetermined {d}\n", .{ roles[0], roles[1], roles[2], roles[3] });
        try w.print("- importing engine_functionality_level: {d}, engine_dconf_level: {d}\n", .{ reads_flevel, reads_dconf });
        try w.writeAll("\n| level | programs with no same-key signature | distinct names among them | of those, importing setvirusname |\n|---|---:|---:|---:|\n");
        // The last row combines the token and CVE levels: no signature shares either.
        for (0..levels.len + 1) |row| {
            var unique: u32 = 0;
            var detecting: u32 = 0;
            var unique_names: std.StringArrayHashMapUnmanaged(void) = .empty;
            defer unique_names.deinit(c.gpa);
            for (c.programs.items) |p| {
                if (active_only and !p.activeAt(engine_flevel)) continue;
                const shared = if (row < levels.len)
                    c.matchOf(levels[row], p).active != 0
                else
                    c.matchOf(.token, p).active != 0 or c.matchOf(.cve, p).active != 0;
                if (shared) continue;
                unique += 1;
                if (p.imports.setvirusname) detecting += 1;
                try unique_names.put(c.gpa, p.name, {});
            }
            const label = if (row < levels.len) @tagName(levels[row]) else "token or cve";
            try w.print("| {s} | {d} | {d} | {d} |\n", .{ label, unique, unique_names.count(), detecting });
        }

        try c.histogram(w, "Platform and category of every program", active_only, null, writeCategory);
        try c.histogram(w, "Targets of the programs with no same-name signature (kind, trigger target type, container)", active_only, .name, writeTarget);
        try c.histogram(w, "Targets of the programs with no same-family signature", active_only, .family, writeTarget);
        try c.histogram(w, "Platform and category of the programs with no same-family signature", active_only, .family, writeCategory);
        try c.histogram(w, "Role of the programs with no same-family signature", active_only, .family, writeRole);
        try w.writeAll("\n");
    }

    const LabelFn = *const fn (*Io.Writer, Program) Io.Writer.Error!void;

    /// Programs counted by `label`, limited to those with no same-key signature at `level`.
    fn histogram(c: *const BytecodeCensus, w: *Io.Writer, heading: []const u8, active_only: bool, level: ?Level, label: LabelFn) !void {
        var arena: std.heap.ArenaAllocator = .init(c.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var counts: std.StringArrayHashMapUnmanaged(u32) = .empty;
        for (c.programs.items) |p| {
            if (active_only and !p.activeAt(engine_flevel)) continue;
            if (level) |l| if (c.matchOf(l, p).active != 0) continue;
            var aw: Io.Writer.Allocating = .init(a);
            try label(&aw.writer, p);
            const g = try counts.getOrPut(a, aw.written());
            if (!g.found_existing) g.value_ptr.* = 0;
            g.value_ptr.* += 1;
        }
        counts.sort(struct {
            keys: []const []const u8,
            pub fn lessThan(s: @This(), x: usize, y: usize) bool {
                return std.mem.order(u8, s.keys[x], s.keys[y]) == .lt;
            }
        }{ .keys = counts.keys() });
        try w.print("\n{s}:\n\n", .{heading});
        for (counts.keys(), counts.values()) |k, v| try w.print("- {s}: {d}\n", .{ k, v });
    }
};

/// `Platform.Category` of the name, the family's dotted parts before the last one.
fn writeCategory(w: *Io.Writer, p: Program) Io.Writer.Error!void {
    const family = ir.NameTokens.parse(stripped(p.name)).family;
    const dot = std.mem.lastIndexOfScalar(u8, family, '.') orelse return w.writeAll("(no category)");
    try w.writeAll(family[0..dot]);
}

fn writeRole(w: *Io.Writer, p: Program) Io.Writer.Error!void {
    try w.writeAll(@tagName(p.role()));
}

fn writeTarget(w: *Io.Writer, p: Program) Io.Writer.Error!void {
    try w.print("kind {d}, ", .{p.kind});
    const t = p.trigger orelse return w.writeAll("no trigger");
    if (t.target) |n| {
        if (n < target_names.len) try w.writeAll(target_names[n]) else try w.print("target {d}", .{n});
    } else try w.writeAll("no target");
    if (t.container) |cont| try w.print(" in {s}", .{cont});
}

fn writeTrigger(w: *Io.Writer, trigger: ?Trigger) !void {
    const t = trigger orelse return w.writeAll("none");
    if (t.target) |n| {
        if (n < target_names.len) try w.writeAll(target_names[n]) else try w.print("target {d}", .{n});
    } else try w.writeAll("no target");
    if (t.container) |cont| try w.print(" in {s}", .{cont});
    if (t.icon_group) try w.writeAll(", icon group");
    try w.print(", engine {d}-{d}, {d} subsigs", .{ t.engine_min, t.engine_max, t.subsigs });
}

fn writeImports(w: *Io.Writer, i: Imports) !void {
    try w.print("{d}", .{i.total});
    const flags = [_]struct { bool, []const u8 }{
        .{ i.setvirusname, "setvirusname" }, .{ i.write, "write" },    .{ i.extract_new, "extract_new" },
        .{ i.pdf, "pdf" },                   .{ i.pe, "pe" },          .{ i.disasm, "disasm" },
        .{ i.file_find, "file_find" },       .{ i.matchicon, "icon" }, .{ i.flevel, "flevel" },
        .{ i.dconf, "dconf" },
    };
    for (flags) |f| if (f[0]) try w.print(" {s}", .{f[1]});
}

fn extension(name: []const u8) []const u8 {
    const dot = std.mem.lastIndexOfScalar(u8, name, '.') orelse return "";
    return name[dot + 1 ..];
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) {
        std.debug.print("usage: bytecode-census <main.cvd> <daily.cvd> <bytecode.cvd>\n", .{});
        std.process.exit(2);
    }
    var census = BytecodeCensus.init(gpa);
    defer census.deinit();
    const cwd = std.Io.Dir.cwd();
    for (args[1..]) |path| try census.addContainer(io, cwd, path, .programs);
    try census.index();
    for (args[1..]) |path| try census.addContainer(io, cwd, path, .signatures);
    var out_buf: [64 * 1024]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    try census.render(&out.interface);
    try out.interface.flush();
}

// ---------------------------------------------------------------------------------------------
// Tests. The programs are synthetic: a header, a name line and an import table built with the
// encoder above, which is all the parser reads.

fn fixture(gpa: std.mem.Allocator, kind: u64, min: u64, max: u64, name_line: []const u8, apis: []const []const u8) ![]u8 {
    var aw: Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    try w.writeAll("ClamBC");
    for ([_]u64{ 7, 1700000000 }) |v| try encodeNumber(w, v);
    try encodeString(w, "someone");
    for ([_]u64{ 0, kind, min, max, 0 }) |v| try encodeNumber(w, v);
    try encodeString(w, "compiler-1");
    try w.writeAll("rest-of-header\n");
    try w.print("{s}\nTtypes\nE", .{name_line});
    try encodeNumber(w, apis.len);
    for (apis) |api| {
        try encodeNumber(w, 3);
        try encodeString(w, api);
    }
    try w.writeAll("\nGglobals\nA\n");
    return aw.toOwnedSlice();
}

test "decoder reads numbers and strings and rejects bad text" {
    var aw: Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    for ([_]u64{ 0, 1, 7, 15, 16, 256, 261, 1452691691, std.math.maxInt(u64) }) |v| try encodeNumber(&aw.writer, v);
    try encodeString(&aw.writer, "setvirusname");
    var d: Decoder = .{ .text = aw.written() };
    for ([_]u64{ 0, 1, 7, 15, 16, 256, 261, 1452691691, std.math.maxInt(u64) }) |v| try std.testing.expectEqual(v, try d.number());
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("setvirusname", try d.string(&buf));
    try std.testing.expectEqual(aw.written().len, d.pos);

    var bad: Decoder = .{ .text = "c`a" }; // three nibbles promised, two given
    try std.testing.expectError(error.BadEncoding, bad.number());
    var bad_char: Decoder = .{ .text = "bAa" };
    try std.testing.expectError(error.BadEncoding, bad_char.number());
    var too_long: Decoder = .{ .text = "|bpo" }; // 255 bytes promised
    try std.testing.expectError(error.BadEncoding, too_long.string(&buf));
}

test "parse a triggered program and a hook program" {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const logical = try fixture(gpa, 256, 56, 0, "BC.Win.Trojan.Example-12-0.{A,B};Engine:56-255,Container:CL_TYPE_PDF,Target:1;(0&1);EP+0:6060;*:4142", &.{ "read", "seek", "setvirusname" });
    defer gpa.free(logical);
    const p = try parseProgram(a, "1.cbc", logical);
    try std.testing.expectEqualStrings("BC.Win.Trojan.Example-12-0", p.name);
    try std.testing.expectEqual(@as(?u32, 2), p.variants);
    try std.testing.expectEqual(@as(u64, 256), p.kind);
    try std.testing.expectEqual(@as(u64, 56), p.flevel_min);
    try std.testing.expectEqual(@as(?u8, 1), p.trigger.?.target);
    try std.testing.expectEqualStrings("CL_TYPE_PDF", p.trigger.?.container.?);
    try std.testing.expectEqual(@as(u32, 2), p.trigger.?.subsigs);
    try std.testing.expectEqual(@as(u32, 3), p.imports.total);
    try std.testing.expectEqual(Role.detects, p.role());
    try std.testing.expect(p.activeAt(220));

    const hook = try fixture(gpa, 258, 0, 0, "BC.Pdf.Trojan.Example-3", &.{ "pdf_get_phase", "file_byteat" });
    defer gpa.free(hook);
    const h = try parseProgram(a, "2.cbc", hook);
    try std.testing.expectEqual(@as(?Trigger, null), h.trigger);
    try std.testing.expectEqual(@as(?u32, null), h.variants);
    try std.testing.expect(h.imports.pdf);
    try std.testing.expectEqual(Role.undetermined, h.role());

    // A program whose name line starts with `E` still finds the import table after it.
    const eicar = try fixture(gpa, 256, 0, 0, "Example-Signature.{};Engine:56-255,Target:0;0;0:4142", &.{ "write", "extract_new" });
    defer gpa.free(eicar);
    const e = try parseProgram(a, "3.cbc", eicar);
    try std.testing.expectEqual(Role.emits, e.role());
    try std.testing.expectEqual(@as(?u32, 0), e.variants);

    const retired = try fixture(gpa, 261, 110, 119, "BC.Unix.Packer.Example-9-2;Engine:110-119,Target:6;0;4142", &.{});
    defer gpa.free(retired);
    try std.testing.expect(!(try parseProgram(a, "4.cbc", retired)).activeAt(220));

    try std.testing.expectError(error.NotBytecode, parseProgram(a, "x.cbc", "not bytecode\n"));
}

test "keys by level" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("Win.Trojan.Example-12-0", key(.name, "BC.Win.Trojan.Example-12-0", &buf));
    try std.testing.expectEqualStrings("Win.Trojan.Example", key(.family, "BC.Win.Trojan.Example-12-0", &buf));
    try std.testing.expectEqualStrings("Win.Exploit.CVE_2010_0001", key(.family, "BC.Win.Exploit.CVE_2010_0001-2", &buf));
    try std.testing.expectEqualStrings("example", key(.token, "Unix.Malware.EXAMPLE-1", &buf));
    try std.testing.expectEqualStrings("Plain", key(.family, "Plain", &buf));
    try std.testing.expectEqualStrings("cve_2017_0147", key(.cve, "BC.Win.Exploit.Exe_With_CVE_2017_0147-6316126-2", &buf));
    try std.testing.expectEqualStrings("cve_2017_0147", key(.cve, "Win.Exploit.CVE_2017_0147-6331310-0", &buf));
    try std.testing.expectEqualStrings("cve_2012_0158", key(.cve, "Rtf.Exploit.cve-2012-0158-4", &buf));
    try std.testing.expectEqualStrings("", key(.cve, "Win.Trojan.Example-12-0", &buf));
    try std.testing.expectEqualStrings("", key(.cve, "Win.Exploit.CVE_17_0147-1", &buf));
}

test "matching counts loading signatures only" {
    const gpa = std.testing.allocator;
    var c = BytecodeCensus.init(gpa);
    defer c.deinit();
    const prog = try fixture(gpa, 256, 0, 0, "BC.Win.Trojan.Example-12-0;Engine:56-255,Target:1;0;4142", &.{"setvirusname"});
    defer gpa.free(prog);
    try c.addProgram("1.cbc", prog);
    const exploit = try fixture(gpa, 256, 0, 0, "BC.Win.Exploit.Exe_With_CVE_2017_0147-3-0;Engine:56-255,Target:1;0;4142", &.{ "setvirusname", "engine_functionality_level" });
    defer gpa.free(exploit);
    try c.addProgram("2.cbc", exploit);
    try filters.parseIgnore(gpa, "Win.Trojan.Example-99-0\n", &c.ignore_entries);
    try c.index();

    try c.addSignatureLine("hdb", "44d88612fea8a8f36de82e1278abb02f:68:Win.Trojan.Example-12-0");
    try c.addSignatureLine("ndb", "Win.Trojan.Example-50-0:1:*:41424344");
    try c.addSignatureLine("ndb", "Win.Trojan.Example-99-0:1:*:41424344"); // ignored
    try c.addSignatureLine("ndb", "Win.Trojan.Example-98-0:1:*:41424344:17:20"); // retired
    try c.addSignatureLine("ldb", "Unix.Malware.example-7-0;Engine:51-255,Target:6;0;41424344");
    try c.addSignatureLine("ldb", "Win.Trojan.Other-1-0;Engine:51-255,Target:1;0;4142??"); // unrelated
    try c.addSignatureLine("ldu", "PUA.Win.Packed.Example-5-0;Engine:51-255,Target:1;0;41424344"); // PUA, same token
    try c.addSignatureLine("ndb", "Win.Exploit.CVE_2017_0147-9-0:1:*:41424344"); // same CVE, other token

    const p = c.programs.items[0];
    try std.testing.expectEqual(@as(u64, 1), c.matchOf(.name, p).active);
    try std.testing.expectEqual(@as(u64, 2), c.matchOf(.family, p).active);
    try std.testing.expectEqual(@as(u64, 2), c.matchOf(.family, p).inactive);
    try std.testing.expectEqual(@as(u64, 4), c.matchOf(.token, p).active);
    try std.testing.expectEqual(@as(u64, 1), c.matchOf(.token, p).active_pua);
    try std.testing.expectEqual(@as(u64, 0), c.matchOf(.cve, p).active);
    const e = c.programs.items[1];
    try std.testing.expectEqual(@as(u64, 0), c.matchOf(.token, e).active);
    try std.testing.expectEqual(@as(u64, 1), c.matchOf(.cve, e).active);
    try std.testing.expect(e.imports.flevel);
    try std.testing.expectEqual(@as(u64, 8), c.signatures);
    try std.testing.expectEqual(@as(u64, 2), c.signatures_inactive);

    var aw: Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    try c.render(&aw.writer);
    const out = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, out, "| 1.cbc | BC.Win.Trojan.Example-12-0 | 7 | 256 | PE, engine 56-255, 1 subsigs | yes | 1 setvirusname | detects | 1 | 2 | 4 (PUA 1) | - |") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "| 2 setvirusname flevel | detects | - | - | - | 1 |") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "| token or cve | 0 | 0 | 0 |") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "- importing engine_functionality_level: 1, engine_dconf_level: 0") != null);
}
