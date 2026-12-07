//! zav-diff: the zav side of the differential suite against libclamav (and yara).
//!
//!   zav-diff check [ENGINE] [--tmp DIR] [--known FILE] [--fixtures DIR] CASES...
//!       Compile every signature of every case, scan every sample, and compare the verdicts with
//!       the expectations recorded from clamscan (`=>` in the case files). Differences listed in
//!       the known file are reported but do not fail; a listed difference that no longer occurs
//!       does fail, so the list stays exact. Exit 0 when everything agrees, 1 otherwise.
//!   zav-diff materialize --out DIR [--fixtures DIR] CASES...
//!       Write each case's databases and samples for clamscan: DIR/<case>/all.<ext> (every
//!       signature the case expects ClamAV to load), DIR/<case>/sig<N>.<ext> (one per signature)
//!       and DIR/<case>/s<N> (samples), plus DIR/<case>/manifest.
//!   zav-diff scan [ENGINE] [--tmp DIR] [--per-sig] --sigs FILE... -- PATH...
//!       Scan files with a database compiled from signature files and print clamscan's line
//!       format. --per-sig compiles every signature line on its own and reports all that match
//!       (clamscan --allmatch); the default reports the first detection. A file that cannot be
//!       read is reported with ERROR and scanned as empty. Exit 1 when anything was found, 3
//!       when stream-stress mode was not in effect (below), 0 otherwise.
//!   zav-diff members PATH...
//!       Report the format walk, object sizes, CRC32 values and notices as JSON lines.
//!
//! Case files hold the grammar (see tools/diff/README.md):
//!
//!   case NAME
//!   ndb Diff.Name:0:*:41?243        a signature (ndb ldb hdb hsb mdb msb imp ftm cdb fp sfp ign2 yara)
//!   ndb! Diff.Bad:0:*:4             a signature ClamAV refuses to load
//!   sample bin "A\x12C" => Diff.Name
//!   sample 40*"A" x"00 ff" => OK
//!   sample fixture(archive-stored.zip) => Diff.Cdb      a committed file from src/fmt/fixtures
//!
//! Scanning follows libclamav's per-object semantics: hashes, file typing with the database's
//! type magics (binary data with an HTML tag is HTML), the body stage over the raw bytes with the
//! file's target type, HTML only through its normalised forms (target 3), text also normalised
//! (target 7), and HandlerType re-scans. ENGINE picks the scan that applies them:
//!
//!   --engine pipeline   the scan pipeline (engine/scan.zig), the default: samples are scanned from memory
//!   --engine layer      the layer scan (engine/layerscan.zig), kept as a differential oracle
//!                       (`scanSource`), files as files (`scanFile`)
//!   --stream-stress     the pipeline with nothing held in scratch that can be mapped instead:
//!                       every sample is written to a file and every root file is mapped, and
//!                       every stream child (a decoder's output) is spilled to a file and mapped.
//!                       The run counts both and fails when it was not in effect: a root file
//!                       read rather than mapped (where files can be mapped guarded), or a
//!                       stream child decoded into scratch. `check` prints the counts on its
//!                       summary line, `scan` on stderr.
//!
//! ZAV_DIFF_ENGINE (layer or pipeline) and ZAV_DIFF_STREAM_STRESS=1 set the same defaults, so the
//! checkers that run zav-diff (yara_check.py, vba_check.py) run on either engine unchanged.
//! Each engine reports one detection per scan; `check` compiles one signature per database, so
//! that is all of them (clamscan --allmatch).
const std = @import("std");
const Io = std.Io;
const zav = @import("zav");

const bodyscan = zav.engine.bodyscan;
const hashscan = zav.engine.hashscan;
const vm = zav.match.verify_vm;
const logical = zav.match.logical;
const regex = zav.regex;

/// The 8 bytes `bin` stands for in a sample: enough NULs that libclamav calls the file binary
/// data (and not text, whose normalised form is scanned too).
pub const bin_marker = "\xde\xad\xbe\xef\x00\x00\x00\x00";

pub const Sig = struct {
    /// Database extension: ndb, ldb, yar, hdb, ...
    ext: []const u8,
    text: []const u8,
    /// ClamAV refuses to load it (written `ndb!`).
    rejected: bool,
    line: usize,

    /// The name clamscan prints for this signature (without `.UNOFFICIAL`).
    pub fn name(s: Sig, buf: []u8) []const u8 {
        if (std.mem.eql(u8, s.ext, "yar")) {
            // YARA rules print as YARA.<rule>.
            var it = std.mem.tokenizeAny(u8, s.text, " \t{");
            while (it.next()) |tok| {
                if (std.mem.eql(u8, tok, "rule")) {
                    const rule = it.next() orelse return "";
                    return std.fmt.bufPrint(buf, "YARA.{s}", .{std.mem.trimEnd(u8, rule, ":")}) catch "";
                }
            }
            return "";
        }
        const sep: []const u8 = if (std.mem.eql(u8, s.ext, "ldb") or std.mem.eql(u8, s.ext, "ldu")) ";" else ":";
        if (isHashExt(s.ext)) {
            // hash:size:name[:flevel]
            var it = std.mem.splitScalar(u8, s.text, ':');
            _ = it.next();
            _ = it.next();
            return it.next() orelse "";
        }
        return s.text[0 .. std.mem.indexOf(u8, s.text, sep) orelse s.text.len];
    }

    /// Signatures that shape the scan rather than detect (allowlists, type magic, ignore lists)
    /// go into every database of their case.
    pub fn isContext(s: Sig) bool {
        for ([_][]const u8{ "ftm", "fp", "sfp", "ign2" }) |e| if (std.mem.eql(u8, s.ext, e)) return true;
        return false;
    }
};

fn isHashExt(ext: []const u8) bool {
    for ([_][]const u8{ "hdb", "hsb", "mdb", "msb", "imp", "fp", "sfp" }) |e| if (std.mem.eql(u8, ext, e)) return true;
    return false;
}

pub const Sample = struct {
    bytes: []const u8,
    /// Expected names, sorted, or empty for OK.
    expect: []const []const u8,
    line: usize,
};

pub const Case = struct {
    name: []const u8,
    file: []const u8,
    /// When true, compile every accepted signature into one database and compare the single first
    /// reported detection (clamscan without `--allmatch`, P6.26 / #113).
    first: bool = false,
    sigs: std.ArrayList(Sig) = .empty,
    samples: std.ArrayList(Sample) = .empty,
};

pub const ParseError = error{ BadCase, OutOfMemory };

/// Parse case files. Everything is allocated in `arena`.
pub fn parseCases(arena: std.mem.Allocator, file: []const u8, text: []const u8, out: *std.ArrayList(Case), diag: *Diag, fx: *const Fixtures) ParseError!void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    var line_no: usize = 0;
    var current: ?*Case = null;
    var yara_buf: std.ArrayList(u8) = .empty;
    var yara_start: usize = 0;
    var in_yara = false;
    while (lines.next()) |raw| {
        line_no += 1;
        const line = std.mem.trim(u8, raw, " \t\r");
        if (in_yara) {
            if (std.mem.eql(u8, line, ">>")) {
                in_yara = false;
                try current.?.sigs.append(arena, .{ .ext = "yar", .text = try yara_buf.toOwnedSlice(arena), .rejected = false, .line = yara_start });
            } else {
                try yara_buf.appendSlice(arena, raw);
                try yara_buf.append(arena, '\n');
            }
            continue;
        }
        if (line.len == 0 or line[0] == '#') continue;
        const sp = std.mem.indexOfAny(u8, line, " \t") orelse line.len;
        const word = line[0..sp];
        const rest = std.mem.trim(u8, line[sp..], " \t");
        if (std.mem.eql(u8, word, "case")) {
            var it = std.mem.tokenizeAny(u8, rest, " \t");
            const name = it.next() orelse return diag.fail(file, line_no, "empty case name");
            var first = false;
            if (it.next()) |opt| {
                if (!std.mem.eql(u8, opt, "first") or it.next() != null) {
                    return diag.fail(file, line_no, "unknown case modifier");
                }
                first = true;
            }
            const c = try out.addOne(arena);
            c.* = .{ .name = name, .file = file, .first = first };
            current = c;
            continue;
        }
        const c = current orelse return diag.fail(file, line_no, "a signature or sample before the first case");
        if (std.mem.eql(u8, word, "sample")) {
            try c.samples.append(arena, try parseSampleWith(arena, rest, file, line_no, diag, fx));
            continue;
        }
        if (std.mem.eql(u8, word, "yara") and std.mem.eql(u8, rest, "<<")) {
            in_yara = true;
            yara_buf = .empty;
            yara_start = line_no;
            continue;
        }
        const rejected = word.len > 0 and word[word.len - 1] == '!';
        const kw = if (rejected) word[0 .. word.len - 1] else word;
        const ext: []const u8 = if (std.mem.eql(u8, kw, "yara")) "yar" else for ([_][]const u8{ "ndb", "ndu", "ldb", "ldu", "hdb", "hsb", "mdb", "msb", "imp", "ftm", "cdb", "fp", "sfp", "ign2" }) |e| {
            if (std.mem.eql(u8, kw, e)) break e;
        } else return diag.fail(file, line_no, "unknown directive");
        if (rest.len == 0) return diag.fail(file, line_no, "empty signature");
        try c.sigs.append(arena, .{ .ext = ext, .text = rest, .rejected = rejected, .line = line_no });
    }
    if (in_yara) return diag.fail(file, yara_start, "unterminated yara <<");
}

pub const Diag = struct {
    buf: [512]u8 = undefined,
    msg: []const u8 = "",

    fn fail(d: *Diag, file: []const u8, line: usize, what: []const u8) ParseError {
        d.msg = std.fmt.bufPrint(&d.buf, "{s}:{d}: {s}", .{ file, line, what }) catch what;
        return error.BadCase;
    }
};

/// Where `fixture(NAME)` sample terms read from: the committed format fixtures
/// (src/fmt/fixtures, relative to the working directory unless --fixtures says otherwise).
pub const Fixtures = struct {
    io: ?Io = null,
    path: []const u8 = default_fixtures,

    pub const default_fixtures = "src/fmt/fixtures";

    /// NAME.bin when it exists (the archive-, exe- and docs/ fixtures), else NAME (mail/*.eml).
    fn read(fx: *const Fixtures, arena: std.mem.Allocator, name: []const u8) ?[]const u8 {
        const io = fx.io orelse return null;
        if (name.len == 0 or name[0] == '/' or std.mem.indexOf(u8, name, "..") != null) return null;
        var dir = Io.Dir.cwd().openDir(io, fx.path, .{}) catch return null;
        defer dir.close(io);
        const with_bin = std.fmt.allocPrint(arena, "{s}.bin", .{name}) catch return null;
        for ([_][]const u8{ with_bin, name }) |sub| {
            return dir.readFileAlloc(io, sub, arena, .limited(64 * 1024 * 1024)) catch continue;
        }
        return null;
    }
};

fn parseSample(arena: std.mem.Allocator, text: []const u8, file: []const u8, line: usize, diag: *Diag) ParseError!Sample {
    return parseSampleWith(arena, text, file, line, diag, &.{});
}

fn parseSampleWith(arena: std.mem.Allocator, text: []const u8, file: []const u8, line: usize, diag: *Diag, fx: *const Fixtures) ParseError!Sample {
    const arrow = std.mem.lastIndexOf(u8, text, "=>") orelse return diag.fail(file, line, "sample without => expectation");
    var bytes: std.ArrayList(u8) = .empty;
    var p = std.mem.trim(u8, text[0..arrow], " \t");
    while (p.len > 0) {
        var count: usize = 1;
        // N*TERM
        var digits: usize = 0;
        while (digits < p.len and std.ascii.isDigit(p[digits])) digits += 1;
        if (digits > 0 and digits < p.len and p[digits] == '*') {
            count = std.fmt.parseInt(usize, p[0..digits], 10) catch return diag.fail(file, line, "bad repeat count");
            if (count > 64 * 1024 * 1024) return diag.fail(file, line, "repeat count too large");
            p = p[digits + 1 ..];
        }
        var term: std.ArrayList(u8) = .empty;
        if (std.mem.startsWith(u8, p, "fixture(")) {
            // fixture(NAME) or fixture(NAME, SKIP): a committed fixture file, without its
            // first SKIP bytes (the exe- fixtures start with fixtures.exe_prefix).
            const close = std.mem.indexOfScalar(u8, p, ')') orelse return diag.fail(file, line, "unterminated fixture(");
            const inner = p[8..close];
            const comma = std.mem.indexOfScalar(u8, inner, ',');
            const name = std.mem.trim(u8, inner[0 .. comma orelse inner.len], " \t");
            const skip = if (comma) |c| std.fmt.parseInt(usize, std.mem.trim(u8, inner[c + 1 ..], " \t"), 0) catch return diag.fail(file, line, "bad fixture skip") else 0;
            const data = fx.read(arena, name) orelse return diag.fail(file, line, "fixture not found (see --fixtures)");
            if (skip > data.len) return diag.fail(file, line, "fixture skip past its end");
            try term.appendSlice(arena, data[skip..]);
            p = p[close + 1 ..];
        } else if (std.mem.startsWith(u8, p, "bin")) {
            try term.appendSlice(arena, bin_marker);
            p = p[3..];
        } else if (std.mem.startsWith(u8, p, "pad(")) {
            // Zero bytes up to an absolute offset.
            const close = std.mem.indexOfScalar(u8, p, ')') orelse return diag.fail(file, line, "unterminated pad(");
            const to = std.fmt.parseInt(usize, p[4..close], 0) catch return diag.fail(file, line, "bad pad offset");
            if (to < bytes.items.len or to > 64 * 1024 * 1024) return diag.fail(file, line, "pad offset behind the sample or too large");
            try term.appendNTimes(arena, 0, to - bytes.items.len);
            p = p[close + 1 ..];
        } else if (std.mem.startsWith(u8, p, "elf")) {
            // An ELF64 x86_64 executable header block (0x140 bytes): .text at file 0x140 and
            // .data at 0x240, 0x100 bytes each, one PT_LOAD over the file, entry at 0x140.
            try term.appendSlice(arena, &elfHeader());
            p = p[3..];
        } else if (std.mem.startsWith(u8, p, "pe")) {
            // A PE32 header block (0x200 bytes), optionally with the entry point RVA: pe(0x1010).
            var ep: u32 = 0x1000;
            p = p[2..];
            if (p.len > 0 and p[0] == '(') {
                const close = std.mem.indexOfScalar(u8, p, ')') orelse return diag.fail(file, line, "unterminated pe(");
                ep = std.fmt.parseInt(u32, p[1..close], 0) catch return diag.fail(file, line, "bad pe entry point");
                p = p[close + 1 ..];
            }
            try term.appendSlice(arena, &peHeader(ep));
        } else if (p.len > 0 and (p[0] == '"' or (p[0] == 'x' and p.len > 1 and p[1] == '"'))) {
            const hex = p[0] == 'x';
            if (hex) p = p[1..];
            var i: usize = 1;
            while (i < p.len and p[i] != '"') : (i += 1) {
                if (p[i] == '\\') i += 1;
            }
            if (i >= p.len) return diag.fail(file, line, "unterminated string");
            const body = p[1..i];
            p = p[i + 1 ..];
            if (hex) {
                var nib: ?u8 = null;
                for (body) |ch| {
                    if (ch == ' ') continue;
                    const v = std.fmt.charToDigit(ch, 16) catch return diag.fail(file, line, "bad hex string");
                    if (nib) |hi| {
                        try term.append(arena, hi << 4 | v);
                        nib = null;
                    } else nib = v;
                }
                if (nib != null) return diag.fail(file, line, "odd hex string");
            } else {
                var j: usize = 0;
                while (j < body.len) : (j += 1) {
                    if (body[j] != '\\') {
                        try term.append(arena, body[j]);
                        continue;
                    }
                    j += 1;
                    if (j >= body.len) return diag.fail(file, line, "trailing backslash");
                    switch (body[j]) {
                        'x' => {
                            if (j + 2 >= body.len) return diag.fail(file, line, "short \\x escape");
                            const v = std.fmt.parseInt(u8, body[j + 1 .. j + 3], 16) catch return diag.fail(file, line, "bad \\x escape");
                            try term.append(arena, v);
                            j += 2;
                        },
                        '0' => try term.append(arena, 0),
                        'n' => try term.append(arena, '\n'),
                        'r' => try term.append(arena, '\r'),
                        't' => try term.append(arena, '\t'),
                        '\\', '"' => try term.append(arena, body[j]),
                        else => return diag.fail(file, line, "unknown escape"),
                    }
                }
            }
        } else return diag.fail(file, line, "bad sample term");
        for (0..count) |_| try bytes.appendSlice(arena, term.items);
        p = std.mem.trimStart(u8, p, " \t");
    }

    var names: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeAny(u8, text[arrow + 2 ..], " \t");
    while (it.next()) |tok| {
        if (std.mem.eql(u8, tok, "OK")) continue;
        try names.append(arena, tok);
    }
    std.mem.sort([]const u8, names.items, {}, lessString);
    return .{ .bytes = bytes.items, .expect = names.items, .line = line };
}

pub fn elfHeader() [0x140]u8 {
    var h: [0x140]u8 = @splat(0);
    @memcpy(h[0..4], "\x7fELF");
    h[4] = 2; // 64-bit
    h[5] = 1; // little-endian
    h[6] = 1;
    std.mem.writeInt(u16, h[16..18], 2, .little); // ET_EXEC
    std.mem.writeInt(u16, h[18..20], 62, .little); // x86_64
    std.mem.writeInt(u32, h[20..24], 1, .little);
    std.mem.writeInt(u64, h[24..32], 0x400140, .little); // entry
    std.mem.writeInt(u64, h[32..40], 0x40, .little); // phoff
    std.mem.writeInt(u64, h[40..48], 0x78, .little); // shoff
    std.mem.writeInt(u16, h[52..54], 64, .little);
    std.mem.writeInt(u16, h[54..56], 56, .little);
    std.mem.writeInt(u16, h[56..58], 1, .little);
    std.mem.writeInt(u16, h[58..60], 64, .little);
    std.mem.writeInt(u16, h[60..62], 3, .little);
    const ph = h[0x40..0x78];
    std.mem.writeInt(u32, ph[0..4], 1, .little); // PT_LOAD
    std.mem.writeInt(u32, ph[4..8], 5, .little); // R+X
    std.mem.writeInt(u64, ph[16..24], 0x400000, .little);
    std.mem.writeInt(u64, ph[24..32], 0x400000, .little);
    std.mem.writeInt(u64, ph[32..40], 0x340, .little);
    std.mem.writeInt(u64, ph[40..48], 0x340, .little);
    std.mem.writeInt(u64, ph[48..56], 0x1000, .little);
    for ([_][2]u64{ .{ 0x140, 6 }, .{ 0x240, 3 } }, 1..) |sec, i| {
        const sh = h[0x78 + 64 * i ..][0..64];
        std.mem.writeInt(u32, sh[4..8], 1, .little); // PROGBITS
        std.mem.writeInt(u64, sh[8..16], sec[1], .little); // flags
        std.mem.writeInt(u64, sh[16..24], 0x400000 + sec[0], .little);
        std.mem.writeInt(u64, sh[24..32], sec[0], .little);
        std.mem.writeInt(u64, sh[32..40], 0x100, .little);
        std.mem.writeInt(u64, sh[48..56], 16, .little);
    }
    return h;
}

/// A minimal, valid PE32 header: two sections, .text at file 0x200 (RVA 0x1000) and .data at
/// file 0x400 (RVA 0x2000), each 0x200 bytes, file alignment 0x200. The caller supplies the
/// section bytes, so a complete file is 0x600 bytes.
pub fn peHeader(ep: u32) [0x200]u8 {
    var h: [0x200]u8 = @splat(0);
    h[0] = 'M';
    h[1] = 'Z';
    std.mem.writeInt(u32, h[0x3c..][0..4], 0x40, .little);
    @memcpy(h[0x40..0x44], "PE\x00\x00");
    const coff = h[0x44..];
    std.mem.writeInt(u16, coff[0..2], 0x14c, .little); // i386
    std.mem.writeInt(u16, coff[2..4], 2, .little); // sections
    std.mem.writeInt(u16, coff[16..18], 0xe0, .little); // optional header size
    std.mem.writeInt(u16, coff[18..20], 0x0102, .little); // executable, 32-bit
    const opt = h[0x58..];
    std.mem.writeInt(u16, opt[0..2], 0x10b, .little);
    std.mem.writeInt(u32, opt[4..8], 0x200, .little); // SizeOfCode
    std.mem.writeInt(u32, opt[8..12], 0x200, .little); // SizeOfInitializedData
    std.mem.writeInt(u32, opt[16..20], ep, .little);
    std.mem.writeInt(u32, opt[20..24], 0x1000, .little); // BaseOfCode
    std.mem.writeInt(u32, opt[24..28], 0x2000, .little); // BaseOfData
    std.mem.writeInt(u32, opt[28..32], 0x400000, .little); // ImageBase
    std.mem.writeInt(u32, opt[32..36], 0x1000, .little); // SectionAlignment
    std.mem.writeInt(u32, opt[36..40], 0x200, .little); // FileAlignment
    std.mem.writeInt(u16, opt[40..42], 4, .little); // OS version
    std.mem.writeInt(u16, opt[48..50], 4, .little); // subsystem version
    std.mem.writeInt(u32, opt[56..60], 0x3000, .little); // SizeOfImage
    std.mem.writeInt(u32, opt[60..64], 0x200, .little); // SizeOfHeaders
    std.mem.writeInt(u16, opt[68..70], 2, .little); // GUI
    std.mem.writeInt(u32, opt[72..76], 0x100000, .little);
    std.mem.writeInt(u32, opt[76..80], 0x1000, .little);
    std.mem.writeInt(u32, opt[80..84], 0x100000, .little);
    std.mem.writeInt(u32, opt[84..88], 0x1000, .little);
    std.mem.writeInt(u32, opt[92..96], 16, .little); // NumberOfRvaAndSizes
    const Sec = struct { name: []const u8, va: u32, raw: u32, flags: u32 };
    for ([_]Sec{
        .{ .name = ".text", .va = 0x1000, .raw = 0x200, .flags = 0x60000020 },
        .{ .name = ".data", .va = 0x2000, .raw = 0x400, .flags = 0xc0000040 },
    }, 0..) |sec, i| {
        const t = h[0x138 + 40 * i ..][0..40];
        @memcpy(t[0..sec.name.len], sec.name);
        std.mem.writeInt(u32, t[8..12], 0x200, .little); // VirtualSize
        std.mem.writeInt(u32, t[12..16], sec.va, .little);
        std.mem.writeInt(u32, t[16..20], 0x200, .little); // SizeOfRawData
        std.mem.writeInt(u32, t[20..24], sec.raw, .little);
        std.mem.writeInt(u32, t[36..40], sec.flags, .little);
    }
    return h;
}

fn lessString(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

// Scanning ---------------------------------------------------------------------------------------

/// One compiled database, and the per-worker scanners: the layer scan
/// (engine/layerscan.zig) and the scan pipeline (engine/scan.zig).
pub const Engine = zav.engine.layerscan.Engine;
pub const Result = zav.engine.layerscan.Result;
pub const Scanner = zav.engine.layerscan.Scanner;
pub const Pipeline = zav.engine.scan.Pipeline;

/// Which scan zav-diff runs (see the header).
pub const Backend = struct {
    engine: Which = .pipeline,
    stream_stress: bool = false,

    pub const Which = enum { layer, pipeline };

    /// How reports name the backend: nothing for the scan pipeline, the default.
    pub fn label(b: Backend) []const u8 {
        if (b.stream_stress) return " (pipeline, stream-stress)";
        return if (b.engine == .layer) " (layer)" else "";
    }

    /// The defaults from ZAV_DIFF_ENGINE and ZAV_DIFF_STREAM_STRESS. Stream-stress mode is the
    /// pipeline's: with ZAV_DIFF_ENGINE=layer it is refused.
    fn fromEnv(env: *const std.process.Environ.Map) error{BadEngine}!Backend {
        var b: Backend = .{};
        if (env.get("ZAV_DIFF_STREAM_STRESS")) |v| if (v.len > 0 and !std.mem.eql(u8, v, "0")) {
            b = .{ .engine = .pipeline, .stream_stress = true };
        };
        if (env.get("ZAV_DIFF_ENGINE")) |v| if (v.len > 0) {
            b.engine = std.meta.stringToEnum(Which, v) orelse return error.BadEngine;
        };
        if (b.stream_stress and b.engine != .pipeline) return error.BadEngine;
        return b;
    }

    /// Take `args[i.*]` (and its value) when it is an engine flag.
    fn flag(b: *Backend, args: []const []const u8, i: *usize) error{BadEngine}!bool {
        if (std.mem.eql(u8, args[i.*], "--engine") and i.* + 1 < args.len) {
            i.* += 1;
            b.engine = std.meta.stringToEnum(Which, args[i.*]) orelse return error.BadEngine;
            if (b.engine == .layer) b.stream_stress = false;
            return true;
        }
        if (std.mem.eql(u8, args[i.*], "--stream-stress")) {
            b.stream_stress = true;
            b.engine = .pipeline;
            return true;
        }
        return false;
    }
};

/// The verdict of a pipeline scan, as the layer scan gives one.
pub fn verdictOf(r: zav.engine.scan.Result) error{LimitedWithoutLimit}!Result {
    return switch (r.verdict) {
        .clean => .clean,
        .found => .{ .found = r.sig },
        .limited => .{ .limited = r.limitEvent() orelse return error.LimitedWithoutLimit },
    };
}

/// One backend's scanner, over one database at a time.
const Scans = struct {
    app: App,
    backend: Backend,
    /// Where stream-stress samples are written, and spills go.
    tmp: Io.Dir,
    scanner: ?*Scanner = null,
    /// Built for one database (`use`): its regex scratch is sized for that database.
    pipeline: ?*Pipeline = null,
    /// What stream-stress mode mapped and spilled, over the run.
    stress: Stress = .{},

    fn init(app: App, backend: Backend, tmp: Io.Dir) !Scans {
        return .{ .app = app, .backend = backend, .tmp = tmp, .scanner = if (backend.engine == .layer) try Scanner.init(app.gpa, app.io) else null };
    }

    fn deinit(s: *Scans) void {
        s.release();
        if (s.scanner) |sc| sc.deinit();
    }

    /// Scan with `engine` until `release`.
    fn use(s: *Scans, engine: *const Engine) !void {
        s.release();
        if (s.backend.engine != .pipeline) return;
        const p = try Pipeline.init(s.app.gpa, s.app.io, engine);
        p.spill_dir = s.tmp;
        if (s.backend.stream_stress) {
            p.file_in_memory_max = 0;
            p.memory_child_max = 0;
        }
        s.pipeline = p;
    }

    fn release(s: *Scans) void {
        if (s.pipeline) |p| p.deinit();
        s.pipeline = null;
    }

    /// Whether samples are scanned from the files `sampleName` names in `tmp`.
    fn fromFiles(s: *const Scans) bool {
        return s.backend.stream_stress;
    }

    /// Sample `n` (0-based): from memory, or in stream-stress mode from the file it was written
    /// to in `tmp`.
    fn sample(s: *Scans, engine: *Engine, data: []const u8, n: usize) !Result {
        if (s.scanner) |sc| return sc.scan(engine, data);
        var name_buf: [32]u8 = undefined;
        const name = sampleName(&name_buf, n);
        if (s.fromFiles()) return s.file(s.tmp, name);
        return verdictOf(s.pipeline.?.scanSource(.{ .memory = data }, name));
    }

    /// A file, through the pipeline.
    fn file(s: *Scans, dir: Io.Dir, path: []const u8) !Result {
        const f = try dir.openFile(s.app.io, path, .{});
        defer f.close(s.app.io);
        const stat = try f.stat(s.app.io);
        const p = s.pipeline.?;
        const r = p.scanFile(f, stat, std.fs.path.basename(path));
        if (s.backend.stream_stress) s.stress.add(stat.size, p);
        return verdictOf(r);
    }

    /// A target of `scan`, through the pipeline. One that cannot be opened or stat'ed now (it
    /// was removed or replaced since `scan` first looked) is reported as the first look reports
    /// one, and is unreadable from then on: clean, with what earlier databases found dropped.
    fn target(s: *Scans, dir: Io.Dir, path: []const u8, readable: *bool, found: *std.ArrayList([]const u8)) !Result {
        return s.file(dir, path) catch |e| switch (e) {
            error.LimitedWithoutLimit => e,
            else => {
                try s.app.out.print("{s}: {t} ERROR\n", .{ path, e });
                readable.* = false;
                found.clearRetainingCapacity();
                return .clean;
            },
        };
    }
};

/// What stream-stress mode did over a run, to show it was in effect: every root file of a byte
/// or more mapped, and no stream child decoded into scratch rather than spilled. Where files
/// cannot be mapped guarded (`fault.supported` false) roots are read, as the pipeline reads them
/// there, and only the children count.
const Stress = struct {
    roots: usize = 0,
    mapped: usize = 0,
    spilled: usize = 0,
    held: usize = 0,

    /// One root of `size` bytes, as the pipeline's counters left it.
    fn add(t: *Stress, size: u64, p: *const Pipeline) void {
        if (size > 0) {
            t.roots += 1;
            if (p.probe.root_mapped) t.mapped += 1;
        }
        t.spilled += p.walker.spills;
        t.held += p.probe.held;
    }

    fn inEffect(t: Stress) bool {
        return t.held == 0 and (t.mapped == t.roots or !zav.rt.fault.supported);
    }

    pub fn format(t: Stress, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("{d} of {d} root files mapped, {d} stream children spilled, {d} decoded into scratch", .{ t.mapped, t.roots, t.spilled, t.held });
    }
};

fn sampleName(buf: []u8, n: usize) []const u8 {
    return std.fmt.bufPrint(buf, "sample{d}", .{n + 1}) catch unreachable;
}

// Commands ---------------------------------------------------------------------------------------

const App = struct {
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    err: *Io.Writer,
    env: *const std.process.Environ.Map,
};

pub fn main(init: std.process.Init) !u8 {
    var out_buf: [16 * 1024]u8 = undefined;
    var out = Io.File.stdout().writerStreaming(init.io, &out_buf);
    var err_buf: [4096]u8 = undefined;
    var err = Io.File.stderr().writerStreaming(init.io, &err_buf);
    defer out.interface.flush() catch {};
    defer err.interface.flush() catch {};
    const app: App = .{ .gpa = init.gpa, .arena = init.arena.allocator(), .io = init.io, .out = &out.interface, .err = &err.interface, .env = init.environ_map };

    const args = try init.minimal.args.toSlice(app.arena);
    if (args.len < 2) return usage(app);
    const cmd = args[1];
    const rest = args[2..];
    if (std.mem.eql(u8, cmd, "check")) return check(app, rest);
    if (std.mem.eql(u8, cmd, "materialize")) return materialize(app, rest);
    if (std.mem.eql(u8, cmd, "scan")) return scanCmd(app, rest);
    if (std.mem.eql(u8, cmd, "rejects")) return rejects(app, rest);
    if (std.mem.eql(u8, cmd, "info")) return infoCmd(app, rest);
    if (std.mem.eql(u8, cmd, "normalize")) return normalizeCmd(app, rest);
    if (std.mem.eql(u8, cmd, "types")) return typesCmd(app, rest);
    if (std.mem.eql(u8, cmd, "vba")) return vbaCmd(app, rest);
    if (std.mem.eql(u8, cmd, "members")) return membersCmd(app, rest);
    if (std.mem.eql(u8, cmd, "roundtrip")) return roundtripCmd(app, rest);
    return usage(app);
}

fn usage(app: App) !u8 {
    try app.err.writeAll(
        \\usage: zav-diff check [ENGINE] [--tmp DIR] [--known FILE] [--fixtures DIR] CASES...
        \\       zav-diff materialize --out DIR [--fixtures DIR] CASES...
        \\       zav-diff scan [ENGINE] [--tmp DIR] [--per-sig] --sigs FILE... -- PATH...
        \\       zav-diff rejects FILE...
        \\       zav-diff members PATH...
        \\ENGINE: --engine layer|pipeline, --stream-stress (the pipeline; default from
        \\        ZAV_DIFF_ENGINE and ZAV_DIFF_STREAM_STRESS=1)
        \\
    );
    return 2;
}

fn loadCases(app: App, paths: []const []const u8, fixtures_path: []const u8) !std.ArrayList(Case) {
    const fx: Fixtures = .{ .io = app.io, .path = fixtures_path };
    var cases: std.ArrayList(Case) = .empty;
    // A directory stands for the .case files in it, in name order.
    var files: std.ArrayList([]const u8) = .empty;
    for (paths) |path| {
        var dir = Io.Dir.cwd().openDir(app.io, path, .{ .iterate = true }) catch {
            try files.append(app.arena, path);
            continue;
        };
        defer dir.close(app.io);
        const first = files.items.len;
        var it = dir.iterate();
        while (try it.next(app.io)) |entry| {
            if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, ".case")) continue;
            try files.append(app.arena, try std.fs.path.join(app.arena, &.{ path, entry.name }));
        }
        std.mem.sort([]const u8, files.items[first..], {}, lessString);
    }
    for (files.items) |path| {
        const text = try Io.Dir.cwd().readFileAlloc(app.io, path, app.arena, .limited(64 * 1024 * 1024));
        var diag: Diag = .{};
        parseCases(app.arena, path, text, &cases, &diag, &fx) catch |e| {
            try app.err.print("zav-diff: {s}\n", .{diag.msg});
            return e;
        };
    }
    // Case names must be unique: they key the known-differences list and the output directories.
    for (cases.items, 0..) |a, i| for (cases.items[i + 1 ..]) |b| {
        if (std.mem.eql(u8, a.name, b.name)) {
            try app.err.print("zav-diff: duplicate case {s} ({s}, {s})\n", .{ a.name, a.file, b.file });
            return error.BadCase;
        }
    };
    return cases;
}

fn dbFileName(buf: []u8, base: []const u8, ext: []const u8) []const u8 {
    return std.fmt.bufPrint(buf, "{s}.{s}", .{ base, ext }) catch unreachable;
}

const Compiled = struct {
    /// The compiler refused the signature (or skipped it: flevel, ignored).
    rejected: bool,
    path: []const u8,
};

/// Compile `sig` (plus the case's context signatures) into DIR/PATH.
fn compileSig(app: App, dir: Io.Dir, path: []const u8, case: Case, sig: ?Sig) !Compiled {
    var c = zav.compile.compiler.Compiler.init(app.gpa);
    defer c.deinit();
    var name_buf: [64]u8 = undefined;
    for (case.sigs.items) |ctx| {
        if (!ctx.isContext() or ctx.rejected) continue;
        if (sig) |s| if (s.line == ctx.line) continue;
        try addSigText(&c, &name_buf, ctx);
    }
    var rejected = false;
    if (sig) |s| {
        const before = c.rejected.items.len;
        try addSigText(&c, &name_buf, s);
        rejected = c.rejected.items.len != before;
    }
    // A signature skipped for its functionality level counts as loaded, as clamscan loads it
    // without an error and without the signature.
    _ = try c.write(app.io, dir, path, .{ .db_version = 1 });
    return .{ .rejected = rejected, .path = path };
}

/// Compile every accepted signature of `case` (context and detection) into one database for
/// single-detection (`first`) reporting-order checks.
fn compileAll(app: App, dir: Io.Dir, path: []const u8, case: Case) !void {
    var c = zav.compile.compiler.Compiler.init(app.gpa);
    defer c.deinit();
    var name_buf: [64]u8 = undefined;
    for (case.sigs.items) |s| {
        if (s.rejected) continue;
        try addSigText(&c, &name_buf, s);
    }
    _ = try c.write(app.io, dir, path, .{ .db_version = 1 });
}

fn addSigText(c: *zav.compile.compiler.Compiler, name_buf: []u8, s: Sig) !void {
    const text = if (std.mem.eql(u8, s.ext, "yar")) s.text else blk: {
        // One line, newline-terminated.
        break :blk s.text;
    };
    try c.addFile(dbFileName(name_buf, "case", s.ext), text);
}

const Known = struct {
    case: []const u8,
    sample: usize,
    /// zav's result as printed in reports: OK, names, LIMITED(event), REJECTS, LOADS.
    zav: []const u8,
    used: bool = false,
};

fn loadKnown(app: App, path: ?[]const u8) !std.ArrayList(Known) {
    var list: std.ArrayList(Known) = .empty;
    const p = path orelse return list;
    const text = try Io.Dir.cwd().readFileAlloc(app.io, p, app.arena, .limited(16 * 1024 * 1024));
    var lines = std.mem.splitScalar(u8, text, '\n');
    var n: usize = 0;
    while (lines.next()) |raw| {
        n += 1;
        const line = std.mem.trim(u8, raw[0 .. std.mem.indexOfScalar(u8, raw, '#') orelse raw.len], " \t\r");
        if (line.len == 0) continue;
        // CASE sN|sigN zav=RESULT
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const case = it.next() orelse continue;
        const which = it.next() orelse {
            try app.err.print("zav-diff: {s}:{d}: missing sample\n", .{ p, n });
            return error.BadKnown;
        };
        const result = std.mem.trim(u8, it.rest(), " \t");
        if (!std.mem.startsWith(u8, result, "zav=")) {
            try app.err.print("zav-diff: {s}:{d}: expected zav=RESULT\n", .{ p, n });
            return error.BadKnown;
        }
        const idx = if (std.mem.startsWith(u8, which, "sig"))
            1_000_000 + (std.fmt.parseInt(usize, which[3..], 10) catch return error.BadKnown)
        else if (std.mem.startsWith(u8, which, "s"))
            std.fmt.parseInt(usize, which[1..], 10) catch return error.BadKnown
        else
            return error.BadKnown;
        try list.append(app.arena, .{ .case = case, .sample = idx, .zav = result[4..] });
    }
    return list;
}

fn findKnown(known: []Known, case: []const u8, idx: usize) ?*Known {
    for (known) |*k| if (k.sample == idx and std.mem.eql(u8, k.case, case)) return k;
    return null;
}

fn check(app: App, args: []const []const u8) !u8 {
    var tmp_path: []const u8 = ".zav-diff-tmp";
    // --print: also write zav's own verdicts (`LOAD case sigN LOADS|REJECTS`, `RESULT case sN
    // names`) for every signature zav loads, for comparisons with other engines (yara).
    var print = false;
    // --refusals-known: a signature zav refuses with a reason counts as a known difference (for
    // cases generated from the databases, where the refusals are tallied by reason elsewhere).
    var refusals_known = false;
    var refused: usize = 0;
    var known_path: ?[]const u8 = null;
    var fixtures_path: []const u8 = Fixtures.default_fixtures;
    var paths: std.ArrayList([]const u8) = .empty;
    var backend = Backend.fromEnv(app.env) catch return usage(app);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (backend.flag(args, &i) catch return usage(app)) {
            continue;
        } else if (std.mem.eql(u8, args[i], "--tmp") and i + 1 < args.len) {
            i += 1;
            tmp_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--fixtures") and i + 1 < args.len) {
            i += 1;
            fixtures_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--known") and i + 1 < args.len) {
            i += 1;
            known_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--print")) {
            print = true;
        } else if (std.mem.eql(u8, args[i], "--refusals-known")) {
            refusals_known = true;
        } else try paths.append(app.arena, args[i]);
    }
    const cases = try loadCases(app, paths.items, fixtures_path);
    const known = try loadKnown(app, known_path);
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(app.io, tmp_path);
    var tmp = try cwd.openDir(app.io, tmp_path, .{});
    defer tmp.close(app.io);

    var scans = try Scans.init(app, backend, tmp);
    defer scans.deinit();

    var agree: usize = 0;
    var known_hits: usize = 0;
    var failures: usize = 0;
    var total: usize = 0;
    for (cases.items) |case| {
        // results[sample] = names zav found.
        const results = try app.arena.alloc(std.ArrayList([]const u8), case.samples.items.len);
        for (results) |*r| r.* = .empty;
        const own = try app.arena.alloc(std.ArrayList([]const u8), case.samples.items.len);
        for (own) |*r| r.* = .empty;
        // Signatures zav refuses as a listed known difference: their matches are left out of
        // the expectations, since the refusal is the difference.
        var excused: std.ArrayList([]const u8) = .empty;
        if (scans.fromFiles()) for (case.samples.items, 0..) |sample, n| {
            var name_buf: [32]u8 = undefined;
            try tmp.writeFile(app.io, .{ .sub_path = sampleName(&name_buf, n), .data = sample.bytes });
        };
        for (case.sigs.items, 0..) |sig, si| {
            if (sig.isContext() and !sig.rejected) continue;
            const compiled = try compileSig(app, tmp, "sig.zavdb", case, sig);
            var name_buf: [256]u8 = undefined;
            const sig_name = sig.name(&name_buf);
            // Load parity: ClamAV loads it exactly when zav compiles it.
            if (compiled.rejected != sig.rejected) {
                total += 1;
                const got: []const u8 = if (compiled.rejected) "REJECTS" else "LOADS";
                if (refusals_known and compiled.rejected) {
                    refused += 1;
                    known_hits += 1;
                    try excused.append(app.arena, try app.arena.dupe(u8, sig_name));
                } else if (findKnown(known.items, case.name, 1_000_000 + si + 1)) |k| {
                    k.used = true;
                    if (std.mem.eql(u8, k.zav, got)) {
                        known_hits += 1;
                        if (compiled.rejected) try excused.append(app.arena, try app.arena.dupe(u8, sig_name));
                    } else {
                        failures += 1;
                        try app.out.print("FAIL {s} sig{d} ({s}:{d}): known says zav={s}, zav {s}\n", .{ case.name, si + 1, case.file, sig.line, k.zav, got });
                    }
                } else {
                    failures += 1;
                    try app.out.print("FAIL {s} sig{d} ({s}:{d}): libclamav {s}, zav {s}: {s}\n", .{ case.name, si + 1, case.file, sig.line, if (sig.rejected) "rejects" else "loads", got, sig.text });
                }
            } else {
                total += 1;
                agree += 1;
                if (findKnown(known.items, case.name, 1_000_000 + si + 1)) |k| {
                    k.used = true;
                    failures += 1;
                    try app.out.print("FAIL {s} sig{d}: listed as a known difference, but zav now agrees\n", .{ case.name, si + 1 });
                }
            }
            if (print) try app.out.print("LOAD {s} sig{d} {s}\n", .{ case.name, si + 1, if (compiled.rejected) "REJECTS" else "LOADS" });
            if (case.first or compiled.rejected or (sig.rejected and !print)) continue;
            var engine = try Engine.open(app.gpa, app.io, tmp, compiled.path, .{ .allow_unsigned = true });
            // The clamscan runs it is compared with pass --detect-pua=yes (gate.py, clamav.py).
            engine.setDetectPua(true);
            defer engine.close(app.gpa);
            try scans.use(&engine);
            defer scans.release();
            for (case.samples.items, results, own, 0..) |sample, *r, *o, sample_no| {
                const name: ?[]const u8 = switch (try scans.sample(&engine, sample.bytes, sample_no)) {
                    .clean => null,
                    .found => try app.arena.dupe(u8, sig_name),
                    .limited => |ev| try std.fmt.allocPrint(app.arena, "LIMITED({t})", .{ev}),
                };
                const n = name orelse continue;
                try o.append(app.arena, n);
                if (!sig.rejected) try r.append(app.arena, n);
            }
        }
        if (case.first) {
            try compileAll(app, tmp, "all.zavdb", case);
            var engine = try Engine.open(app.gpa, app.io, tmp, "all.zavdb", .{ .allow_unsigned = true });
            engine.setDetectPua(true);
            defer engine.close(app.gpa);
            try scans.use(&engine);
            defer scans.release();
            const meta = engine.body.meta orelse engine.hashes.meta;
            var resolved_buf: [256]u8 = undefined;
            for (case.samples.items, results, own, 0..) |sample, *r, *o, sample_no| {
                const name: ?[]const u8 = switch (try scans.sample(&engine, sample.bytes, sample_no)) {
                    .clean => null,
                    .found => |id| try app.arena.dupe(u8, if (meta) |m| (m.name(id, &resolved_buf) catch "") else ""),
                    .limited => |ev| try std.fmt.allocPrint(app.arena, "LIMITED({t})", .{ev}),
                };
                const n = name orelse continue;
                try o.append(app.arena, n);
                try r.append(app.arena, n);
            }
        }
        if (print) for (own, 0..) |*o, n| {
            std.mem.sort([]const u8, o.items, {}, lessString);
            try app.out.print("RESULT {s} s{d} {s}\n", .{ case.name, n + 1, try joinResult(app.arena, o.items) });
        };
        for (case.samples.items, results, 0..) |sample, *r, n| {
            total += 1;
            std.mem.sort([]const u8, r.items, {}, lessString);
            const got = try joinResult(app.arena, r.items);
            var expect: std.ArrayList([]const u8) = .empty;
            for (sample.expect) |name| {
                for (excused.items) |e| {
                    if (std.mem.eql(u8, e, name)) break;
                } else try expect.append(app.arena, name);
            }
            const want = try joinResult(app.arena, expect.items);
            const same = std.mem.eql(u8, got, want);
            const k = findKnown(known.items, case.name, n + 1);
            if (k) |kk| kk.used = true;
            if (same) {
                agree += 1;
                if (k != null) {
                    failures += 1;
                    try app.out.print("FAIL {s} s{d}: listed as a known difference, but zav now agrees ({s})\n", .{ case.name, n + 1, got });
                }
            } else if (k != null and std.mem.eql(u8, k.?.zav, got)) {
                known_hits += 1;
            } else {
                failures += 1;
                try app.out.print("FAIL {s} s{d} ({s}:{d}): libclamav {s}, zav {s}\n", .{ case.name, n + 1, case.file, sample.line, want, got });
            }
        }
    }
    for (known.items) |k| if (!k.used) {
        failures += 1;
        try app.out.print("FAIL known difference {s} {d} matches no case or sample\n", .{ k.case, k.sample });
    };
    if (backend.stream_stress and !scans.stress.inEffect()) {
        failures += 1;
        try app.out.print("FAIL stream-stress mode was not in effect: {f}\n", .{scans.stress});
    }
    try app.out.print("zav-diff{s}: {d} cases, {d} checks: {d} agree, {d} known differences ({d} signatures zav refuses), {d} failures", .{ backend.label(), cases.items.len, total, agree, known_hits, refused, failures });
    if (backend.stream_stress) try app.out.print("; {f}", .{scans.stress});
    try app.out.writeAll("\n");
    return if (failures == 0) 0 else 1;
}

fn joinResult(arena: std.mem.Allocator, names: []const []const u8) ![]const u8 {
    if (names.len == 0) return "OK";
    // Dedupe (clamscan --allmatch can print a name twice).
    var out: std.ArrayList(u8) = .empty;
    var last: []const u8 = "";
    for (names) |n| {
        if (std.mem.eql(u8, n, last)) continue;
        if (out.items.len > 0) try out.append(arena, ' ');
        try out.appendSlice(arena, n);
        last = n;
    }
    return out.items;
}

fn materialize(app: App, args: []const []const u8) !u8 {
    var out_path: ?[]const u8 = null;
    var fixtures_path: []const u8 = Fixtures.default_fixtures;
    var paths: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            out_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--fixtures") and i + 1 < args.len) {
            i += 1;
            fixtures_path = args[i];
        } else try paths.append(app.arena, args[i]);
    }
    const root_path = out_path orelse return usage(app);
    const cases = try loadCases(app, paths.items, fixtures_path);
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(app.io, root_path);
    var root = try cwd.openDir(app.io, root_path, .{});
    defer root.close(app.io);
    var index: std.ArrayList(u8) = .empty;
    for (cases.items) |case| {
        try root.createDirPath(app.io, case.name);
        var dir = try root.openDir(app.io, case.name, .{});
        defer dir.close(app.io);
        // all.<ext>: every signature ClamAV should load, grouped by extension.
        var exts: std.ArrayList([]const u8) = .empty;
        for (case.sigs.items) |s| {
            for (exts.items) |e| {
                if (std.mem.eql(u8, e, s.ext)) break;
            } else try exts.append(app.arena, s.ext);
        }
        var manifest: std.ArrayList(u8) = .empty;
        if (case.first) try manifest.appendSlice(app.arena, "mode first\n");
        var name_buf: [64]u8 = undefined;
        for (exts.items) |ext| {
            var text: std.ArrayList(u8) = .empty;
            for (case.sigs.items) |s| {
                if (s.rejected or !std.mem.eql(u8, s.ext, ext)) continue;
                try text.appendSlice(app.arena, s.text);
                if (text.items.len > 0 and text.items[text.items.len - 1] != '\n') try text.append(app.arena, '\n');
            }
            if (text.items.len == 0) continue;
            const fname = dbFileName(&name_buf, "all", ext);
            try dir.writeFile(app.io, .{ .sub_path = fname, .data = text.items });
            try manifest.print(app.arena, "db {s}\n", .{fname});
        }
        for (case.sigs.items, 0..) |s, n| {
            var base_buf: [32]u8 = undefined;
            const base = try std.fmt.bufPrint(&base_buf, "sig{d}", .{n + 1});
            const fname = dbFileName(&name_buf, base, s.ext);
            const data = if (s.text.len > 0 and s.text[s.text.len - 1] == '\n') s.text else try std.fmt.allocPrint(app.arena, "{s}\n", .{s.text});
            try dir.writeFile(app.io, .{ .sub_path = fname, .data = data });
            var sig_name_buf: [256]u8 = undefined;
            try manifest.print(app.arena, "sig {d} {s} {d} {s} {s}\n", .{ n + 1, fname, s.line, if (s.rejected) "rejects" else "loads", s.name(&sig_name_buf) });
        }
        for (case.samples.items, 0..) |sample, n| {
            var sname_buf: [32]u8 = undefined;
            const sname = try std.fmt.bufPrint(&sname_buf, "s{d}", .{n + 1});
            try dir.writeFile(app.io, .{ .sub_path = sname, .data = sample.bytes });
            try manifest.print(app.arena, "sample {d} {s} {d} {s}\n", .{ n + 1, sname, sample.line, try joinResult(app.arena, sample.expect) });
        }
        try dir.writeFile(app.io, .{ .sub_path = "manifest", .data = manifest.items });
        try index.print(app.arena, "{s}\t{s}\n", .{ case.name, case.file });
    }
    try root.writeFile(app.io, .{ .sub_path = "cases", .data = index.items });
    try app.out.print("zav-diff: wrote {d} cases to {s}\n", .{ cases.items.len, root_path });
    return 0;
}

/// `roundtrip FILE...`: parse every hex body of the .ndb/.ndu and .ldb/.ldu files (logical
/// subsigs without their offset and modifiers) and print it back; the text must come back as
/// written, modulo letter case and whitespace (P4.01). Prints each difference, then the counts.
fn roundtripCmd(app: App, args: []const []const u8) !u8 {
    var bodies: usize = 0;
    var same: usize = 0;
    var refused: usize = 0;
    var differ: usize = 0;
    for (args) |path| {
        const text = try Io.Dir.cwd().readFileAlloc(app.io, path, app.arena, .limited(1 << 30));
        const ext = std.fs.path.extension(path);
        const is_ldb = std.mem.eql(u8, ext, ".ldb") or std.mem.eql(u8, ext, ".ldu");
        var lines = std.mem.splitScalar(u8, text, '\n');
        var line_no: usize = 0;
        while (lines.next()) |raw| {
            line_no += 1;
            const line = std.mem.trimEnd(u8, raw, "\r");
            if (line.len == 0 or line[0] == '#') continue;
            var arena_state = std.heap.ArenaAllocator.init(app.gpa);
            defer arena_state.deinit();
            const a = arena_state.allocator();
            var fields = std.mem.splitScalar(u8, line, if (is_ldb) ';' else ':');
            var i: usize = 0;
            while (fields.next()) |f| : (i += 1) {
                var body = f;
                var options: zav.compile.hexsig.Options = .{ .literal_pairs = true };
                if (is_ldb) {
                    // (A ';' inside a PCRE subsig splits it here; its pieces are skipped.)
                    if (i < 3 or f.len == 0 or std.mem.indexOfScalar(u8, f, '/') != null or std.mem.indexOfScalar(u8, f, '#') != null or std.mem.startsWith(u8, f, "${")) continue;
                    if (std.mem.lastIndexOf(u8, body, "::")) |m| {
                        const mods = zav.compile.hexsig.parseModifiers(body[m + 2 ..]) catch zav.compile.ir.Modifiers{};
                        options = zav.compile.hexsig.clamavOptions(mods);
                        body = body[0..m];
                    }
                    if (std.mem.lastIndexOfScalar(u8, body, ':')) |c| body = body[c + 1 ..];
                } else if (i != 3) continue;
                bodies += 1;
                var diag: zav.compile.hexsig.Diag = .{};
                const pattern = zav.compile.hexsig.parseWith(a, body, &diag, options) catch |e| {
                    refused += 1;
                    try app.out.print("{s}:{d}: refused ({t} at {d}): {s}\n", .{ path, line_no, e, diag.pos, body[0..@min(body.len, 200)] });
                    continue;
                };
                var buf: std.Io.Writer.Allocating = .init(a);
                try zav.compile.hexsig.format(pattern, &buf.writer);
                const printed = buf.written();
                if (equalLoose(printed, body)) {
                    same += 1;
                } else {
                    differ += 1;
                    try app.out.print("{s}:{d}: {s}\n    printed {s}\n", .{ path, line_no, body, printed });
                }
            }
        }
    }
    try app.out.print("zav-diff roundtrip: {d} bodies, {d} print back as written, {d} differ, {d} refused\n", .{ bodies, same, differ, refused });
    return if (differ == 0) 0 else 1;
}

fn equalLoose(a: []const u8, b: []const u8) bool {
    var i: usize = 0;
    var j: usize = 0;
    while (true) {
        while (i < a.len and (a[i] == ' ' or a[i] == '\t')) i += 1;
        while (j < b.len and (b[j] == ' ' or b[j] == '\t')) j += 1;
        if (i == a.len or j == b.len) return i == a.len and j == b.len;
        if (std.ascii.toLower(a[i]) != std.ascii.toLower(b[j])) return false;
        i += 1;
        j += 1;
    }
}

/// `normalize text|html|notags|js FILE`: zav's target-7 normalised text, or the target-3 forms
/// of an HTML file (libclamav's nocomment.html, notags.html and `javascript`), on stdout, for
/// comparison with libclamav's (tools/diff/norm.py).
fn normalizeCmd(app: App, args: []const []const u8) !u8 {
    if (args.len != 2) return usage(app);
    const data = try Io.Dir.cwd().readFileAlloc(app.io, args[1], app.arena, .limited(1 << 30));
    if (std.mem.eql(u8, args[0], "text")) {
        const out = try app.arena.alloc(u8, data.len);
        // clamscan normalises in rounds that depend on the host page size (text_norm.Seams).
        var n: zav.fmt.text_norm.Normalizer = .{ .seams = .{ .pages = .{ .page = @intCast(std.heap.pageSize()) } } };
        try app.out.writeAll(out[0..n.feed(data, out)]);
        return 0;
    }
    const Sink = struct {
        list: std.ArrayList(u8) = .empty,
        arena: std.mem.Allocator,
        fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.list.appendSlice(self.arena, bytes) catch return error.Stop;
        }
    };
    var sink: Sink = .{ .arena = app.arena };
    const writer: zav.fmt.html_norm.Output = .{ .ctx = &sink, .write = Sink.write };
    var js: zav.engine.layerscan.JavascriptFile = .{ .out = writer };
    var outputs: zav.fmt.html_norm.Outputs = .{};
    if (std.mem.eql(u8, args[0], "html")) {
        outputs.nocomment = writer;
    } else if (std.mem.eql(u8, args[0], "notags")) {
        outputs.notags = writer;
    } else if (std.mem.eql(u8, args[0], "js")) {
        outputs.scripts = js.pieces();
    } else if (std.mem.eql(u8, args[0], "datauri")) {
        // Each data URI file, followed by a separator line.
        const P = struct {
            fn begin(_: *anyopaque) error{Stop}!void {}
            fn piece(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
                return Sink.write(ctx, bytes);
            }
            fn end(ctx: *anyopaque) error{Stop}!void {
                return Sink.write(ctx, "\n--zav-datauri--\n");
            }
        };
        outputs.data_uris = .{ .ctx = &sink, .begin = P.begin, .data = P.piece, .end = P.end };
    } else return usage(app);
    const norm = try app.arena.create(zav.fmt.html_norm.Normalizer);
    norm.* = .init(outputs);
    norm.feed(data) catch {};
    norm.finish() catch {};
    try app.out.writeAll(sink.list.items);
    return 0;
}

/// `types [--tmp DIR] FTM... -- PATH...` (files or directories): the CL_TYPE_* libclamav's file typing gives each file
/// (`Engine.fileType`) with the type magics in FTM, one `NAME<TAB>TYPE` line per file (NAME is
/// the base name, as clamscan's JSON metadata names it). For tools/diff/ftm_check.py.
fn typesCmd(app: App, args: []const []const u8) !u8 {
    var tmp_path: []const u8 = ".zav-diff-tmp";
    var ftms: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--tmp") and i + 1 < args.len) {
            i += 1;
            tmp_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--")) {
            i += 1;
            break;
        } else try ftms.append(app.arena, args[i]);
    }
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(app.io, tmp_path);
    var tmp = try cwd.openDir(app.io, tmp_path, .{});
    defer tmp.close(app.io);
    var c = zav.compile.compiler.Compiler.init(app.gpa);
    defer c.deinit();
    for (ftms.items) |f| try c.addFile(std.fs.path.basename(f), try cwd.readFileAlloc(app.io, f, app.arena, .limited(1 << 26)));
    _ = try c.write(app.io, tmp, "types.zavdb", .{ .db_version = 1 });
    var engine = try Engine.open(app.gpa, app.io, tmp, "types.zavdb", .{ .allow_unsigned = true });
    // The clamscan runs it is compared with pass --detect-pua=yes (gate.py, clamav.py).
    engine.setDetectPua(true);
    defer engine.close(app.gpa);
    var name_buf: [64]u8 = undefined;
    // Directories stand for the files directly in them.
    var paths: std.ArrayList([]const u8) = .empty;
    for (args[i..]) |path| {
        var dir = cwd.openDir(app.io, path, .{ .iterate = true }) catch {
            try paths.append(app.arena, path);
            continue;
        };
        defer dir.close(app.io);
        var it = dir.iterate();
        const first = paths.items.len;
        while (try it.next(app.io)) |entry| if (entry.kind == .file) try paths.append(app.arena, try std.fs.path.join(app.arena, &.{ path, entry.name }));
        std.mem.sort([]const u8, paths.items[first..], {}, lessString);
    }
    for (paths.items) |path| {
        const data = cwd.readFileAlloc(app.io, path, app.gpa, .limited(1 << 30)) catch continue;
        defer app.gpa.free(data);
        const t = engine.fileType(data) orelse .binary_data;
        try app.out.print("{s}\t{s}\n", .{ std.fs.path.basename(path), t.name(&name_buf) catch "?" });
    }
    return 0;
}

/// `vba FILE...`: the VBA module sources zav's OLE2 parser extracts (the walker's `macro/<name>`
/// children), one `FILE<TAB>STREAM<TAB>HEX` line per module, STREAM as olevba names it
/// (`Macros/VBA/Module1`). For tools/diff/vba_check.py.
fn vbaCmd(app: App, args: []const []const u8) !u8 {
    const engine = zav.engine;
    const Collect = struct {
        gpa: std.mem.Allocator,
        current: ?std.ArrayList(u8) = null,
        path: []const u8 = "",
        out: *Io.Writer,
        file: []const u8,

        fn visitor(c: *@This()) engine.container.Visitor {
            return .{ .ptr = c, .vtable = &.{ .enter = enter, .data = data, .leave = leave, .notice = notice } };
        }
        fn isMacro(obj: *const engine.container.Object) bool {
            return obj.kind == .script and std.mem.startsWith(u8, obj.name, "macro/");
        }
        fn enter(ptr: *anyopaque, obj: *const engine.container.Object) error{Stop}!void {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            if (!isMacro(obj)) return;
            c.current = .empty;
            c.path = c.gpa.dupe(u8, obj.path) catch return error.Stop;
        }
        fn data(ptr: *anyopaque, obj: *const engine.container.Object, bytes: []const u8) error{Stop}!void {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            if (!isMacro(obj)) return;
            if (c.current) |*l| l.appendSlice(c.gpa, bytes) catch return error.Stop;
        }
        fn leave(ptr: *anyopaque, obj: *const engine.container.Object) void {
            const c: *@This() = @ptrCast(@alignCast(ptr));
            if (!isMacro(obj)) return;
            var l = c.current orelse return;
            defer l.deinit(c.gpa);
            defer c.gpa.free(c.path);
            c.current = null;
            // "<file>/Macros/VBA/macro/Module1" is olevba's "Macros/VBA/Module1".
            var rel = c.path;
            if (std.mem.indexOfScalar(u8, rel, '/')) |i| rel = rel[i + 1 ..];
            const cut = std.mem.lastIndexOf(u8, rel, "macro/") orelse return;
            c.out.print("{s}\t{s}{s}\t", .{ c.file, rel[0..cut], rel[cut + "macro/".len ..] }) catch return;
            for (l.items) |b| c.out.print("{x:0>2}", .{b}) catch return;
            c.out.writeAll("\n") catch return;
        }
        fn notice(_: *anyopaque, _: engine.container.Notice) void {}
    };
    var scratch = try engine.scratch.Scratch.init(256 * 1024 * 1024);
    defer scratch.deinit();
    var budget = engine.budget.Budget.init(64 * 1024 * 1024);
    const cwd = Io.Dir.cwd();
    for (args) |path| {
        const bytes = cwd.readFileAlloc(app.io, path, app.gpa, .limited(1 << 30)) catch continue;
        defer app.gpa.free(bytes);
        var tracker = engine.limits.Tracker.init(.{});
        var c: Collect = .{ .gpa = app.gpa, .out = app.out, .file = path };
        var w: engine.container.Walker = .{
            .io = app.io,
            .scratch = &scratch,
            .tracker = &tracker,
            .budget = &budget,
            .spill_dir = cwd,
            .visitor = c.visitor(),
            .parse = zav.fmt.scan.parse,
        };
        w.scan(.{ .memory = bytes }, std.fs.path.basename(path)) catch {};
        scratch.reset();
    }
    return 0;
}

/// Walk each positional source with the scanner's normal limits. Keep notices beside the
/// checksums so a partial extraction cannot be mistaken for a clean, complete comparison.
fn membersCmd(app: App, paths: []const []const u8) !u8 {
    if (paths.len == 0) return usage(app);
    const engine = zav.engine;
    const cwd = Io.Dir.cwd();
    var scratch = try engine.scratch.Scratch.init(engine.scratch.default_reservation);
    defer scratch.deinit();
    var budget = engine.budget.Budget.init(64 * 1024 * 1024);
    for (paths) |path| {
        const file = try cwd.openFile(app.io, path, .{});
        defer file.close(app.io);
        const size = (try file.stat(app.io)).size;
        var tracker = engine.limits.Tracker.init(.{});
        var rec: engine.container.Recorder = .{ .gpa = app.gpa };
        defer rec.deinit();
        var walker: engine.container.Walker = .{
            .io = app.io,
            .scratch = &scratch,
            .tracker = &tracker,
            .budget = &budget,
            .spill_dir = cwd,
            .visitor = rec.visitor(),
            .parse = zav.fmt.scan.parse,
        };
        walker.scan(.{ .file = .{ .file = file, .len = size } }, std.fs.path.basename(path)) catch {};
        try std.json.Stringify.value(.{
            .input = path,
            .halt = walker.halt,
            .objects = rec.objects.items,
            .notices = rec.notices.items,
        }, .{}, app.out);
        try app.out.writeByte('\n');
        scratch.reset();
    }
    return 0;
}

/// What zav's format parsers say about executables, one line per file, tab-separated:
/// `PATH FORMAT EP SECTIONS MATCH_EP` where EP is the entry point file offset clamscan --debug
/// prints for the file (libclamav's, not the loader's; `-` for none),
/// SECTIONS is `offset+size,...` (PE: the loader-aligned raw ranges) and MATCH_EP is the entry
/// point EP-relative signatures resolve against, `-` for none or `unresolved` when libclamav
/// cannot read the headers and only absolute offsets resolve. A PE or ELF file whose headers
/// do not parse at all is `-` with no sections and `unresolved` too, as the layer scan treats
/// it; a Mach-O file that does not parse is `broken`. For tools/diff/formats.py and
/// tools/diff/offsets.py.
fn infoCmd(app: App, args: []const []const u8) !u8 {
    const scanner = try Scanner.init(app.gpa, app.io);
    defer scanner.deinit();
    for (args) |path| {
        const data = Io.Dir.cwd().readFileAlloc(app.io, path, app.arena, .limited(1 << 30)) catch |e| {
            try app.out.print("{s}\terror\t{t}\t\n", .{ path, e });
            continue;
        };
        const src: zav.engine.source.Source = .{ .memory = data };
        const format = zav.fmt.detect.detect(data[0..@min(data.len, zav.fmt.detect.head_len)]);
        var ep: ?u64 = null;
        var match_ep: ?u64 = null;
        var unresolved = false;
        var secs: std.ArrayList(u8) = .empty;
        var ok = true;
        switch (format) {
            .pe => if (zav.fmt.pe.parse(app.io, src, scanner.pe_sections)) |info| {
                // libclamav's entry point, which clamscan --debug prints too (not the loader's),
                // and prints none for headers it cannot read.
                match_ep = info.matchEntryPoint();
                ep = if (info.matchBroken()) null else match_ep;
                unresolved = info.matchBroken();
                for (info.sections) |sec| try secs.print(app.arena, "{d}+{d},", .{ sec.raw_off, sec.raw_size });
            } else |_| {
                unresolved = true;
            },
            .elf => if (zav.fmt.elf.parse(app.io, src, scanner.elf_segments, scanner.elf_sections)) |info| {
                match_ep = info.matchEntryPoint();
                // What clamscan --debug prints: libclamav's entry point (through any program
                // header's memory range), none without program headers, with e_entry 0 or with
                // a program header entry size it cannot read.
                ep = if (info.segments.len == 0 or info.entry == 0 or info.anomalies.bad_ph_entry_size) null else match_ep;
                unresolved = info.matchBroken();
                for (info.sections) |sec| try secs.print(app.arena, "{d}+{d},", .{ sec.offset, sec.size });
            } else |_| {
                unresolved = true;
            },
            .macho => if (zav.fmt.macho.parse(app.io, src, scanner.macho_segments, scanner.macho_sections)) |info| {
                ep = info.matchEntryPoint();
                match_ep = ep;
                for (info.sections) |sec| try secs.print(app.arena, "{d}+{d},", .{ sec.offset, sec.size });
            } else |_| {
                ok = false;
            },
            else => {},
        }
        if (!ok) {
            try app.out.print("{s}\t{t}\tbroken\t\t-\n", .{ path, format });
            continue;
        }
        try app.out.print("{s}\t{t}\t", .{ path, format });
        if (ep) |e| try app.out.print("{d}", .{e}) else try app.out.writeByte('-');
        try app.out.print("\t{s}\t", .{secs.items});
        if (unresolved) {
            try app.out.writeAll("unresolved\n");
        } else if (match_ep) |e| {
            try app.out.print("{d}\n", .{e});
        } else try app.out.writeAll("-\n");
    }
    return 0;
}

/// Every line of the given signature files the compiler refuses, with its reason and column:
/// `FILE:LINE:COLUMN: REASON: TEXT`. Exit 0 when nothing was refused.
fn rejects(app: App, args: []const []const u8) !u8 {
    var total: usize = 0;
    for (args) |path| {
        const text = try Io.Dir.cwd().readFileAlloc(app.io, path, app.arena, .limited(1 << 30));
        var c = zav.compile.compiler.Compiler.init(app.gpa);
        defer c.deinit();
        try c.addFile(std.fs.path.basename(path), text);
        if (c.rejected.items.len == 0) continue;
        var lines: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, text, '\n');
        while (it.next()) |line| try lines.append(app.arena, line);
        for (c.rejected.items) |r| {
            const line = if (r.line_number >= 1 and r.line_number <= lines.items.len) lines.items[r.line_number - 1] else "";
            try app.out.print("{s}:{d}:{d}: {t}: {s}\n", .{ path, r.line_number, r.column, r.reason, line });
        }
        total += c.rejected.items.len;
    }
    try app.err.print("zav-diff: {d} rejected\n", .{total});
    return if (total == 0) 0 else 1;
}

fn scanCmd(app: App, args: []const []const u8) !u8 {
    var tmp_path: []const u8 = ".zav-diff-tmp";
    var per_sig = false;
    var sig_files: std.ArrayList([]const u8) = .empty;
    var targets: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    var in_sigs = false;
    var in_targets = false;
    var backend = Backend.fromEnv(app.env) catch return usage(app);
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (in_targets) {
            // A directory stands for the files in it, in name order.
            var dir = Io.Dir.cwd().openDir(app.io, a, .{ .iterate = true }) catch {
                try targets.append(app.arena, a);
                continue;
            };
            defer dir.close(app.io);
            const first = targets.items.len;
            var it = dir.iterate();
            while (try it.next(app.io)) |entry| {
                if (entry.kind == .file) try targets.append(app.arena, try std.fs.path.join(app.arena, &.{ a, entry.name }));
            }
            std.mem.sort([]const u8, targets.items[first..], {}, lessString);
        } else if (std.mem.eql(u8, a, "--")) {
            in_targets = true;
        } else if (backend.flag(args, &i) catch return usage(app)) {
            continue;
        } else if (std.mem.eql(u8, a, "--tmp") and i + 1 < args.len) {
            i += 1;
            tmp_path = args[i];
        } else if (std.mem.eql(u8, a, "--per-sig")) {
            per_sig = true;
        } else if (std.mem.eql(u8, a, "--sigs")) {
            in_sigs = true;
        } else if (in_sigs) {
            try sig_files.append(app.arena, a);
        } else return usage(app);
    }
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(app.io, tmp_path);
    var tmp = try cwd.openDir(app.io, tmp_path, .{});
    defer tmp.close(app.io);
    var scans = try Scans.init(app, backend, tmp);
    defer scans.deinit();

    // Every signature as a (file name, line) pair; whole files when not per-sig.
    const Unit = struct { name: []const u8, text: []const u8 };
    var units: std.ArrayList(Unit) = .empty;
    // Ignore lists first: the compiler takes them before the signatures they name.
    std.mem.sort([]const u8, sig_files.items, {}, struct {
        fn ign(p: []const u8) bool {
            return std.mem.endsWith(u8, p, ".ign2") or std.mem.endsWith(u8, p, ".ign");
        }
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return ign(a) and !ign(b);
        }
    }.less);
    for (sig_files.items) |path| {
        const text = try cwd.readFileAlloc(app.io, path, app.arena, .limited(1 << 30));
        const base = std.fs.path.basename(path);
        if (!per_sig or std.mem.endsWith(u8, base, ".yar") or std.mem.endsWith(u8, base, ".yara")) {
            try units.append(app.arena, .{ .name = base, .text = text });
            continue;
        }
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            if (std.mem.trim(u8, line, " \r\t").len == 0) continue;
            try units.append(app.arena, .{ .name = base, .text = line });
        }
    }
    // The layer scan is given each file's bytes; the pipeline reads (or maps) the file itself.
    // A file that cannot be read is reported, then scanned as empty: clean.
    const datas = try app.arena.alloc([]const u8, targets.items.len);
    const readable = try app.arena.alloc(bool, targets.items.len);
    for (targets.items, datas, readable) |path, *d, *ok| {
        d.* = &.{};
        ok.* = false;
        const failed: ?anyerror = if (scans.scanner != null) blk: {
            d.* = cwd.readFileAlloc(app.io, path, app.arena, .limited(1 << 30)) catch |e| break :blk e;
            break :blk null;
        } else blk: {
            const f = cwd.openFile(app.io, path, .{}) catch |e| break :blk e;
            defer f.close(app.io);
            _ = f.stat(app.io) catch |e| break :blk e;
            break :blk null;
        };
        if (failed) |e| {
            try app.out.print("{s}: {t} ERROR\n", .{ path, e });
        } else ok.* = true;
    }
    const results = try app.arena.alloc(std.ArrayList([]const u8), targets.items.len);
    for (results) |*r| r.* = .empty;

    var group_start: usize = 0;
    while (group_start < units.items.len) {
        var c = zav.compile.compiler.Compiler.init(app.gpa);
        defer c.deinit();
        var group_end = group_start + 1;
        try c.addFile(units.items[group_start].name, units.items[group_start].text);
        if (!per_sig) {
            while (group_end < units.items.len) : (group_end += 1) try c.addFile(units.items[group_end].name, units.items[group_end].text);
        }
        group_start = group_end;
        const summary = try c.write(app.io, tmp, "scan.zavdb", .{ .db_version = 1 });
        if (summary.signatures == 0) continue;
        var engine = try Engine.open(app.gpa, app.io, tmp, "scan.zavdb", .{ .allow_unsigned = true });
        // The clamscan runs it is compared with pass --detect-pua=yes (gate.py, clamav.py).
        engine.setDetectPua(true);
        defer engine.close(app.gpa);
        try scans.use(&engine);
        defer scans.release();
        var name_buf: [512]u8 = undefined;
        for (targets.items, datas, readable, results) |path, data, *ok, *r| {
            const verdict: Result = if (scans.scanner) |sc|
                try sc.scan(&engine, data)
            else if (ok.*)
                try scans.target(cwd, path, ok, r)
            else
                .clean;
            switch (verdict) {
                .clean => {},
                .found => |sig| {
                    const name = if (engine.hashes.meta) |m| try m.name(sig, &name_buf) else "unknown";
                    try r.append(app.arena, try app.arena.dupe(u8, name));
                },
                .limited => |ev| try r.append(app.arena, try std.fmt.allocPrint(app.arena, "LIMITED({t})", .{ev})),
            }
        }
    }
    // Stream-stress mode that was not in effect is a failing exit of its own (2 is usage).
    const stressed = !backend.stream_stress or scans.stress.inEffect();
    if (backend.stream_stress) try app.err.print("zav-diff scan{s}: {f}{s}\n", .{ backend.label(), scans.stress, if (stressed) "" else ": not in effect" });
    var found = false;
    for (targets.items, results) |path, r| {
        if (r.items.len == 0) {
            try app.out.print("{s}: OK\n", .{path});
            continue;
        }
        for (r.items) |name| {
            if (std.mem.startsWith(u8, name, "LIMITED(")) {
                try app.out.print("{s}: {s}\n", .{ path, name });
            } else {
                found = true;
                try app.out.print("{s}: {s} FOUND\n", .{ path, name });
            }
        }
    }
    if (!stressed) return 3;
    return if (found) 1 else 0;
}

test "sample terms" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var diag: Diag = .{};
    const s = try parseSample(arena_state.allocator(), "bin \"A\\x12C\" 3*\"z\" x\"00 ff\" => B A", "t", 1, &diag);
    try std.testing.expectEqualSlices(u8, bin_marker ++ "A\x12Czzz\x00\xff", s.bytes);
    try std.testing.expectEqual(@as(usize, 2), s.expect.len);
    try std.testing.expectEqualStrings("A", s.expect[0]);
}

test "fixture sample terms read committed files, NAME.bin first, with an optional skip" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "archive-x.zip.bin", .data = "PK\x03\x04zip" });
    try tmp.dir.createDirPath(io, "mail");
    try tmp.dir.writeFile(io, .{ .sub_path = "mail/m.eml", .data = "From: a\r\n\r\nhi" });
    try tmp.dir.writeFile(io, .{ .sub_path = "exe-y.exe.bin", .data = "prefix\nMZ" });
    const fx: Fixtures = .{ .io = io, .path = try std.fmt.allocPrint(arena, ".zig-cache/tmp/{s}", .{tmp.sub_path}) };
    var diag: Diag = .{};
    const s = try parseSampleWith(arena, "fixture(archive-x.zip) \"!\" => A", "t", 1, &diag, &fx);
    try std.testing.expectEqualSlices(u8, "PK\x03\x04zip!", s.bytes);
    const m = try parseSampleWith(arena, "fixture(mail/m.eml) => OK", "t", 2, &diag, &fx);
    try std.testing.expectEqualSlices(u8, "From: a\r\n\r\nhi", m.bytes);
    const e = try parseSampleWith(arena, "fixture(exe-y.exe, 7) => OK", "t", 3, &diag, &fx);
    try std.testing.expectEqualSlices(u8, "MZ", e.bytes);
    try std.testing.expectError(error.BadCase, parseSampleWith(arena, "fixture(missing) => OK", "t", 4, &diag, &fx));
    try std.testing.expectError(error.BadCase, parseSampleWith(arena, "fixture(../x) => OK", "t", 5, &diag, &fx));
    try std.testing.expectError(error.BadCase, parseSampleWith(arena, "fixture(exe-y.exe, 99) => OK", "t", 6, &diag, &fx));
    // Without a fixtures directory (parseSample) the term is refused, not read from anywhere.
    try std.testing.expectError(error.BadCase, parseSample(arena, "fixture(archive-x.zip) => OK", "t", 7, &diag));
}

test "the engine: flags over the environment, and stream-stress only on the pipeline" {
    var env: std.process.Environ.Map = .init(std.testing.allocator);
    defer env.deinit();
    try std.testing.expectEqual(Backend{}, try Backend.fromEnv(&env));
    try env.put("ZAV_DIFF_STREAM_STRESS", "1");
    try std.testing.expectEqual(Backend{ .engine = .pipeline, .stream_stress = true }, try Backend.fromEnv(&env));
    try env.put("ZAV_DIFF_ENGINE", "layer");
    try std.testing.expectError(error.BadEngine, Backend.fromEnv(&env));
    try env.put("ZAV_DIFF_STREAM_STRESS", "0");
    try env.put("ZAV_DIFF_ENGINE", "pipeline");
    try std.testing.expectEqual(Backend{ .engine = .pipeline }, try Backend.fromEnv(&env));
    try env.put("ZAV_DIFF_ENGINE", "walk");
    try std.testing.expectError(error.BadEngine, Backend.fromEnv(&env));

    const args = [_][]const u8{ "--stream-stress", "--engine", "layer", "--engine", "nope", "--tmp" };
    var b: Backend = .{};
    var i: usize = 0;
    try std.testing.expect(try b.flag(&args, &i));
    try std.testing.expectEqual(Backend{ .engine = .pipeline, .stream_stress = true }, b);
    i = 1;
    try std.testing.expect(try b.flag(&args, &i));
    try std.testing.expectEqual(@as(usize, 2), i);
    try std.testing.expectEqual(Backend{ .engine = .layer }, b);
    i = 3;
    try std.testing.expectError(error.BadEngine, b.flag(&args, &i));
    i = 5;
    try std.testing.expect(!try b.flag(&args, &i));
}

test "a pipeline result reads as the layer scan's verdict" {
    const scan_result = zav.engine.scan.Result;
    try std.testing.expectEqual(Result.clean, try verdictOf(.{}));
    try std.testing.expectEqual(Result{ .found = 7 }, try verdictOf(.{ .verdict = .found, .sig = 7 }));
    const limited: scan_result = .{ .verdict = .limited, .limit = @backingInt(zav.engine.limits.Event.verify_steps) };
    try std.testing.expectEqual(Result{ .limited = .verify_steps }, try verdictOf(limited));
    try std.testing.expectError(error.LimitedWithoutLimit, verdictOf(.{ .verdict = .limited }));
}

test "scan: a target gone since the first look is reported and read as clean, and the scan goes on" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var env: std.process.Environ.Map = .init(gpa);
    defer env.deinit();
    var out_buf: [256]u8 = undefined;
    var out: Io.Writer = .fixed(&out_buf);
    var err: Io.Writer = .fixed(&.{});
    const app: App = .{ .gpa = gpa, .arena = arena_state.allocator(), .io = std.testing.io, .out = &out, .err = &err, .env = &env };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Opening the target fails before the pipeline is reached, so none is built.
    var scans = try Scans.init(app, .{ .engine = .pipeline }, tmp.dir);
    defer scans.deinit();
    var found: std.ArrayList([]const u8) = .empty;
    try found.append(app.arena, "Found.By.An.Earlier.Database");
    var readable = true;
    try std.testing.expectEqual(Result.clean, try scans.target(tmp.dir, "gone", &readable, &found));
    try std.testing.expect(!readable);
    try std.testing.expectEqual(@as(usize, 0), found.items.len);
    try std.testing.expectEqualStrings("gone: FileNotFound ERROR\n", out.buffered());
}

test "stream-stress mode is in effect only with every root mapped and no child in scratch" {
    try std.testing.expect((Stress{}).inEffect());
    try std.testing.expect((Stress{ .roots = 3, .mapped = 3, .spilled = 2 }).inEffect());
    try std.testing.expect(!(Stress{ .roots = 3, .mapped = 3, .spilled = 1, .held = 1 }).inEffect());
    try std.testing.expectEqual(!zav.rt.fault.supported, (Stress{ .roots = 3, .mapped = 2 }).inEffect());
}
