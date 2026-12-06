//! `.cdb` container metadata signatures, from ClamAV's ContainerMetadata documentation:
//!
//!     VirusName:ContainerType:ContainerSize:FileNameREGEX:FileSizeInContainer:FileSizeReal:
//!     IsEncrypted:FilePos:Res1:Res2[:MinFL[:MaxFL]]
//!
//! `*` means any value (and CL_TYPE_ANY any container); sizes and the position take an exact
//! value or `x-y`; IsEncrypted is 1, 0 or `*`. A filename regex other than `*` is a POSIX
//! extended regex, as libclamav compiles it (`posixPattern`), searched anywhere in the member
//! name, case-insensitive after one leading `(?i)`; it becomes a zig-regex byte-mode program,
//! and one zig-regex cannot parse is rejected as `regex_syntax`.
//!
//! What libclamav 1.5.4 loads, black-box (tests/differential/cases/cdb.case), is wider than the
//! documentation: a range written `y-x` loads and matches nothing, FilePos 0 loads (mail parts,
//! CAB and 7z members count from 0), Res1 and Res2 take any text and are never compared (the
//! documented ZIP/RAR CRC is not checked), and MinFL above MaxFL loads and is never active.
const std = @import("std");
const ir = @import("ir.zig");
const types = @import("../fmt/types.zig");
const regex = @import("regex");

/// Why a regex has no zig-regex program, by construct where one is named.
pub const RegexError = error{ RegexSyntax, RegexUnsupported, RegexBackreference, RegexLookaround, RegexAtomicGroup, RegexTooLarge };

pub fn regexReason(err: RegexError) ir.Reason {
    return switch (err) {
        error.RegexSyntax => .regex_syntax,
        error.RegexUnsupported => .regex_unsupported,
        error.RegexBackreference => .regex_backreference,
        error.RegexLookaround => .regex_lookaround,
        error.RegexAtomicGroup => .regex_atomic_group,
        error.RegexTooLarge => .regex_too_large,
    };
}

pub const LineError = error{ FieldCount, EmptyName, BadCdbField, UnknownFileType, BadFlevel, OutOfMemory } || RegexError;

pub fn reasonOf(err: LineError) ir.Reason {
    return switch (err) {
        error.FieldCount => .field_count,
        error.EmptyName => .empty_name,
        error.BadCdbField => .bad_cdb_field,
        error.UnknownFileType => .unknown_file_type,
        error.BadFlevel => .bad_flevel,
        error.OutOfMemory => .hex_too_complex,
        else => |e| regexReason(@errorCast(e)),
    };
}

pub const Output = struct {
    rules: *std.ArrayList(ir.CdbRule),
    rejected: *std.ArrayList(ir.Rejection),
};

pub fn parse(gpa: std.mem.Allocator, arena: std.mem.Allocator, source_name: []const u8, text: []const u8, pua: bool, out: Output) !void {
    var lines = std.mem.splitScalar(u8, text, '\n');
    var line_number: u32 = 0;
    while (lines.next()) |raw| {
        line_number += 1;
        const line = std.mem.trimEnd(u8, raw, "\r \t");
        if (line.len == 0 or line[0] == '#') continue;
        var column: u32 = 0;
        if (parseLine(arena, line, &column)) |rule| {
            var r = rule;
            r.flags.pua = pua;
            try out.rules.append(gpa, r);
        } else |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            try out.rejected.append(gpa, .{ .source_name = source_name, .line_number = line_number, .reason = reasonOf(err), .column = column });
        }
    }
}

fn range(text: []const u8) error{BadCdbField}!?ir.Range {
    if (std.mem.eql(u8, text, "*")) return null;
    if (std.mem.indexOfScalar(u8, text, '-')) |dash| {
        const lo = std.fmt.parseInt(u64, text[0..dash], 10) catch return error.BadCdbField;
        const hi = std.fmt.parseInt(u64, text[dash + 1 ..], 10) catch return error.BadCdbField;
        // `y-x` loads in libclamav and matches nothing; CdbTable's inclusive check agrees.
        return .{ .lo = lo, .hi = hi };
    }
    const v = std.fmt.parseInt(u64, text, 10) catch return error.BadCdbField;
    return .{ .lo = v, .hi = v };
}

/// Compile a regex to a serialised byte-mode program in `arena`.
/// How a regex reports matches: PCRE subsigs and YARA regex strings are leftmost-first, as PCRE
/// and yara are (match ends decide /g counts and string offsets); a .cdb filename regex is only
/// asked whether it matches, where both kinds agree.
pub const MatchKind = regex.program.MatchKind;

pub fn compileRegex(arena: std.mem.Allocator, pattern_in: []const u8, flags: regex.common.CompileFlags) (RegexError || error{OutOfMemory})![]const u8 {
    return compileRegexKind(arena, pattern_in, flags, .leftmost_longest);
}

pub fn compileRegexKind(arena: std.mem.Allocator, pattern_in: []const u8, flags: regex.common.CompileFlags, kind: MatchKind) (RegexError || error{OutOfMemory})![]const u8 {
    var f = flags;
    f.bytes = true;
    // Inline option settings (`(?i)`, `(?s:...)`, mid-pattern too) are zig-regex's own since
    // 0.4.1, with PCRE2's scoping: a standalone one lasts to the end of its group.
    const pattern = pattern_in;
    const program = regex.Program.compileWithOptions(arena, pattern, f, .{ .match_kind = kind }) catch |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        // What the linear form refuses runs as a bounded-backtracking program (zig-regex 0.5:
        // backreferences, lookaround, atomic groups, counted repeats kept as counters), with
        // PCRE's leftmost-first semantics; a filename regex only asks whether it matches.
        if (regex.bt.Program.compile(arena, pattern, f)) |bt| return bt.bytes() else |bt_err| if (bt_err == error.OutOfMemory) return error.OutOfMemory;
        return refusal(err, pattern);
    };
    return program.bytes();
}

fn refusal(err: anyerror, pattern: []const u8) RegexError {
    return switch (err) {
        error.ProgramTooLarge => error.RegexTooLarge,
        // Name the construct that needs the backtracker, whichever way zig-regex refused it
        // (an atomic group is still a syntax error to its parser).
        else => |e| switch (construct(pattern)) {
            .backreference => error.RegexBackreference,
            .lookaround => error.RegexLookaround,
            .atomic_group => error.RegexAtomicGroup,
            .large_repeat => error.RegexTooLarge,
            .none => if (e == error.UnsupportedByProgram) error.RegexUnsupported else error.RegexSyntax,
        },
    };
}

/// The first construct in `pattern` that only a backtracker runs: a backreference (`\1`,
/// `\g{1}`, `\k<n>`, `(?P=n)`) before lookaround (`(?=`, `(?!`, `(?<=`, `(?<!`) before an atomic
/// group (`(?>`) before a counted repeat of `large_repeat` or more. Escapes and character
/// classes are skipped.
pub fn construct(pattern: []const u8) enum { none, backreference, lookaround, atomic_group, large_repeat } {
    var found: enum { none, lookaround, atomic_group, large_repeat } = .none;
    var i: usize = 0;
    var class = false;
    while (i < pattern.len) : (i += 1) {
        const c = pattern[i];
        if (c == '\\') {
            if (i + 1 >= pattern.len) break;
            const e = pattern[i + 1];
            if (!class and ((e >= '1' and e <= '9') or e == 'g' or e == 'k')) return .backreference;
            i += 1;
            continue;
        }
        if (class) {
            if (c == ']') class = false;
            continue;
        }
        if (c == '[') {
            class = true;
            // A `]` right after `[` or `[^` is a literal.
            if (i + 1 < pattern.len and pattern[i + 1] == '^') i += 1;
            if (i + 1 < pattern.len and pattern[i + 1] == ']') i += 1;
            continue;
        }
        if (c == '{' and found == .none) {
            var n: u64 = 0;
            var j = i + 1;
            while (j < pattern.len and std.ascii.isDigit(pattern[j]) and n < large_repeat) : (j += 1) n = n * 10 + (pattern[j] - '0');
            if (n >= large_repeat) found = .large_repeat;
            continue;
        }
        if (c != '(' or i + 2 >= pattern.len or pattern[i + 1] != '?') continue;
        const rest = pattern[i + 2 ..];
        if (std.mem.startsWith(u8, rest, "P=")) return .backreference;
        if (std.mem.startsWith(u8, rest, "=") or std.mem.startsWith(u8, rest, "!") or
            std.mem.startsWith(u8, rest, "<=") or std.mem.startsWith(u8, rest, "<!"))
        {
            if (found != .lookaround) found = .lookaround;
        } else if (std.mem.startsWith(u8, rest, ">")) {
            if (found == .none or found == .large_repeat) found = .atomic_group;
        }
    }
    return switch (found) {
        .none => .none,
        .lookaround => .lookaround,
        .atomic_group => .atomic_group,
        .large_repeat => .large_repeat,
    };
}

/// A filename regex in libclamav's dialect, POSIX extended syntax (black-box, cdb.case), as
/// zig-regex syntax:
/// - a backslash before a letter or digit stands for that character (`\d` is "d", `\w` "w",
///   `\1` "1"); `\<` and `\>` are word-start and word-end anchors, a word character being an
///   ASCII letter, digit or `_`;
/// - in a bracket expression a backslash is a backslash, a collating element or equivalence
///   class (`[.a.]`, `[=a=]`, `[.hyphen.]`) is its one character, and a range cannot start
///   where another ended (`[a-c-e]`);
/// - `{` starts a bound only before a digit, and the bound must close (`x{1` is refused);
///   otherwise `{` and `}` are literal characters (`x}?`, `a{,2}`);
/// - a `)` with no open `(` group is a literal character (`a)`, `)`, `(a))b`, `(a)b)`);
/// - what POSIX does not have, or libclamav refuses, does not compile: `(?` groups
///   (lookaround, inline options), a quantifier after another (`a*?`, `a**`, `a{2}+`) or with
///   nothing to repeat (`^*x`, `(*a)`, `a|*b`), and an empty alternative (`a|`, `(|a)`, `a||b`).
pub fn posixPattern(arena: std.mem.Allocator, pattern: []const u8) error{ RegexSyntax, OutOfMemory }![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    // The token before the one being read: `empty` at the start of the pattern or a group.
    var prev: enum { empty, bar, anchor, atom, quantifier } = .empty;
    var open_groups: usize = 0;
    var i: usize = 0;
    while (i < pattern.len) : (i += 1) {
        const c = pattern[i];
        const next: ?u8 = if (i + 1 < pattern.len) pattern[i + 1] else null;
        switch (c) {
            '\\' => {
                const e = next orelse return error.RegexSyntax;
                i += 1;
                switch (e) {
                    '<' => try out.appendSlice(arena, "(?:\\b(?=\\w))"),
                    '>' => try out.appendSlice(arena, "(?:\\b(?<=\\w))"),
                    else => {
                        if (!std.ascii.isAlphanumeric(e)) try out.append(arena, '\\');
                        try out.append(arena, e);
                    },
                }
                prev = .atom;
            },
            '[' => {
                i = try bracket(arena, &out, pattern, i);
                prev = .atom;
            },
            '(' => {
                if (next == '?') return error.RegexSyntax;
                open_groups += 1;
                try out.append(arena, c);
                prev = .empty;
            },
            ')' => {
                if (open_groups == 0) {
                    // POSIX ERE: an unmatched ')' outside a bracket expression is a literal.
                    try out.appendSlice(arena, "\\)");
                    prev = .atom;
                } else {
                    if (prev == .bar) return error.RegexSyntax;
                    open_groups -= 1;
                    try out.append(arena, c);
                    prev = .atom;
                }
            },
            '|' => {
                if (prev == .empty or prev == .bar) return error.RegexSyntax;
                try out.append(arena, c);
                prev = .bar;
            },
            '^' => {
                try out.append(arena, c);
                prev = .anchor;
            },
            '*', '+', '?' => {
                if (prev != .atom) return error.RegexSyntax;
                try out.append(arena, c);
                prev = .quantifier;
            },
            '{' => {
                if (next == null or !std.ascii.isDigit(next.?)) {
                    try out.appendSlice(arena, "\\{");
                    prev = .atom;
                    continue;
                }
                if (prev != .atom) return error.RegexSyntax;
                var j = i + 1;
                while (j < pattern.len and std.ascii.isDigit(pattern[j])) j += 1;
                if (j < pattern.len and pattern[j] == ',') {
                    j += 1;
                    while (j < pattern.len and std.ascii.isDigit(pattern[j])) j += 1;
                }
                if (j >= pattern.len or pattern[j] != '}') return error.RegexSyntax;
                try out.appendSlice(arena, pattern[i .. j + 1]);
                i = j;
                prev = .quantifier;
            },
            '}' => {
                try out.appendSlice(arena, "\\}");
                prev = .atom;
            },
            else => {
                try out.append(arena, c);
                prev = .atom;
            },
        }
    }
    if (prev == .bar) return error.RegexSyntax;
    return out.items;
}

/// Translate the bracket expression opening at `pattern[open]`; returns the index of its `]`.
fn bracket(arena: std.mem.Allocator, out: *std.ArrayList(u8), pattern: []const u8, open: usize) error{ RegexSyntax, OutOfMemory }!usize {
    try out.append(arena, '[');
    var i = open + 1;
    if (i < pattern.len and pattern[i] == '^') {
        try out.append(arena, '^');
        i += 1;
    }
    // A `]` first in the expression is a member.
    var first = true;
    while (true) {
        if (i >= pattern.len) return error.RegexSyntax;
        if (pattern[i] == ']' and !first) {
            try out.append(arena, ']');
            return i;
        }
        first = false;
        // A character class (`[:alpha:]`) is copied through. A .cdb field cannot hold one (its
        // ':' splits the line; libclamav refuses it as a malformed database), but posixPattern
        // takes any pattern.
        if (pattern[i] == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
            const close = std.mem.indexOfPos(u8, pattern, i + 2, ":]") orelse return error.RegexSyntax;
            try out.appendSlice(arena, pattern[i .. close + 2]);
            i = close + 2;
            continue;
        }
        const lo = try member(pattern, &i);
        try classByte(arena, out, lo);
        if (i + 1 < pattern.len and pattern[i] == '-' and pattern[i + 1] != ']') {
            i += 1;
            const hi = try member(pattern, &i);
            try out.append(arena, '-');
            try classByte(arena, out, hi);
            // `[a-c-e]`: a range cannot start at the end of another (`[a-c-]` is fine).
            if (i + 1 < pattern.len and pattern[i] == '-' and pattern[i + 1] != ']') return error.RegexSyntax;
        }
    }
}

/// One member of a bracket expression at `pattern[i.*]`, a character or a collating element
/// (`[.c.]`, `[.name.]`) or equivalence class (`[=c=]`) naming one; advances past it.
fn member(pattern: []const u8, i: *usize) error{RegexSyntax}!u8 {
    const c = pattern[i.*];
    if (c == '[' and i.* + 1 < pattern.len and (pattern[i.* + 1] == '.' or pattern[i.* + 1] == '=')) {
        const delim = pattern[i.* + 1];
        const body = i.* + 2;
        // At least one character: `[.].]` is `]`, `[..]` is refused.
        if (body >= pattern.len) return error.RegexSyntax;
        const close = std.mem.indexOfPos(u8, pattern, body + 1, &.{ delim, ']' }) orelse return error.RegexSyntax;
        const name = pattern[body..close];
        i.* = close + 2;
        if (name.len == 1) return name[0];
        for (collating_names) |n| if (std.mem.eql(u8, n[0], name)) return n[1];
        return error.RegexSyntax;
    }
    if (c == '[' and i.* + 1 < pattern.len and pattern[i.* + 1] == ':') return error.RegexSyntax;
    i.* += 1;
    return c;
}

/// A class member as zig-regex reads it: bytes it treats specially in a class, and controls,
/// as `\xHH`.
fn classByte(arena: std.mem.Allocator, out: *std.ArrayList(u8), b: u8) error{OutOfMemory}!void {
    switch (b) {
        '\\', ']', '[', '^', '-', 0...0x1f, 0x7f => try out.print(arena, "\\x{x:0>2}", .{b}),
        else => try out.append(arena, b),
    }
}

/// The POSIX portable character set names a collating element may use, case-sensitive, all of
/// which libclamav 1.5.4 loads (black-box); any other name of more than one character it refuses.
const collating_names = [_]struct { []const u8, u8 }{
    .{ "NUL", 0x00 },              .{ "SOH", 0x01 },                 .{ "STX", 0x02 },
    .{ "ETX", 0x03 },              .{ "EOT", 0x04 },                 .{ "ENQ", 0x05 },
    .{ "ACK", 0x06 },              .{ "BEL", 0x07 },                 .{ "alert", 0x07 },
    .{ "BS", 0x08 },               .{ "backspace", 0x08 },           .{ "HT", 0x09 },
    .{ "tab", 0x09 },              .{ "LF", 0x0a },                  .{ "newline", 0x0a },
    .{ "VT", 0x0b },               .{ "vertical-tab", 0x0b },        .{ "FF", 0x0c },
    .{ "form-feed", 0x0c },        .{ "CR", 0x0d },                  .{ "carriage-return", 0x0d },
    .{ "SO", 0x0e },               .{ "SI", 0x0f },                  .{ "DLE", 0x10 },
    .{ "DC1", 0x11 },              .{ "DC2", 0x12 },                 .{ "DC3", 0x13 },
    .{ "DC4", 0x14 },              .{ "NAK", 0x15 },                 .{ "SYN", 0x16 },
    .{ "ETB", 0x17 },              .{ "CAN", 0x18 },                 .{ "EM", 0x19 },
    .{ "SUB", 0x1a },              .{ "ESC", 0x1b },                 .{ "IS4", 0x1c },
    .{ "FS", 0x1c },               .{ "IS3", 0x1d },                 .{ "GS", 0x1d },
    .{ "IS2", 0x1e },              .{ "RS", 0x1e },                  .{ "IS1", 0x1f },
    .{ "US", 0x1f },               .{ "space", ' ' },                .{ "exclamation-mark", '!' },
    .{ "quotation-mark", '"' },    .{ "number-sign", '#' },          .{ "dollar-sign", '$' },
    .{ "percent-sign", '%' },      .{ "ampersand", '&' },            .{ "apostrophe", '\'' },
    .{ "left-parenthesis", '(' },  .{ "right-parenthesis", ')' },    .{ "asterisk", '*' },
    .{ "plus-sign", '+' },         .{ "comma", ',' },                .{ "hyphen", '-' },
    .{ "hyphen-minus", '-' },      .{ "period", '.' },               .{ "full-stop", '.' },
    .{ "slash", '/' },             .{ "solidus", '/' },              .{ "zero", '0' },
    .{ "one", '1' },               .{ "two", '2' },                  .{ "three", '3' },
    .{ "four", '4' },              .{ "five", '5' },                 .{ "six", '6' },
    .{ "seven", '7' },             .{ "eight", '8' },                .{ "nine", '9' },
    .{ "colon", ':' },             .{ "semicolon", ';' },            .{ "less-than-sign", '<' },
    .{ "equals-sign", '=' },       .{ "greater-than-sign", '>' },    .{ "question-mark", '?' },
    .{ "commercial-at", '@' },     .{ "left-square-bracket", '[' },  .{ "backslash", '\\' },
    .{ "reverse-solidus", '\\' },  .{ "right-square-bracket", ']' }, .{ "circumflex", '^' },
    .{ "circumflex-accent", '^' }, .{ "underscore", '_' },           .{ "low-line", '_' },
    .{ "grave-accent", '`' },      .{ "left-brace", '{' },           .{ "left-curly-bracket", '{' },
    .{ "vertical-line", '|' },     .{ "right-brace", '}' },          .{ "right-curly-bracket", '}' },
    .{ "tilde", '~' },             .{ "DEL", 0x7f },
};

/// Counted repeats from here up are expanded past what a program may hold.
pub const large_repeat = 10_000;

/// Parse one line. Rules borrow `line`; a compiled filename program lives in `arena`.
pub fn parseLine(arena: std.mem.Allocator, line: []const u8, column: *u32) LineError!ir.CdbRule {
    var fields: [12][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, line, ':');
    while (it.next()) |f| {
        if (count == fields.len) return error.FieldCount;
        fields[count] = f;
        count += 1;
    }
    if (count < 10) return error.FieldCount;
    if (fields[0].len == 0) return error.EmptyName;
    var rule: ir.CdbRule = .{ .name = fields[0], .line = line };
    const col = struct {
        fn of(l: []const u8, f: []const u8) u32 {
            return @intCast(@intFromPtr(f.ptr) - @intFromPtr(l.ptr));
        }
    }.of;

    column.* = col(line, fields[1]);
    if (!std.mem.eql(u8, fields[1], "*")) {
        const t = types.ClType.parse(fields[1]) orelse return error.UnknownFileType;
        // CL_TYPE_ANY matches members of any container, like `*` (black-box, cdb.case).
        if (t != .any) rule.container = @backingInt(t);
    }
    column.* = col(line, fields[2]);
    rule.container_size = try range(fields[2]);
    column.* = col(line, fields[4]);
    rule.size_in_container = try range(fields[4]);
    column.* = col(line, fields[5]);
    rule.size_real = try range(fields[5]);
    column.* = col(line, fields[6]);
    rule.encrypted = if (std.mem.eql(u8, fields[6], "*")) null else if (std.mem.eql(u8, fields[6], "1")) true else if (std.mem.eql(u8, fields[6], "0")) false else return error.BadCdbField;
    column.* = col(line, fields[7]);
    rule.file_pos = try range(fields[7]);
    // Res1 (fields[8]) and Res2 (fields[9]) are read by nothing in libclamav 1.5.4: any text
    // loads, and a wrong CRC in Res1 still matches.
    if (count >= 11) {
        column.* = col(line, fields[10]);
        rule.flevel_min = std.fmt.parseInt(u16, fields[10], 10) catch return error.BadFlevel;
    }
    if (count == 12) {
        column.* = col(line, fields[11]);
        // MaxFL under MinFL loads; no engine level is inside it, so the filters skip it.
        rule.flevel_max = std.fmt.parseInt(u16, fields[11], 10) catch return error.BadFlevel;
    }
    column.* = col(line, fields[3]);
    if (fields[3].len == 0) return error.BadCdbField;
    if (!std.mem.eql(u8, fields[3], "*")) {
        rule.filename_regex = fields[3];
        rule.filename_program = try filenameProgram(arena, fields[3]);
    }
    column.* = 0;
    return rule;
}

/// A filename regex as libclamav 1.5.4 loads it (black-box, cdb.case `cdb-regex-nocase`): one
/// leading `(?i)` makes the whole regex case-insensitive, bracket ranges included. Any other
/// `(?` is refused, a second `(?i)` and one after the start included, and so is `(?i)` with
/// nothing after it. Case folds ASCII only, as libclamav does in the C locale; libclamav folds
/// bytes 0x80 and above by the process locale, which the differential harnesses pin to C.
fn filenameProgram(arena: std.mem.Allocator, field: []const u8) (RegexError || error{OutOfMemory})![]const u8 {
    const nocase = std.mem.startsWith(u8, field, "(?i)");
    const rest = if (nocase) field["(?i)".len..] else field;
    if (rest.len == 0) return error.RegexSyntax;
    return compileRegex(arena, try posixPattern(arena, rest), .{ .case_insensitive = nocase });
}

const testing = std.testing;

test "cdb lines: wildcards, exact values, ranges, and rejections" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var column: u32 = 0;
    const r = try parseLine(arena, "Zip.Exploit.A-1-0:CL_TYPE_ZIP:100-200:*:50:*:1:2-4:8a4f1c2e:7:81:255", &column);
    try testing.expectEqual(@backingInt(types.ClType.zip), r.container.?);
    try testing.expectEqual(ir.Range{ .lo = 100, .hi = 200 }, r.container_size.?);
    try testing.expectEqual(ir.Range{ .lo = 50, .hi = 50 }, r.size_in_container.?);
    try testing.expect(r.size_real == null);
    try testing.expectEqual(@as(?bool, true), r.encrypted);
    try testing.expectEqual(ir.Range{ .lo = 2, .hi = 4 }, r.file_pos.?);
    try testing.expectEqual(@as(u16, 81), r.flevel_min);
    // What libclamav loads beyond its documentation: a reversed range (it matches nothing),
    // position 0, any Res1 and Res2, and MinFL over MaxFL.
    const wide = try parseLine(arena, "X:*:200-100:*:*:*:*:0:xyz:7:200:100", &column);
    try testing.expectEqual(ir.Range{ .lo = 200, .hi = 100 }, wide.container_size.?);
    try testing.expectEqual(ir.Range{ .lo = 0, .hi = 0 }, wide.file_pos.?);
    try testing.expectEqual(@as(u16, 100), wide.flevel_max);
    const any = try parseLine(arena, "Any.Container-2-0:*:*:*:*:*:*:*:*:*", &column);
    try testing.expect(any.container == null and any.encrypted == null);
    // CL_TYPE_ANY is any container too.
    try testing.expect((try parseLine(arena, "X:CL_TYPE_ANY:*:*:*:*:*:*:*:*", &column)).container == null);
    const named = try parseLine(arena, "Zip.Scr-3-0:CL_TYPE_ZIP:*:.*\\.scr$:*:*:*:*:*:*", &column);
    try testing.expectEqualStrings(".*\\.scr$", named.filename_regex.?);
    const program = try regex.Program.load(named.filename_program.?);
    var scratch = try regex.Scratch.init(testing.allocator, &program);
    defer scratch.deinit(testing.allocator);
    try testing.expect(try program.isMatch(&scratch, "invoice.pdf.scr"));
    try testing.expect(!try program.isMatch(&scratch, "invoice.scr.pdf"));

    const Bad = struct { []const u8, LineError, u32 };
    for ([_]Bad{
        .{ "X:*:*:*:*:*:*:*:*", error.FieldCount, 0 },
        .{ "X:*:*:*:*:*:*:*:*:*:1:300:5", error.FieldCount, 0 },
        .{ ":*:*:*:*:*:*:*:*:*", error.EmptyName, 0 },
        .{ "X:CL_TYPE_NOPE:*:*:*:*:*:*:*:*", error.UnknownFileType, 2 },
        .{ "X:*:100-:*:*:*:*:*:*:*", error.BadCdbField, 4 },
        .{ "X:*:*:*:abc:*:*:*:*:*", error.BadCdbField, 8 },
        .{ "X:*:*:*:-5:*:*:*:*:*", error.BadCdbField, 8 },
        .{ "X:*:*:*:*:0x10:*:*:*:*", error.BadCdbField, 10 },
        .{ "X:*:*:*:*:*:2:*:*:*", error.BadCdbField, 12 },
        .{ "X:*:*:*:*:*:*:*:*:*:x", error.BadFlevel, 20 },
        .{ "X:*:*:(a:*:*:*:*:*:*", error.RegexSyntax, 6 },
        .{ "X:*:*:(?<=a+)b:*:*:*:*:*:*", error.RegexSyntax, 6 },
        .{ "X:*:*:a(?=b):*:*:*:*:*:*", error.RegexSyntax, 6 },
        .{ "X:*:*:a.*?b:*:*:*:*:*:*", error.RegexSyntax, 6 },
        .{ "X:*:*:[ab:*:*:*:*:*:*", error.RegexSyntax, 6 },
    }) |c| {
        try testing.expectError(c[1], parseLine(arena, c[0], &column));
        try testing.expectEqual(c[2], column);
    }
}

test "a regex with no program of either kind is named by its construct" {
    const T = struct { []const u8, @TypeOf(construct("")) };
    for ([_]T{
        .{ "(?P<n>\\w+)x(?P=n)", .backreference },
        .{ "a(?=b)(c)\\1", .backreference },
        .{ "\\w+(?=%)", .lookaround },
        .{ "(?<!\\w)inject", .lookaround },
        .{ "\\[(?>\\[.*\\]){17}", .atomic_group },
        .{ "[\\1(?=]x", .none },
        .{ "[]\\]](?>a)", .atomic_group },
        .{ "\\(?=a", .none },
        .{ "(?i)abc", .none },
        .{ "[a-z]{50000,}", .large_repeat },
        .{ "(?>a){20000}", .atomic_group },
    }) |t| try std.testing.expectEqual(t[1], construct(t[0]));
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    // Backreferences, lookaround, atomic groups and huge repeats compile, as backtracking
    // programs where the linear form refuses them; only unbounded lookbehind is left.
    for ([_][]const u8{ "a(?>bc)d", "a(?!b)", "(?P<n>x+)y(?P=n)", "[a-z]{50000,}", "(?<!\\w)inject" }) |ok| _ = try compileRegex(arena.allocator(), ok, .{});
    try std.testing.expectError(error.RegexLookaround, compileRegex(arena.allocator(), "(?<=a+)b", .{}));
    try std.testing.expectError(error.RegexSyntax, compileRegex(arena.allocator(), "(ab", .{}));
}

test "filename regexes are POSIX extended: escaped letters and digits are literal" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const T = struct { []const u8, []const u8 };
    for ([_]T{
        .{ "\\d", "d" },
        .{ "(t)x\\1", "(t)x1" },
        .{ "\\bcom\\.exe$", "bcom\\.exe$" },
        .{ "[\\w]", "[\\x5cw]" },
        .{ "[]a]", "[\\x5da]" },
        .{ "[^]a]", "[^\\x5da]" },
        .{ "^[[:alpha:]]+$", "^[[:alpha:]]+$" },
        .{ "^(a|b)\\.[a-z]{3}$", "^(a|b)\\.[a-z]{3}$" },
        // A brace that opens or closes no bound is a literal, and may be repeated.
        .{ "x}?", "x\\}?" },
        .{ "}?", "\\}?" },
        .{ "x}+", "x\\}+" },
        .{ "a{,2}", "a\\{,2\\}" },
        .{ "x{a", "x\\{a" },
        .{ "a{2,}b", "a{2,}b" },
        // Word anchors.
        .{ "\\<b\\>", "(?:\\b(?=\\w))b(?:\\b(?<=\\w))" },
        // Collating elements and equivalence classes are their character.
        .{ "^[[.a.]]", "^[a]" },
        .{ "a[[=a=]]$", "a[a]$" },
        .{ "a[[.].]]b", "a[\\x5d]b" },
        .{ "a[[.hyphen.]]b", "a[\\x2d]b" },
        .{ "[[.a.]-c]", "[a-c]" },
        .{ "[a-c-]", "[a-c\\x2d]" },
        // An empty group, and an alternative that is only an anchor, are fine.
        .{ "^()a$", "^()a$" },
        .{ "^|xa", "^|xa" },
        // Unmatched closing parentheses are literals in POSIX ERE.
        .{ "a)", "a\\)" },
        .{ ")", "\\)" },
        .{ "(a))b", "(a)\\)b" },
        .{ "(a)b)", "(a)b\\)" },
        .{ "a|)", "a|\\)" },
    }) |t| try testing.expectEqualStrings(t[1], try posixPattern(arena, t[0]));
    // Refused by libclamav 1.5.4 (black-box: "Can't compile regular expression").
    for ([_][]const u8{
        "a(?=b)", "(?i)x", "a*?",  "a+?",  "a??",   "a{2}?",   "a*+",         "[ab",        "x\\",
        "^*x",    "a|",    "(|a)", "|a",   "a||b",  "[a-c-e]", "x{1",         "x{1,",       "x{1a}",
        "a**",    "a^*",   "(*a)", "a|*b", "^{1}a", "[[..]]",  "a[[.foo.]]b", "a[[.ab.]]b",
    }) |bad| {
        if (posixPattern(arena, bad)) |_| {
            std.debug.print("{s} was accepted\n", .{bad});
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.RegexSyntax, err);
    }
    // As matched (clamscan 1.5.4 on the same names): a word character is an ASCII letter,
    // digit or `_`; a collating element is one character; `{,2}` is literal text.
    const M = struct { []const u8, []const u8, bool };
    for ([_]M{
        .{ "\\<b", "a-b", true },           .{ "\\<b", "ab", false },       .{ "\\<b", "_b", false },
        .{ "\\<b", "\xc3\xa9b", true },     .{ "b\\>", "b_", false },       .{ "b\\>", "a_b", true },
        .{ "\\>", "ab", true },             .{ "\\<*b", "ab", true },       .{ "^[[.a.]]", "a]", true },
        .{ "^[[.a.]]", "ax", true },        .{ "^x[[.a.]]$", "xa", true },  .{ "^x[[.a.]]$", "x.]", false },
        .{ "^a[[=a=]]$", "aa", true },      .{ "^a[[.].]]b", "a]b", true }, .{ "a[[.hyphen.]]b", "a-b", true },
        .{ "a{,2}", "a{,2}", true },        .{ "a{,2}", "aa", false },      .{ "^x}?\\.txt$", "x.txt", true },
        .{ "^x}?\\.txt$", "x}.txt", true }, .{ "x}+", "x}}.txt", true },    .{ "x}+", "x.txt", false },
        .{ "a)", "a)", true },              .{ "a)", "a", false },          .{ ")", "x)y", true },
        .{ "(a))b", "a)b", true },          .{ "(a))b", "ab", false },      .{ "(a)b)", "ab)", true },
        .{ "(a)b)", "ab", false },          .{ "a|)", ")", true },          .{ "a|)", "a", true },
    }) |t| {
        // Word anchors need lookaround, so some of these are backtracking programs: run them
        // as the matcher does, from a REGEX_POOL.
        const regex_pool = @import("../match/regex_pool.zig");
        const pool_bytes = try regex_pool.build(arena, &.{try compileRegex(arena, try posixPattern(arena, t[0]), .{})});
        const image = try arena.alignedAlloc(u8, .@"8", pool_bytes.len);
        @memcpy(image, pool_bytes);
        const pool = try regex_pool.RegexPool.init(image);
        const mem = try arena.alignedAlloc(u8, .@"8", pool.scratchBytes(64));
        var sc = try regex_pool.Scratch.initBuffer(mem, pool, 64);
        const program = pool.get(0);
        testing.expectEqual(t[2], try program.isMatch(&sc, t[1])) catch |err| {
            std.debug.print("{s} on {s}\n", .{ t[0], t[1] });
            return err;
        };
    }
    // As compiled: `\d` is the letter, `\w` and `\b` too, and a backreference is a digit.
    var column: u32 = 0;
    const d = try parseLine(arena, "X:*:*:\\d:*:*:*:*:*:*", &column);
    const program = try regex.Program.load(d.filename_program.?);
    var scratch = try regex.Scratch.init(testing.allocator, &program);
    defer scratch.deinit(testing.allocator);
    try testing.expect(try program.isMatch(&scratch, "dir/"));
    try testing.expect(!try program.isMatch(&scratch, "a1.txt"));
}

test "one leading (?i) makes a filename regex case-insensitive, and no other (? loads" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // As clamscan 1.5.4 matched them against the member names of archive-stored.zip.
    const M = struct { []const u8, []const u8, bool };
    for ([_]M{
        .{ "(?i)EICAR\\.COM$", "eicar.com", true },   .{ "(?i)eicar\\.com$", "EICAR.COM", true },
        .{ "EICAR\\.COM$", "eicar.com", false },      .{ "(?i)[D-F]ICAR\\.COM$", "eicar.com", true },
        .{ "(?i)[E]ICAR\\.COM$", "eicar.com", true }, .{ "(?i)^DIR/$", "dir/", true },
    }) |t| {
        var column: u32 = 0;
        const line = try std.fmt.allocPrint(arena, "X:CL_TYPE_ZIP:*:{s}:*:*:*:*:*:*", .{t[0]});
        const rule = try parseLine(arena, line, &column);
        const program = try regex.Program.load(rule.filename_program.?);
        var scratch = try regex.Scratch.init(testing.allocator, &program);
        defer scratch.deinit(testing.allocator);
        testing.expectEqual(t[2], try program.isMatch(&scratch, t[1])) catch |err| {
            std.debug.print("{s} on {s}\n", .{ t[0], t[1] });
            return err;
        };
    }
    // Refused by libclamav 1.5.4: "Can't compile regular expression".
    for ([_][]const u8{
        "EICAR(?i)\\.COM$", "((?i)EICAR)\\.com$", "(?I)EICAR\\.COM$",  "(?i)(?i)EICAR\\.COM$", "(?i)",
        "(?s)eicar\\.com$", "(?-i)eicar\\.com$",  " (?i)eicar\\.com$", "(?i)*",
    }) |bad| {
        var column: u32 = 0;
        const line = try std.fmt.allocPrint(arena, "X:CL_TYPE_ZIP:*:{s}:*:*:*:*:*:*", .{bad});
        if (parseLine(arena, line, &column)) |_| {
            std.debug.print("{s} was accepted\n", .{bad});
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.RegexSyntax, err);
    }
}
