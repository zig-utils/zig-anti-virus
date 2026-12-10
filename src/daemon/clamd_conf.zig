//! clamd.conf parser and native zavd configuration (docs/DESIGN.md section 9, P6.10).
//!
//! Parses standard ClamAV `clamd.conf` (`Key Value`) files so `zavd` can drop in behind an
//! existing clamd configuration, plus native TOML settings (`fail_closed`, `cache_size`,
//! `big_window_budget`, `update_feeds`) and `ZAVD_*` environment variable overlays where
//! environment values override file values.
//!
//! Unknown `clamd.conf` keys emit a single warning per distinct key and are never fatal.
//! Invalid values return an error with `ParseDiagnostic` naming the exact key and 1-based line.
const std = @import("std");
const limits_mod = @import("../engine/limits.zig");

const Allocator = std.mem.Allocator;

pub const ParseError = error{
    InvalidValue,
    OutOfMemory,
};

pub const ParseDiagnostic = struct {
    line: usize = 0,
    key: []const u8 = "",
    message: []const u8 = "",
};

/// Effective configuration for `zavd` combined from defaults, `clamd.conf`, native TOML, and env.
pub const Config = struct {
    // clamd.conf keys
    local_socket: ?[]u8 = null,
    local_socket_mode: u32 = 0o660,
    tcp_socket: ?u16 = null,
    tcp_addr: ?[]u8 = null,
    max_threads: u32 = 12,
    max_connection_queue_length: u32 = 200,
    stream_max_length: u64 = 25 * 1024 * 1024,
    max_scan_size: u64 = 100 * 1024 * 1024,
    max_file_size: u64 = 25 * 1024 * 1024,
    max_recursion: u8 = 17,
    max_files: u32 = 10_000,
    max_scan_time_ms: u32 = 120_000,
    exclude_paths: std.ArrayList([]u8) = .empty,
    database_directory: ?[]u8 = null,
    user: ?[]u8 = null,
    foreground: bool = false,
    log_file: ?[]u8 = null,

    // Native zavd keys
    fail_closed: bool = true,
    /// When false (default, matching libclamav's PCRE2_ERROR_MATCHLIMIT behavior), a scan whose
    /// only limit event is a PCRE backtracking step limit (`regex_steps`) replies `OK` rather
    /// than aborting the file with `Limit exceeded. ERROR`. Real coverage limits (MaxScanSize,
    /// MaxFileSize, MaxFiles, MaxRecursion, MaxScanTime, etc.) remain governed by `fail_closed`.
    pcre_limit_fail_closed: bool = false,
    cache_size_bytes: u64 = 8 * 1024 * 1024,
    big_window_budget_bytes: u64 = 64 * 1024 * 1024,
    update_feeds: std.ArrayList([]u8) = .empty,
    allow_unsigned: bool = false,

    pub fn deinit(cfg: *Config, gpa: Allocator) void {
        if (cfg.local_socket) |s| gpa.free(s);
        if (cfg.tcp_addr) |s| gpa.free(s);
        if (cfg.database_directory) |s| gpa.free(s);
        if (cfg.user) |s| gpa.free(s);
        if (cfg.log_file) |s| gpa.free(s);
        for (cfg.exclude_paths.items) |p| gpa.free(p);
        cfg.exclude_paths.deinit(gpa);
        for (cfg.update_feeds.items) |f| gpa.free(f);
        cfg.update_feeds.deinit(gpa);
        cfg.* = .{};
    }

    pub fn toLimits(cfg: *const Config) limits_mod.Limits {
        return .{
            .max_scan_size = cfg.max_scan_size,
            .max_file_size = cfg.max_file_size,
            .max_recursion = cfg.max_recursion,
            .max_files = cfg.max_files,
            .max_scan_time_ms = cfg.max_scan_time_ms,
        };
    }
};

fn replaceStr(gpa: Allocator, slot: *?[]u8, value: []const u8) !void {
    const duped = try gpa.dupe(u8, value);
    if (slot.*) |old| gpa.free(old);
    slot.* = duped;
}

/// Parse a ClamAV byte-size string such as `25M`, `100m`, `512K`, `1G`, or bare bytes `4096`.
pub fn parseSizeBytes(raw: []const u8) ?u64 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len == 0) return null;
    var mult: u64 = 1;
    var digits = s;
    const last = s[s.len - 1];
    switch (last) {
        'K', 'k' => {
            mult = 1024;
            digits = s[0 .. s.len - 1];
        },
        'M', 'm' => {
            mult = 1024 * 1024;
            digits = s[0 .. s.len - 1];
        },
        'G', 'g' => {
            mult = 1024 * 1024 * 1024;
            digits = s[0 .. s.len - 1];
        },
        else => {},
    }
    if (digits.len == 0) return null;
    const base = std.fmt.parseInt(u64, digits, 10) catch return null;
    return std.math.mul(u64, base, mult) catch null;
}

/// Parse a clamd / TOML boolean (`yes`, `true`, `1`, `no`, `false`, `0`, case-insensitive).
pub fn parseBool(raw: []const u8) ?bool {
    const s = std.mem.trim(u8, raw, " \t");
    if (std.ascii.eqlIgnoreCase(s, "yes") or std.ascii.eqlIgnoreCase(s, "true") or std.mem.eql(u8, s, "1")) {
        return true;
    }
    if (std.ascii.eqlIgnoreCase(s, "no") or std.ascii.eqlIgnoreCase(s, "false") or std.mem.eql(u8, s, "0")) {
        return false;
    }
    return null;
}

fn unquote(raw: []const u8) []const u8 {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len >= 2 and ((s[0] == '"' and s[s.len - 1] == '"') or (s[0] == '\'' and s[s.len - 1] == '\''))) {
        return s[1 .. s.len - 1];
    }
    return s;
}

fn setDiag(diag: ?*ParseDiagnostic, line: usize, key: []const u8, message: []const u8) ParseError {
    if (diag) |d| {
        d.* = .{ .line = line, .key = key, .message = message };
    }
    return error.InvalidValue;
}

fn recordUnknownOnce(gpa: Allocator, warnings: ?*std.ArrayList([]u8), key: []const u8) !void {
    const list = warnings orelse return;
    for (list.items) |existing| {
        if (std.ascii.eqlIgnoreCase(existing, key)) return;
    }
    try list.append(gpa, try gpa.dupe(u8, key));
}

/// Parse a `clamd.conf` file and overlay its values onto `cfg`.
/// Unknown keys are appended once (deduplicated) to `unknown_warnings` and are never fatal.
/// Invalid values populate `diag` with the 1-based line number and key name.
pub fn parseClamdConf(
    gpa: Allocator,
    text: []const u8,
    cfg: *Config,
    unknown_warnings: ?*std.ArrayList([]u8),
    diag: ?*ParseDiagnostic,
) ParseError!void {
    var line_no: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        line_no += 1;
        const stripped = std.mem.trim(u8, raw_line, " \t\r");
        if (stripped.len == 0 or stripped[0] == '#') continue;

        // Split into Key and Value on first horizontal whitespace.
        const sep = std.mem.indexOfAny(u8, stripped, " \t");
        const key = if (sep) |idx| stripped[0..idx] else stripped;
        const val_raw = if (sep) |idx| std.mem.trim(u8, stripped[idx + 1 ..], " \t") else "";
        const val = unquote(val_raw);

        if (std.ascii.eqlIgnoreCase(key, "Example")) {
            // Standalone marker line in sample configs.
            try recordUnknownOnce(gpa, unknown_warnings, key);
            continue;
        }
        if (val.len == 0) {
            return setDiag(diag, line_no, key, "missing value");
        }

        try applyClamdKey(gpa, cfg, key, val, line_no, unknown_warnings, diag);
    }
}

fn applyClamdKey(
    gpa: Allocator,
    cfg: *Config,
    key: []const u8,
    val: []const u8,
    line_no: usize,
    unknown_warnings: ?*std.ArrayList([]u8),
    diag: ?*ParseDiagnostic,
) ParseError!void {
    if (std.ascii.eqlIgnoreCase(key, "LocalSocket")) {
        try replaceStr(gpa, &cfg.local_socket, val);
    } else if (std.ascii.eqlIgnoreCase(key, "LocalSocketMode")) {
        const mode = std.fmt.parseInt(u32, val, 8) catch return setDiag(diag, line_no, key, "expected octal mode");
        if (mode > 0o7777) return setDiag(diag, line_no, key, "mode out of range");
        cfg.local_socket_mode = mode;
    } else if (std.ascii.eqlIgnoreCase(key, "TCPSocket")) {
        cfg.tcp_socket = std.fmt.parseInt(u16, val, 10) catch return setDiag(diag, line_no, key, "expected TCP port 1..65535");
        if (cfg.tcp_socket == 0) return setDiag(diag, line_no, key, "TCP port must be > 0");
    } else if (std.ascii.eqlIgnoreCase(key, "TCPAddr")) {
        try replaceStr(gpa, &cfg.tcp_addr, val);
    } else if (std.ascii.eqlIgnoreCase(key, "MaxThreads")) {
        const n = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected positive integer");
        if (n == 0) return setDiag(diag, line_no, key, "MaxThreads must be > 0");
        cfg.max_threads = n;
    } else if (std.ascii.eqlIgnoreCase(key, "MaxConnectionQueueLength")) {
        const n = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected positive integer");
        if (n == 0) return setDiag(diag, line_no, key, "MaxConnectionQueueLength must be > 0");
        cfg.max_connection_queue_length = n;
    } else if (std.ascii.eqlIgnoreCase(key, "StreamMaxLength")) {
        cfg.stream_max_length = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size (e.g. 25M)");
    } else if (std.ascii.eqlIgnoreCase(key, "MaxScanSize")) {
        cfg.max_scan_size = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size (e.g. 100M)");
    } else if (std.ascii.eqlIgnoreCase(key, "MaxFileSize")) {
        cfg.max_file_size = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size (e.g. 25M)");
    } else if (std.ascii.eqlIgnoreCase(key, "MaxRecursion")) {
        cfg.max_recursion = std.fmt.parseInt(u8, val, 10) catch return setDiag(diag, line_no, key, "expected integer 0..255");
    } else if (std.ascii.eqlIgnoreCase(key, "MaxFiles")) {
        cfg.max_files = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected unsigned integer");
    } else if (std.ascii.eqlIgnoreCase(key, "MaxScanTime")) {
        cfg.max_scan_time_ms = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected milliseconds");
    } else if (std.ascii.eqlIgnoreCase(key, "ExcludePath")) {
        try cfg.exclude_paths.append(gpa, try gpa.dupe(u8, val));
    } else if (std.ascii.eqlIgnoreCase(key, "DatabaseDirectory")) {
        try replaceStr(gpa, &cfg.database_directory, val);
    } else if (std.ascii.eqlIgnoreCase(key, "User")) {
        try replaceStr(gpa, &cfg.user, val);
    } else if (std.ascii.eqlIgnoreCase(key, "Foreground")) {
        cfg.foreground = parseBool(val) orelse return setDiag(diag, line_no, key, "expected yes/no or true/false");
    } else if (std.ascii.eqlIgnoreCase(key, "LogFile")) {
        try replaceStr(gpa, &cfg.log_file, val);
    } else {
        try recordUnknownOnce(gpa, unknown_warnings, key);
    }
}

/// Parse a native `zavd.toml` configuration file and overlay its values onto `cfg`.
pub fn parseNativeToml(
    gpa: Allocator,
    text: []const u8,
    cfg: *Config,
    diag: ?*ParseDiagnostic,
) ParseError!void {
    var line_no: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw_line| {
        line_no += 1;
        const no_comment = stripTomlComment(raw_line);
        const stripped = std.mem.trim(u8, no_comment, " \t\r");
        if (stripped.len == 0) continue;
        if (stripped[0] == '[' and stripped[stripped.len - 1] == ']') continue;

        const eq = std.mem.indexOfScalar(u8, stripped, '=') orelse {
            return setDiag(diag, line_no, stripped, "expected key = value");
        };
        const key = std.mem.trim(u8, stripped[0..eq], " \t");
        const raw_val = std.mem.trim(u8, stripped[eq + 1 ..], " \t");
        const val = unquote(raw_val);

        if (std.mem.eql(u8, key, "fail_closed")) {
            cfg.fail_closed = parseBool(val) orelse return setDiag(diag, line_no, key, "expected boolean");
        } else if (std.mem.eql(u8, key, "pcre_limit_fail_closed")) {
            cfg.pcre_limit_fail_closed = parseBool(val) orelse return setDiag(diag, line_no, key, "expected boolean");
        } else if (std.mem.eql(u8, key, "cache_size")) {
            cfg.cache_size_bytes = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size");
        } else if (std.mem.eql(u8, key, "big_window_budget")) {
            cfg.big_window_budget_bytes = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size");
        } else if (std.mem.eql(u8, key, "allow_unsigned")) {
            cfg.allow_unsigned = parseBool(val) orelse return setDiag(diag, line_no, key, "expected boolean");
        } else if (std.mem.eql(u8, key, "local_socket")) {
            try replaceStr(gpa, &cfg.local_socket, val);
        } else if (std.mem.eql(u8, key, "tcp_socket")) {
            cfg.tcp_socket = std.fmt.parseInt(u16, val, 10) catch return setDiag(diag, line_no, key, "expected TCP port");
        } else if (std.mem.eql(u8, key, "tcp_addr")) {
            try replaceStr(gpa, &cfg.tcp_addr, val);
        } else if (std.mem.eql(u8, key, "max_threads")) {
            const n = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected positive integer");
            if (n == 0) return setDiag(diag, line_no, key, "max_threads must be > 0");
            cfg.max_threads = n;
        } else if (std.mem.eql(u8, key, "stream_max_length")) {
            cfg.stream_max_length = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size");
        } else if (std.mem.eql(u8, key, "max_scan_size")) {
            cfg.max_scan_size = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size");
        } else if (std.mem.eql(u8, key, "max_file_size")) {
            cfg.max_file_size = parseSizeBytes(val) orelse return setDiag(diag, line_no, key, "expected byte size");
        } else if (std.mem.eql(u8, key, "max_recursion")) {
            cfg.max_recursion = std.fmt.parseInt(u8, val, 10) catch return setDiag(diag, line_no, key, "expected integer 0..255");
        } else if (std.mem.eql(u8, key, "max_files")) {
            cfg.max_files = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected unsigned integer");
        } else if (std.mem.eql(u8, key, "max_scan_time_ms")) {
            cfg.max_scan_time_ms = std.fmt.parseInt(u32, val, 10) catch return setDiag(diag, line_no, key, "expected milliseconds");
        } else if (std.mem.eql(u8, key, "database_directory")) {
            try replaceStr(gpa, &cfg.database_directory, val);
        } else if (std.mem.eql(u8, key, "foreground")) {
            cfg.foreground = parseBool(val) orelse return setDiag(diag, line_no, key, "expected boolean");
        } else if (std.mem.eql(u8, key, "update_feeds")) {
            try parseTomlStringArray(gpa, raw_val, &cfg.update_feeds, line_no, key, diag);
        } else if (std.mem.eql(u8, key, "exclude_paths")) {
            try parseTomlStringArray(gpa, raw_val, &cfg.exclude_paths, line_no, key, diag);
        } else {
            return setDiag(diag, line_no, key, "unknown zavd config key");
        }
    }
}

fn stripTomlComment(line: []const u8) []const u8 {
    var in_double = false;
    var in_single = false;
    for (line, 0..) |ch, i| {
        if (ch == '"' and !in_single) in_double = !in_double else if (ch == '\'' and !in_double) in_single = !in_single else if (ch == '#' and !in_double and !in_single) return line[0..i];
    }
    return line;
}

fn parseTomlStringArray(
    gpa: Allocator,
    raw: []const u8,
    out: *std.ArrayList([]u8),
    line_no: usize,
    key: []const u8,
    diag: ?*ParseDiagnostic,
) ParseError!void {
    const s = std.mem.trim(u8, raw, " \t");
    if (s.len < 2 or s[0] != '[' or s[s.len - 1] != ']') {
        return setDiag(diag, line_no, key, "expected TOML string array");
    }
    const inner = std.mem.trim(u8, s[1 .. s.len - 1], " \t");
    if (inner.len == 0) return;
    var parts = std.mem.splitScalar(u8, inner, ',');
    while (parts.next()) |item| {
        const cleaned = unquote(item);
        if (cleaned.len == 0) continue;
        try out.append(gpa, try gpa.dupe(u8, cleaned));
    }
}

pub const EnvLookup = struct {
    ctx: *const anyopaque,
    getFn: *const fn (ctx: *const anyopaque, name: []const u8) ?[]const u8,

    pub fn get(self: EnvLookup, name: []const u8) ?[]const u8 {
        return self.getFn(self.ctx, name);
    }
};

/// Apply `ZAVD_*` environment variable overlays on top of file-loaded configuration.
/// Environment values always take precedence over file values.
pub fn applyEnvOverlay(
    gpa: Allocator,
    cfg: *Config,
    env: EnvLookup,
    diag: ?*ParseDiagnostic,
) ParseError!void {
    if (env.get("ZAVD_LOCAL_SOCKET")) |v| try replaceStr(gpa, &cfg.local_socket, v);
    if (env.get("ZAVD_TCP_ADDR")) |v| try replaceStr(gpa, &cfg.tcp_addr, v);
    if (env.get("ZAVD_DATABASE_DIRECTORY")) |v| try replaceStr(gpa, &cfg.database_directory, v);
    if (env.get("ZAVD_TCP_SOCKET")) |v| {
        cfg.tcp_socket = std.fmt.parseInt(u16, v, 10) catch return setDiag(diag, 0, "ZAVD_TCP_SOCKET", "expected TCP port");
    }
    if (env.get("ZAVD_MAX_THREADS")) |v| {
        const n = std.fmt.parseInt(u32, v, 10) catch return setDiag(diag, 0, "ZAVD_MAX_THREADS", "expected positive integer");
        if (n == 0) return setDiag(diag, 0, "ZAVD_MAX_THREADS", "must be > 0");
        cfg.max_threads = n;
    }
    if (env.get("ZAVD_STREAM_MAX_LENGTH")) |v| {
        cfg.stream_max_length = parseSizeBytes(v) orelse return setDiag(diag, 0, "ZAVD_STREAM_MAX_LENGTH", "expected byte size");
    }
    if (env.get("ZAVD_MAX_SCAN_SIZE")) |v| {
        cfg.max_scan_size = parseSizeBytes(v) orelse return setDiag(diag, 0, "ZAVD_MAX_SCAN_SIZE", "expected byte size");
    }
    if (env.get("ZAVD_MAX_FILE_SIZE")) |v| {
        cfg.max_file_size = parseSizeBytes(v) orelse return setDiag(diag, 0, "ZAVD_MAX_FILE_SIZE", "expected byte size");
    }
    if (env.get("ZAVD_MAX_RECURSION")) |v| {
        cfg.max_recursion = std.fmt.parseInt(u8, v, 10) catch return setDiag(diag, 0, "ZAVD_MAX_RECURSION", "expected integer 0..255");
    }
    if (env.get("ZAVD_MAX_FILES")) |v| {
        cfg.max_files = std.fmt.parseInt(u32, v, 10) catch return setDiag(diag, 0, "ZAVD_MAX_FILES", "expected unsigned integer");
    }
    if (env.get("ZAVD_MAX_SCAN_TIME")) |v| {
        cfg.max_scan_time_ms = std.fmt.parseInt(u32, v, 10) catch return setDiag(diag, 0, "ZAVD_MAX_SCAN_TIME", "expected milliseconds");
    }
    if (env.get("ZAVD_FAIL_CLOSED")) |v| {
        cfg.fail_closed = parseBool(v) orelse return setDiag(diag, 0, "ZAVD_FAIL_CLOSED", "expected boolean");
    }
    if (env.get("ZAVD_PCRE_LIMIT_FAIL_CLOSED")) |v| {
        cfg.pcre_limit_fail_closed = parseBool(v) orelse return setDiag(diag, 0, "ZAVD_PCRE_LIMIT_FAIL_CLOSED", "expected boolean");
    }
    if (env.get("ZAVD_CACHE_SIZE")) |v| {
        cfg.cache_size_bytes = parseSizeBytes(v) orelse return setDiag(diag, 0, "ZAVD_CACHE_SIZE", "expected byte size");
    }
    if (env.get("ZAVD_BIG_WINDOW_BUDGET")) |v| {
        cfg.big_window_budget_bytes = parseSizeBytes(v) orelse return setDiag(diag, 0, "ZAVD_BIG_WINDOW_BUDGET", "expected byte size");
    }
    if (env.get("ZAVD_FOREGROUND")) |v| {
        cfg.foreground = parseBool(v) orelse return setDiag(diag, 0, "ZAVD_FOREGROUND", "expected boolean");
    }
    if (env.get("ZAVD_ALLOW_UNSIGNED")) |v| {
        cfg.allow_unsigned = parseBool(v) orelse return setDiag(diag, 0, "ZAVD_ALLOW_UNSIGNED", "expected boolean");
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "clamd.conf parses all standard keys, warns once per unknown key, and maps limits" {
    const gpa = std.testing.allocator;
    const conf =
        \\# Production clamd.conf
        \\LocalSocket /var/run/clamav/clamd.ctl
        \\LocalSocketMode 0660
        \\TCPSocket 3310
        \\TCPAddr 127.0.0.1
        \\MaxThreads 16
        \\MaxConnectionQueueLength 256
        \\StreamMaxLength 50M
        \\MaxScanSize 200M
        \\MaxFileSize 50M
        \\MaxRecursion 17
        \\MaxFiles 15000
        \\MaxScanTime 90000
        \\ExcludePath ^/proc/
        \\ExcludePath ^/sys/
        \\DatabaseDirectory /var/lib/clamav
        \\User clamav
        \\Foreground yes
        \\LogFile /var/log/clamav/clamd.log
        \\FutureUnsupportedOption 1
        \\FutureUnsupportedOption 2
        \\
    ;

    var cfg: Config = .{};
    defer cfg.deinit(gpa);
    var warnings: std.ArrayList([]u8) = .empty;
    defer {
        for (warnings.items) |w| gpa.free(w);
        warnings.deinit(gpa);
    }
    var diag: ParseDiagnostic = .{};

    try parseClamdConf(gpa, conf, &cfg, &warnings, &diag);

    try std.testing.expectEqualStrings("/var/run/clamav/clamd.ctl", cfg.local_socket.?);
    try std.testing.expectEqual(@as(u32, 0o660), cfg.local_socket_mode);
    try std.testing.expectEqual(@as(?u16, 3310), cfg.tcp_socket);
    try std.testing.expectEqualStrings("127.0.0.1", cfg.tcp_addr.?);
    try std.testing.expectEqual(@as(u32, 16), cfg.max_threads);
    try std.testing.expectEqual(@as(u32, 256), cfg.max_connection_queue_length);
    try std.testing.expectEqual(@as(u64, 50 * 1024 * 1024), cfg.stream_max_length);
    try std.testing.expectEqual(@as(u64, 200 * 1024 * 1024), cfg.max_scan_size);
    try std.testing.expectEqual(@as(u64, 50 * 1024 * 1024), cfg.max_file_size);
    try std.testing.expectEqual(@as(u8, 17), cfg.max_recursion);
    try std.testing.expectEqual(@as(u32, 15_000), cfg.max_files);
    try std.testing.expectEqual(@as(u32, 90_000), cfg.max_scan_time_ms);
    try std.testing.expectEqual(@as(usize, 2), cfg.exclude_paths.items.len);
    try std.testing.expectEqualStrings("^/proc/", cfg.exclude_paths.items[0]);
    try std.testing.expectEqualStrings("^/sys/", cfg.exclude_paths.items[1]);
    try std.testing.expectEqualStrings("/var/lib/clamav", cfg.database_directory.?);
    try std.testing.expectEqualStrings("clamav", cfg.user.?);
    try std.testing.expect(cfg.foreground);
    try std.testing.expectEqualStrings("/var/log/clamav/clamd.log", cfg.log_file.?);

    // Unknown key warned once (deduplicated) and never fatal.
    try std.testing.expectEqual(@as(usize, 1), warnings.items.len);
    try std.testing.expectEqualStrings("FutureUnsupportedOption", warnings.items[0]);

    const lim = cfg.toLimits();
    try std.testing.expectEqual(@as(u64, 200 * 1024 * 1024), lim.max_scan_size);
    try std.testing.expectEqual(@as(u8, 17), lim.max_recursion);
}

test "native TOML and environment overlays beat file values" {
    const gpa = std.testing.allocator;
    var cfg: Config = .{};
    defer cfg.deinit(gpa);
    var diag: ParseDiagnostic = .{};

    try parseNativeToml(gpa,
        \\[daemon]
        \\max_threads = 4
        \\fail_closed = true
        \\pcre_limit_fail_closed = true
        \\cache_size = "16M"
        \\big_window_budget = "128M"
        \\update_feeds = ["https://database.clamav.net/main.cvd", "https://database.clamav.net/daily.cvd"]
        \\
    , &cfg, &diag);

    try std.testing.expectEqual(@as(u32, 4), cfg.max_threads);
    try std.testing.expect(cfg.fail_closed);
    try std.testing.expect(cfg.pcre_limit_fail_closed);
    try std.testing.expectEqual(@as(u64, 16 * 1024 * 1024), cfg.cache_size_bytes);
    try std.testing.expectEqual(@as(u64, 128 * 1024 * 1024), cfg.big_window_budget_bytes);
    try std.testing.expectEqual(@as(usize, 2), cfg.update_feeds.items.len);

    const Map = struct {
        fn get(_: *const anyopaque, name: []const u8) ?[]const u8 {
            if (std.mem.eql(u8, name, "ZAVD_MAX_THREADS")) return "24";
            if (std.mem.eql(u8, name, "ZAVD_FAIL_CLOSED")) return "false";
            if (std.mem.eql(u8, name, "ZAVD_PCRE_LIMIT_FAIL_CLOSED")) return "false";
            if (std.mem.eql(u8, name, "ZAVD_CACHE_SIZE")) return "32M";
            return null;
        }
    };
    const dummy: u8 = 0;
    try applyEnvOverlay(gpa, &cfg, .{ .ctx = &dummy, .getFn = Map.get }, &diag);

    try std.testing.expectEqual(@as(u32, 24), cfg.max_threads);
    try std.testing.expect(!cfg.fail_closed);
    try std.testing.expect(!cfg.pcre_limit_fail_closed);
    try std.testing.expectEqual(@as(u64, 32 * 1024 * 1024), cfg.cache_size_bytes);
}

test "invalid values produce a clear diagnostic naming the key and line" {
    const gpa = std.testing.allocator;
    var cfg: Config = .{};
    defer cfg.deinit(gpa);
    var diag: ParseDiagnostic = .{};

    const bad =
        \\# line 1
        \\MaxThreads 8
        \\StreamMaxLength not-a-size
        \\
    ;
    try std.testing.expectError(error.InvalidValue, parseClamdConf(gpa, bad, &cfg, null, &diag));
    try std.testing.expectEqual(@as(usize, 3), diag.line);
    try std.testing.expectEqualStrings("StreamMaxLength", diag.key);
    try std.testing.expect(diag.message.len > 0);
}
