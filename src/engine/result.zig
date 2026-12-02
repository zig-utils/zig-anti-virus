//! The result of scanning one top-level object (engine/scan.zig): a fixed-size record a worker
//! fills in place and hands out by value. It carries one detection, or the limit that kept the
//! scan from deciding, or nothing, plus every limit event the scan raised.
//!
//! Every field comes from the bytes, the database and the options: tails of the name and path
//! are zeroed and the layout has no padding, so two scans of the same object compare equal byte
//! for byte (`std.mem.eql(u8, std.mem.asBytes(&a), std.mem.asBytes(&b))`), unless
//! `flags.environmental` says the scan depended on time or on what other workers held.
const std = @import("std");
const limits = @import("limits.zig");
const hashidx = @import("../match/hashidx.zig");

pub const Verdict = enum(u8) {
    clean,
    found,
    /// Nothing was found, but a limit kept part of the object from being decided (`limit`).
    limited,
};

/// What found the detection.
pub const Kind = enum(u8) {
    none,
    /// A whole-file hash (.hdb, .hsb): the span is the whole object.
    file_hash,
    /// A PE section hash (.mdb, .msb): the span is the section's stored raw bytes.
    pe_section_hash,
    /// A PE import hash (.imp): no span.
    pe_import_hash,
    /// A body signature (.ndb): the span is the match.
    body,
    /// A logical signature (.ldb, YARA): the span is the last subsig match it touched.
    logical,
    /// A container metadata signature (.cdb): the path names the member it matched, the
    /// object is its container, and there is no span.
    container_meta,
};

/// Which form of the object the span is in.
pub const Stream = enum(u8) {
    raw,
    html_nocomment,
    html_notags,
    html_js,
    text_norm,
};

pub const Flags = packed struct(u8) {
    /// The result depends on more than the bytes, the database and the options: the scan
    /// deadline, the shared big-window budget, or the file changing under the scan.
    environmental: bool = false,
    /// An object on the path was scanned as a prefix: it outgrew MaxFileSize while decoded.
    truncated: bool = false,
    /// The scan cache answered; nothing was read.
    cached: bool = false,
    /// The signature name did not fit `name` and was cut.
    name_truncated: bool = false,
    /// The container path did not fit and was cut (container.PathStack marks the cut "...").
    path_truncated: bool = false,
    _: u3 = 0,
};

/// `sig` when there is no detection.
pub const no_sig: u32 = 0xffff_ffff;
/// `limit` when the verdict is not limited.
pub const no_limit: u8 = 0xff;
pub const name_len = 256;
pub const path_len = 1024;

pub const Result = extern struct {
    /// The match span, in `stream` coordinates of the object at `path`.
    offset: u64 = 0,
    end: u64 = 0,
    /// The raw size of the object at `path`.
    object_size: u64 = 0,
    /// The signature's sigmeta id, or `no_sig`.
    sig: u32 = no_sig,
    /// A bit per `limits.Event` raised anywhere in the scan, `@backingInt(event)` the bit.
    events: u32 = 0,
    path_len: u16 = 0,
    name_len: u16 = 0,
    /// The `fmt.types.ClType` the object was scanned as when it was decided (after a
    /// HandlerType re-scan, the handler's type).
    object_type: u16 = 0,
    verdict: Verdict = .clean,
    kind: Kind = .none,
    stream: Stream = .raw,
    /// The decisive event when `verdict` is limited, else `no_limit`.
    limit: u8 = no_limit,
    /// The container depth of the object at `path` (0 for the top-level object).
    depth: u8 = 0,
    flags: Flags = .{},
    reserved: [4]u8 = @splat(0),
    /// The signature name (`hashidx.SigMeta.name`), zero past `name_len`.
    name: [name_len]u8 = @splat(0),
    /// The container path: the caller's name for the object, then each member's name, joined
    /// with '/' (container.PathStack). Zero past `path_len`.
    path: [path_len]u8 = @splat(0),

    pub fn nameText(r: *const Result) []const u8 {
        return r.name[0..r.name_len];
    }

    pub fn pathText(r: *const Result) []const u8 {
        return r.path[0..r.path_len];
    }

    pub fn hasEvent(r: *const Result, event: limits.Event) bool {
        return r.events & eventBit(event) != 0;
    }

    /// The decisive limit of a limited result.
    pub fn limitEvent(r: *const Result) ?limits.Event {
        if (r.limit == no_limit) return null;
        return @as(limits.Event, @fromBackingInt(r.limit));
    }

    /// Copy `text` in as the path, zeroing the rest. A path the PathStack cut fills it exactly.
    pub fn setPath(r: *Result, text: []const u8) void {
        const n = @min(text.len, path_len);
        @memset(&r.path, 0);
        @memcpy(r.path[0..n], text[0..n]);
        r.path_len = @intCast(n);
        r.flags.path_truncated = text.len >= path_len;
    }

    /// Rebuild the name of signature `sig` from the database's metadata into `name`, zeroing
    /// the rest. Without metadata, or without a record for `sig`, the name is left empty.
    pub fn setName(r: *Result, meta: ?hashidx.SigMeta, sig: u32) void {
        @memset(&r.name, 0);
        r.name_len = 0;
        r.flags.name_truncated = false;
        const m = meta orelse return;
        var buf: [4 * name_len]u8 = undefined;
        const text = m.name(sig, &buf) catch |err| switch (err) {
            // A record the metadata does not have, or cannot read: no name, and not a cut one.
            error.BadSigMeta => return,
            // Longer than even the wide buffer. Only a family of more than `name_len` bytes
            // makes one, and the name starts with its family.
            error.NoSpaceLeft => {
                const rec = m.records[sig];
                const family = m.pool[m.families[rec.family()]..m.families[rec.family() + 1]];
                const n = @min(family.len, name_len);
                @memcpy(r.name[0..n], family[0..n]);
                r.name_len = @intCast(n);
                r.flags.name_truncated = true;
                return;
            },
        };
        const n = @min(text.len, name_len);
        @memcpy(r.name[0..n], text[0..n]);
        r.name_len = @intCast(n);
        r.flags.name_truncated = text.len > name_len;
    }
};

/// The bit `event` sets in `Result.events`.
pub fn eventBit(event: limits.Event) u32 {
    return @as(u32, 1) << @intCast(@backingInt(event));
}

/// `Result.events` for an event set.
pub fn eventBits(set: std.EnumSet(limits.Event)) u32 {
    var bits: u32 = 0;
    var it = set.iterator();
    while (it.next()) |event| bits |= eventBit(event);
    return bits;
}

comptime {
    // No padding anywhere: the fields tile the struct in declaration order.
    const info = @typeInfo(Result).@"struct";
    var at: usize = 0;
    for (info.field_names, info.field_types) |name, T| {
        std.debug.assert(@offsetOf(Result, name) == at);
        at += @sizeOf(T);
    }
    std.debug.assert(at == @sizeOf(Result));
    std.debug.assert(@sizeOf(Result) == 1328);
    // Every event has a bit.
    std.debug.assert(std.enums.values(limits.Event).len <= 32);
}

test "a Result is 1328 bytes with no padding, and a fresh one is all zero but its markers" {
    try std.testing.expectEqual(@as(usize, 1328), @sizeOf(Result));
    const info = @typeInfo(Result).@"struct";
    var at: usize = 0;
    inline for (info.field_names, info.field_types) |name, T| {
        try std.testing.expectEqual(at, @offsetOf(Result, name));
        at += @sizeOf(T);
    }
    try std.testing.expectEqual(@sizeOf(Result), at);
    // A type with no unused bits: equal values are equal bytes.
    try std.testing.expect(std.meta.hasUniqueRepresentation(Result));

    const r: Result = .{};
    const bytes = std.mem.asBytes(&r);
    for (bytes, 0..) |b, i| {
        const sig_at = @offsetOf(Result, "sig");
        const limit_at = @offsetOf(Result, "limit");
        const want: u8 = if ((i >= sig_at and i < sig_at + 4) or i == limit_at) 0xff else 0;
        try std.testing.expectEqual(want, b);
    }
    try std.testing.expectEqual(@as(?limits.Event, null), r.limitEvent());
}

test "events are a bit per limit event; paths are cut with a flag" {
    var set: std.EnumSet(limits.Event) = .empty;
    set.insert(.scan_size);
    set.insert(.import_cap);
    var r: Result = .{ .events = eventBits(set) };
    try std.testing.expect(r.hasEvent(.scan_size));
    try std.testing.expect(r.hasEvent(.import_cap));
    try std.testing.expect(!r.hasEvent(.file_size));
    try std.testing.expectEqual(@as(u32, 1 | (1 << 24)), r.events);

    r.setPath("a.zip/b.txt");
    try std.testing.expectEqualStrings("a.zip/b.txt", r.pathText());
    try std.testing.expect(!r.flags.path_truncated);
    try std.testing.expectEqual(@as(u8, 0), r.path[r.path_len]);
    const long: [path_len]u8 = @splat('p');
    r.setPath(&long);
    try std.testing.expect(r.flags.path_truncated);
    r.setPath("x");
    try std.testing.expectEqualStrings("x", r.pathText());
    try std.testing.expect(!r.flags.path_truncated);
    for (r.path[1..]) |b| try std.testing.expectEqual(@as(u8, 0), b);
}
