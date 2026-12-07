//! The hash stage of a scan: ask the need map which algorithms this file's size calls for, hash
//! only those in one pass over the source, then look each digest up. Files whose size no hash
//! signature has are never hashed. Works on any seekable or streaming source and allocates nothing.
const std = @import("std");
const Io = std.Io;
const db = @import("../db/root.zig");
const hashidx = @import("../match/hashidx.zig");
const ir = @import("../compile/ir.zig");
const source_mod = @import("source.zig");
const limits_mod = @import("limits.zig");
const pe = @import("../fmt/pe.zig");
const multihash = @import("../hash/multihash.zig");
const dispatch = @import("../hash/dispatch.zig");

/// The hash sections of an opened database, ready for lookups.
pub const HashIndex = struct {
    need: [3]?hashidx.NeedMap = @splat(null),
    tables: [9]?hashidx.Table = @splat(null),
    allow: [9]?hashidx.Table = @splat(null),
    meta: ?hashidx.SigMeta = null,
    /// Report PUA signatures (`hashidx.SigMeta.reported`). Off by default, as in clamscan.
    detect_pua: bool = false,

    pub fn load(database: db.reader.Database) !HashIndex {
        var index: HashIndex = .{};
        for (0..3) |scope| {
            if (database.section(.hash_need_map, @intCast(scope))) |bytes| index.need[scope] = try .init(bytes);
        }
        for (0..9) |t| {
            const v: u16 = @intCast(t);
            if (database.section(.hash_hot, v)) |hot| index.tables[t] = try .init(hot, database.section(.hash_cold, v) orelse return error.BadHashTable);
            if (database.section(.fp_tables, v)) |hot| index.allow[t] = try .init(hot, database.section(.fp_tables, 16 + v) orelse return error.BadHashTable);
        }
        if (database.section(.sigmeta, 0)) |records| index.meta = try .init(records, database.section(.name_pool, 0) orelse return error.BadSigMeta);
        return index;
    }
};

pub const Verdict = union(enum) {
    clean,
    /// Signature id; resolve the name with `HashIndex.meta`.
    infected: u32,
    /// A signature matched but an allowlist entry for the same file overrides it.
    allowed: u32,
    limited: limits_mod.Event,
};

/// Hash a whole-file source and look it up. `block` is caller scratch (64 KiB is plenty).
pub fn scanSource(io: Io, index: *const HashIndex, src: source_mod.Source, tracker: *limits_mod.Tracker, block: []u8) !Verdict {
    const size = src.len() orelse return error.UnknownSize;
    if (size < limits_mod.min_scan_size) return .clean;
    tracker.checkFileSize(size) catch return .{ .limited = .file_size };
    var file = FileHashes.init(index, size) orelse return .clean;
    while (file.bytes() < size) {
        const n = try src.readAt(io, file.bytes(), block);
        if (n == 0) break;
        tracker.addScanned(n) catch return .{ .limited = .scan_size };
        file.update(block[0..n]);
    }
    // The reads came up short: the file shrank under the scan. This is the one caller that can
    // tell, so it keeps the error rather than finish's `limited(hash_incomplete)`.
    if (file.bytes() != size) return error.SourceChanged;
    return file.finish(index);
}

/// The whole-file hash stage for callers that already deliver an object's bytes in chunks. The
/// needed algorithms run fused on the runtime-dispatched kernels (hash/dispatch.zig), each one
/// taking 16 KiB pieces of a chunk in turn, so a chunk of any size is pulled from memory once.
pub const FileHashes = struct {
    size: u64,
    need: u8,
    hashes: multihash.Multihash,

    pub fn init(index: *const HashIndex, size: u64) ?FileHashes {
        return initWith(index, size, null);
    }

    /// `init` on a chosen kernel variant; null picks the best for this CPU.
    pub fn initWith(index: *const HashIndex, size: u64, kernels: ?*const dispatch.Kernels) ?FileHashes {
        if (size < limits_mod.min_scan_size) return null;
        const map = index.need[@backingInt(ir.HashScope.file)] orelse return null;
        const need = map.mask(size);
        if (need == 0) return null;
        return .{ .size = size, .need = need, .hashes = .init(multihash.fromNeed(need), .{ .kernels = kernels }) };
    }

    /// Bytes fed so far.
    pub fn bytes(file: *const FileHashes) u64 {
        return file.hashes.len;
    }

    pub fn update(file: *FileHashes, chunk: []const u8) void {
        file.hashes.update(chunk);
    }

    /// Look the digests up: MD5, then SHA-1, then SHA-256, the first reported hit wins, and the
    /// whole-file allowlist is consulted only after a hit. Bytes fed that differ from `size`
    /// give `limited(hash_incomplete)`, never a clean: no digest of the file exists. A caller
    /// that feeds whole objects (layerscan) cannot see it; `scanSource`, which does its own
    /// reads, reports a short read as error.SourceChanged before finishing; any other caller
    /// treats it as a limit event like the rest.
    pub fn finish(file: *FileHashes, index: *const HashIndex) Verdict {
        if (file.hashes.len != file.size) return .{ .limited = .hash_incomplete };
        const d = file.hashes.final();
        const digests = [_]struct { algo: ir.HashAlgo, bit: u8, bytes: []const u8 }{
            .{ .algo = .md5, .bit = hashidx.need_md5, .bytes = &d.md5 },
            .{ .algo = .sha1, .bit = hashidx.need_sha1, .bytes = &d.sha1 },
            .{ .algo = .sha256, .bit = hashidx.need_sha256, .bytes = &d.sha256 },
        };
        for (digests) |h| {
            if (file.need & h.bit == 0) continue;
            const table = index.tables[hashidx.tableVariant(h.algo, .file)] orelse continue;
            const sig = table.lookup(file.size, h.bytes) orelse continue;
            if (!hashidx.SigMeta.reported(index.meta, sig, index.detect_pua)) continue;
            // Check the whole-file allowlist only when a hash hit.
            for (digests) |a| {
                if (file.need & a.bit == 0) continue;
                if (index.allow[hashidx.tableVariant(a.algo, .file)]) |allow| {
                    if (allow.lookup(file.size, a.bytes) != null) return .{ .allowed = sig };
                }
            }
            return .{ .infected = sig };
        }
        return .clean;
    }
};

/// Whether `data` matches a whole-file false-positive allowlist entry (`.fp` MD5 or `.sfp`
/// SHA-1/SHA-256). Computed lazily only after a non-hash detection fires, so clean files pay
/// nothing and only algorithms present in `index.allow` are hashed (P6.36, #123).
pub fn isAllowedFile(index: *const HashIndex, data: []const u8) bool {
    const size: u64 = data.len;
    if (size < limits_mod.min_scan_size) return false;
    var need: u8 = 0;
    const algos = [_]struct { algo: ir.HashAlgo, bit: u8 }{
        .{ .algo = .md5, .bit = hashidx.need_md5 },
        .{ .algo = .sha1, .bit = hashidx.need_sha1 },
        .{ .algo = .sha256, .bit = hashidx.need_sha256 },
    };
    for (algos) |a| {
        if (index.allow[hashidx.tableVariant(a.algo, .file)] != null) need |= a.bit;
    }
    if (need == 0) return false;
    var mh = multihash.Multihash.init(multihash.fromNeed(need), .{});
    mh.update(data);
    const d = mh.final();
    const digests = [_]struct { algo: ir.HashAlgo, bit: u8, bytes: []const u8 }{
        .{ .algo = .md5, .bit = hashidx.need_md5, .bytes = &d.md5 },
        .{ .algo = .sha1, .bit = hashidx.need_sha1, .bytes = &d.sha1 },
        .{ .algo = .sha256, .bit = hashidx.need_sha256, .bytes = &d.sha256 },
    };
    for (digests) |h| {
        if (need & h.bit == 0) continue;
        if (index.allow[hashidx.tableVariant(h.algo, .file)]) |allow| {
            if (allow.lookup(size, h.bytes) != null) return true;
        }
    }
    return false;
}

/// Section (.mdb/.msb) and import (.imp) hashes of a parsed PE. A section is hashed only when
/// the pe_section need map lists its stored raw size, and only with the algorithms that size
/// needs; the import hash is computed only when the pe_import map lists any size at all. A
/// memory source hashes each section once, every needed algorithm fused over the resident bytes
/// (`pe.sectionDigestBytes`); another source reads it once per algorithm into `block`. Lookups
/// go MD5, SHA-1, SHA-256 per section, first hit. An import table cut by its caps is still
/// hashed and looked up, and with no hit gives `limited(import_cap)` rather than a clean.
pub fn scanPe(io: Io, index: *const HashIndex, src: source_mod.Source, info: *const pe.Info, block: []u8) Verdict {
    const algos = .{
        .{ ir.HashAlgo.md5, hashidx.need_md5, std.crypto.hash.Md5, multihash.Algo.md5 },
        .{ ir.HashAlgo.sha1, hashidx.need_sha1, std.crypto.hash.Sha1, multihash.Algo.sha1 },
        .{ ir.HashAlgo.sha256, hashidx.need_sha256, std.crypto.hash.sha2.Sha256, multihash.Algo.sha256 },
    };
    if (index.need[@backingInt(ir.HashScope.pe_section)]) |map| {
        // Algorithms with no section table are never computed.
        var tabled: u8 = 0;
        inline for (algos) |a| if (index.tables[hashidx.tableVariant(a[0], .pe_section)] != null) {
            tabled |= a[1];
        };
        for (info.sections) |*s| {
            const need = map.mask(s.stored_raw_size) & tabled;
            if (need == 0) continue;
            switch (src) {
                .memory => |view| if (pe.sectionDigestBytes(view, s, multihash.fromNeed(need))) |d| {
                    inline for (algos) |a| if (need & a[1] != 0) {
                        const digest = &@field(d, @tagName(a[3]));
                        if (index.tables[hashidx.tableVariant(a[0], .pe_section)].?.lookup(s.stored_raw_size, digest)) |sig|
                            if (hashidx.SigMeta.reported(index.meta, sig, index.detect_pua)) return .{ .infected = sig };
                    };
                },
                else => inline for (algos) |a| if (need & a[1] != 0) {
                    if (pe.sectionDigest(io, src, s, a[2], block)) |d| {
                        if (index.tables[hashidx.tableVariant(a[0], .pe_section)].?.lookup(s.stored_raw_size, &d)) |sig|
                            if (hashidx.SigMeta.reported(index.meta, sig, index.detect_pua)) return .{ .infected = sig };
                    }
                },
            }
        }
    }
    if (index.tables[hashidx.tableVariant(.md5, .pe_import)]) |table| {
        if (pe.importHash(io, src, info)) |ih| {
            const listed = if (index.need[@backingInt(ir.HashScope.pe_import)]) |map| map.mask(ih.size) != 0 else true;
            if (listed) if (table.lookup(ih.size, &ih.md5)) |sig| if (hashidx.SigMeta.reported(index.meta, sig, index.detect_pua)) return .{ .infected = sig };
            if (ih.capped) return .{ .limited = .import_cap };
        }
    }
    return .clean;
}

test "section-hash and import-hash signatures detect a PE" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    const sample = fixtures.exes[0].bytes;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // .text is the 512 bytes at 0x200 (independent of the parser's section mapping).
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(sample[0x200..0x400], &md5, .{});
    var line_buf: [128]u8 = undefined;
    const mdb = try std.fmt.bufPrint(&line_buf, "512:{s}:Test.Section.Text\n", .{std.fmt.bytesToHex(md5, .lower)});
    var sections: [pe.max_sections]pe.Section = undefined;

    for ([_]struct { file: []const u8, text: []const u8, name: []const u8 }{
        .{ .file = "t.mdb", .text = mdb, .name = "Test.Section.Text" },
        // The ClamAV documentation's clam.exe import hash; the fixture imports the same two functions.
        .{ .file = "t.imp", .text = "98c88d882f01a3f6ac1e5f7dfd761624:39:Test.Import.Clam\n", .name = "Test.Import.Clam" },
    }) |case| {
        var c = Compiler.init(gpa);
        defer c.deinit();
        try c.addFile(case.file, case.text);
        _ = try c.write(io, tmp.dir, "pe.zavdb", .{ .db_version = 1 });
        const database = try db.reader.open(io, tmp.dir, "pe.zavdb", .{ .allow_unsigned = true });
        defer database.close();
        const index = try HashIndex.load(database);
        const info = try pe.parse(io, .{ .memory = sample }, &sections);
        var block: [4096]u8 = undefined;
        const v = scanPe(io, &index, .{ .memory = sample }, &info, &block);
        var name_buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings(case.name, try index.meta.?.name(v.infected, &name_buf));
        // A PE without that section or import table stays clean.
        const other = fixtures.exes[4].bytes; // overlapping sections: .rdata reads .text bytes
        const other_info = try pe.parse(io, .{ .memory = other }, &sections);
        if (std.mem.eql(u8, case.file, "t.imp")) try std.testing.expectEqual(Verdict.clean, scanPe(io, &index, .{ .memory = other }, &other_info, &block));
    }
}

test "compile the built-in signatures and detect EICAR end to end" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const builtin_rules = @import("../compile/builtin.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var c = Compiler.init(gpa);
    defer c.deinit();
    try c.addBuiltin();
    _ = try c.write(io, tmp.dir, "builtin.zavdb", .{ .db_version = 1 });

    const database = try db.reader.open(io, tmp.dir, "builtin.zavdb", .{ .allow_unsigned = true });
    defer database.close();
    const index = try HashIndex.load(database);
    var block: [4096]u8 = undefined;
    var tracker = limits_mod.Tracker.init(.{});
    var name_buf: [64]u8 = undefined;

    const hit = try scanSource(io, &index, .{ .memory = builtin_rules.eicar }, &tracker, &block);
    try std.testing.expectEqualStrings(builtin_rules.eicar_name, try index.meta.?.name(hit.infected, &name_buf));

    // One byte different: same size, no match. A different size is never hashed at all.
    var altered: [builtin_rules.eicar.len]u8 = builtin_rules.eicar.*;
    altered[0] = 'Y';
    try std.testing.expectEqual(Verdict.clean, try scanSource(io, &index, .{ .memory = &altered }, &tracker, &block));
    try std.testing.expectEqual(Verdict.clean, try scanSource(io, &index, .{ .memory = "hello" }, &tracker, &block));
    try std.testing.expectEqual(@as(u8, 0), index.need[0].?.mask(5));
}

const TestFile = struct { []const u8, []const u8 };

/// Compile source files (name, text) and open the database, for the tests below.
fn testIndex(tmp: *std.testing.TmpDir, files: []const TestFile) !struct { db.reader.Database, HashIndex } {
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const io = std.testing.io;
    var c = Compiler.init(std.testing.allocator);
    defer c.deinit();
    for (files) |f| try c.addFile(f[0], f[1]);
    _ = try c.write(io, tmp.dir, "t.zavdb", .{ .db_version = 1 });
    const database = try db.reader.open(io, tmp.dir, "t.zavdb", .{ .allow_unsigned = true });
    errdefer database.close();
    return .{ database, try HashIndex.load(database) };
}

test "file hashes equal std.crypto over random chunkings on every runnable kernel set" {
    const gpa = std.testing.allocator;
    const arch = @import("../simd/arch.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data = try gpa.alloc(u8, 3 * multihash.Multihash.sub_block_len + 4321);
    defer gpa.free(data);
    var prng = std.Random.DefaultPrng.init(0x603_0002);
    const random = prng.random();
    random.bytes(data);

    var md5: [16]u8 = undefined;
    var sha1: [20]u8 = undefined;
    var sha256: [32]u8 = undefined;
    std.crypto.hash.Md5.hash(data, &md5, .{});
    std.crypto.hash.Sha1.hash(data, &sha1, .{});
    std.crypto.hash.sha2.Sha256.hash(data, &sha256, .{});

    // Every linked variant this CPU runs, and the portable kernels.
    var kernels: [9]*const dispatch.Kernels = undefined;
    var nk: usize = 0;
    for (dispatch.all) |*k| if (dispatch.supports(arch.detect(), k.requires)) {
        kernels[nk] = k;
        nk += 1;
    };
    kernels[nk] = &dispatch.portable;
    nk += 1;

    var text_buf: [3][160]u8 = undefined;
    const md5_line: TestFile = .{ "t.hdb", try std.fmt.bufPrint(&text_buf[0], "{x}:{d}:Test.File.Md5\n", .{ &md5, data.len }) };
    const sha1_line: TestFile = .{ "t.hsb", try std.fmt.bufPrint(&text_buf[1], "{x}:{d}:Test.File.Sha1\n", .{ &sha1, data.len }) };
    const sha256_line: TestFile = .{ "u.hsb", try std.fmt.bufPrint(&text_buf[2], "{x}:{d}:Test.File.Sha256\n", .{ &sha256, data.len }) };
    // One database per algorithm, and one with all three: MD5 is looked up first.
    for ([_]struct { files: []const TestFile, name: []const u8, need: u8 }{
        .{ .files = &.{md5_line}, .name = "Test.File.Md5", .need = hashidx.need_md5 },
        .{ .files = &.{sha1_line}, .name = "Test.File.Sha1", .need = hashidx.need_sha1 },
        .{ .files = &.{sha256_line}, .name = "Test.File.Sha256", .need = hashidx.need_sha256 },
        .{ .files = &.{ sha256_line, sha1_line, md5_line }, .name = "Test.File.Md5", .need = 7 },
    }) |case| {
        const database, const index = try testIndex(&tmp, case.files);
        defer database.close();
        for (kernels[0..nk]) |k| for (0..8) |round| {
            var fh = FileHashes.initWith(&index, data.len, k).?;
            try std.testing.expectEqual(case.need, fh.need);
            try std.testing.expect(fh.hashes.running.eql(multihash.fromNeed(case.need)));
            // The variant asked for is the one running.
            try std.testing.expectEqual(@intFromPtr(k.md5), @intFromPtr(fh.hashes.md5.blocks));
            try std.testing.expectEqual(@intFromPtr(k.sha1), @intFromPtr(fh.hashes.sha1.blocks));
            try std.testing.expectEqual(@intFromPtr(k.sha256), @intFromPtr(fh.hashes.sha256.blocks));
            // Whole, then cut at random points from 1 byte to two sub-blocks.
            var off: usize = 0;
            while (off < data.len) {
                const n = if (round == 0) data.len else random.intRangeAtMost(usize, 1, 2 * multihash.Multihash.sub_block_len);
                const end = @min(data.len, off + n);
                fh.update(data[off..end]);
                off = end;
            }
            try std.testing.expectEqual(@as(u64, data.len), fh.bytes());
            var copy = fh;
            const d = copy.hashes.final();
            if (case.need & hashidx.need_md5 != 0) try std.testing.expectEqualSlices(u8, &md5, &d.md5);
            if (case.need & hashidx.need_sha1 != 0) try std.testing.expectEqualSlices(u8, &sha1, &d.sha1);
            if (case.need & hashidx.need_sha256 != 0) try std.testing.expectEqualSlices(u8, &sha256, &d.sha256);
            var name_buf: [64]u8 = undefined;
            try std.testing.expectEqualStrings(case.name, try index.meta.?.name(fh.finish(&index).infected, &name_buf));
        };
    }
}

test "a whole-file hash fed other than the file's size is limited, never clean" {
    const io = std.testing.io;
    const builtin_rules = @import("../compile/builtin.zig");
    const Compiler = @import("../compile/compiler.zig").Compiler;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var c = Compiler.init(std.testing.allocator);
    defer c.deinit();
    try c.addBuiltin();
    _ = try c.write(io, tmp.dir, "builtin.zavdb", .{ .db_version = 1 });
    const database = try db.reader.open(io, tmp.dir, "builtin.zavdb", .{ .allow_unsigned = true });
    defer database.close();
    const index = try HashIndex.load(database);
    const eicar = builtin_rules.eicar;

    // A source that ends early (the file shrank), or runs on past its size.
    var short = FileHashes.init(&index, eicar.len).?;
    short.update(eicar[0 .. eicar.len - 1]);
    try std.testing.expectEqual(Verdict{ .limited = .hash_incomplete }, short.finish(&index));
    var empty = FileHashes.init(&index, eicar.len).?;
    try std.testing.expectEqual(Verdict{ .limited = .hash_incomplete }, empty.finish(&index));
    var long = FileHashes.init(&index, eicar.len).?;
    long.update(eicar);
    long.update("!");
    try std.testing.expectEqual(Verdict{ .limited = .hash_incomplete }, long.finish(&index));
    var whole = FileHashes.init(&index, eicar.len).?;
    whole.update(eicar);
    try std.testing.expect(whole.finish(&index) == .infected);
}

test "scanPe: an import table cut by its caps is limited unless the partial hash hits" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var sections: [pe.max_sections]pe.Section = undefined;
    var block: [4096]u8 = undefined;

    const capped = try pe.testImportPe(gpa, 1, pe.max_imports + 1);
    defer gpa.free(capped);
    const whole = try pe.testImportPe(gpa, 1, 3);
    defer gpa.free(whole);
    const capped_info = try pe.parse(io, .{ .memory = capped }, &sections);
    const ih = pe.importHash(io, .{ .memory = capped }, &capped_info).?;
    try std.testing.expect(ih.capped);

    // An .imp table naming another import list: the capped PE is limited, the whole one clean.
    {
        const database, const index = try testIndex(&tmp, &.{.{ "t.imp", "00112233445566778899aabbccddeeff:39:Test.Import.Other\n" }});
        defer database.close();
        try std.testing.expectEqual(Verdict{ .limited = .import_cap }, scanPe(io, &index, .{ .memory = capped }, &capped_info, &block));
        const whole_info = try pe.parse(io, .{ .memory = whole }, &sections);
        try std.testing.expectEqual(Verdict.clean, scanPe(io, &index, .{ .memory = whole }, &whole_info, &block));
    }
    // An .imp entry of the capped hash's own size but another MD5: listed, no hit, still limited.
    {
        var line_buf: [96]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "00112233445566778899aabbccddeeff:{d}:Test.Import.Other\n", .{ih.size});
        const database, const index = try testIndex(&tmp, &.{.{ "t.imp", line }});
        defer database.close();
        try std.testing.expect(index.need[@backingInt(ir.HashScope.pe_import)].?.mask(ih.size) != 0);
        try std.testing.expectEqual(Verdict{ .limited = .import_cap }, scanPe(io, &index, .{ .memory = capped }, &capped_info, &block));
    }
    // A signature on the hash of the entries before the cap still detects, as before the flag.
    {
        var line_buf: [96]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "{x}:{d}:Test.Import.Capped\n", .{ &ih.md5, ih.size });
        const database, const index = try testIndex(&tmp, &.{.{ "t.imp", line }});
        defer database.close();
        const info = try pe.parse(io, .{ .memory = capped }, &sections);
        var name_buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings("Test.Import.Capped", try index.meta.?.name(scanPe(io, &index, .{ .memory = capped }, &info, &block).infected, &name_buf));
    }
}

test "scanPe: section hashes agree between a resident view and a file" {
    const io = std.testing.io;
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var sections: [pe.max_sections]pe.Section = undefined;
    var block: [1000]u8 = undefined;
    const sample = fixtures.exes[0].bytes;
    const text = sample[0x200..0x400];

    // .text by SHA-1 and SHA-256 (one fused pass on the view, one read each from the file),
    // by SHA-256 alone, and a SHA-1 entry for other bytes of that size (no hit).
    var digests: [2][32]u8 = undefined;
    std.crypto.hash.Sha1.hash(text, digests[0][0..20], .{});
    std.crypto.hash.sha2.Sha256.hash(text, &digests[1], .{});
    var buf: [2][160]u8 = undefined;
    const sha1_line = try std.fmt.bufPrint(&buf[0], "512:{x}:Test.Section.Sha1\n", .{digests[0][0..20]});
    const sha256_line = try std.fmt.bufPrint(&buf[1], "512:{x}:Test.Section.Sha256\n", .{&digests[1]});
    try tmp.dir.writeFile(io, .{ .sub_path = "pe.exe", .data = sample });
    const file = try tmp.dir.openFile(io, "pe.exe", .{});
    defer file.close(io);
    const info = try pe.parse(io, .{ .memory = sample }, &sections);
    for ([_]struct { files: []const TestFile, name: ?[]const u8 }{
        .{ .files = &.{ .{ "t.msb", sha256_line }, .{ "u.msb", sha1_line } }, .name = "Test.Section.Sha1" },
        .{ .files = &.{.{ "t.msb", sha256_line }}, .name = "Test.Section.Sha256" },
        .{ .files = &.{.{ "t.msb", "512:0123456789abcdef0123456789abcdef01234567:Test.Section.Other\n" }}, .name = null },
    }) |case| {
        const database, const index = try testIndex(&tmp, case.files);
        defer database.close();
        const sources = [_]source_mod.Source{ .{ .memory = sample }, .{ .file = .{ .file = file, .len = sample.len } } };
        for (sources) |src| {
            const v = scanPe(io, &index, src, &info, &block);
            if (case.name) |name| {
                var name_buf: [64]u8 = undefined;
                try std.testing.expectEqualStrings(name, try index.meta.?.name(v.infected, &name_buf));
            } else try std.testing.expectEqual(Verdict.clean, v);
        }
    }
}
