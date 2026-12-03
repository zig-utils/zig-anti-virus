//! A seeded mix of objects for the scan pipeline's whole-run tests (engine/scan_test.zig): the
//! committed fixtures and byte mutations of them, text, binary, HTML with scripts and data
//! URIs, executables, gzip, zip, tar and mail with base64 parts, and containers nested past
//! `max_depth`, from 6 bytes to 256 KiB, with about one object in a hundred over 1 MiB. Probes
//! for the mix's signatures (`database`) sit across 64 KiB sub-block seams, so a share of the
//! objects is found, and runs that wear out a PCRE subsig's step budget make a share limited.
//!
//! Object `i` depends on the seed and `i` alone, never on the objects before it or on where its
//! memory is, so a run can build each object when it scans it, in any order, any number of
//! times. Nothing is downloaded: every byte comes from the PRNG and the committed fixtures.
const std = @import("std");
const fixtures = @import("../fmt/fixtures/fixtures.zig");
const doc_fixtures = @import("../fmt/fixtures/docs.zig");
const mime = @import("../fmt/mime.zig");
const builtin_rules = @import("../compile/builtin.zig");

const Allocator = std.mem.Allocator;
const Random = std.Random;

pub const Object = struct {
    name: []const u8,
    bytes: []const u8,
    /// Over `big_min`: written to a file and scanned with `scanFile`, so it is mapped.
    big: bool,
};

/// Objects over this many bytes are written to files and scanned from them.
pub const big_min: usize = 1024 * 1024;
/// The largest object other than a big one.
pub const max_len: usize = 256 * 1024;
/// The sub-block seam probes are placed across (bodyscan.sub_block).
pub const seam: usize = 64 * 1024;

/// Probes the mix's database finds. The text probe is found in the text form only: its raw
/// bytes have a tab and a line break where the form has single spaces.
pub const probe_body = "ZAVMIXPROBE";
pub const probe_html = "ZAVMIXHTML";
pub const probe_text = "ZAV mix\t\r\n TEXT";
pub const probe_js = "zavmixscript";
/// Both subsigs of the logical signature, which needs the two.
pub const probe_ldb = [2][]const u8{ "ZAVLDBONE", "ZAVLDBTWO" };
/// The PCRE subsig's trigger, before a run of 'a' the regex backtracks over.
pub const probe_regex = "ZAVREGEX";
/// A member name the `.cdb` record names.
pub const cdb_name = "cdbprobe.bin";
/// The regex step budget the pipelines are given, so long runs after `probe_regex` run out.
pub const regex_steps: u32 = 20_000;

/// A payload whose MD5 the database lists, put in containers whole.
pub fn hashedPayload() [3000]u8 {
    var out: [3000]u8 = undefined;
    var prng = Random.DefaultPrng.init(0x6d69785f68617368);
    prng.random().bytes(&out);
    @memcpy(out[0..8], "ZAVHASH\x00");
    return out;
}

/// The length of `longPayload`: over two 64 KiB feed blocks and not a multiple of one, so a
/// fused hasher sees it in several blocks with a short last one. It stays under the spill
/// threshold the scan tests set, so a stream child holding it is fed from scratch.
pub const long_len: usize = 2 * 64 * 1024 + 19_929;

/// A second payload whose MD5 the database lists, put in containers whole and scanned alone.
pub fn longPayload(a: Allocator) Allocator.Error![]u8 {
    const out = try a.alloc(u8, long_len);
    var prng = Random.DefaultPrng.init(0x6d69785f6c6f6e67);
    prng.random().bytes(out);
    @memcpy(out[0..8], "ZAVLONG\x00");
    return out;
}

/// The mix's signatures as (file name, text) pairs for the compiler, to go with the built-in
/// EICAR hashes: body, HTML, text and JavaScript probes, EICAR's head anywhere, a logical
/// signature, a PCRE subsig, hashes of `hashedPayload` and `longPayload`, and a `.cdb` record
/// on a member name.
pub fn database(a: Allocator) ![]const [2][]const u8 {
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(&hashedPayload(), &md5, .{});
    var long_md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(try longPayload(a), &long_md5, .{});
    const ndb = try std.fmt.allocPrint(a, "Mix.Body:0:*:{x}\nMix.Eicar.Head:0:*:{x}\nMix.Html:3:*:{x}\nMix.Text:7:*:{x}\nMix.Js:3:*:{x}\n", .{
        probe_body, builtin_rules.eicar[0..24], "zavmixhtml", "zav mix text", probe_js,
    });
    const ldb = try std.fmt.allocPrint(a, "Mix.Ldb;Engine:51-255,Target:0;0&1;{x};{x}\nMix.Pcre;Engine:81-255,Target:0;0&1;{x};0/ZAVREGEX[ab]*[ab]*[ab]*c/\n", .{
        probe_ldb[0], probe_ldb[1], probe_regex,
    });
    const hdb = try std.fmt.allocPrint(a, "{x}:3000:Mix.Hash\n{x}:{d}:Mix.Hash.Long\n", .{ md5, long_md5, long_len });
    const out = try a.alloc([2][]const u8, 4);
    out[0] = .{ "mix.ndb", ndb };
    out[1] = .{ "mix.ldb", ldb };
    out[2] = .{ "mix.hdb", hdb };
    out[3] = .{ "mix.cdb", "Mix.Cdb:CL_TYPE_ZIP:*:^cdbprobe\\.bin$:*:*:*:*:*:*\n" };
    return out;
}

pub const Mix = struct {
    seed: u64,
    count: usize,

    /// Object `i`, built in `a`, which the caller frees (an arena reset per object).
    pub fn object(m: Mix, a: Allocator, i: usize) !Object {
        var prng = Random.DefaultPrng.init(m.seed ^ (@as(u64, i) +% 1) *% 0x9e37_79b9_7f4a_7c15);
        var g: Gen = .{ .a = a, .r = prng.random() };
        const name = try std.fmt.allocPrint(a, "mix-{d}", .{i});
        if (g.chance(1, 100)) {
            const bytes = try g.big();
            return .{ .name = name, .bytes = bytes, .big = true };
        }
        return .{ .name = name, .bytes = try g.any(g.size(max_len), 0), .big = false };
    }
};

/// A heap that counts every call made to it.
pub const Counting = struct {
    child: std.mem.Allocator,
    calls: u64 = 0,

    pub fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &vtable };
    }

    const vtable: std.mem.Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(ctx: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.calls += 1;
        return c.child.rawAlloc(n, alignment, ra);
    }

    fn resize(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.calls += 1;
        return c.child.rawResize(buf, alignment, n, ra);
    }

    fn remap(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.calls += 1;
        return c.child.rawRemap(buf, alignment, n, ra);
    }

    fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.calls += 1;
        c.child.rawFree(buf, alignment, ra);
    }
};

const Gen = struct {
    a: Allocator,
    r: Random,

    fn chance(g: *Gen, n: u32, of: u32) bool {
        return g.r.uintLessThan(u32, of) < n;
    }

    fn below(g: *Gen, n: usize) usize {
        return g.r.uintLessThan(usize, n);
    }

    /// A size from 6 bytes to `max`, as many of each order of magnitude.
    fn size(g: *Gen, max: usize) usize {
        if (max <= 6) return max;
        const lo = @log(6.0);
        const hi = @log(@as(f64, @floatFromInt(max)));
        const s: usize = @intFromFloat(@exp(lo + (hi - lo) * g.r.float(f64)));
        return std.math.clamp(s, 6, max);
    }

    /// One object of about `len` bytes at container depth `depth`.
    fn any(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        const k = g.below(100);
        if (depth > 3 and k >= 40) return g.leaf(len);
        return switch (k) {
            0...9 => g.fixture(),
            10...19 => g.mutated(),
            20...31 => g.text(len),
            32...46 => g.binary(len),
            47...56 => g.html(len, depth),
            57...62 => g.exe(),
            63...69 => g.gzip(len, depth),
            70...79 => g.zip(len, depth),
            80...84 => g.tar(len, depth),
            85...91 => g.mail(len, depth),
            92...96 => g.nested(len),
            else => g.tiny(),
        };
    }

    /// A leaf: no container.
    fn leaf(g: *Gen, len: usize) Allocator.Error![]u8 {
        return switch (g.below(4)) {
            0 => g.text(len),
            1 => g.html(len, 9),
            else => g.binary(len),
        };
    }

    /// An object over 1 MiB: binary or text with probes, alone, in a zip, or in a stored gzip.
    fn big(g: *Gen) Allocator.Error![]u8 {
        const len = big_min + 1 + g.below(big_min + big_min / 2);
        const inner = if (g.chance(1, 2)) try g.text(len) else try g.binary(len);
        return switch (g.below(4)) {
            0, 1 => inner,
            2 => storedZip(g.a, &.{ .{ "big.bin", inner }, .{ "m.bin", try g.any(g.size(8192), 1) } }),
            else => gzipStored(g.a, inner),
        };
    }

    fn fixture(g: *Gen) Allocator.Error![]u8 {
        const n_arch = fixtures.archives.len;
        const n_exe = fixtures.exes.len;
        const n_doc = doc_fixtures.docs.len;
        const n_mail = mime.evasion_bytes.len;
        const vectors = fixtures.gzip_vectors ++ fixtures.bzip2_vectors ++ fixtures.xz_vectors ++ fixtures.lzma_vectors ++
            fixtures.zstd_vectors ++ fixtures.bomb_vectors ++ fixtures.lzfse_vectors;
        var k = g.below(n_arch + n_exe + n_doc + n_mail + vectors.len);
        const bytes = if (k < n_arch) fixtures.archives[k].bytes else b: {
            k -= n_arch;
            if (k < n_exe) break :b fixtures.exes[k].bytes;
            k -= n_exe;
            if (k < n_doc) break :b doc_fixtures.docs[k].bytes;
            k -= n_doc;
            if (k < n_mail) break :b mime.evasion_bytes[k];
            break :b vectors[k - n_mail].compressed;
        };
        return g.a.dupe(u8, bytes);
    }

    /// A fixture with bytes flipped, cut short, or with a probe written over it.
    fn mutated(g: *Gen) Allocator.Error![]u8 {
        var b = try g.fixture();
        switch (g.below(3)) {
            0 => for (0..1 + g.below(8)) |_| {
                b[g.below(b.len)] ^= @as(u8, 1) << @intCast(g.below(8));
            },
            1 => b = b[0..@min(b.len, @max(6, g.below(b.len + 1)))],
            else => if (b.len > 64) {
                const p = if (g.chance(1, 2)) probe_body else builtin_rules.eicar;
                const at = g.below(b.len - @min(b.len, p.len) + 1);
                const n = @min(p.len, b.len - at);
                @memcpy(b[at..][0..n], p[0..n]);
            },
        }
        return b;
    }

    fn tiny(g: *Gen) Allocator.Error![]u8 {
        if (g.chance(1, 3)) return g.a.dupe(u8, builtin_rules.eicar);
        // Not tiny: the long hashed payload alone, so a root is hashed over several blocks.
        if (g.chance(1, 4)) return longPayload(g.a);
        const b = try g.a.alloc(u8, 6 + g.below(95));
        g.r.bytes(b);
        return b;
    }

    /// Where a probe of `n` bytes goes in `len` bytes: across a 64 KiB seam when the object has
    /// one, ending on, starting on or straddling it, else anywhere.
    fn probeAt(g: *Gen, len: usize, n: usize) ?usize {
        if (len < n) return null;
        if (len > seam + n and g.chance(3, 4)) {
            const seams = (len - n) / seam;
            if (seams > 0) {
                const s = (1 + g.below(seams)) * seam;
                const at = s - g.below(n + 1);
                if (at + n <= len) return at;
            }
        }
        return g.below(len - n + 1);
    }

    /// Write probes over `b`: sometimes a body, EICAR head, logical, or PCRE probe.
    fn probes(g: *Gen, b: []u8) void {
        if (g.chance(1, 30)) g.put(b, probe_body);
        if (g.chance(1, 60)) g.put(b, builtin_rules.eicar);
        if (g.chance(1, 25)) {
            g.put(b, probe_ldb[0]);
            if (g.chance(2, 3)) g.put(b, probe_ldb[1]);
        }
        if (g.chance(1, 10)) {
            // The trigger, then a run of 'a' the regex backtracks over and no 'c' to end it: a
            // long run wears out `regex_steps`, a short one does not, and neither matches.
            const run = 8 + g.below(4000);
            if (b.len >= probe_regex.len + run + 1) {
                const at = g.probeAt(b.len - run - 1, probe_regex.len) orelse return;
                @memcpy(b[at..][0..probe_regex.len], probe_regex);
                @memset(b[at + probe_regex.len ..][0..run], 'a');
                b[at + probe_regex.len + run] = 'x';
            }
        }
    }

    fn put(g: *Gen, b: []u8, p: []const u8) void {
        const at = g.probeAt(b.len, p.len) orelse return;
        @memcpy(b[at..][0..p.len], p);
    }

    fn binary(g: *Gen, len: usize) Allocator.Error![]u8 {
        const b = try g.a.alloc(u8, len);
        if (g.chance(1, 4)) {
            // Low-entropy binary: runs and small values, as executables and documents have.
            var i: usize = 0;
            while (i < len) {
                const n = @min(len - i, 1 + g.below(64));
                @memset(b[i..][0..n], @truncate(g.below(16)));
                i += n;
            }
        } else g.r.bytes(b);
        // Not a format the walker would take it for, unless a probe says otherwise.
        if (len >= 4) @memcpy(b[0..4], "ZMX\x00");
        g.probes(b);
        return b;
    }

    /// Text with, sometimes, a text-form probe or a body probe.
    fn text(g: *Gen, len: usize) Allocator.Error![]u8 {
        const b = try g.words(len);
        if (g.chance(1, 12)) g.put(b, probe_text);
        if (g.chance(1, 25)) g.put(b, probe_body);
        return b;
    }

    /// Words, spaces, tabs and line breaks, with no probe.
    fn words(g: *Gen, len: usize) Allocator.Error![]u8 {
        const b = try g.a.alloc(u8, len);
        const vocab = [_][]const u8{ "the", "scan", "pipeline", "reads", "every", "object", "once", "and", "Zig", "BYTES", "Data", "of", "a", "file" };
        var i: usize = 0;
        while (i < len) {
            const w = vocab[g.below(vocab.len)];
            const n = @min(w.len, len - i);
            @memcpy(b[i..][0..n], w[0..n]);
            i += n;
            if (i < len) {
                b[i] = if (g.chance(1, 12)) '\n' else if (g.chance(1, 20)) '\t' else ' ';
                i += 1;
            }
        }
        return b;
    }

    fn html(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        try out.appendSlice(g.a, "<html><head><title>mix</title></head><body>\n");
        // Each probe at most once a page, at an element boundary.
        var html_probe = g.chance(1, 6);
        var js_probe = g.chance(1, 8);
        while (out.items.len < len) {
            switch (g.below(10)) {
                0 => {
                    try out.appendSlice(g.a, "<script>var x = ");
                    try out.print(g.a, "{d}", .{g.below(1000)});
                    try out.appendSlice(g.a, if (js_probe) "; var " ++ probe_js ++ " = 1;" else "; x += 1;");
                    js_probe = false;
                    try out.appendSlice(g.a, "</script>\n");
                },
                1 => {
                    // A data URI: EICAR, a small object, or a nested container when shallow.
                    const inner = if (g.chance(1, 10))
                        try g.a.dupe(u8, builtin_rules.eicar)
                    else if (depth < 4 and g.chance(1, 3))
                        try g.any(g.size(4096), depth + 1)
                    else
                        try g.binary(g.size(2048));
                    try out.appendSlice(g.a, "<a href=\"data:application/octet-stream;base64,");
                    try appendBase64(g.a, &out, inner, false);
                    try out.appendSlice(g.a, "\">x</a>\n");
                },
                2 => try out.appendSlice(g.a, "<!-- a comment, hidden -->\n"),
                3 => if (html_probe) {
                    try out.appendSlice(g.a, "<b>" ++ probe_html ++ "</b>\n");
                    html_probe = false;
                },
                else => {
                    try out.appendSlice(g.a, "<p>");
                    const t = try g.words(16 + g.below(400));
                    try out.appendSlice(g.a, t);
                    try out.appendSlice(g.a, "</p>\n");
                },
            }
        }
        try out.appendSlice(g.a, "</body></html>\n");
        return out.toOwnedSlice(g.a);
    }

    /// A PE, ELF or Mach-O fixture, sometimes with an overlay holding probes or an archive.
    fn exe(g: *Gen) Allocator.Error![]u8 {
        const x = fixtures.exes[g.below(fixtures.exes.len)].bytes;
        if (g.chance(1, 2)) return g.a.dupe(u8, x);
        const tail = if (g.chance(1, 3)) try g.zip(g.size(8192), 2) else try g.binary(g.size(70_000));
        const b = try g.a.alloc(u8, x.len + tail.len);
        @memcpy(b[0..x.len], x);
        @memcpy(b[x.len..], tail);
        return b;
    }

    /// Members for a container of about `len` bytes.
    fn members(g: *Gen, len: usize, depth: usize) Allocator.Error![]const [2][]const u8 {
        const n = 1 + g.below(4);
        const out = try g.a.alloc([2][]const u8, n);
        for (out, 0..) |*m, i| {
            const name = if (g.chance(1, 12)) cdb_name else try std.fmt.allocPrint(g.a, "m{d}.bin", .{i});
            const bytes = switch (g.below(40)) {
                0 => try g.a.dupe(u8, builtin_rules.eicar),
                1 => try g.a.dupe(u8, &hashedPayload()),
                2 => try longPayload(g.a),
                else => try g.any(@max(6, len / n), depth + 1),
            };
            m.* = .{ name, bytes };
        }
        return out;
    }

    fn gzip(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        return gzipStored(g.a, if (g.chance(1, 25)) try longPayload(g.a) else try g.any(len, depth + 1));
    }

    fn zip(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        return storedZip(g.a, try g.members(len, depth));
    }

    fn tar(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        return ustar(g.a, try g.members(len, depth));
    }

    fn mail(g: *Gen, len: usize, depth: usize) Allocator.Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        try out.appendSlice(g.a, "From: a@example.org\r\nTo: b@example.org\r\nSubject: mix\r\nMIME-Version: 1.0\r\n" ++
            "Content-Type: multipart/mixed; boundary=\"MIXB\"\r\n\r\npreamble\r\n");
        for (try g.members(len * 3 / 4, depth)) |m| {
            try out.appendSlice(g.a, "--MIXB\r\n");
            if (g.chance(1, 4)) {
                try out.appendSlice(g.a, "Content-Type: text/plain\r\n\r\n");
                try out.appendSlice(g.a, try g.text(g.size(4096)));
                try out.appendSlice(g.a, "\r\n");
                continue;
            }
            try out.print(g.a, "Content-Type: application/octet-stream; name=\"{s}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", .{m[0]});
            try appendBase64(g.a, &out, m[1], true);
        }
        try out.appendSlice(g.a, "--MIXB--\r\n");
        return out.toOwnedSlice(g.a);
    }

    /// Zips and gzips nested up to 11 deep, past `max_depth`, around a probe or EICAR.
    fn nested(g: *Gen, len: usize) Allocator.Error![]u8 {
        var cur = if (g.chance(1, 3)) try g.a.dupe(u8, builtin_rules.eicar) else try g.binary(@min(len, 8192));
        for (0..2 + g.below(10)) |_| {
            cur = if (g.chance(2, 3)) try storedZip(g.a, &.{.{ "n.bin", cur }}) else try gzipStored(g.a, cur);
        }
        return cur;
    }
};

fn appendBase64(a: Allocator, out: *std.ArrayList(u8), bytes: []const u8, lines: bool) Allocator.Error!void {
    const enc = std.base64.standard.Encoder;
    var rest = bytes;
    // 57 input bytes make one 76-character line.
    const step: usize = if (lines) 57 else bytes.len;
    while (rest.len > 0) {
        const n = @min(rest.len, step);
        const dst = try out.addManyAsSlice(a, enc.calcSize(n));
        _ = enc.encode(dst, rest[0..n]);
        if (lines) try out.appendSlice(a, "\r\n");
        rest = rest[n..];
    }
}

/// A gzip member of `data` as stored deflate blocks.
pub fn gzipStored(a: Allocator, data: []const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var rest = data;
    while (true) {
        const n = @min(rest.len, 65535);
        try out.append(a, if (n == rest.len) 1 else 0);
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, @intCast(n), .little);
        try out.appendSlice(a, &len);
        try out.appendSlice(a, &.{ ~len[0], ~len[1] });
        try out.appendSlice(a, rest[0..n]);
        rest = rest[n..];
        if (rest.len == 0) break;
    }
    var trailer: [8]u8 = undefined;
    std.mem.writeInt(u32, trailer[0..4], std.hash.Crc32.hash(data), .little);
    std.mem.writeInt(u32, trailer[4..8], @truncate(data.len), .little);
    try out.appendSlice(a, &trailer);
    return out.toOwnedSlice(a);
}

/// A zip of stored members (name, bytes), in that order.
pub fn storedZip(a: Allocator, members: []const [2][]const u8) Allocator.Error![]u8 {
    var zip: std.ArrayList(u8) = .empty;
    var central: std.ArrayList(u8) = .empty;
    for (members) |m| {
        const name, const bytes = m;
        const crc = std.hash.Crc32.hash(bytes);
        var ch: [46]u8 = @splat(0);
        std.mem.writeInt(u32, ch[0..4], 0x02014b50, .little);
        std.mem.writeInt(u16, ch[4..6], 20, .little);
        std.mem.writeInt(u16, ch[6..8], 20, .little);
        std.mem.writeInt(u32, ch[16..20], crc, .little);
        std.mem.writeInt(u32, ch[20..24], @intCast(bytes.len), .little);
        std.mem.writeInt(u32, ch[24..28], @intCast(bytes.len), .little);
        std.mem.writeInt(u16, ch[28..30], @intCast(name.len), .little);
        std.mem.writeInt(u32, ch[42..46], @intCast(zip.items.len), .little);
        try central.appendSlice(a, &ch);
        try central.appendSlice(a, name);
        var lh: [30]u8 = @splat(0);
        std.mem.writeInt(u32, lh[0..4], 0x04034b50, .little);
        std.mem.writeInt(u16, lh[4..6], 20, .little);
        std.mem.writeInt(u32, lh[14..18], crc, .little);
        std.mem.writeInt(u32, lh[18..22], @intCast(bytes.len), .little);
        std.mem.writeInt(u32, lh[22..26], @intCast(bytes.len), .little);
        std.mem.writeInt(u16, lh[26..28], @intCast(name.len), .little);
        try zip.appendSlice(a, &lh);
        try zip.appendSlice(a, name);
        try zip.appendSlice(a, bytes);
    }
    const cd_at = zip.items.len;
    try zip.appendSlice(a, central.items);
    var eocd: [22]u8 = @splat(0);
    std.mem.writeInt(u32, eocd[0..4], 0x06054b50, .little);
    std.mem.writeInt(u16, eocd[8..10], @intCast(members.len), .little);
    std.mem.writeInt(u16, eocd[10..12], @intCast(members.len), .little);
    std.mem.writeInt(u32, eocd[12..16], @intCast(central.items.len), .little);
    std.mem.writeInt(u32, eocd[16..20], @intCast(cd_at), .little);
    try zip.appendSlice(a, &eocd);
    return zip.toOwnedSlice(a);
}

/// A ustar archive of regular files (name, bytes), in that order.
pub fn ustar(a: Allocator, members: []const [2][]const u8) Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (members) |m| {
        const name, const bytes = m;
        const h = try out.addManyAsArray(a, 512);
        @memset(h, 0);
        @memcpy(h[0..@min(name.len, 100)], name[0..@min(name.len, 100)]);
        @memcpy(h[100..108], "0000644\x00");
        @memcpy(h[108..116], "0000000\x00");
        @memcpy(h[116..124], "0000000\x00");
        _ = std.fmt.bufPrint(h[124..136], "{o:0>11}\x00", .{bytes.len}) catch unreachable;
        @memcpy(h[136..148], "00000000000\x00");
        @memset(h[148..156], ' ');
        h[156] = '0';
        @memcpy(h[257..265], "ustar\x0000");
        var sum: u32 = 0;
        for (h) |c| sum += c;
        _ = std.fmt.bufPrint(h[148..156], "{o:0>6}\x00 ", .{sum}) catch unreachable;
        try out.appendSlice(a, bytes);
        try out.appendNTimes(a, 0, (512 - bytes.len % 512) % 512);
    }
    try out.appendNTimes(a, 0, 1024);
    return out.toOwnedSlice(a);
}

test "the mix is the same for the same seed and index, in any order" {
    const gpa = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const m: Mix = .{ .seed = 42, .count = 300 };
    var sizes: [3]usize = @splat(0);
    var big_seen: usize = 0;
    for (0..m.count) |i| {
        const x = try m.object(a, i);
        const y = try m.object(a, i);
        try std.testing.expectEqualSlices(u8, x.bytes, y.bytes);
        try std.testing.expect(x.bytes.len >= 6);
        if (x.big) {
            big_seen += 1;
            try std.testing.expect(x.bytes.len > big_min);
        }
        sizes[@min(2, x.bytes.len / (16 * 1024))] += 1;
    }
    // Objects of every size class, and another seed makes other objects.
    for (sizes) |s| try std.testing.expect(s > 0);
    const other: Mix = .{ .seed = 43, .count = 1 };
    try std.testing.expect(!std.mem.eql(u8, (try m.object(a, 7)).bytes, (try other.object(a, 7)).bytes));
}
