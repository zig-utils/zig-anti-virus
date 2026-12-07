//! The per-layer scan model the differential tools compare with clamscan: which bytes of an
//! object are matched with which target types, derived black-box from clamscan 1.5.4's
//! verdicts on generated files and signatures (docs/clean-room.md, "Scan model").
//!
//! - Files of five bytes or fewer are not scanned, and neither is an object typed IGNORED (no
//!   hashes either).
//! - Reporting order without `--allmatch` (P6.26, #113): allowlist (.fp/.sfp) overrides the whole
//!   object first; then any pre-retype pass, the object's raw/normalised body pass (within one
//!   buffer, target-specific signatures are reported before target-0 ones even when the target-0
//!   match occurs earlier), then container members (and .cdb hits on them), and finally the
//!   object's whole-file hash (.hdb/.hsb). Objects typed HTML from their first 1024 bytes are
//!   never matched against whole-file hashes, as files or as container members.
//! - An object is typed with the database's type magics (fmt/ftm.zig), or zav's own format
//!   detection when the database has none. A GIF with an HTML magic anywhere in it is matched
//!   raw as a GIF (targets 5 and 0), then scanned as HTML.
//! - Text (ASCII, UTF-16) is matched raw with target 0 and normalised (fmt/text_norm.zig) with
//!   target 7. HTML typed from its head is never matched raw; when ASCII text is re-typed to
//!   HTML by a magic past byte 1024 it keeps a raw target-0 pass before the HTML scan, and when
//!   re-typed to MHTML or ISO 9660 past the head it keeps the text pass (targets 0 and 7) first.
//!   GIF, PNG, JPEG and PDF re-typed to a disk image (such as UDF in the first 32 KiB) keep
//!   their raw pass with their original target (5 or 10) first; a GIF with an HTML magic in its
//!   head and a UDF magic later is typed UDF with no HTML scan. For HTML, its nocomment and
//!   notags forms and its JavaScript file are matched with target 3, and the JavaScript file,
//!   as a text child, also raw and normalised. PE, ELF and Mach-O files are matched raw with targets 1, 6 and 9 and their
//!   entry point and sections; mail with 4, OLE2 with 2, graphics with 5, PDF with 10, Flash
//!   with 11, Java with 12; anything else with target 0. Target-specific signatures and target 0
//!   apply together.
//! - A logical signature with HandlerType does not alert unless the object is being scanned as
//!   that type (or its owner type, e.g. the HTML forms of a GIF for HandlerType:CL_TYPE_GIF);
//!   otherwise the object is scanned again as that type. HandlerType:CL_TYPE_HTML never alerts
//!   on its own, even on an HTML file: it only triggers an HTML re-scan for other signatures.
//! - Container members (the format dispatcher's children) are scanned the same way, one level
//!   at a time, with their container's type. Executables are containers too: a PE's overlay and
//!   resources, a fat Mach-O's slices and an unpacked image are their children. zstd has no
//!   ClamAV file type (clamscan 1.5.4 neither types nor decompresses it), so a zstd frame keeps
//!   the type it is given and is recognised as a container by zav's own detection.
//! - Container metadata (.cdb) signatures are checked on the members of each container as it is
//!   walked, each member once, against its own direct container: a hit is a detection of the
//!   container, ahead of the members that follow it.
const std = @import("std");
const Io = std.Io;
const db = @import("../db/root.zig");
const bodyscan = @import("bodyscan.zig");
const hashscan = @import("hashscan.zig");
const limits = @import("limits.zig");
const scratch_mod = @import("scratch.zig");
const container = @import("container.zig");
const cdb_match = @import("../match/container.zig");
const Source = @import("source.zig").Source;
const budget_mod = @import("budget.zig");
const ftm = @import("../fmt/ftm.zig");
const types = @import("../fmt/types.zig");
const detect = @import("../fmt/detect.zig");
const subtype = @import("../fmt/subtype.zig");
const scan_fmt = @import("../fmt/scan.zig");
const pe = @import("../fmt/pe.zig");
const elf = @import("../fmt/elf.zig");
const macho = @import("../fmt/macho.zig");
const html_norm = @import("../fmt/html_norm.zig");
const text_norm = @import("../fmt/text_norm.zig");
const prog = @import("../match/prog.zig");
const vm = @import("../match/verify_vm.zig");
const logical = @import("../match/logical.zig");
const regex_pool = @import("../match/regex_pool.zig");

pub const Engine = struct {
    database: db.reader.Database,
    body: bodyscan.BodyIndex,
    hashes: hashscan.HashIndex,
    types: ?ftm.Ftm = null,
    regex_mem: []align(8) u8 = &.{},
    regex_scratch: ?regex_pool.Scratch = null,
    /// Signature id to HandlerType, for the logical signatures that have one.
    handlers: std.AutoHashMapUnmanaged(u32, types.ClType) = .empty,
    /// Container metadata (.cdb) signatures.
    cdb: ?cdb_match.CdbTable = null,

    pub fn open(gpa: std.mem.Allocator, io: Io, dir: Io.Dir, path: []const u8, options: db.reader.OpenOptions) !Engine {
        const database = try db.reader.open(io, dir, path, options);
        errdefer database.close();
        var e: Engine = .{ .database = database, .body = try .load(database), .hashes = try .load(database) };
        errdefer e.handlers.deinit(gpa);
        if (database.section(.ftm_trie, 0)) |section| {
            const progs: ?prog.Programs = if (database.section(.subsig_prog, 1)) |p| try .init(p) else null;
            e.types = try .init(section, progs);
        }
        if (database.section(.cdb_table, 0)) |section| e.cdb = try .init(section, e.body.regexes);
        if (e.body.regexes) |pool| {
            e.regex_mem = try gpa.alignedAlloc(u8, .@"8", pool.scratchBytes(256));
            e.regex_scratch = try regex_pool.Scratch.initBuffer(e.regex_mem, pool, 256);
        }
        if (e.body.ldb) |table| {
            for (table.records, 0..) |r, i| {
                const h = table.tdb(i).handler;
                if (h != 0) try e.handlers.put(gpa, r.sig, @fromBackingInt(h));
            }
        }
        return e;
    }

    pub fn close(e: *Engine, gpa: std.mem.Allocator) void {
        e.handlers.deinit(gpa);
        if (e.regex_mem.len > 0) gpa.free(e.regex_mem);
        e.database.close();
    }

    /// The type clamscan gives `data`, with this database's type magics.
    pub fn fileType(e: *const Engine, data: []const u8) ?types.ClType {
        const c = e.classify(data) orelse return null;
        return c.type;
    }

    /// Whether one of this database's HTML magics occurs anywhere in `data`.
    pub fn htmlIn(e: *const Engine, data: []const u8) bool {
        if (e.types) |*f| {
            var budget: vm.Budget = .{};
            return ftm.hasBodyMagic(f, data, .html, &budget);
        }
        return detect.detect(data[0..@min(data.len, detect.head_len)]) == .html;
    }

    /// `data`'s classification with this database's type magics, or null without them.
    pub fn classify(e: *const Engine, data: []const u8) ?ftm.Classification {
        var budget: vm.Budget = .{};
        return e.classifyWith(data, &budget);
    }

    /// `classify` with the caller's verify budget, so the caller can see it run out.
    pub fn classifyWith(e: *const Engine, data: []const u8, budget: *vm.Budget) ?ftm.Classification {
        const f = if (e.types) |*t| t else return null;
        return ftm.classify(f, data, .{}, budget);
    }

    /// Report PUA signatures (clamscan --detect-pua, clamd DetectPUA); off by default. The
    /// database is the same either way: the filter applies at match time.
    pub fn setDetectPua(e: *Engine, on: bool) void {
        e.body.detect_pua = on;
        e.hashes.detect_pua = on;
    }

    pub fn handlerOf(e: *const Engine, sig: u32) ?types.ClType {
        return e.handlers.get(sig);
    }

    pub const HandlerAction = union(enum) {
        /// Normal signature, or HandlerType matching the active/owner type.
        alert,
        /// Defer alert and re-scan the object as this type.
        rescan: types.ClType,
        /// Suppress alert without re-scanning (HandlerType:CL_TYPE_HTML on an HTML pass).
        suppress,
    };

    /// How a detection of `sig` behaves while scanning as `scan_type` for an object whose
    /// active owner type is `owner_type` (P6.28, #115):
    /// - `HandlerType:CL_TYPE_HTML` never alerts on its own, even on an HTML file; when neither
    ///   `scan_type` nor `owner_type` is `.html` it triggers one HTML re-scan.
    /// - Any other `HandlerType` alerts when it equals `scan_type` or `owner_type` (so
    ///   `HandlerType:CL_TYPE_GIF` alerts on the HTML forms of a GIF or of an HTML file
    ///   re-scanned as a GIF), and otherwise triggers a re-scan as that type.
    pub fn handlerAction(e: *const Engine, sig: u32, scan_type: types.ClType, owner_type: types.ClType) HandlerAction {
        const h = e.handlerOf(sig) orelse return .alert;
        if (h == .html) {
            return if (scan_type != .html and owner_type != .html) .{ .rescan = .html } else .suppress;
        }
        if (h == scan_type or h == owner_type) return .alert;
        return .{ .rescan = h };
    }
};

pub const Result = union(enum) {
    clean,
    found: u32,
    limited: limits.Event,
};

pub const Kind = enum { binary, text, html, other };

pub const Classified = struct {
    format: detect.Format,
    kind: Kind,
    file: bodyscan.File,
    type: types.ClType = .binary_data,
};

/// Why an object is being scanned: the type of its container (0 at the root) and its depth.
const Layer = struct {
    container: u16 = 0,
    depth: u8 = 0,
};

/// Children are scanned to this depth (matching libclamav's default MaxRecursion = 17).
pub const max_depth = 17;

pub const Scanner = struct {
    gpa: std.mem.Allocator,
    io: Io,
    scratch: scratch_mod.Scratch,
    state: logical.State,
    limits: limits.Limits = .{},
    tracker: limits.Tracker,
    /// The big-window budget container walks take decoder windows from, shared by scanners on
    /// other threads. Null gives each walk a pool of its own (the differential tools scan one
    /// object at a time).
    budget: ?*budget_mod.Budget = null,
    pe_sections: []pe.Section,
    elf_segments: []elf.Segment,
    elf_sections: []elf.Section,
    macho_segments: []macho.Segment,
    macho_sections: []macho.Section,
    vm_sections: []vm.Section,
    html: *html_norm.Normalizer,
    walk_scratch: scratch_mod.Scratch,
    forms: [3]std.ArrayList(u8) = @splat(.empty),
    /// Data URI files of the last HTML object, back to back; `durl_ends` holds where each ends.
    durls: std.ArrayList(u8) = .empty,
    durl_ends: std.ArrayList(usize) = .empty,

    pub fn init(gpa: std.mem.Allocator, io: Io) !*Scanner {
        const s = try gpa.create(Scanner);
        errdefer gpa.destroy(s);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .scratch = try .init(scratch_mod.default_reservation),
            .state = undefined,
            .tracker = .init(.{}),
            .pe_sections = try gpa.alloc(pe.Section, pe.max_sections),
            .elf_segments = try gpa.alloc(elf.Segment, elf.max_headers),
            .elf_sections = try gpa.alloc(elf.Section, elf.max_headers),
            .macho_segments = try gpa.alloc(macho.Segment, macho.max_segments),
            .macho_sections = try gpa.alloc(macho.Section, macho.max_sections),
            .vm_sections = try gpa.alloc(vm.Section, @max(pe.max_sections, elf.max_headers, macho.max_sections)),
            .html = try gpa.create(html_norm.Normalizer),
            .walk_scratch = try .init(scratch_mod.default_reservation),
        };
        s.state = try .init(s.scratch.allocator());
        return s;
    }

    pub fn deinit(s: *Scanner) void {
        s.gpa.free(s.pe_sections);
        s.gpa.free(s.elf_segments);
        s.gpa.free(s.elf_sections);
        s.gpa.free(s.macho_segments);
        s.gpa.free(s.macho_sections);
        s.gpa.free(s.vm_sections);
        s.gpa.destroy(s.html);
        for (&s.forms) |*f| f.deinit(s.gpa);
        s.durls.deinit(s.gpa);
        s.durl_ends.deinit(s.gpa);
        s.walk_scratch.deinit();
        s.scratch.deinit();
        s.gpa.destroy(s);
    }

    /// The target type and offsets `data` is matched with at the root, without a database
    /// (zav's own format detection).
    pub fn classify(s: *Scanner, data: []const u8) Classified {
        const t = fallbackType(data);
        var c: Classified = .{ .format = detect.detect(data[0..@min(data.len, detect.head_len)]), .kind = .binary, .type = t, .file = .{ .info = .{ .size = data.len } } };
        c.kind = if (t == .html) .html else if (ftm.isText(t)) .text else if (t == .binary_data) .binary else .other;
        c.file.target = targetOf(t);
        c.file.info = s.fileInfo(t, data);
        return c;
    }

    pub fn scan(s: *Scanner, e: *Engine, data: []const u8) !Result {
        s.tracker = .init(s.limits);
        return s.scanObject(e, data, .{});
    }

    fn scanObject(s: *Scanner, e: *Engine, data: []const u8, layer: Layer) anyerror!Result {
        if (data.len < limits.min_scan_size) return .clean;
        const classified = e.classify(data);
        const t = objectType(classified, data);
        // An IGNORED object is not scanned at all, not even its whole-file hashes, as a file or
        // as a container member.
        if (t == .ignored) return .clean;
        const prior = priorType(classified);
        // Objects typed HTML from their first 1024 bytes are never matched against whole-file
        // hashes (.hdb/.hsb), as files or as members (P6.26, #113).
        var hash_hit: ?u32 = null;
        if (hashesObject(t, prior)) {
            if (hashscan.FileHashes.init(&e.hashes, data.len)) |fh_init| {
                var fh = fh_init;
                fh.update(data);
                switch (fh.finish(&e.hashes)) {
                    .infected => |sig| hash_hit = sig,
                    .allowed => return .clean,
                    else => {},
                }
            }
        }
        if (prior) |pr| {
            const pre = try s.scanPrior(e, data, pr, t, layer);
            if (pre != .clean) {
                if (pre == .found and hashscan.isAllowedFile(&e.hashes, data)) return .clean;
                return pre;
            }
        }
        const r = try s.scanAs(e, data, t, layer, true);
        if (r != .clean) {
            if (r == .found and hashscan.isAllowedFile(&e.hashes, data)) return .clean;
            return r;
        }
        if (hash_hit) |sig| return .{ .found = sig };
        return .clean;
    }

    /// Run the pre-retype pass libclamav keeps when a magic past the head or a disk-image
    /// magic re-types `prior` to `t` (P6.25, #112).
    fn scanPrior(s: *Scanner, e: *Engine, data: []const u8, prior: types.ClType, t: types.ClType, layer: Layer) anyerror!Result {
        var handler: ?types.ClType = null;
        const r = if (ftm.isText(prior) and t == .html)
            try s.body(e, data, 0, .{ .size = data.len }, prior, prior, layer, &handler)
        else
            try s.matchAs(e, data, prior, prior, layer, &handler);
        if (r != .clean) return r;
        if (handler) |h| return s.scanAs(e, data, h, layer, false);
        return .clean;
    }

    /// Match `data` as an object of type `t`. `rescan` allows one HandlerType re-scan.
    fn scanAs(s: *Scanner, e: *Engine, data: []const u8, t: types.ClType, layer: Layer, rescan: bool) anyerror!Result {
        var handler: ?types.ClType = null;
        const r = try s.matchAs(e, data, t, t, layer, &handler);
        if (r != .clean) return r;
        if (handler) |h| if (rescan) return s.scanAs(e, data, h, layer, false);
        // A GIF with an HTML magic anywhere in it is scanned as HTML too, after its raw match,
        // also when a HandlerType re-scan makes it a GIF. Its owner type stays `.gif` so a
        // HandlerType:CL_TYPE_GIF signature matching the HTML forms alerts (P6.28, #115).
        if (t == .gif and e.htmlIn(data)) {
            var html_handler: ?types.ClType = null;
            const h_res = try s.matchAs(e, data, .html, .gif, layer, &html_handler);
            if (h_res != .clean) return h_res;
            if (html_handler) |h| if (rescan) return s.scanAs(e, data, h, layer, false);
        }
        return try s.children(e, data, t, layer);
    }

    fn matchAs(s: *Scanner, e: *Engine, data: []const u8, t: types.ClType, owner: types.ClType, layer: Layer, handler: *?types.ClType) anyerror!Result {
        if (t == .html) {
            try s.normalizeHtml(data);
            const forms = [_][]const u8{ s.forms[0].items, s.forms[1].items };
            for (forms) |form| {
                const r = try s.body(e, form, 3, .{ .size = form.len }, t, owner, layer, handler);
                if (r != .clean) return r;
            }
            // Data URIs are children of the page (mail-like files, typed as usual).
            if (layer.depth < max_depth and s.durl_ends.items.len > 0) {
                const all = try s.gpa.dupe(u8, s.durls.items);
                defer s.gpa.free(all);
                const ends = try s.gpa.dupe(usize, s.durl_ends.items);
                defer s.gpa.free(ends);
                var start: usize = 0;
                for (ends) |end| {
                    const child = try s.scanObject(e, all[start..end], .{ .container = @backingInt(types.ClType.html), .depth = layer.depth +| 1 });
                    if (child != .clean) return child;
                    start = end;
                }
                try s.normalizeHtml(data);
            }
            const js = s.forms[2].items;
            if (js.len > 0) {
                const r = try s.body(e, js, 3, .{ .size = js.len }, t, owner, layer, handler);
                if (r != .clean) return r;
                // The JavaScript file is also a text child of the page (matched raw and
                // normalised, not re-typed).
                if (layer.depth < max_depth) {
                    const owned = try s.gpa.dupe(u8, js);
                    defer s.gpa.free(owned);
                    const child = try s.scanAs(e, owned, .text_ascii, .{ .container = @backingInt(types.ClType.html), .depth = layer.depth +| 1 }, false);
                    if (child != .clean) return child;
                }
            }
            return .clean;
        }
        if (ftm.isText(t)) {
            const raw = try s.body(e, data, 0, .{ .size = data.len }, t, owner, layer, handler);
            if (raw != .clean) return raw;
            const norm = try s.normalizeText(data);
            defer s.gpa.free(norm);
            return s.body(e, norm, 7, .{ .size = norm.len }, t, owner, layer, handler);
        }
        const target = targetOf(t);
        const info = s.fileInfo(t, data);
        if (t == .msexe) {
            // Section hashes (.mdb/.msb) need headers libclamav can read (black-box: none
            // match on a PE whose entry point nothing maps or whose section table is damaged).
            if (pe.parse(s.io, .{ .memory = data }, s.pe_sections)) |pi| {
                if (!pi.matchBroken()) {
                    var block: [64 * 1024]u8 = undefined;
                    switch (hashscan.scanPe(s.io, &e.hashes, .{ .memory = data }, &pi, &block)) {
                        .infected => |sig| return .{ .found = sig },
                        else => {},
                    }
                }
            } else |_| {}
        }
        return s.body(e, data, target, info, t, owner, layer, handler);
    }

    fn fileInfo(s: *Scanner, t: types.ClType, data: []const u8) vm.FileInfo {
        return objectInfo(s.io, .{
            .pe_sections = s.pe_sections,
            .elf_segments = s.elf_segments,
            .elf_sections = s.elf_sections,
            .macho_segments = s.macho_segments,
            .macho_sections = s.macho_sections,
            .vm_sections = s.vm_sections,
        }, t, data);
    }

    /// The body stage over one buffer. A HandlerType signature for another type is recorded in
    /// `handler` instead of alerting.
    fn body(s: *Scanner, e: *Engine, data: []const u8, target: u8, info: vm.FileInfo, t: types.ClType, owner: types.ClType, layer: Layer, handler: *?types.ClType) !Result {
        if (data.len < limits.min_scan_size) return .clean;
        s.state.reset();
        s.state.regex_scratch = if (e.regex_scratch) |*rs| rs else null;
        var budget: vm.Budget = .{};
        const file: bodyscan.File = .{ .info = info, .target = target, .container = layer.container };
        const v = try bodyscan.scanBuffer(&e.body, data, file, &budget, &s.tracker, &s.state);
        switch (v) {
            .clean => return .clean,
            .limited => |ev| return .{ .limited = ev },
            .infected => |d| switch (e.handlerAction(d.sig, t, owner)) {
                .alert => return .{ .found = d.sig },
                .rescan => |h| {
                    if (handler.* == null) handler.* = h;
                    return .clean;
                },
                .suppress => return .clean,
            },
        }
    }

    // -------------------------------------------------------------------------------------------
    // Normalised forms

    fn normalizeText(s: *Scanner, data: []const u8) ![]u8 {
        const out = try s.gpa.alloc(u8, data.len);
        errdefer s.gpa.free(out);
        const len = normalizeTextInto(data, out);
        return s.gpa.realloc(out, len);
    }

    const FormSink = struct {
        s: *Scanner,
        i: usize,
        fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
            const f: *FormSink = @ptrCast(@alignCast(ctx));
            f.s.forms[f.i].appendSlice(f.s.gpa, bytes) catch return error.Stop;
        }
    };

    const DurlSink = struct {
        fn begin(_: *anyopaque) error{Stop}!void {}
        fn data(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
            const s: *Scanner = @ptrCast(@alignCast(ctx));
            if (s.durls.items.len + bytes.len > s.limits.max_scan_size) return error.Stop;
            s.durls.appendSlice(s.gpa, bytes) catch return error.Stop;
        }
        fn end(ctx: *anyopaque) error{Stop}!void {
            const s: *Scanner = @ptrCast(@alignCast(ctx));
            s.durl_ends.append(s.gpa, s.durls.items.len) catch return error.Stop;
        }
    };

    /// The nocomment and notags forms of an HTML object, its JavaScript file and its data URI
    /// files.
    pub fn normalizeHtml(s: *Scanner, data: []const u8) !void {
        for (&s.forms) |*f| f.clearRetainingCapacity();
        var sinks: [3]FormSink = .{ .{ .s = s, .i = 0 }, .{ .s = s, .i = 1 }, .{ .s = s, .i = 2 } };
        var js: JavascriptFile = .{ .out = .{ .ctx = &sinks[2], .write = FormSink.write } };
        s.durls.clearRetainingCapacity();
        s.durl_ends.clearRetainingCapacity();
        s.html.* = .init(.{
            .nocomment = .{ .ctx = &sinks[0], .write = FormSink.write },
            .notags = .{ .ctx = &sinks[1], .write = FormSink.write },
            .scripts = js.pieces(),
            .data_uris = .{ .ctx = s, .begin = DurlSink.begin, .data = DurlSink.data, .end = DurlSink.end },
        });
        const max = s.limits.max_html_normalize;
        s.html.feed(data[0..@min(data.len, max)]) catch {};
        s.html.finish() catch {};
        // MaxHTMLNoTags: a notags form over the limit is not matched.
        if (s.forms[1].items.len > s.limits.max_html_notags) s.forms[1].clearRetainingCapacity();
    }

    // -------------------------------------------------------------------------------------------
    // Containers

    const Child = struct { data: []u8, kind: container.Kind };

    const Collect = struct {
        s: *Scanner,
        list: std.ArrayList(Child) = .empty,
        current: ?std.ArrayList(u8) = null,
        current_kind: container.Kind = .member,
        total: u64 = 0,
        /// The walk's tracker: its depth tells the walked object's own members (depth 0 while
        /// its parser runs) from members of members, which are checked when their own
        /// container is walked.
        tracker: ?*const limits.Tracker = null,
        /// The first .cdb hit (or undecidable .cdb check) on a direct member, and how many
        /// children had been collected before it.
        cdb_result: ?Result = null,
        cdb_at: usize = 0,
        /// A decoder window the shared budget refused, at any depth of the walk: what that
        /// child holds was never decoded, so a walk with nothing found is limited, not clean.
        /// It depends on what other scanners hold, unlike the walk's other limits, which are
        /// properties of the file (they stay as notices, as libclamav's limits are not alerts).
        window_refused: bool = false,

        fn enter(ptr: *anyopaque, obj: *const container.Object) error{Stop}!void {
            const c: *Collect = @ptrCast(@alignCast(ptr));
            if (obj.depth != 1) return;
            switch (obj.kind) {
                .member, .decompressed, .slice, .unpacked, .script => {
                    c.current = .empty;
                    c.current_kind = obj.kind;
                },
                else => {},
            }
        }

        fn data(ptr: *anyopaque, obj: *const container.Object, bytes: []const u8) error{Stop}!void {
            const c: *Collect = @ptrCast(@alignCast(ptr));
            if (obj.depth != 1) return;
            if (c.current) |*cur| {
                c.total += bytes.len;
                if (c.total > c.s.limits.max_scan_size) return error.Stop;
                cur.appendSlice(c.s.gpa, bytes) catch return error.Stop;
            }
        }

        fn leave(ptr: *anyopaque, obj: *const container.Object) void {
            const c: *Collect = @ptrCast(@alignCast(ptr));
            if (obj.depth != 1) return;
            if (c.current) |*cur| {
                const owned = cur.toOwnedSlice(c.s.gpa) catch {
                    cur.deinit(c.s.gpa);
                    c.current = null;
                    return;
                };
                c.list.append(c.s.gpa, .{ .data = owned, .kind = c.current_kind }) catch c.s.gpa.free(owned);
                c.current = null;
            }
        }

        fn notice(ptr: *anyopaque, n: container.Notice) void {
            const c: *Collect = @ptrCast(@alignCast(ptr));
            switch (n.what) {
                .limit => |ev| if (ev == .big_window_budget) {
                    c.window_refused = true;
                },
                else => {},
            }
            const tracker = c.tracker orelse return;
            if (tracker.depth != 0 or c.cdb_result != null) return;
            c.cdb_result = cdbOutcome(n.what) orelse return;
            c.cdb_at = c.list.items.len;
        }

        const vtable: container.Visitor.VTable = .{ .enter = enter, .data = data, .leave = leave, .notice = notice };
    };

    fn children(s: *Scanner, e: *Engine, data: []const u8, t: types.ClType, layer: Layer) anyerror!Result {
        if (!hasChildren(t, data) or layer.depth >= max_depth) return .clean;
        return s.walkChildren(e, .{ .memory = data }, t, layer);
    }

    /// A PE overlay or resource. libclamav extracts the archives it finds embedded in a PE
    /// and scans their members, but does not scan the region itself as a file: no whole-file
    /// hash, no body match, no decompression of a gzip (black-box, clamscan 1.5.4 --allmatch on
    /// a PE with a ZIP or a gzip overlay). Here the region contributes only its members, and
    /// only when it is one of those archive types.
    fn embeddedArchive(s: *Scanner, e: *Engine, data: []const u8, layer: Layer) anyerror!Result {
        if (data.len < limits.min_scan_size) return .clean;
        const t = embeddedArchiveType(e, data) orelse return .clean;
        return s.children(e, data, t, layer);
    }

    /// Walk `src` one level down and scan each child of it. The layer scan holds every object
    /// in memory, so it walks memory sources; a forward-only stream of a streamable format
    /// yields the same children (tested below).
    fn walkChildren(s: *Scanner, e: *Engine, src: Source, t: types.ClType, layer: Layer) anyerror!Result {
        var collect: Collect = .{ .s = s };
        defer {
            for (collect.list.items) |ch| s.gpa.free(ch.data);
            collect.list.deinit(s.gpa);
            if (collect.current) |*cur| cur.deinit(s.gpa);
        }
        var tracker: limits.Tracker = .init(s.limits);
        collect.tracker = &tracker;
        var own_budget: budget_mod.Budget = .init(budget_mod.default_capacity);
        const budget = s.budget orelse &own_budget;
        s.walk_scratch.reset();
        var hook: container.CdbHook = undefined;
        const cdb: ?*const container.CdbHook = if (e.cdb) |table| blk: {
            hook = .{
                .table = table,
                .scratch = if (e.regex_scratch) |*rs| rs else null,
                .meta = e.body.meta,
                .detect_pua = e.body.detect_pua,
                .root_type = cdbRootType(t),
            };
            break :blk &hook;
        } else null;
        var w: container.Walker = .{
            .io = s.io,
            .scratch = &s.walk_scratch,
            .tracker = &tracker,
            .budget = budget,
            .spill_dir = Io.Dir.cwd(),
            .visitor = .{ .ptr = &collect, .vtable = &Collect.vtable },
            .parse = scan_fmt.parse,
            .options = .{ .budget_wait_ms = 1, .memory_child_max = 256 * 1024 * 1024, .cdb = cdb },
        };
        w.scan(src, "object") catch {};
        // The walk's limit events are the scan's too (adversarial-mem counts refusals there).
        s.tracker.raised.setUnion(tracker.raised);
        if (tracker.last) |ev| s.tracker.last = ev;
        for (collect.list.items, 0..) |ch, i| {
            if (collect.cdb_result) |r| if (collect.cdb_at <= i) return r;
            const child_layer: Layer = .{ .container = @backingInt(t), .depth = layer.depth +| 1 };
            const r = if (t == .msexe and ch.kind == .slice)
                try s.embeddedArchive(e, ch.data, child_layer)
            else
                try s.scanObject(e, ch.data, child_layer);
            if (r != .clean) return r;
        }
        if (collect.cdb_result) |r| return r;
        return if (collect.window_refused) .{ .limited = .big_window_budget } else .clean;
    }
};

/// The type an object is scanned as: the database's type magics over the whole object
/// (`classification`, null without them), else zav's own detection. A GIF whose head holds an
/// HTML magic stays a GIF; the scan adds the HTML pass (`Engine.htmlIn`).
pub fn objectType(classification: ?ftm.Classification, data: []const u8) types.ClType {
    const c = classification orelse return fallbackType(data);
    return if (c.type == .html and c.retyped_from == .gif) .gif else c.type;
}

/// The type replaced by a whole-file (stage 4) or GIF-to-UDF re-type, whose raw or text pass
/// still runs before scanning the object as its final type (P6.25, #112).
pub fn priorType(classification: ?ftm.Classification) ?types.ClType {
    const c = classification orelse return null;
    if (c.stage4_from) |prev| return if (prev != c.type) prev else null;
    if (c.type == .udf and c.retyped_from == .gif) return .gif;
    return null;
}

/// Whether libclamav checks whole-file hashes (.hdb/.hsb) for an object of type `t`: objects
/// typed HTML from their head (`prior == null`) are skipped (P6.26, #113).
pub fn hashesObject(t: types.ClType, prior: ?types.ClType) bool {
    return !(t == .html and prior == null);
}

pub fn isContainer(t: types.ClType) bool {
    return switch (t) {
        .mail, .zip, .gz, .bz, .xz, .posix_tar, .old_tar, .cpio_newc, .cpio_crc, .cpio_odc, .cpio_old, .msole2, .msword, .msxl, .msppt, .pdf, .@"7z", .mscab, .iso9660, .dmg, .mschm, .nulsft, .rtf, .ooxml_word, .ooxml_xl, .ooxml_ppt => true,
        .msexe, .elf, .macho, .macho_unibin => true,
        else => false,
    };
}

/// Whether a non-container type may carry an appended or embedded archive (images, text,
/// binary data, or an explicit SFX type) whose members are scanned (P6.27, #114).
pub fn mayCarryArchive(t: types.ClType) bool {
    return switch (t) {
        .gif, .png, .jpeg, .tiff, .graphics => true,
        .text_ascii, .text_utf8, .text_utf16le, .text_utf16be => true,
        .binary_data, .any, .script => true,
        .zipsfx, .cabsfx, .@"7zsfx", .rarsfx, .arjsfx => true,
        else => false,
    };
}

/// Whether `data`, typed `t`, is walked for children. zstd is keyed on zav's detection
/// because ClamAV has no type for it (an invented CL_TYPE would also be accepted in
/// databases clamscan refuses). Non-container carriers (images, text, binary data) are walked
/// when they carry an appended or embedded ZIP, CAB or 7z archive (P6.27, #114).
pub fn hasChildren(t: types.ClType, data: []const u8) bool {
    if (isContainer(t)) return true;
    if (detect.detect(data[0..@min(data.len, detect.head_len)]) == .zstd) return true;
    if (mayCarryArchive(t) and scan_fmt.hasEmbeddedArchive(data)) return true;
    return false;
}

/// The archive type of a PE overlay or resource whose members are scanned, or null when the
/// region contributes nothing (see `Scanner.embeddedArchive`).
pub fn embeddedArchiveType(e: *const Engine, data: []const u8) ?types.ClType {
    const t = e.fileType(data) orelse fallbackType(data);
    return switch (t) {
        .zip, .mscab, .rar, .@"7z", .nulsft => t,
        else => null,
    };
}

/// The container type `.cdb` records see for a container typed `t`, when it differs from the
/// format's own guess: libclamav names an OOXML document's container type CL_TYPE_OOXML_*.
pub fn cdbRootType(t: types.ClType) ?types.ClType {
    return switch (t) {
        .ooxml_word, .ooxml_xl, .ooxml_ppt => t,
        else => null,
    };
}

/// What a walk notice on a direct member means for its container: a `.cdb` hit, or a record
/// CdbHook could not decide. Null for every other notice.
pub fn cdbOutcome(what: container.Notice.What) ?Result {
    return switch (what) {
        .container_signature => |sig| .{ .found = sig },
        // What CdbHook reports when a record cannot be decided.
        .limit => |ev| switch (ev) {
            .regex_steps, .container_size_unknown => .{ .limited = ev },
            else => null,
        },
        else => null,
    };
}

/// The target type 7 form of text `data`, written to `out` (at least `data.len` bytes), with
/// clamscan's normalisation rounds for this host's page size. Returns the bytes written.
pub fn normalizeTextInto(data: []const u8, out: []u8) usize {
    var n: text_norm.Normalizer = .{ .seams = .{ .pages = .{ .page = @intCast(std.heap.pageSize()) } } };
    return n.feed(data, out);
}

/// Caller memory for the executable header arrays `objectInfo` parses into.
pub const ExeBuffers = struct {
    pe_sections: []pe.Section,
    elf_segments: []elf.Segment,
    elf_sections: []elf.Section,
    macho_segments: []macho.Segment,
    macho_sections: []macho.Section,
    vm_sections: []vm.Section,
};

/// What the verifier knows about `data` typed `t`: its size, and for an executable libclamav
/// can read, its entry point and sections.
pub fn objectInfo(io: Io, bufs: ExeBuffers, t: types.ClType, data: []const u8) vm.FileInfo {
    var info: vm.FileInfo = .{ .size = data.len };
    const src: Source = .{ .memory = data };
    // Headers libclamav cannot read leave only absolute offsets (verify_vm.FileInfo), and
    // no entry point or sections for a target description's conditions.
    switch (t) {
        .msexe => if (pe.parse(io, src, bufs.pe_sections)) |pi| {
            if (pi.matchBroken()) return .{ .size = data.len, .broken_exe = true };
            info.entry_point = pi.matchEntryPoint();
            for (pi.sections, 0..) |sec, i| bufs.vm_sections[i] = .{ .offset = sec.raw_off, .size = sec.raw_size };
            info.sections = bufs.vm_sections[0..pi.sections.len];
            // More section headers than pe.max_sections: the true count and the last one.
            if (pi.last_section) |last| {
                info.section_count = pi.nsections;
                info.last_section = .{ .offset = last.raw_off, .size = last.raw_size };
            }
        } else |_| {
            // An MZ file without a readable PE header (a DOS executable).
            info.broken_exe = true;
        },
        .elf => if (elf.parse(io, src, bufs.elf_segments, bufs.elf_sections)) |ei| {
            if (ei.matchBroken()) return .{ .size = data.len, .broken_exe = true };
            info.entry_point = ei.matchEntryPoint();
            for (ei.sections, 0..) |sec, i| bufs.vm_sections[i] = .{ .offset = sec.offset, .size = sec.size };
            info.sections = bufs.vm_sections[0..ei.sections.len];
        } else |_| {
            info.broken_exe = true;
        },
        .macho => if (macho.parse(io, src, bufs.macho_segments, bufs.macho_sections)) |mi| {
            info.entry_point = mi.matchEntryPoint();
            for (mi.sections, 0..) |sec, i| bufs.vm_sections[i] = .{ .offset = sec.offset, .size = sec.size };
            info.sections = bufs.vm_sections[0..mi.sections.len];
        } else |_| {},
        else => {},
    }
    return info;
}

/// The target type an object of type `t` is matched with (raw bytes).
pub fn targetOf(t: types.ClType) u8 {
    return switch (t) {
        .msexe => 1,
        .msole2, .msword, .msxl, .msppt => 2,
        .html => 3,
        .mail => 4,
        .graphics, .gif, .png, .jpeg, .tiff => 5,
        .elf => 6,
        .text_ascii, .text_utf8, .text_utf16le, .text_utf16be => 7,
        .macho, .macho_unibin => 9,
        .pdf => 10,
        .swf => 11,
        .java => 12,
        else => 0,
    };
}

/// Typing without a database's type magics: zav's own format detection, then the text test.
/// An OOXML document is told from a plain ZIP by its members, as libclamav does, and an ISO
/// 9660 image by its volume descriptor at 32 KiB (both decide their `.cdb` container type).
pub fn fallbackType(data: []const u8) types.ClType {
    const head = data[0..@min(data.len, detect.head_len)];
    const format = detect.detect(head);
    // The ISO 9660 descriptor at 32 KiB counts only when the head names no format, as the
    // walker's deep probe does (fmt/scan.zig): a PE or ZIP with "CD001" there keeps its type.
    if (format == .binary and data.len >= detect.deep_probe_end) {
        if (detect.detectDeep(data[detect.deep_probe_off..detect.deep_probe_end]) == .iso9660) return .iso9660;
    }
    return switch (format) {
        .pe => .msexe,
        .elf => .elf,
        .macho => .macho,
        .macho_fat => .macho_unibin,
        .mail => .mail,
        .zip => switch (subtype.zipType(data) orelse .zip) {
            .ooxml_word, .ooxml_xl, .ooxml_ppt => |t| t,
            else => .zip,
        },
        .gzip => .gz,
        .bzip2 => .bz,
        .xz => .xz,
        .tar => .posix_tar,
        .cpio => cpioType(head),
        .ole2 => .msole2,
        .pdf => .pdf,
        .rtf => .rtf,
        .sevenzip => .@"7z",
        .cab => .mscab,
        .html => .html,
        else => ftm.textType(data),
    };
}

/// The cpio variant's type, as clamscan's container types name them (black-box, with .cdb
/// signatures on each variant): newc 070701, crc 070702, odc 070707, and the old binary
/// format in either byte order.
fn cpioType(head: []const u8) types.ClType {
    if (std.mem.startsWith(u8, head, "070701")) return .cpio_newc;
    if (std.mem.startsWith(u8, head, "070702")) return .cpio_crc;
    if (std.mem.startsWith(u8, head, "070707")) return .cpio_odc;
    return .cpio_old;
}

/// The JavaScript file clamscan writes for an HTML object (fmt/js_file.zig).
pub const JavascriptFile = @import("../fmt/js_file.zig").JavascriptFile;

test "target types follow the file type" {
    try std.testing.expectEqual(@as(u8, 1), targetOf(.msexe));
    try std.testing.expectEqual(@as(u8, 3), targetOf(.html));
    try std.testing.expectEqual(@as(u8, 0), targetOf(.binary_data));
}

test "without type magics each cpio variant gets clamscan's cpio type, and executables are walked" {
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    const cases = [_]struct { []const u8, types.ClType }{
        .{ "newc.cpio", .cpio_newc },  .{ "crc.cpio", .cpio_crc },    .{ "odc.cpio", .cpio_odc },
        .{ "bin-le.cpio", .cpio_old }, .{ "bin-be.cpio", .cpio_old },
    };
    for (cases) |case| {
        const bytes = for (fixtures.archives) |a| {
            if (std.mem.eql(u8, a.name, case[0])) break a.bytes;
        } else return error.MissingFixture;
        try std.testing.expectEqual(case[1], fallbackType(bytes));
        try std.testing.expect(isContainer(case[1]));
        try std.testing.expectEqual(@as(u8, 0), targetOf(case[1]));
    }
    for ([_]types.ClType{ .msexe, .elf, .macho, .macho_unibin }) |t| try std.testing.expect(isContainer(t));
    // zstd has no ClamAV type: the frame is not typed as a container, yet it is walked.
    const frame = "\x28\xb5\x2f\xfd\x20\x06\x31\x00\x00hello!";
    try std.testing.expect(!isContainer(fallbackType(frame)));
    try std.testing.expect(hasChildren(fallbackType(frame), frame));
}

test "an ISO 9660 descriptor at 32 KiB types the file only when the head names no format" {
    const gpa = std.testing.allocator;
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    const len = 0x9000;
    const buf = try gpa.alloc(u8, len);
    defer gpa.free(buf);
    const heads = [_]struct { []const u8, types.ClType }{
        .{ fixtures.exes[1].bytes, .msexe },
        .{ fixtures.archives[0].bytes, .posix_tar },
        .{ "", .iso9660 },
    };
    for (heads) |h| {
        @memset(buf, 0);
        @memcpy(buf[0..h[0].len], h[0]);
        // clamscan 1.5.4 still finds a target-1 signature in a PE with "CD001" at 0x8001.
        @memcpy(buf[detect.deep_probe_off - 1 ..][0..6], "\x01CD001");
        try std.testing.expectEqual(h[1], fallbackType(buf));
    }
}

// -------------------------------------------------------------------------------------------
// EICAR in every format (P5.20)

/// A zstd frame of `data` (under 256 bytes) as one raw block: a single-segment frame header
/// with a 1-byte content size, then a raw last block.
fn zstdRawFrame(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, @intCast(data.len) });
    var bh: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh, @intCast((data.len << 3) | 1), .little);
    try out.appendSlice(gpa, &bh);
    try out.appendSlice(gpa, data);
    return out.toOwnedSlice(gpa);
}

/// A gzip member of `data` as one stored deflate block.
fn gzipStored(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var len: [2]u8 = undefined;
    std.mem.writeInt(u16, &len, @intCast(data.len), .little);
    try out.append(gpa, 1); // BFINAL, stored
    try out.appendSlice(gpa, &len);
    try out.appendSlice(gpa, &.{ ~len[0], ~len[1] });
    try out.appendSlice(gpa, data);
    var trailer: [8]u8 = undefined;
    std.mem.writeInt(u32, trailer[0..4], std.hash.Crc32.hash(data), .little);
    std.mem.writeInt(u32, trailer[4..8], @intCast(data.len), .little);
    try out.appendSlice(gpa, &trailer);
    return out.toOwnedSlice(gpa);
}

/// A fat Mach-O with one x86_64 slice holding `data`.
fn machoFat(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, 28 + data.len);
    std.mem.writeInt(u32, out[0..4], 0xcafebabe, .big);
    std.mem.writeInt(u32, out[4..8], 1, .big);
    std.mem.writeInt(u32, out[8..12], 0x01000007, .big);
    std.mem.writeInt(u32, out[12..16], 3, .big);
    std.mem.writeInt(u32, out[16..20], 28, .big);
    std.mem.writeInt(u32, out[20..24], @intCast(data.len), .big);
    std.mem.writeInt(u32, out[24..28], 0, .big);
    @memcpy(out[28..], data);
    return out;
}

test "EICAR embedded in every phase-one and phase-two format, and the zipped EICAR files, are found by the built-in hash" {
    // "Embedded" means an object the format yields (a member, a decompressed stream, a PE
    // overlay or resource, a fat Mach-O slice, an OLE2 stream, an OOXML part, a MIME part, a
    // PDF stream or /JS string, an RTF object, a 7z member, an HTML data URI) that is exactly
    // the 68-byte EICAR file, found by the built-in whole-file hash with no other signatures.
    // ELF and thin Mach-O files yield no such object, and EICAR among other bytes in plain
    // text or inline JavaScript source is not a whole file, so those are whole-file-hash
    // exclusions: the built-in set has no body signature for them to match.
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const builtin_rules = @import("../compile/builtin.zig");
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    const doc_fixtures = @import("../fmt/fixtures/docs.zig");
    const ole2 = @import("../fmt/ole2.zig");
    const eicar = builtin_rules.eicar;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var c = Compiler.init(gpa);
    defer c.deinit();
    try c.addBuiltin();
    _ = try c.write(io, tmp.dir, "builtin.zavdb", .{ .db_version = 1 });
    var engine = try Engine.open(gpa, io, tmp.dir, "builtin.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    // A built-in-only database has no type magics: typing is zav's own (fallbackType).
    try std.testing.expect(engine.types == null);
    const scanner = try Scanner.init(gpa, io);
    defer scanner.deinit();

    const Row = struct { name: []const u8, bytes: []const u8 };
    var rows: std.ArrayList(Row) = .empty;
    defer rows.deinit(gpa);
    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |b| gpa.free(b);
        owned.deinit(gpa);
    }

    // Archives and wrappers from the generated fixtures, each holding eicar.com.
    for ([_][]const u8{
        "stored.zip",    "deflate.zip",   "bzip2.zip",   "xz.zip",       "zstd.zip",     "lzma.zip",
        "eicar_com.zip", "eicarcom2.zip", "ustar.tar",   "ustar.tar.gz", "ustar.tar.xz", "newc.cpio",
        "crc.cpio",      "odc.cpio",      "bin-le.cpio", "bin-be.cpio",  "newc.cpio.gz", "macro.docm",
    }) |name| {
        const bytes = for (fixtures.archives) |a| {
            if (std.mem.eql(u8, a.name, name)) break a.bytes;
        } else return error.MissingFixture;
        try rows.append(gpa, .{ .name = name, .bytes = bytes });
    }
    // PDF (a filtered object stream, embedded files under each encryption revision, a /JS
    // string), RTF (a Package object and raw object data) and 7z.
    for ([_][]const u8{
        "filters.pdf", "js-embedded.pdf", "js-embedded-r3.pdf", "js-embedded-r4.pdf", "js-embedded-r6.pdf",
        "package.rtf", "raw.rtf",         "lzma.7z",            "solid.7z",           "coders.7z",
    }) |name| {
        const bytes = for (doc_fixtures.docs) |d| {
            if (std.mem.eql(u8, d.name, name)) break d.bytes;
        } else return error.MissingFixture;
        try rows.append(gpa, .{ .name = name, .bytes = bytes });
    }
    // A PE32 whose resource is eicar_com.zip and whose overlay is a zip holding eicar.com.
    try rows.append(gpa, .{ .name = "pe32.exe", .bytes = fixtures.exes[0].bytes });
    try std.testing.expectEqualStrings("pe32.exe", fixtures.exes[0].name);

    // Built here: the bare file, single-format wrappers, mail, HTML, OLE2, a fat Mach-O, PDF /JS.
    try rows.append(gpa, .{ .name = "eicar.com", .bytes = eicar });
    try owned.append(gpa, try gzipStored(gpa, eicar));
    try rows.append(gpa, .{ .name = "eicar.com.gz", .bytes = owned.items[owned.items.len - 1] });
    try owned.append(gpa, try zstdRawFrame(gpa, eicar));
    try rows.append(gpa, .{ .name = "eicar.com.zst", .bytes = owned.items[owned.items.len - 1] });
    // bzip2 has no encoder here: `bzip2 -9` of eicar.com.
    var bz: [107]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bz, "425a68393141592653598652cbd300001f1e80267a06806f65df5d00022000488a69a030834f48c6a7a27a8453d4686464d184c234f4d4de28bf1c9088095087eb07410cfb939aa29bcce4c612e676c9b501a22eaa0cefb32803cf5a199010f7f8bb9229c2848432965e98");
    try rows.append(gpa, .{ .name = "eicar.com.bz2", .bytes = &bz });
    const b64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=";
    try rows.append(gpa, .{ .name = "eicar.eml", .bytes = "From: a@example.org\r\nTo: b@example.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ++
        "Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: application/octet-stream; name=\"eicar.com\"\r\n" ++
        "Content-Transfer-Encoding: base64\r\n\r\n" ++ b64 ++ "\r\n--XX--\r\n" });
    try rows.append(gpa, .{ .name = "data-uri.html", .bytes = "<html><body><a href=\"data:application/octet-stream;base64," ++ b64 ++ "\">x</a></body></html>" });
    try rows.append(gpa, .{ .name = "script-data-uri.html", .bytes = "<html><script src=\"data:text/javascript;base64," ++ b64 ++ "\"></script></html>" });
    const native = try ole2.nativeEnvelope(eicar);
    defer gpa.free(native);
    try owned.append(gpa, try ole2.streamFixture("\x01Ole10Native", native));
    try rows.append(gpa, .{ .name = "ole10native.doc", .bytes = owned.items[owned.items.len - 1] });
    try owned.append(gpa, try ole2.streamFixture("Contents", eicar));
    try rows.append(gpa, .{ .name = "stream.doc", .bytes = owned.items[owned.items.len - 1] });
    try owned.append(gpa, try machoFat(gpa, eicar));
    try rows.append(gpa, .{ .name = "slice.fat", .bytes = owned.items[owned.items.len - 1] });
    // The hex string form: EICAR's backslash and unbalanced parenthesis would need escaping in
    // a literal string.
    const hex = std.fmt.bytesToHex(eicar.*, .lower);
    try rows.append(gpa, .{ .name = "js-hex.pdf", .bytes = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS <" ++ hex ++ "> >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n" });

    var name_buf: [64]u8 = undefined;
    var failed = false;
    for (rows.items) |row| {
        const r = try scanner.scan(&engine, row.bytes);
        if (r != .found) {
            std.debug.print("{s}: {any}, expected {s}\n", .{ row.name, r, builtin_rules.eicar_name });
            failed = true;
            continue;
        }
        try std.testing.expectEqualStrings(builtin_rules.eicar_name, try engine.hashes.meta.?.name(r.found, &name_buf));

        // The same children over a forward-only stream, for the formats that stream.
        const head = row.bytes[0..@min(row.bytes.len, detect.head_len)];
        if (!detect.detect(head).streamable()) continue;
        scanner.tracker = .init(scanner.limits);
        var reader: Io.Reader = .fixed(row.bytes);
        const streamed = try scanner.walkChildren(&engine, .{ .stream = .{ .reader = &reader } }, fallbackType(row.bytes), .{});
        if (streamed != .found) {
            std.debug.print("{s} streamed: {any}\n", .{ row.name, streamed });
            failed = true;
        }
    }
    if (failed) return error.TestUnexpectedResult;

    // Controls: containers without EICAR, and EICAR with one byte changed, stay clean.
    var altered: [eicar.len]u8 = eicar.*;
    altered[0] = 'Y';
    const altered_gz = try gzipStored(gpa, &altered);
    defer gpa.free(altered_gz);
    const altered_zst = try zstdRawFrame(gpa, &altered);
    defer gpa.free(altered_zst);
    const altered_stream = try ole2.streamFixture("Contents", &altered);
    defer gpa.free(altered_stream);
    var clean: std.ArrayList(Row) = .empty;
    defer clean.deinit(gpa);
    for ([_][]const u8{ "zip64.zip", "plain.docx", "gnu.tar", "macro.doc" }) |name| {
        const bytes = for (fixtures.archives) |a| {
            if (std.mem.eql(u8, a.name, name)) break a.bytes;
        } else return error.MissingFixture;
        try clean.append(gpa, .{ .name = name, .bytes = bytes });
    }
    try std.testing.expectEqualStrings("pe64.exe", fixtures.exes[1].name);
    try clean.append(gpa, .{ .name = "pe64.exe", .bytes = fixtures.exes[1].bytes });
    try clean.append(gpa, .{ .name = "altered.gz", .bytes = altered_gz });
    try clean.append(gpa, .{ .name = "altered.zst", .bytes = altered_zst });
    try clean.append(gpa, .{ .name = "altered.doc", .bytes = altered_stream });
    for (clean.items) |row| {
        const r = try scanner.scan(&engine, row.bytes);
        if (r != .clean) {
            std.debug.print("{s}: {any}, expected clean\n", .{ row.name, r });
            return error.TestUnexpectedResult;
        }
    }
}

test "a layer scan takes decoder windows from the budget it is given" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const eicar = @import("../compile/builtin.zig").eicar;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var c = Compiler.init(gpa);
    defer c.deinit();
    try c.addBuiltin();
    _ = try c.write(io, tmp.dir, "builtin.zavdb", .{ .db_version = 1 });
    var engine = try Engine.open(gpa, io, tmp.dir, "builtin.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    const scanner = try Scanner.init(gpa, io);
    defer scanner.deinit();

    // A zstd frame declaring a 2 MiB window (over the 1 MiB that needs a token), holding EICAR
    // as one raw last block.
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(gpa);
    try frame.appendSlice(gpa, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 11 << 3 });
    var bh: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh, @intCast((eicar.len << 3) | 1), .little);
    try frame.appendSlice(gpa, &bh);
    try frame.appendSlice(gpa, eicar);

    // Without a shared budget each walk has a pool of its own.
    try std.testing.expect((try scanner.scan(&engine, frame.items)) == .found);
    // A shared pool another scanner has exhausted: the window is refused, nothing is decoded,
    // and the result says so rather than passing the file as clean.
    var shared = budget_mod.Budget.init(budget_mod.default_capacity);
    scanner.budget = &shared;
    const held = shared.tryAcquire(budget_mod.default_capacity).?;
    try std.testing.expectEqual(Result{ .limited = .big_window_budget }, try scanner.scan(&engine, frame.items));
    try std.testing.expect(scanner.tracker.raised.contains(.big_window_budget));
    held.release();
    // Once it is free again the scan takes its window from it, and gives it back.
    try std.testing.expect((try scanner.scan(&engine, frame.items)) == .found);
    try std.testing.expect(shared.peak.load(.monotonic) > 2 * 1024 * 1024);
    try std.testing.expectEqual(@as(u64, 0), shared.used.load(.monotonic));
}

// -------------------------------------------------------------------------------------------
// Container metadata (.cdb) signatures (P5.20)

test "container metadata (.cdb) signatures are detections of the layer scan, each member checked once against its own container" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    const doc_fixtures = @import("../fmt/fixtures/docs.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const scanner = try Scanner.init(gpa, io);
    defer scanner.deinit();

    const mail =
        "From: a@example.org\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=g\r\n\r\n" ++
        "--g\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"dir/sample.bin\"\r\n" ++
        "Content-Transfer-Encoding: base64\r\n\r\nR3VhcmRpYW4gYmVuaWduIGZpeHR1cmU=\r\n--g--\r\n";
    const Row = struct { sample: []const u8, file: []const u8 = "t.cdb", line: []const u8, want: ?[]const u8 };
    const rows = [_]Row{
        // A member of the scanned ZIP, and the member of a ZIP inside it, checked when that
        // ZIP is scanned as an object of its own, with its own size.
        .{ .sample = "stored.zip", .line = "Cdb.Zip:CL_TYPE_ZIP:3453:^eicar\\.com$:68:68:0:4:*:*", .want = "Cdb.Zip" },
        .{ .sample = "eicarcom2.zip", .line = "Cdb.Inner:CL_TYPE_ZIP:184:^eicar\\.com$:68:68:0:1:*:*", .want = "Cdb.Inner" },
        .{ .sample = "eicarcom2.zip", .line = "Cdb.OuterSize:CL_TYPE_ZIP:308:^eicar\\.com$:*:*:*:*:*:*", .want = null },
        // The tar inside the gzip is walked twice (streamed below the gzip, then as an object):
        // only the walk that knows its size checks it, so no undecided ContainerSize.
        .{ .sample = "ustar.tar.gz", .line = "Cdb.TarSize:CL_TYPE_POSIX_TAR:7680:eicar\\.com$:*:*:*:3:*:*", .want = "Cdb.TarSize" },
        .{ .sample = "ustar.tar.gz", .line = "Cdb.Gz:CL_TYPE_GZ:*:*:*:*:*:*:*:*", .want = null },
        // Container types named as libclamav names them.
        .{ .sample = "plain.docx", .line = "Cdb.Ooxml:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:3:*:*", .want = "Cdb.Ooxml" },
        .{ .sample = "primary.iso", .line = "Cdb.Iso:CL_TYPE_ISO9660:*:^EICAR\\.COM$:68:68:0:0:*:*", .want = "Cdb.Iso" },
        .{ .sample = "newc.cpio", .line = "Cdb.Sym:CL_TYPE_CPIO_NEWC:*:^sym$:5:5:0:3:*:*", .want = "Cdb.Sym" },
        .{ .sample = "stored.cab", .line = "Cdb.Cab:CL_TYPE_MSCAB:*:^dir\\\\b\\.bin$:0:3000:0:1:*:*", .want = "Cdb.Cab" },
        // 7z members, encrypted ones included, and mail parts.
        .{ .sample = "solid.7z", .line = "Cdb.7z:CL_TYPE_7Z:276:^eicar\\.com$:0:68:0:4:*:*", .want = "Cdb.7z" },
        .{ .sample = "encrypted.7z", .line = "Cdb.7zSecret:CL_TYPE_7Z:*:^secret\\.com$:0:68:0:0:*:*", .want = "Cdb.7zSecret" },
        .{ .sample = mail, .line = "Cdb.Mail:CL_TYPE_MAIL:*:^dir_sample\\.bin$:23:23:0:0:*:*", .want = "Cdb.Mail" },
        // A .cdu signature is PUA: reported only with PUA detection on (below).
        .{ .sample = "stored.zip", .file = "t.cdu", .line = "Cdb.Pua:CL_TYPE_ZIP:*:^b\\.bin$:*:*:*:*:*:*", .want = null },
        // Not checked: DMG partitions, CHM files.
        .{ .sample = "udif.dmg", .line = "Cdb.Dmg:*:*:*:*:*:*:*:*:*", .want = null },
        .{ .sample = "lzx.chm", .line = "Cdb.Chm:*:*:*:*:*:*:*:*:*", .want = null },
    };
    for (rows, 0..) |row, n| {
        const bytes = if (std.mem.startsWith(u8, row.sample, "From:")) row.sample else for (fixtures.archives) |a| {
            if (std.mem.eql(u8, a.name, row.sample)) break a.bytes;
        } else for (doc_fixtures.docs) |d| {
            if (std.mem.eql(u8, d.name, row.sample)) break d.bytes;
        } else return error.MissingFixture;
        var c = Compiler.init(gpa);
        defer c.deinit();
        try c.addFile(row.file, row.line);
        var name_buf: [32]u8 = undefined;
        const db_name = try std.fmt.bufPrint(&name_buf, "cdb{d}.zavdb", .{n});
        _ = try c.write(io, tmp.dir, db_name, .{ .db_version = 1 });
        var engine = try Engine.open(gpa, io, tmp.dir, db_name, .{ .allow_unsigned = true });
        defer engine.close(gpa);
        const r = try scanner.scan(&engine, bytes);
        var sig_buf: [64]u8 = undefined;
        const got: ?[]const u8 = switch (r) {
            .found => |sig| try engine.body.meta.?.name(sig, &sig_buf),
            .clean => null,
            .limited => |ev| {
                std.debug.print("{s} with {s}: limited ({t})\n", .{ row.sample, row.line, ev });
                return error.TestUnexpectedResult;
            },
        };
        if (row.want) |w| {
            std.testing.expectEqualStrings(w, got orelse "(clean)") catch |err| {
                std.debug.print("{s} with {s}\n", .{ row.sample, row.line });
                return err;
            };
        } else if (got) |g| {
            std.debug.print("{s} with {s}: {s}, expected clean\n", .{ row.sample, row.line, g });
            return error.TestUnexpectedResult;
        }
        if (std.mem.eql(u8, row.file, "t.cdu")) {
            engine.setDetectPua(true);
            const pua = try scanner.scan(&engine, bytes);
            try std.testing.expect(pua == .found);
        }
    }
}

test "a .cdu record loaded after a .cdb one does not hide it when PUA detection is off" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const Compiler = @import("../compile/compiler.zig").Compiler;
    const fixtures = @import("../fmt/fixtures/fixtures.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const scanner = try Scanner.init(gpa, io);
    defer scanner.deinit();
    const bytes = for (fixtures.archives) |d| {
        if (std.mem.eql(u8, d.name, "plain.docx")) break d.bytes;
    } else return error.MissingFixture;
    var c = Compiler.init(gpa);
    defer c.deinit();
    try c.addFile("a.cdb", "Cdb.Real:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*");
    try c.addFile("b.cdu", "Cdb.Pua:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*");
    _ = try c.write(io, tmp.dir, "pua.zavdb", .{ .db_version = 1 });
    var engine = try Engine.open(gpa, io, tmp.dir, "pua.zavdb", .{ .allow_unsigned = true });
    defer engine.close(gpa);
    var sig_buf: [64]u8 = undefined;
    // clamscan 1.5.4 reports Cdb.Real with and without --detect-pua: it never loads .cdu.
    const off = try scanner.scan(&engine, bytes);
    try std.testing.expect(off == .found);
    try std.testing.expectEqualStrings("Cdb.Real", try engine.body.meta.?.name(off.found, &sig_buf));
    // With PUA on the record loaded last is reported, as for any two matching records.
    engine.setDetectPua(true);
    const on = try scanner.scan(&engine, bytes);
    try std.testing.expect(on == .found);
    try std.testing.expectEqualStrings("Cdb.Pua", try engine.body.meta.?.name(on.found, &sig_buf));
}
