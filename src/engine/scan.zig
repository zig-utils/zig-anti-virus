//! The scan pipeline (P6.03): one worker's scan of a top-level object and of everything inside
//! it, with the per-object scan model of engine/layerscan.zig (its header lists the rules) and
//! a fixed-size `Result`.
//!
//! - One `Walker`, one `Tracker` and one big-window pool per root: MaxScanSize, MaxFiles and the
//!   scan deadline count across the whole tree, and objects are scanned to `layerscan.max_depth`.
//! - Every object becomes one contiguous, read-only view: a memory slice, a subslice of its
//!   parent, a stream child materialised once (`Walker.materialize`, scratch or a spill file),
//!   or a file range mapped read-only (`rt/vm.mapFile`; the SIGBUS guard for a file truncated
//!   under the scan is a later stage). The pipeline installs its own `ParseFn`: per object it
//!   types the whole view, hashes it, matches it, then walks its children with
//!   `fmt/scan.walk`, so recursion goes through the same `Walker.child` the format parsers use.
//! - Matching runs once the view is whole, on the worker's bodyscan scratch (the fused
//!   per-sub-block loop is a later stage). An object's own passes end before its children
//!   begin, and its view outlives them, so one matcher context per worker is enough.
//! - Results resolve in slot order, layerscan's: whole-file hash, PE section and import hashes,
//!   the raw pass (with the HandlerType re-scan), the HTML forms, data URIs, the JavaScript
//!   form and its text child, the text form, the GIF's HTML scan, then the children with `.cdb`
//!   hits ahead of the member they name. The first non-clean slot wins, a limited one included.
//!   Slots run in that order, so the first non-clean one met is final, and the walk stops there.
//! - Limits that libclamav does not turn into verdicts are events, never silent: a hash fed
//!   other than the object's size, a type-magic budget that ran out, HTML input cut at
//!   MaxHTMLNormalize, data URIs cut at MaxScanSize, a notags form over MaxHTMLNoTags, a capped
//!   import table, scratch that could not hold a form, and children (data URIs and the
//!   JavaScript file included) past `max_depth`.
//! - A root file that reads back shorter than its stat, or not at all, is `limited` by
//!   `file_changed`: its bytes are never mapped past the end the read found.
//!
//! `init` is the only call that allocates: the worker's 64 MiB scratch reservation, with a
//! fixed region below every scan for the bodyscan scratch, the logical state, the regex
//! scratch, the executable header arrays and the HTML normalisers.
const std = @import("std");
const Io = std.Io;
const layerscan = @import("layerscan.zig");
const result_mod = @import("result.zig");
const bodyscan = @import("bodyscan.zig");
const hashscan = @import("hashscan.zig");
const limits = @import("limits.zig");
const scratch_mod = @import("scratch.zig");
const container = @import("container.zig");
const Source = @import("source.zig").Source;
const budget_mod = @import("budget.zig");
const ftm = @import("../fmt/ftm.zig");
const types = @import("../fmt/types.zig");
const scan_fmt = @import("../fmt/scan.zig");
const pe = @import("../fmt/pe.zig");
const elf = @import("../fmt/elf.zig");
const macho = @import("../fmt/macho.zig");
const html_norm = @import("../fmt/html_norm.zig");
const vm = @import("../match/verify_vm.zig");
const logical = @import("../match/logical.zig");
const regex_pool = @import("../match/regex_pool.zig");
const hashidx = @import("../match/hashidx.zig");
const rt_vm = @import("../rt/vm.zig");
const io_small = @import("../rt/io_small.zig");

pub const Engine = layerscan.Engine;
pub const Result = result_mod.Result;
const Walker = container.Walker;
const Error = container.Error;

/// Scratch a stream child may not take from the rest of the scan: past this it spills.
pub const scratch_floor: usize = 16 * 1024 * 1024;

/// How the next object `Walker.child` hands the pipeline is scanned.
const Mode = enum {
    /// Typed, hashed and matched as a file of its own.
    object,
    /// An HTML page's JavaScript file: matched raw and normalised as text, no hash, no re-type.
    js_text,
};

/// What the pipeline keeps per object on the walk, indexed by its depth.
const Frame = struct {
    /// The container type its body passes see: its parent's type for children, 0 at the root.
    container: u16 = 0,
    /// The type its children see as their container, set before they are made.
    child_type: types.ClType = .any,
    /// The type `.cdb` records see while it is walked (CdbHook.root_type_at).
    cdb_type: ?types.ClType = null,
    /// Its children are being walked: notices at its depth are about its members.
    walking: bool = false,
    /// A decoder window was refused somewhere under it while it was walked.
    window_refused: bool = false,
    /// It, or an object it is inside, was scanned as a prefix (outgrew MaxFileSize decoded).
    truncated: bool = false,
    /// Its raw size.
    size: u64 = 0,
};

/// A growable buffer in the worker's scratch: it grows in place while it is the last
/// allocation, else moves to a bigger one. Its memory goes when its object's frame is released.
fn Collector(comptime T: type) type {
    return struct {
        buf: []T = &.{},
        len: usize = 0,

        const Self = @This();

        fn items(c: *const Self) []T {
            return c.buf[0..c.len];
        }

        /// Start an empty collector at `n` items, when scratch has room for them: one that
        /// never outgrows it leaves no moved-from buffers behind.
        fn reserve(c: *Self, a: std.mem.Allocator, n: usize) void {
            if (c.buf.len != 0) return;
            c.buf = a.alloc(T, n) catch return;
        }

        /// False when scratch cannot hold it (the caller notes `memory`). It grows to double
        /// its size, or to exactly what it needs when doubling does not fit.
        fn append(c: *Self, a: std.mem.Allocator, xs: []const T) bool {
            const need = c.len + xs.len;
            if (need > c.buf.len) {
                const want = @max(need, 2 * c.buf.len, 4096 / @sizeOf(T));
                if (!c.grow(a, want) and !(want > need and c.grow(a, need))) return false;
            }
            @memcpy(c.buf[c.len..][0..xs.len], xs);
            c.len = need;
            return true;
        }

        fn grow(c: *Self, a: std.mem.Allocator, n: usize) bool {
            if (c.buf.len != 0 and a.resize(c.buf, n)) {
                c.buf = c.buf.ptr[0..n];
                return true;
            }
            const grown = a.alloc(T, n) catch return false;
            @memcpy(grown[0..c.len], c.buf[0..c.len]);
            c.buf = grown;
            return true;
        }
    };
}

/// The four outputs of one HTML normalisation, collected in the page's frame.
const Forms = struct {
    p: *Pipeline,
    /// nocomment, notags, the JavaScript file.
    out: [3]Collector(u8) = @splat(.{}),
    /// Data URI files back to back, and where each ends.
    durls: Collector(u8) = .{},
    durl_ends: Collector(usize) = .{},
};

/// An extracted script fed as a derived stream (an OLE2 VBA module), collected while it is fed
/// and scanned as a child of its container when it ends.
const Script = struct {
    active: bool = false,
    bytes: Collector(u8) = .{},
};

/// The decision for the scan, as found.
const Settle = struct {
    verdict: result_mod.Verdict,
    kind: result_mod.Kind = .none,
    sig: u32 = result_mod.no_sig,
    limit: ?limits.Event = null,
    start: u64 = 0,
    end: u64 = 0,
    type: types.ClType,
    stream: result_mod.Stream = .raw,
    path: []const u8,
    depth: u8,
};

pub const Pipeline = struct {
    gpa: std.mem.Allocator,
    io: Io,
    engine: *const Engine,
    limits: limits.Limits = .{},
    /// The big-window budget decoders take windows from, shared by workers. Null gives each
    /// root a pool of its own.
    budget: ?*budget_mod.Budget = null,
    /// How long a decoder waits for another worker to give a window back. Null waits the
    /// walker's default on a shared `budget` and not at all on a root's own pool, where only
    /// the scan's own ancestors hold tokens and none can be given back while it waits.
    budget_wait_ms: ?u32 = null,
    /// Where large stream children spill.
    spill_dir: Io.Dir,
    scratch: scratch_mod.Scratch,
    /// The end of the fixed region: every scan starts here.
    base: usize = 0,
    body_scratch: *bodyscan.Scratch,
    state: logical.State,
    /// The worker's zig-regex scratch for PCRE subsigs and `.cdb` filename regexes (the
    /// layer scan shares one in its Engine).
    regex: ?regex_pool.Scratch = null,
    exe: layerscan.ExeBuffers,
    html: *html_norm.Normalizer,
    js: *layerscan.JavascriptFile,

    // One root's state.
    tracker: limits.Tracker,
    own_budget: budget_mod.Budget,
    hook: container.CdbHook = undefined,
    walker: Walker = undefined,
    /// Indexed by depth. A notice can arrive at a depth no object has reached yet (a member
    /// refused before it is parsed), so every frame starts defined.
    frames: [256]Frame = @splat(.{}),
    next: Mode = .object,
    script: Script = .{},
    /// Meter trips (file size, ratio, total output) reported so far: a stream child that
    /// raised one while it was materialised is a prefix.
    meter_trips: u32 = 0,
    settled: bool = false,
    result: Result = .{},

    /// The worker's pipeline over `engine`, which must outlive it. The only allocating call.
    pub fn init(gpa: std.mem.Allocator, io: Io, engine: *const Engine) !*Pipeline {
        const p = try gpa.create(Pipeline);
        errdefer gpa.destroy(p);
        p.* = .{
            .gpa = gpa,
            .io = io,
            .engine = engine,
            .spill_dir = Io.Dir.cwd(),
            .scratch = try .init(scratch_mod.default_reservation),
            .body_scratch = undefined,
            .state = undefined,
            .exe = undefined,
            .html = undefined,
            .js = undefined,
            .tracker = .init(.{}),
            .own_budget = .init(budget_mod.default_capacity),
        };
        errdefer p.scratch.deinit();
        const a = p.scratch.allocator();
        p.body_scratch = try a.create(bodyscan.Scratch);
        p.state = try .init(a);
        if (engine.body.regexes) |pool| {
            const mem = try a.alignedAlloc(u8, .@"8", pool.scratchBytes(256));
            p.regex = try regex_pool.Scratch.initBuffer(mem, pool, 256);
        }
        p.exe = .{
            .pe_sections = try a.alloc(pe.Section, pe.max_sections),
            .elf_segments = try a.alloc(elf.Segment, elf.max_headers),
            .elf_sections = try a.alloc(elf.Section, elf.max_headers),
            .macho_segments = try a.alloc(macho.Segment, macho.max_segments),
            .macho_sections = try a.alloc(macho.Section, macho.max_sections),
            .vm_sections = try a.alloc(vm.Section, @max(pe.max_sections, elf.max_headers, macho.max_sections)),
        };
        p.html = try a.create(html_norm.Normalizer);
        p.js = try a.create(layerscan.JavascriptFile);
        p.base = p.scratch.mark();
        return p;
    }

    pub fn deinit(p: *Pipeline) void {
        p.scratch.deinit();
        p.gpa.destroy(p);
    }

    /// Scan `src`, named `name` (the first element of every path).
    pub fn scanSource(p: *Pipeline, src: Source, name: []const u8) Result {
        p.beginRoot();
        p.walker.scan(src, name) catch {};
        return p.endRoot();
    }

    /// Scan an open file of `stat.size` bytes. A file of 1 MiB or less is read once into
    /// scratch; a larger one is mapped read-only. A file that reads back shorter than `stat`
    /// is `limited` by `file_changed`.
    pub fn scanFile(p: *Pipeline, file: Io.File, stat: Io.File.Stat, name: []const u8) Result {
        return p.scanSource(.{ .file = .{ .file = file, .len = stat.size } }, name);
    }

    fn beginRoot(p: *Pipeline) void {
        p.scratch.release(p.base);
        p.tracker = .init(p.limits);
        p.own_budget = .init(budget_mod.default_capacity);
        p.next = .object;
        p.script = .{};
        p.meter_trips = 0;
        p.settled = false;
        p.result = .{};
        const e = p.engine;
        if (e.cdb) |table| p.hook = .{
            .table = table,
            .scratch = if (p.regex) |*rs| rs else null,
            .meta = e.body.meta,
            .detect_pua = e.body.detect_pua,
            .root_type_at = rootTypeAt,
            .root_type_ctx = p,
        };
        p.walker = .{
            .io = p.io,
            .scratch = &p.scratch,
            .tracker = &p.tracker,
            .budget = p.budget orelse &p.own_budget,
            .spill_dir = p.spill_dir,
            .visitor = .{ .ptr = p, .vtable = &visitor_vtable },
            .parse = parseObject,
            .options = .{
                .budget_wait_ms = p.budget_wait_ms orelse if (p.budget != null) (Walker.Options{}).budget_wait_ms else 0,
                .cdb = if (e.cdb != null) &p.hook else null,
                .derived_streams = false,
                .scratch_floor = scratch_floor,
            },
        };
    }

    fn endRoot(p: *Pipeline) Result {
        var r = p.result;
        r.events = result_mod.eventBits(p.tracker.raised);
        for ([_]limits.Event{ .scan_time, .big_window_budget, .file_changed }) |ev| {
            if (r.hasEvent(ev)) r.flags.environmental = true;
        }
        return r;
    }

    /// Record the scan's decision (the first one only) and stop the walk.
    fn settle(p: *Pipeline, s: Settle) error{Halted} {
        if (!p.settled) {
            p.settled = true;
            var r: Result = .{
                .verdict = s.verdict,
                .kind = s.kind,
                .sig = s.sig,
                .limit = if (s.limit) |ev| @backingInt(ev) else result_mod.no_limit,
                .offset = s.start,
                .end = s.end,
                .object_size = p.frames[s.depth].size,
                .object_type = @backingInt(s.type),
                .stream = s.stream,
                .depth = s.depth,
            };
            r.setPath(s.path);
            if (s.sig != result_mod.no_sig) r.setName(p.engine.body.meta orelse p.engine.hashes.meta, s.sig);
            r.flags.truncated = p.frames[s.depth].truncated;
            p.result = r;
        }
        if (p.walker.halt == null) p.walker.halt = .stop;
        return error.Halted;
    }

    const Hit = struct {
        kind: result_mod.Kind,
        sig: u32,
        start: u64 = 0,
        end: u64 = 0,
        type: types.ClType,
        stream: result_mod.Stream = .raw,
    };

    /// A detection in the object being scanned.
    fn found(p: *Pipeline, h: Hit) error{Halted} {
        return p.settle(.{ .verdict = .found, .kind = h.kind, .sig = h.sig, .start = h.start, .end = h.end, .type = h.type, .stream = h.stream, .path = p.walker.path.get(), .depth = p.tracker.depth });
    }

    /// A pass of the object being scanned that a limit kept from deciding.
    fn limited(p: *Pipeline, ev: limits.Event, t: types.ClType, stream: result_mod.Stream) error{Halted} {
        return p.settle(.{ .verdict = .limited, .limit = ev, .type = t, .stream = stream, .path = p.walker.path.get(), .depth = p.tracker.depth });
    }

    // -------------------------------------------------------------------------------------------
    // One object

    /// The pipeline's `ParseFn`: every object of the walk, the root included, comes here.
    fn parseObject(w: *Walker, obj: *container.Object, src: Source) Error!void {
        const p: *Pipeline = @alignCast(@fieldParentPtr("walker", w));
        const mode = p.next;
        p.next = .object;
        const d = w.tracker.depth;
        const frame = &p.frames[d];
        frame.* = .{};
        if (d > 0) {
            frame.container = @backingInt(p.frames[d - 1].child_type);
            frame.truncated = p.frames[d - 1].truncated;
        }

        // The view: as given, materialised once, or mapped.
        var mat: ?Walker.Materialized = null;
        defer if (mat) |*m| m.deinit(w.io);
        var mapping: ?rt_vm.Mapping = null;
        defer if (mapping) |m| rt_vm.unmapFile(m);
        var positional = src;
        if (src == .stream) {
            const st = src.stream;
            const trips = p.meter_trips;
            mat = try w.materialize(st.reader, st.len_hint) orelse return w.drain(st.reader);
            try w.drain(st.reader);
            // A decoder that outgrew a limit left the prefix it produced: scanned as it is.
            if (p.meter_trips != trips) frame.truncated = true;
            positional = mat.?.source;
        }
        const view: []const u8 = switch (positional) {
            .memory => |m| m,
            // A file range here is the root's own file or a spill the walker wrote.
            .file => |f| p.fileView(f, &mapping, mat == null) catch |err| switch (err) {
                error.OutOfMemory => {
                    w.limit(.memory);
                    return;
                },
                // A spill that cannot be read back is reported as `materialize` reports one it
                // cannot write.
                error.ReadFailed => if (mat != null) {
                    w.limit(.memory);
                    return;
                } else {
                    // The file is not what its stat said: shorter now, or unreadable.
                    frame.size = f.len;
                    w.limit(.file_changed);
                    return p.limited(.file_changed, .any, .raw);
                },
            },
            .stream => unreachable,
        };
        frame.size = view.len;

        // The walker accounts for every byte (MaxScanSize, the deadline) as it is fed.
        try w.begin(obj);
        try w.feedSource(obj, .{ .memory = view });
        if (view.len < limits.min_scan_size) return;
        switch (mode) {
            .js_text => return p.scanAs(obj, view, .text_ascii, false),
            .object => {},
        }
        // A PE overlay or resource contributes only the members of an archive it holds.
        if (d > 0 and p.frames[d - 1].child_type == .msexe and obj.kind == .slice) {
            const t = layerscan.embeddedArchiveType(p.engine, view) orelse return;
            return p.children(obj, view, t);
        }
        return p.scanObject(obj, view);
    }

    /// A positional file range as a view: mapped, or read into scratch when mapping fails. A
    /// root of `io_small.file_in_memory_max` bytes or less reaches here only when its one read
    /// in `Walker.scan` came up short or failed: it is read again and never mapped, since a
    /// mapping at its stat size would fault past the end that read found. A read that fails
    /// gives its buffer back.
    fn fileView(p: *Pipeline, f: Source.FileRange, mapping: *?rt_vm.Mapping, root: bool) error{ OutOfMemory, ReadFailed }![]const u8 {
        const end = std.math.cast(usize, f.offset + f.len) orelse return error.OutOfMemory;
        const off: usize = @intCast(f.offset);
        if (!root or f.len > io_small.file_in_memory_max) {
            if (rt_vm.mapFile(f.file.handle, end)) |m| {
                mapping.* = m;
                return m[off..end];
            } else |_| {}
            // A large read takes no more scratch than a materialised child may.
            if (!p.walker.scratchRoom(end - off)) return error.OutOfMemory;
        }
        const a = p.scratch.allocator();
        const buf = try a.alloc(u8, end - off);
        (Source{ .file = f }).readAllAt(p.io, 0, buf) catch {
            a.free(buf);
            return error.ReadFailed;
        };
        return buf;
    }

    fn scanObject(p: *Pipeline, obj: *container.Object, view: []const u8) Error!void {
        const e = p.engine;
        var budget: vm.Budget = .{};
        const classification = e.classifyWith(view, &budget);
        // The type magics ran out of verify budget: typed on what they decided.
        if (budget.exhausted) p.tracker.note(.verify_steps);
        const t = layerscan.objectType(classification, view);
        // An IGNORED object is not scanned at all, not even its whole-file hashes.
        if (t == .ignored) return;
        if (hashscan.FileHashes.init(&e.hashes, view.len)) |fh_init| {
            var fh = fh_init;
            fh.update(view);
            switch (fh.finish(&e.hashes)) {
                .infected => |sig| return p.found(.{ .kind = .file_hash, .sig = sig, .start = 0, .end = view.len, .type = t }),
                // An allowlisted file: nothing in it is reported.
                .allowed => return,
                .limited => |ev| p.tracker.note(ev),
                .clean => {},
            }
        }
        return p.scanAs(obj, view, t, true);
    }

    /// Match `view` as an object of type `t`, then its children. `rescan` allows one
    /// HandlerType re-scan, which replaces this type's children with the handler's.
    fn scanAs(p: *Pipeline, obj: *container.Object, view: []const u8, t: types.ClType, rescan: bool) Error!void {
        var handler: ?types.ClType = null;
        try p.matchAs(view, t, &handler);
        if (handler) |h| if (rescan) return p.scanAs(obj, view, h, false);
        // A GIF with an HTML magic anywhere in it is scanned as HTML too, after its raw match.
        if (t == .gif and p.engine.htmlIn(view)) try p.scanAs(obj, view, .html, rescan);
        return p.children(obj, view, t);
    }

    fn matchAs(p: *Pipeline, view: []const u8, t: types.ClType, handler: *?types.ClType) Error!void {
        const w = &p.walker;
        const d = p.tracker.depth;
        if (t == .html) {
            // Never matched raw: its forms with target 3, its data URIs as children, its
            // JavaScript file with target 3 and as a text child. The forms go back to scratch
            // when they have been matched, before the object's siblings or a second pass.
            const forms_mark = p.scratch.mark();
            defer p.scratch.release(forms_mark);
            var forms: Forms = .{ .p = p };
            p.normalizeHtml(view, &forms);
            try p.body(forms.out[0].items(), 3, .{ .size = forms.out[0].len }, t, handler, .html_nocomment);
            try p.body(forms.out[1].items(), 3, .{ .size = forms.out[1].len }, t, handler, .html_notags);
            // Children past the depth are not scanned: say so rather than pass them as clean.
            if (d >= layerscan.max_depth and (forms.durl_ends.len > 0 or forms.out[2].len > 0)) p.tracker.note(.recursion);
            if (d < layerscan.max_depth and forms.durl_ends.len > 0) {
                p.frames[d].child_type = .html;
                const all = forms.durls.items();
                var start: usize = 0;
                for (forms.durl_ends.items(), 0..) |end, i| {
                    var name_buf: [32]u8 = undefined;
                    const name = std.fmt.bufPrint(&name_buf, "data/{d}", .{i}) catch unreachable;
                    try w.child(name, .{ .memory = all[start..end] }, .member);
                    start = end;
                }
            }
            const js = forms.out[2].items();
            if (js.len > 0) {
                try p.body(js, 3, .{ .size = js.len }, t, handler, .html_js);
                if (d < layerscan.max_depth) {
                    p.frames[d].child_type = .html;
                    p.next = .js_text;
                    defer p.next = .object;
                    try w.child("javascript", .{ .memory = js }, .script);
                }
            }
            return;
        }
        if (ftm.isText(t)) {
            try p.body(view, 0, .{ .size = view.len }, t, handler, .raw);
            const a = p.scratch.allocator();
            // The form is the last allocation when it has been matched, so it goes back then.
            const out = a.alloc(u8, view.len) catch {
                p.tracker.note(.memory);
                return;
            };
            defer a.free(out);
            const n = layerscan.normalizeTextInto(view, out);
            return p.body(out[0..n], 7, .{ .size = n }, t, handler, .text_norm);
        }
        const target = layerscan.targetOf(t);
        const info = layerscan.objectInfo(p.io, p.exe, t, view);
        if (t == .msexe) try p.peHashes(view, t);
        return p.body(view, target, info, t, handler, .raw);
    }

    /// Section (.mdb/.msb) and import (.imp) hashes, for a PE whose headers libclamav reads.
    fn peHashes(p: *Pipeline, view: []const u8, t: types.ClType) Error!void {
        const info = pe.parse(p.io, .{ .memory = view }, p.exe.pe_sections) catch return;
        if (info.matchBroken()) return;
        var block: [0]u8 = .{};
        switch (hashscan.scanPe(p.io, &p.engine.hashes, .{ .memory = view }, &info, &block)) {
            .infected => |sig| {
                const span = p.peHashSpan(view, &info, sig);
                return p.found(.{ .kind = span.kind, .sig = sig, .start = span.start, .end = span.end, .type = t });
            },
            .limited => |ev| p.tracker.note(ev),
            else => {},
        }
    }

    /// Which hash of `info` detected `sig`: a section's (its stored raw bytes) or the import
    /// table's. Only run on a detection, through `scanPe` itself, one section at a time.
    fn peHashSpan(p: *Pipeline, view: []const u8, info: *const pe.Info, sig: u32) struct { kind: result_mod.Kind, start: u64, end: u64 } {
        var sections_only = p.engine.hashes;
        sections_only.tables[hashidx.tableVariant(.md5, .pe_import)] = null;
        var block: [0]u8 = .{};
        for (info.sections, 0..) |s, i| {
            var one = info.*;
            one.sections = info.sections[i..][0..1];
            switch (hashscan.scanPe(p.io, &sections_only, .{ .memory = view }, &one, &block)) {
                .infected => |hit| if (hit == sig) return .{ .kind = .pe_section_hash, .start = s.raw_off, .end = s.raw_off + s.stored_raw_size },
                else => {},
            }
        }
        return .{ .kind = .pe_import_hash, .start = 0, .end = 0 };
    }

    /// The body stage over one form of the object. A HandlerType signature for another type
    /// is recorded in `handler` instead of alerting.
    fn body(p: *Pipeline, data: []const u8, target: u8, info: vm.FileInfo, t: types.ClType, handler: *?types.ClType, stream: result_mod.Stream) Error!void {
        if (data.len < limits.min_scan_size) return;
        p.state.reset();
        p.state.regex_scratch = if (p.regex) |*rs| rs else null;
        var budget: vm.Budget = .{};
        const file: bodyscan.File = .{ .info = info, .target = target, .container = p.frames[p.tracker.depth].container };
        // The body stage returns no error today; one would be a limit here, never a clean.
        const v = bodyscan.scanBufferScratch(&p.engine.body, data, file, &budget, &p.tracker, &p.state, .auto, null, p.body_scratch) catch {
            p.tracker.note(.logical_state);
            return p.limited(.logical_state, t, stream);
        };
        switch (v) {
            .clean => {},
            .limited => |ev| return p.limited(ev, t, stream),
            .infected => |det| {
                if (p.engine.deferredHandler(det.sig, t)) |h| {
                    if (handler.* == null) handler.* = h;
                    return;
                }
                const kind: result_mod.Kind = if (p.isLogical(det.sig)) .logical else .body;
                return p.found(.{ .kind = kind, .sig = det.sig, .start = det.start, .end = det.end, .type = t, .stream = stream });
            },
        }
    }

    fn isLogical(p: *const Pipeline, sig: u32) bool {
        const table = p.engine.body.ldb orelse return false;
        for (table.records) |r| if (r.sig == sig) return true;
        return false;
    }

    // -------------------------------------------------------------------------------------------
    // Normalised forms

    const FormSink = struct {
        forms: *Forms,
        i: usize,

        fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
            const f: *FormSink = @ptrCast(@alignCast(ctx));
            const p = f.forms.p;
            if (!f.forms.out[f.i].append(p.scratch.allocator(), bytes)) {
                p.tracker.note(.memory);
                return error.Stop;
            }
        }
    };

    const DurlSink = struct {
        fn begin(_: *anyopaque) error{Stop}!void {}

        fn data(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
            const forms: *Forms = @ptrCast(@alignCast(ctx));
            const p = forms.p;
            if (forms.durls.len + bytes.len > p.tracker.limits.max_scan_size) {
                // It ends the whole normalisation, every form after this point with it.
                p.tracker.note(.scan_size);
                return error.Stop;
            }
            if (!forms.durls.append(p.scratch.allocator(), bytes)) {
                p.tracker.note(.memory);
                return error.Stop;
            }
        }

        fn end(ctx: *anyopaque) error{Stop}!void {
            const forms: *Forms = @ptrCast(@alignCast(ctx));
            const p = forms.p;
            if (!forms.durl_ends.append(p.scratch.allocator(), &.{forms.durls.len})) {
                p.tracker.note(.memory);
                return error.Stop;
            }
        }
    };

    /// The nocomment and notags forms of an HTML object, its JavaScript file and its data URI
    /// files, in one pass over at most MaxHTMLNormalize bytes. A form scratch cannot hold
    /// stops the pass with `memory` noted, and what the forms hold by then is matched, as the
    /// forms of input cut at MaxHTMLNormalize are.
    fn normalizeHtml(p: *Pipeline, view: []const u8, forms: *Forms) void {
        const max = p.tracker.limits.max_html_normalize;
        const input = view[0..@intCast(@min(view.len, max))];
        // The two forms are written in turns, so neither could grow in place: each starts at
        // the input's size plus a flush, which they rarely pass, when scratch holds both.
        const start = input.len + 4096;
        const left = p.scratch.region.len -| p.scratch.used();
        if (left / 2 >= start) {
            const a = p.scratch.allocator();
            forms.out[0].reserve(a, start);
            forms.out[1].reserve(a, start);
        }
        var sinks: [3]FormSink = .{ .{ .forms = forms, .i = 0 }, .{ .forms = forms, .i = 1 }, .{ .forms = forms, .i = 2 } };
        p.js.* = .{ .out = .{ .ctx = &sinks[2], .write = FormSink.write } };
        p.html.* = .init(.{
            .nocomment = .{ .ctx = &sinks[0], .write = FormSink.write },
            .notags = .{ .ctx = &sinks[1], .write = FormSink.write },
            .scripts = p.js.pieces(),
            .data_uris = .{ .ctx = forms, .begin = DurlSink.begin, .data = DurlSink.data, .end = DurlSink.end },
        });
        if (view.len > max) p.tracker.note(.html_normalize);
        p.html.feed(input) catch {};
        p.html.finish() catch {};
        // MaxHTMLNoTags: a notags form over the limit is not matched.
        if (forms.out[1].len > p.tracker.limits.max_html_notags) {
            forms.out[1].len = 0;
            p.tracker.note(.html_notags);
        }
    }

    // -------------------------------------------------------------------------------------------
    // Containers

    /// Walk `view`, typed `t`, one level down: each child comes back through `parseObject`.
    fn children(p: *Pipeline, obj: *container.Object, view: []const u8, t: types.ClType) Error!void {
        if (!layerscan.hasChildren(t, view)) return;
        const d = p.tracker.depth;
        if (d >= layerscan.max_depth) {
            // Deeper objects are not scanned: say so rather than pass them as clean.
            p.tracker.note(.recursion);
            return;
        }
        const frame = &p.frames[d];
        frame.child_type = t;
        frame.cdb_type = layerscan.cdbRootType(t);
        frame.walking = true;
        const walked = scan_fmt.walk(&p.walker, obj, .{ .memory = view });
        frame.walking = false;
        walked catch |err| {
            // A decision, or a scan-wide limit (MaxScanSize, the deadline) that stops the walk.
            if (p.settled) return err;
        };
        // A window the shared budget refused: what it held was never decoded, so a walk with
        // nothing found is limited, not clean.
        if (frame.window_refused) return p.limited(.big_window_budget, t, .raw);
        if (p.walker.halt != null) return error.Halted;
    }

    fn rootTypeAt(ctx: ?*const anyopaque, depth: u8) ?types.ClType {
        const p: *const Pipeline = @ptrCast(@alignCast(ctx.?));
        const f = &p.frames[depth];
        return if (f.walking) f.cdb_type else null;
    }

    // -------------------------------------------------------------------------------------------
    // The visitor: the pipeline matches objects itself, so it only collects extracted scripts and
    // reads notices.

    const visitor_vtable: container.Visitor.VTable = .{ .enter = onEnter, .data = onData, .leave = onLeave, .notice = onNotice };

    /// A derived stream (`Walker.beginDerived`) sits one level below the tracker; an object
    /// handed to `parseObject` is at the tracker's depth.
    fn derived(p: *const Pipeline, obj: *const container.Object) bool {
        return obj.depth > p.tracker.depth;
    }

    fn onEnter(ptr: *anyopaque, obj: *const container.Object) error{Stop}!void {
        const p: *Pipeline = @ptrCast(@alignCast(ptr));
        if (!p.derived(obj) or obj.kind != .script) return;
        p.script = .{ .active = true };
    }

    fn onData(ptr: *anyopaque, obj: *const container.Object, bytes: []const u8) error{Stop}!void {
        const p: *Pipeline = @ptrCast(@alignCast(ptr));
        if (!p.script.active or !p.derived(obj)) return;
        if (!p.script.bytes.append(p.scratch.allocator(), bytes)) {
            p.tracker.note(.memory);
            p.script.active = false;
        }
    }

    /// A script is scanned as a child of its container once it has all been fed.
    fn onLeave(ptr: *anyopaque, obj: *const container.Object) void {
        const p: *Pipeline = @ptrCast(@alignCast(ptr));
        if (!p.script.active or !p.derived(obj)) return;
        p.script.active = false;
        // Once its child is done the script is the last allocation again, unless its container
        // allocated while it was fed: it goes back then, for the container's later modules.
        const buf = p.script.bytes.buf;
        defer {
            p.scratch.allocator().free(buf);
            p.script.bytes = .{};
        }
        const w = &p.walker;
        if (w.halt != null) return;
        const bytes = p.script.bytes.items();
        // `child` pushes the name `beginDerived` pushed: take it off for the call.
        w.path.pop();
        defer w.path.push(obj.name);
        w.child(obj.name, .{ .memory = bytes }, .script) catch {};
    }

    fn onNotice(ptr: *anyopaque, n: container.Notice) void {
        const p: *Pipeline = @ptrCast(@alignCast(ptr));
        const d = p.tracker.depth;
        switch (n.what) {
            .limit => |ev| switch (ev) {
                // Every walk this refusal happened under ends limited if it finds nothing.
                .big_window_budget => for (p.frames[0 .. @as(usize, d) + 1]) |*f| {
                    if (f.walking) f.window_refused = true;
                },
                .file_size, .ratio, .total_output => p.meter_trips += 1,
                else => {},
            },
            else => {},
        }
        if (p.settled) return;
        const frame = &p.frames[d];
        if (!frame.walking) return;
        // A `.cdb` hit on a member, or a record that could not be decided: every member before
        // it was clean, so it is the container's result.
        const outcome = layerscan.cdbOutcome(n.what) orelse return;
        const s: Settle = switch (outcome) {
            .found => |sig| .{ .verdict = .found, .kind = .container_meta, .sig = sig, .type = frame.child_type, .path = n.path, .depth = d },
            .limited => |ev| .{ .verdict = .limited, .limit = ev, .type = frame.child_type, .path = n.path, .depth = d },
            .clean => return,
        };
        p.settle(s) catch {};
    }
};

// -----------------------------------------------------------------------------------------------
// Tests

const testing = std.testing;
const Compiler = @import("../compile/compiler.zig").Compiler;
const builtin_rules = @import("../compile/builtin.zig");
const fixtures = @import("../fmt/fixtures/fixtures.zig");
const doc_fixtures = @import("../fmt/fixtures/docs.zig");
const detect = @import("../fmt/detect.zig");

/// A database compiled from source files (name, text), with the built-in signatures or not.
fn testEngine(dir: Io.Dir, db_name: []const u8, with_builtin: bool, files: []const [2][]const u8) !Engine {
    const io = testing.io;
    var c = Compiler.init(testing.allocator);
    defer c.deinit();
    if (with_builtin) try c.addBuiltin();
    for (files) |f| try c.addFile(f[0], f[1]);
    _ = try c.write(io, dir, db_name, .{ .db_version = 1 });
    return Engine.open(testing.allocator, io, dir, db_name, .{ .allow_unsigned = true });
}

fn fixture(name: []const u8) ![]const u8 {
    for (fixtures.archives) |a| if (std.mem.eql(u8, a.name, name)) return a.bytes;
    for (fixtures.exes) |x| if (std.mem.eql(u8, x.name, name)) return x.bytes;
    for (doc_fixtures.docs) |d| if (std.mem.eql(u8, d.name, name)) return d.bytes;
    return error.MissingFixture;
}

fn sigName(engine: *const Engine, sig: u32, buf: []u8) ![]const u8 {
    return engine.body.meta.?.name(sig, buf);
}

/// A gzip member of `data` as stored deflate blocks.
fn gzipStored(gpa: std.mem.Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff });
    var rest = data;
    while (true) {
        const n = @min(rest.len, 65535);
        try out.append(gpa, if (n == rest.len) 1 else 0);
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, @intCast(n), .little);
        try out.appendSlice(gpa, &len);
        try out.appendSlice(gpa, &.{ ~len[0], ~len[1] });
        try out.appendSlice(gpa, rest[0..n]);
        rest = rest[n..];
        if (rest.len == 0) break;
    }
    var trailer: [8]u8 = undefined;
    std.mem.writeInt(u32, trailer[0..4], std.hash.Crc32.hash(data), .little);
    std.mem.writeInt(u32, trailer[4..8], @truncate(data.len), .little);
    try out.appendSlice(gpa, &trailer);
    return out.toOwnedSlice(gpa);
}

/// A zstd frame of `head` (a raw block) then `run` bytes of `fill` (an RLE block): a small
/// frame that decodes to a large object.
fn zstdRun(gpa: std.mem.Allocator, head: []const u8, fill: u8, run: u32) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    // Single segment, a 4-byte content size.
    try out.appendSlice(gpa, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0xa0 });
    var fcs: [4]u8 = undefined;
    std.mem.writeInt(u32, &fcs, @intCast(head.len + run), .little);
    try out.appendSlice(gpa, &fcs);
    var bh: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh, @intCast(head.len << 3), .little);
    try out.appendSlice(gpa, &bh);
    try out.appendSlice(gpa, head);
    std.mem.writeInt(u24, &bh, @intCast((@as(u32, run) << 3) | (1 << 1) | 1), .little);
    try out.appendSlice(gpa, &bh);
    try out.append(gpa, fill);
    return out.toOwnedSlice(gpa);
}

/// A zip of stored members (name, bytes), in that order.
fn storedZip(gpa: std.mem.Allocator, members: []const [2][]const u8) ![]u8 {
    var zip: std.ArrayList(u8) = .empty;
    errdefer zip.deinit(gpa);
    var central: std.ArrayList(u8) = .empty;
    defer central.deinit(gpa);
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
        try central.appendSlice(gpa, &ch);
        try central.appendSlice(gpa, name);
        var lh: [30]u8 = @splat(0);
        std.mem.writeInt(u32, lh[0..4], 0x04034b50, .little);
        std.mem.writeInt(u16, lh[4..6], 20, .little);
        std.mem.writeInt(u32, lh[14..18], crc, .little);
        std.mem.writeInt(u32, lh[18..22], @intCast(bytes.len), .little);
        std.mem.writeInt(u32, lh[22..26], @intCast(bytes.len), .little);
        std.mem.writeInt(u16, lh[26..28], @intCast(name.len), .little);
        try zip.appendSlice(gpa, &lh);
        try zip.appendSlice(gpa, name);
        try zip.appendSlice(gpa, bytes);
    }
    const cd_at = zip.items.len;
    try zip.appendSlice(gpa, central.items);
    var eocd: [22]u8 = @splat(0);
    std.mem.writeInt(u32, eocd[0..4], 0x06054b50, .little);
    std.mem.writeInt(u16, eocd[8..10], @intCast(members.len), .little);
    std.mem.writeInt(u16, eocd[10..12], @intCast(members.len), .little);
    std.mem.writeInt(u32, eocd[12..16], @intCast(central.items.len), .little);
    std.mem.writeInt(u32, eocd[16..20], @intCast(cd_at), .little);
    try zip.appendSlice(gpa, &eocd);
    return zip.toOwnedSlice(gpa);
}

/// `n` bytes of `c`, for building samples at compile time.
fn rep(comptime c: u8, comptime n: usize) [n]u8 {
    return @splat(c);
}

/// `n` copies of `s`, for building samples at compile time.
fn repStr(comptime s: []const u8, comptime n: usize) [s.len * n]u8 {
    var out: [s.len * n]u8 = undefined;
    for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
    return out;
}

/// A ustar header for a regular file.
fn tarHeader(out: *[512]u8, name: []const u8, size: u64) void {
    @memset(out, 0);
    @memcpy(out[0..name.len], name);
    @memcpy(out[100..108], "0000644\x00");
    @memcpy(out[108..116], "0000000\x00");
    @memcpy(out[116..124], "0000000\x00");
    _ = std.fmt.bufPrint(out[124..136], "{o:0>11}\x00", .{size}) catch unreachable;
    @memcpy(out[136..148], "00000000000\x00");
    @memset(out[148..156], ' ');
    out[156] = '0';
    @memcpy(out[257..265], "ustar\x0000");
    var sum: u32 = 0;
    for (out) |b| sum += b;
    _ = std.fmt.bufPrint(out[148..156], "{o:0>6}\x00 ", .{sum}) catch unreachable;
}

const eicar_b64 = "WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo=";
const eicar_eml = "From: a@example.org\r\nTo: b@example.org\r\nSubject: t\r\nMIME-Version: 1.0\r\n" ++
    "Content-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: application/octet-stream; name=\"eicar.com\"\r\n" ++
    "Content-Transfer-Encoding: base64\r\n\r\n" ++ eicar_b64 ++ "\r\n--XX--\r\n";

/// The layer scan's verdict and the pipeline's for `bytes`: the same verdict, signature id and
/// limit, or a printed difference.
fn sameVerdict(scanner: *layerscan.Scanner, engine: *Engine, p: *Pipeline, bytes: []const u8, name: []const u8) !bool {
    const want = try scanner.scan(engine, bytes);
    const got = p.scanSource(.{ .memory = bytes }, name);
    const same = switch (want) {
        .clean => got.verdict == .clean,
        .found => |sig| got.verdict == .found and got.sig == sig,
        .limited => |ev| got.verdict == .limited and got.limitEvent() == ev,
    };
    if (!same) std.debug.print("{s}: layer {any}, pipeline {t} sig {d} limit {any} at {s}\n", .{ name, want, got.verdict, got.sig, got.limitEvent(), got.pathText() });
    return same;
}

test "EICAR is found with its path: plain, zipped, gzipped, in mail, and by a body signature" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "builtin.zavdb", true, &.{});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.spill_dir = tmp.dir;
    const eicar = builtin_rules.eicar;

    const plain = p.scanSource(.{ .memory = eicar }, "eicar.com");
    try testing.expectEqual(result_mod.Verdict.found, plain.verdict);
    try testing.expectEqual(result_mod.Kind.file_hash, plain.kind);
    try testing.expectEqualStrings("eicar.com", plain.pathText());
    try testing.expectEqualStrings(builtin_rules.eicar_name, plain.nameText());
    try testing.expectEqual(@as(u64, 0), plain.offset);
    try testing.expectEqual(@as(u64, 68), plain.end);
    try testing.expectEqual(@as(u64, 68), plain.object_size);
    try testing.expectEqual(result_mod.Stream.raw, plain.stream);
    try testing.expectEqual(@as(u8, 0), plain.depth);
    try testing.expectEqual(result_mod.no_limit, plain.limit);
    try testing.expectEqual(@as(u32, 0), plain.events);

    const zipped = p.scanSource(.{ .memory = try fixture("eicar_com.zip") }, "eicar_com.zip");
    try testing.expectEqual(result_mod.Verdict.found, zipped.verdict);
    try testing.expectEqual(result_mod.Kind.file_hash, zipped.kind);
    try testing.expectEqualStrings("eicar_com.zip/eicar.com", zipped.pathText());
    try testing.expectEqual(@as(u8, 1), zipped.depth);
    try testing.expectEqual(@as(u64, 68), zipped.end);

    const gz = try gzipStored(gpa, eicar);
    defer gpa.free(gz);
    const gzipped = p.scanSource(.{ .memory = gz }, "eicar.com.gz");
    try testing.expectEqual(result_mod.Verdict.found, gzipped.verdict);
    try testing.expectEqualStrings("eicar.com.gz/eicar.com", gzipped.pathText());
    try testing.expectEqual(@as(u64, 68), gzipped.object_size);

    const mail = p.scanSource(.{ .memory = eicar_eml }, "invoice.eml");
    try testing.expectEqual(result_mod.Verdict.found, mail.verdict);
    try testing.expectEqualStrings("invoice.eml/eicar.com", mail.pathText());
    try testing.expectEqualStrings(builtin_rules.eicar_name, mail.nameText());

    // A body signature for the same bytes: the anchored match at offset 0, in the raw stream.
    var hex_buf: [2 * eicar.len]u8 = undefined;
    const hex = std.fmt.bufPrint(&hex_buf, "{x}", .{eicar}) catch unreachable;
    var line_buf: [256]u8 = undefined;
    const line = try std.fmt.bufPrint(&line_buf, "Test.Eicar.Body:0:0:{s}\n", .{hex});
    var body_engine = try testEngine(tmp.dir, "body.zavdb", false, &.{.{ "t.ndb", line }});
    defer body_engine.close(gpa);
    const q = try Pipeline.init(gpa, io, &body_engine);
    defer q.deinit();
    const body = q.scanSource(.{ .memory = eicar }, "eicar.com");
    try testing.expectEqual(result_mod.Verdict.found, body.verdict);
    try testing.expectEqual(result_mod.Kind.body, body.kind);
    try testing.expectEqualStrings("Test.Eicar.Body", body.nameText());
    try testing.expectEqual(@as(u64, 0), body.offset);
    try testing.expectEqual(@as(u64, 68), body.end);
    try testing.expectEqual(result_mod.Stream.raw, body.stream);

    // The same through files: one read for a small one, a mapping for a 3 MiB tar holding it.
    try tmp.dir.writeFile(io, .{ .sub_path = "eicar.com", .data = eicar });
    {
        const file = try tmp.dir.openFile(io, "eicar.com", .{});
        defer file.close(io);
        const r = p.scanFile(file, try file.stat(io), "eicar.com");
        try testing.expectEqual(result_mod.Kind.file_hash, r.kind);
        try testing.expectEqualStrings("eicar.com", r.pathText());
    }
    {
        const pad = 3 * 1024 * 1024;
        const tar = try gpa.alloc(u8, 512 + pad + 512 + 512 + 1024);
        defer gpa.free(tar);
        @memset(tar, 0);
        tarHeader(tar[0..512], "pad.bin", pad);
        tarHeader(tar[512 + pad ..][0..512], "eicar.com", eicar.len);
        @memcpy(tar[512 + pad + 512 ..][0..eicar.len], eicar);
        try tmp.dir.writeFile(io, .{ .sub_path = "big.tar", .data = tar });
        const file = try tmp.dir.openFile(io, "big.tar", .{});
        defer file.close(io);
        const r = p.scanFile(file, try file.stat(io), "big.tar");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqualStrings("big.tar/eicar.com", r.pathText());
        try testing.expectEqual(@as(u8, 1), r.depth);
    }
}

test "EICAR embedded in every phase-one and phase-two format is found by the pipeline, positional and streamed" {
    // layerscan's test of the same name, through the pipeline.
    const gpa = testing.allocator;
    const io = testing.io;
    const ole2 = @import("../fmt/ole2.zig");
    const eicar = builtin_rules.eicar;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "builtin.zavdb", true, &.{});
    defer engine.close(gpa);
    try testing.expect(engine.types == null);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.spill_dir = tmp.dir;

    const Row = struct { name: []const u8, bytes: []const u8 };
    var rows: std.ArrayList(Row) = .empty;
    defer rows.deinit(gpa);
    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |b| gpa.free(b);
        owned.deinit(gpa);
    }
    for ([_][]const u8{
        "stored.zip",    "deflate.zip",     "bzip2.zip",          "xz.zip",             "zstd.zip",           "lzma.zip",
        "eicar_com.zip", "eicarcom2.zip",   "ustar.tar",          "ustar.tar.gz",       "ustar.tar.xz",       "newc.cpio",
        "crc.cpio",      "odc.cpio",        "bin-le.cpio",        "bin-be.cpio",        "newc.cpio.gz",       "macro.docm",
        "filters.pdf",   "js-embedded.pdf", "js-embedded-r3.pdf", "js-embedded-r4.pdf", "js-embedded-r6.pdf", "package.rtf",
        "raw.rtf",       "lzma.7z",         "solid.7z",           "coders.7z",          "pe32.exe",
    }) |name| try rows.append(gpa, .{ .name = name, .bytes = try fixture(name) });
    try rows.append(gpa, .{ .name = "eicar.com", .bytes = eicar });
    try owned.append(gpa, try gzipStored(gpa, eicar));
    try rows.append(gpa, .{ .name = "eicar.com.gz", .bytes = owned.items[owned.items.len - 1] });
    try owned.append(gpa, try zstdRun(gpa, eicar[0 .. eicar.len - 1], eicar[eicar.len - 1], 1));
    try rows.append(gpa, .{ .name = "eicar.com.zst", .bytes = owned.items[owned.items.len - 1] });
    var bz: [107]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bz, "425a68393141592653598652cbd300001f1e80267a06806f65df5d00022000488a69a030834f48c6a7a27a8453d4686464d184c234f4d4de28bf1c9088095087eb07410cfb939aa29bcce4c612e676c9b501a22eaa0cefb32803cf5a199010f7f8bb9229c2848432965e98");
    try rows.append(gpa, .{ .name = "eicar.com.bz2", .bytes = &bz });
    try rows.append(gpa, .{ .name = "eicar.eml", .bytes = eicar_eml });
    try rows.append(gpa, .{ .name = "data-uri.html", .bytes = "<html><body><a href=\"data:application/octet-stream;base64," ++ eicar_b64 ++ "\">x</a></body></html>" });
    try rows.append(gpa, .{ .name = "script-data-uri.html", .bytes = "<html><script src=\"data:text/javascript;base64," ++ eicar_b64 ++ "\"></script></html>" });
    const native = try ole2.nativeEnvelope(eicar);
    defer gpa.free(native);
    try owned.append(gpa, try ole2.streamFixture("\x01Ole10Native", native));
    try rows.append(gpa, .{ .name = "ole10native.doc", .bytes = owned.items[owned.items.len - 1] });
    try owned.append(gpa, try ole2.streamFixture("Contents", eicar));
    try rows.append(gpa, .{ .name = "stream.doc", .bytes = owned.items[owned.items.len - 1] });
    {
        const fat = try gpa.alloc(u8, 28 + eicar.len);
        std.mem.writeInt(u32, fat[0..4], 0xcafebabe, .big);
        std.mem.writeInt(u32, fat[4..8], 1, .big);
        std.mem.writeInt(u32, fat[8..12], 0x01000007, .big);
        std.mem.writeInt(u32, fat[12..16], 3, .big);
        std.mem.writeInt(u32, fat[16..20], 28, .big);
        std.mem.writeInt(u32, fat[20..24], eicar.len, .big);
        std.mem.writeInt(u32, fat[24..28], 0, .big);
        @memcpy(fat[28..], eicar);
        try owned.append(gpa, fat);
        try rows.append(gpa, .{ .name = "slice.fat", .bytes = fat });
    }
    const hex = std.fmt.bytesToHex(eicar.*, .lower);
    try rows.append(gpa, .{ .name = "js-hex.pdf", .bytes = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS <" ++ hex ++ "> >> >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n" });

    var failed = false;
    for (rows.items) |row| {
        const r = p.scanSource(.{ .memory = row.bytes }, row.name);
        if (r.verdict != .found or !std.mem.eql(u8, r.nameText(), builtin_rules.eicar_name)) {
            std.debug.print("{s}: {t} {s}\n", .{ row.name, r.verdict, r.nameText() });
            failed = true;
            continue;
        }
        // The path starts at the root and ends at the object EICAR is.
        try testing.expect(std.mem.startsWith(u8, r.pathText(), row.name));
        const head = row.bytes[0..@min(row.bytes.len, detect.head_len)];
        if (!detect.detect(head).streamable()) continue;
        var reader: Io.Reader = .fixed(row.bytes);
        const streamed = p.scanSource(.{ .stream = .{ .reader = &reader } }, row.name);
        if (streamed.verdict != .found or !std.mem.eql(u8, streamed.pathText(), r.pathText())) {
            std.debug.print("{s} streamed: {t} at {s}, positional at {s}\n", .{ row.name, streamed.verdict, streamed.pathText(), r.pathText() });
            failed = true;
        }
    }
    if (failed) return error.TestUnexpectedResult;

    var altered: [eicar.len]u8 = eicar.*;
    altered[0] = 'Y';
    const altered_gz = try gzipStored(gpa, &altered);
    defer gpa.free(altered_gz);
    const altered_stream = try ole2.streamFixture("Contents", &altered);
    defer gpa.free(altered_stream);
    for ([_]Row{
        .{ .name = "zip64.zip", .bytes = try fixture("zip64.zip") },
        .{ .name = "plain.docx", .bytes = try fixture("plain.docx") },
        .{ .name = "gnu.tar", .bytes = try fixture("gnu.tar") },
        .{ .name = "macro.doc", .bytes = try fixture("macro.doc") },
        .{ .name = "pe64.exe", .bytes = try fixture("pe64.exe") },
        .{ .name = "altered.gz", .bytes = altered_gz },
        .{ .name = "altered.doc", .bytes = altered_stream },
    }) |row| {
        const r = p.scanSource(.{ .memory = row.bytes }, row.name);
        testing.expectEqual(result_mod.Verdict.clean, r.verdict) catch |err| {
            std.debug.print("{s}: {s} at {s}\n", .{ row.name, r.nameText(), r.pathText() });
            return err;
        };
    }
}

test "an IGNORED type is not scanned, not even its hash; the same bytes behind another tag are" {
    // tests/differential/cases/scan-model.case, scan-ignored.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "t.zavdb", false, &.{
        .{ "t.ftm", "0:0:494433:MP3:CL_TYPE_ANY:CL_TYPE_IGNORED\n" },
        .{ "t.ndb", "Diff.Scan.Ignored.Raw:0:*:5a415650524f4245\n" },
        .{ "t.hdb", "25bffa7f55a2c771b8c8159abd4bac61:43:Diff.Scan.Ignored.Hash\n9c1a863bc3b81931766f8bbd68ad32bd:43:Diff.Scan.Ignored.Control\n" },
    });
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    const z16 = rep(0, 16);
    const ignored = "ID3" ++ z16 ++ "ZAVPROBE" ++ z16;
    const control = "ID4" ++ z16 ++ "ZAVPROBE" ++ z16;
    try testing.expect(try sameVerdict(scanner, &engine, p, ignored, "a.mp3"));
    try testing.expect(try sameVerdict(scanner, &engine, p, control, "b.mp3"));
    try testing.expectEqual(result_mod.Verdict.clean, p.scanSource(.{ .memory = ignored }, "a.mp3").verdict);
    const r = p.scanSource(.{ .memory = control }, "b.mp3");
    try testing.expectEqualStrings("Diff.Scan.Ignored.Control", r.nameText());
    try testing.expectEqual(result_mod.Kind.file_hash, r.kind);
}

test "a HandlerType signature re-scans the object as its type, once" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const html_sig = "Test.Handler.Html:3:*:7a617670726f6265\n";
    // "HANDLERPROBE" in any file, handled as HTML.
    const handler_sig = "Test.Handler;Engine:51-255,Target:0,HandlerType:CL_TYPE_HTML;0;48414e444c455250524f4245\n";
    const sample = "\x00\x01\x02HANDLERPROBE <html><body>ZAVPROBE</body></html>\x00";
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    {
        var engine = try testEngine(tmp.dir, "h.zavdb", false, &.{ .{ "t.ndb", html_sig }, .{ "t.ldb", handler_sig } });
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expect(try sameVerdict(scanner, &engine, p, sample, "h.bin"));
        const r = p.scanSource(.{ .memory = sample }, "h.bin");
        try testing.expectEqualStrings("Test.Handler.Html", r.nameText());
        try testing.expectEqual(@backingInt(types.ClType.html), r.object_type);
        try testing.expect(r.stream == .html_nocomment or r.stream == .html_notags);
    }
    {
        // Without the handler the binary file is never matched as HTML.
        var engine = try testEngine(tmp.dir, "n.zavdb", false, &.{.{ "t.ndb", html_sig }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expect(try sameVerdict(scanner, &engine, p, sample, "h.bin"));
        try testing.expectEqual(result_mod.Verdict.clean, p.scanSource(.{ .memory = sample }, "h.bin").verdict);
    }
}

test "a GIF holding HTML is matched raw as a GIF, then scanned as HTML" {
    // tests/differential/cases/scan-model.case, scan-gif-html.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const ftm_lines = "0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GIF\n1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
    const z16 = rep(0, 16);
    const samples = [_][]const u8{
        "GIF89a<html><body>ZAVPROBE hello</body></html>" ++ z16,
        "GIF89a" ++ z16 ++ "ZAVPROBE" ++ z16,
        "GIF89a" ++ rep(0, 1014) ++ "<html><body>ZAVPROBE hello</body></html>",
        "GIF89a" ++ rep(0, 5000) ++ "<html><body>ZAVPROBE hello</body></html>" ++ z16,
        "GIF89a" ++ z16 ++ "ZAVPROBE" ++ rep('A', 3000) ++ "<html><body>hi</body></html>",
    };
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    const sets = [_][]const u8{
        // Every signature of the case: the first reported decides.
        "Diff.Scan.Gif.Raw:0:*:5a415650524f4245\nDiff.Scan.Gif.Graphics:5:*:5a415650524f4245\nDiff.Scan.Gif.Html:3:*:7a617670726f6265\nDiff.Scan.Gif.Text:7:*:7a617670726f6265\n",
        // Only the HTML form's: found through the HTML scan alone.
        "Diff.Scan.Gif.Html:3:*:7a617670726f6265\n",
    };
    for (sets, 0..) |set, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "g{d}.zavdb", .{n}), false, &.{ .{ "t.ftm", ftm_lines }, .{ "t.ndb", set } });
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        for (samples) |s| try testing.expect(try sameVerdict(scanner, &engine, p, s, "x.gif"));
        if (n == 1) {
            const r = p.scanSource(.{ .memory = samples[0] }, "x.gif");
            try testing.expectEqualStrings("Diff.Scan.Gif.Html", r.nameText());
            try testing.expectEqual(@backingInt(types.ClType.html), r.object_type);
            try testing.expectEqual(result_mod.Verdict.clean, p.scanSource(.{ .memory = samples[1] }, "x.gif").verdict);
        } else {
            const r = p.scanSource(.{ .memory = samples[1] }, "x.gif");
            try testing.expectEqual(@backingInt(types.ClType.gif), r.object_type);
        }
    }
}

test "text is matched raw with target 0, then normalised with target 7" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const sample = "Hello ZAV \t\r\n PROBE world, and more text here\n";
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    for ([_][]const u8{
        "Test.Text.Norm:7:*:7a61762070726f6265\n",
        "Test.Text.Raw:0:*:5a4156200909\nTest.Text.Norm:7:*:7a61762070726f6265\n",
        "Test.Text.Raw:0:*:5a415620090d\nTest.Text.Norm:7:*:7a61762070726f6265\n",
    }, 0..) |set, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "x{d}.zavdb", .{n}), false, &.{.{ "t.ndb", set }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expect(try sameVerdict(scanner, &engine, p, sample, "t.txt"));
        const r = p.scanSource(.{ .memory = sample }, "t.txt");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        if (n == 2) {
            try testing.expectEqualStrings("Test.Text.Raw", r.nameText());
            try testing.expectEqual(result_mod.Stream.raw, r.stream);
        } else {
            // "Hello zav probe ...": the span is in the normalised form.
            try testing.expectEqualStrings("Test.Text.Norm", r.nameText());
            try testing.expectEqual(result_mod.Stream.text_norm, r.stream);
            try testing.expectEqual(@as(u64, 6), r.offset);
            try testing.expectEqual(@as(u64, 15), r.end);
        }
    }
}

test "a PE overlay is not scanned as a file; the members of a ZIP there are" {
    // tests/differential/cases/offsets-real.case, offsets-real-pe-overlay.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "o.zavdb", false, &.{.{ "t.hdb", "1819c77c91e14bd5492ab9366114026d:153:Off.Overlay.Payload\n" ++
        "ecfe9a4b87ed730a0a2c006c3400b64e:36:Off.Overlay.GzRegion\n472a6431e5f096d47cff0f6b08368817:261:Off.Overlay.ZipRegion\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    const pe64 = try fixture("pe64.exe");
    const overlays = [_][]const u8{
        "",
        "1f8b08000000000002130b08f277720d708cf4f17774d10d18441c00a0e46fae99000000",
        "504b03041400000000004303815da0e46fae990000009900000005000000702e62696e50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f41442d50524f42455041594c4f504b010214031400000000004303815da0e46fae9900000099000000050000000000000000000000800100000000702e62696e504b0506000000000100010033000000bc0000000000",
    };
    for (overlays, 0..) |hex, i| {
        const bytes = try gpa.alloc(u8, pe64.len + hex.len / 2);
        defer gpa.free(bytes);
        @memcpy(bytes[0..pe64.len], pe64);
        _ = try std.fmt.hexToBytes(bytes[pe64.len..], hex);
        try testing.expect(try sameVerdict(scanner, &engine, p, bytes, "pe64.exe"));
        const r = p.scanSource(.{ .memory = bytes }, "pe64.exe");
        if (i < 2) {
            try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
        } else {
            try testing.expectEqualStrings("Off.Overlay.Payload", r.nameText());
            try testing.expectEqualStrings("pe64.exe/overlay/p.bin", r.pathText());
            try testing.expectEqual(@as(u8, 2), r.depth);
        }
    }
}

test "container metadata (.cdb) signatures through the pipeline, each member checked once against its own container" {
    // layerscan's .cdb table, through the pipeline.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const mail =
        "From: a@example.org\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=g\r\n\r\n" ++
        "--g\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"dir/sample.bin\"\r\n" ++
        "Content-Transfer-Encoding: base64\r\n\r\nR3VhcmRpYW4gYmVuaWduIGZpeHR1cmU=\r\n--g--\r\n";
    const Row = struct { sample: []const u8, file: []const u8 = "t.cdb", line: []const u8, want: ?[]const u8 };
    const rows = [_]Row{
        .{ .sample = "stored.zip", .line = "Cdb.Zip:CL_TYPE_ZIP:3453:^eicar\\.com$:68:68:0:4:*:*", .want = "Cdb.Zip" },
        .{ .sample = "eicarcom2.zip", .line = "Cdb.Inner:CL_TYPE_ZIP:184:^eicar\\.com$:68:68:0:1:*:*", .want = "Cdb.Inner" },
        .{ .sample = "eicarcom2.zip", .line = "Cdb.OuterSize:CL_TYPE_ZIP:308:^eicar\\.com$:*:*:*:*:*:*", .want = null },
        .{ .sample = "ustar.tar.gz", .line = "Cdb.TarSize:CL_TYPE_POSIX_TAR:7680:eicar\\.com$:*:*:*:3:*:*", .want = "Cdb.TarSize" },
        .{ .sample = "ustar.tar.gz", .line = "Cdb.Gz:CL_TYPE_GZ:*:*:*:*:*:*:*:*", .want = null },
        .{ .sample = "plain.docx", .line = "Cdb.Ooxml:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:3:*:*", .want = "Cdb.Ooxml" },
        .{ .sample = "primary.iso", .line = "Cdb.Iso:CL_TYPE_ISO9660:*:^EICAR\\.COM$:68:68:0:0:*:*", .want = "Cdb.Iso" },
        .{ .sample = "newc.cpio", .line = "Cdb.Sym:CL_TYPE_CPIO_NEWC:*:^sym$:5:5:0:3:*:*", .want = "Cdb.Sym" },
        .{ .sample = "stored.cab", .line = "Cdb.Cab:CL_TYPE_MSCAB:*:^dir\\\\b\\.bin$:0:3000:0:1:*:*", .want = "Cdb.Cab" },
        .{ .sample = "solid.7z", .line = "Cdb.7z:CL_TYPE_7Z:276:^eicar\\.com$:0:68:0:4:*:*", .want = "Cdb.7z" },
        .{ .sample = "encrypted.7z", .line = "Cdb.7zSecret:CL_TYPE_7Z:*:^secret\\.com$:0:68:0:0:*:*", .want = "Cdb.7zSecret" },
        .{ .sample = mail, .line = "Cdb.Mail:CL_TYPE_MAIL:*:^dir_sample\\.bin$:23:23:0:0:*:*", .want = "Cdb.Mail" },
        .{ .sample = "stored.zip", .file = "t.cdu", .line = "Cdb.Pua:CL_TYPE_ZIP:*:^b\\.bin$:*:*:*:*:*:*", .want = null },
        .{ .sample = "udif.dmg", .line = "Cdb.Dmg:*:*:*:*:*:*:*:*:*", .want = null },
        .{ .sample = "lzx.chm", .line = "Cdb.Chm:*:*:*:*:*:*:*:*:*", .want = null },
        // A docx inside a zip is CL_TYPE_OOXML_WORD at depth 1 (CdbHook.root_type_at).
        .{ .sample = "docx-in-zip", .line = "Cdb.Ooxml1:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*", .want = "Cdb.Ooxml1" },
    };
    // A stored zip holding plain.docx.
    const zip = try storedZip(gpa, &.{.{ "inner.docx", try fixture("plain.docx") }});
    defer gpa.free(zip);
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    for (rows, 0..) |row, n| {
        const bytes = if (std.mem.startsWith(u8, row.sample, "From:")) row.sample else if (std.mem.eql(u8, row.sample, "docx-in-zip")) zip else try fixture(row.sample);
        var name_buf: [32]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "cdb{d}.zavdb", .{n}), false, &.{.{ row.file, row.line }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        p.spill_dir = tmp.dir;
        const r = p.scanSource(.{ .memory = bytes }, "sample");
        if (row.want) |want| {
            testing.expectEqual(result_mod.Verdict.found, r.verdict) catch |err| {
                std.debug.print("{s} with {s}: {t}\n", .{ row.sample, row.line, r.verdict });
                return err;
            };
            try testing.expectEqualStrings(want, r.nameText());
            try testing.expectEqual(result_mod.Kind.container_meta, r.kind);
        } else {
            testing.expectEqual(result_mod.Verdict.clean, r.verdict) catch |err| {
                std.debug.print("{s} with {s}: {s} at {s}\n", .{ row.sample, row.line, r.nameText(), r.pathText() });
                return err;
            };
        }
        // The layer scan agrees: it finds the docx a level down when it walks the docx itself.
        try testing.expect(try sameVerdict(scanner, &engine, p, bytes, "sample"));
        if (std.mem.eql(u8, row.file, "t.cdu")) {
            engine.setDetectPua(true);
            try testing.expectEqual(result_mod.Verdict.found, p.scanSource(.{ .memory = bytes }, "sample").verdict);
        }
    }
}

test "a .cdb hit comes after the members before it and ahead of the member it names" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const eicar = builtin_rules.eicar;
    const zip = try storedZip(gpa, &.{ .{ "a.txt", "first member\n" }, .{ "eicar.com", eicar }, .{ "z.txt", "last member\n" } });
    defer gpa.free(zip);
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    for ([_]struct { line: []const u8, want: []const u8, kind: result_mod.Kind, path: []const u8 }{
        // A record on a member before EICAR, on EICAR itself, and on one after it.
        .{ .line = "Cdb.A:CL_TYPE_ZIP:*:^a\\.txt$:*:*:*:*:*:*", .want = "Cdb.A", .kind = .container_meta, .path = "o.zip/a.txt" },
        .{ .line = "Cdb.E:CL_TYPE_ZIP:*:^eicar\\.com$:*:*:*:*:*:*", .want = "Cdb.E", .kind = .container_meta, .path = "o.zip/eicar.com" },
        .{ .line = "Cdb.Z:CL_TYPE_ZIP:*:^z\\.txt$:*:*:*:*:*:*", .want = builtin_rules.eicar_name, .kind = .file_hash, .path = "o.zip/eicar.com" },
    }, 0..) |case, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "o{d}.zavdb", .{n}), true, &.{.{ "t.cdb", case.line }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expect(try sameVerdict(scanner, &engine, p, zip, "o.zip"));
        const r = p.scanSource(.{ .memory = zip }, "o.zip");
        try testing.expectEqualStrings(case.want, r.nameText());
        try testing.expectEqual(case.kind, r.kind);
        try testing.expectEqualStrings(case.path, r.pathText());
        // A .cdb detection is the container's: its depth and size, the member's path.
        try testing.expectEqual(@as(u8, if (case.kind == .container_meta) 0 else 1), r.depth);
        try testing.expectEqual(@as(u64, if (case.kind == .container_meta) zip.len else eicar.len), r.object_size);
    }
}

test "a .cdu record loaded after a .cdb one does not hide it when PUA detection is off (pipeline)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "pua.zavdb", false, &.{
        .{ "a.cdb", "Cdb.Real:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*" },
        .{ "b.cdu", "Cdb.Pua:CL_TYPE_OOXML_WORD:*:^word/document\\.xml$:*:*:*:*:*:*" },
    });
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const bytes = try fixture("plain.docx");
    const off = p.scanSource(.{ .memory = bytes }, "plain.docx");
    try testing.expectEqualStrings("Cdb.Real", off.nameText());
    try testing.expectEqualStrings("plain.docx/word/document.xml", off.pathText());
    engine.setDetectPua(true);
    const on = p.scanSource(.{ .memory = bytes }, "plain.docx");
    try testing.expectEqualStrings("Cdb.Pua", on.nameText());
}

test "a decompressed tar or cpio is checked with its decoded size (cdb.case pins)" {
    // cdb.case, cdb-tar-compressed and cdb-cpio: a walk of the decoded stream as a stream would
    // not know the container size, and these would be limited (container_size_unknown).
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]struct { sample: []const u8, line: []const u8, want: []const u8, path: []const u8 }{
        .{ .sample = "ustar.tar.gz", .line = "Diff.Cdb.TarZ.Size7680:CL_TYPE_POSIX_TAR:7680:eicar\\.com$:*:*:*:*:*:*", .want = "Diff.Cdb.TarZ.Size7680", .path = "ustar.tar.gz/ustar.tar/eicar.com" },
        .{ .sample = "newc.cpio.gz", .line = "Diff.Cdb.Cpio.Csize:CL_TYPE_CPIO_NEWC:3800:^a\\.txt$:*:*:*:2:*:*", .want = "Diff.Cdb.Cpio.Csize", .path = "newc.cpio.gz/newc.cpio/a.txt" },
    }, 0..) |case, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "pin{d}.zavdb", .{n}), false, &.{.{ "t.cdb", case.line }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        const r = p.scanSource(.{ .memory = try fixture(case.sample) }, case.sample);
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqualStrings(case.want, r.nameText());
        try testing.expectEqual(result_mod.Kind.container_meta, r.kind);
        try testing.expectEqualStrings(case.path, r.pathText());
        try testing.expect(!r.hasEvent(.container_size_unknown));
    }
}

test "a decompressed child over MaxFileSize is scanned as the prefix it decoded to" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "big.zavdb", false, &.{.{ "t.ndb", "Test.Big.Head:0:0:5a415642494750524f4245\n" }});
    defer engine.close(gpa);
    const lim: limits.Limits = .{ .max_file_size = 70_000 };
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = lim;
    // "ZAVBIGPROBE" then 100,000 bytes of 'A': 100,011 bytes decoded from a 25-byte frame.
    const frame = try zstdRun(gpa, "ZAVBIGPROBE", 'A', 100_000);
    defer gpa.free(frame);
    try testing.expect(frame.len < 64);
    const r = p.scanSource(.{ .memory = frame }, "big.zst");
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expectEqualStrings("Test.Big.Head", r.nameText());
    try testing.expectEqualStrings("big.zst/big", r.pathText());
    try testing.expect(r.hasEvent(.file_size));
    try testing.expect(r.flags.truncated);
    try testing.expect(r.object_size <= lim.max_file_size);
    try testing.expect(r.object_size > 0);
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    scanner.limits = lim;
    try testing.expect(try sameVerdict(scanner, &engine, p, frame, "big.zst"));
    // Under the limit the whole child is scanned and nothing is cut.
    p.limits = .{};
    const whole = p.scanSource(.{ .memory = frame }, "big.zst");
    try testing.expectEqual(result_mod.Verdict.found, whole.verdict);
    try testing.expect(!whole.flags.truncated);
    try testing.expectEqual(@as(u64, 100_011), whole.object_size);
}

test "the layer scan and the pipeline agree on every fixture, against several databases" {
    // Every fixture in src/fmt/fixtures, with the built-in signatures, a set of body and logical
    // signatures their members hold, and a set of .cdb records. The differential cases need
    // zav-diff's parser; the scan-model, offsets and .cdb cases above stand for them here, and
    // `zig build diff` covers the rest once zav-diff gains the pipeline (a later stage).
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const sets = [_][]const [2][]const u8{
        &.{},
        &.{
            .{ "t.ndb", "Test.X.First:0:*:6669727374206d656d626572\nTest.X.Delta:0:*:64656c74612064656c7461\nTest.X.Norm:7:*:6669727374206d656d626572\nTest.X.Ep:1:EP+0:5589e5\n" },
            .{ "t.ldb", "Test.X.Ldb;Engine:51-255,Target:0;0&1;6669727374;6d656d626572\n" },
        },
        &.{.{ "t.cdb", "Cdb.Zip:CL_TYPE_ZIP:*:^eicar\\.com$:*:*:*:*:*:*\n" ++
            "Diff.Cdb.TarZ.Size7680:CL_TYPE_POSIX_TAR:7680:eicar\\.com$:*:*:*:*:*:*\n" ++
            "Diff.Cdb.Cpio.Csize:CL_TYPE_CPIO_NEWC:3800:^a\\.txt$:*:*:*:2:*:*\n" ++
            "Cdb.Iso:CL_TYPE_ISO9660:*:^EICAR\\.COM$:68:68:0:0:*:*\n" ++
            "Cdb.Cab:CL_TYPE_MSCAB:*:^dir\\\\b\\.bin$:0:3000:0:1:*:*\n" ++
            "Cdb.Any:*:*:^b\\.bin$:*:*:*:*:*:*\n" }},
    };
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    var differences: usize = 0;
    var scanned: usize = 0;
    for (sets, 0..) |set, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "x{d}.zavdb", .{n}), true, set);
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        p.spill_dir = tmp.dir;
        for (fixtures.archives) |a| {
            scanned += 1;
            if (!try sameVerdict(scanner, &engine, p, a.bytes, a.name)) differences += 1;
        }
        for (fixtures.exes) |x| {
            scanned += 1;
            if (!try sameVerdict(scanner, &engine, p, x.bytes, x.name)) differences += 1;
        }
        for (doc_fixtures.docs) |d| {
            scanned += 1;
            if (!try sameVerdict(scanner, &engine, p, d.bytes, d.name)) differences += 1;
        }
        inline for (.{ "gzip", "bzip2", "xz", "lzma", "zstd", "bomb", "lzfse" }) |group| {
            for (@field(fixtures, group ++ "_vectors")) |v| {
                scanned += 1;
                if (!try sameVerdict(scanner, &engine, p, v.compressed, group ++ ".bin")) differences += 1;
            }
        }
    }
    try testing.expect(scanned > 3 * 100);
    try testing.expectEqual(@as(usize, 0), differences);
}

/// `bytes`, named `name`, inside `levels` stored zips, each the only member of the next: the
/// payload is at depth `levels`.
fn nestedZips(gpa: std.mem.Allocator, name: []const u8, bytes: []const u8, levels: usize) ![]u8 {
    var cur = try gpa.dupe(u8, bytes);
    var cur_name = name;
    for (0..levels) |_| {
        const next = storedZip(gpa, &.{.{ cur_name, cur }}) catch |err| {
            gpa.free(cur);
            return err;
        };
        gpa.free(cur);
        cur = next;
        cur_name = "n.zip";
    }
    return cur;
}

test "a small file that shrinks between its stat and its read is limited by file_changed, never mapped" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "builtin.zavdb", true, &.{});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const data = try gpa.alloc(u8, 100 * 1024);
    defer gpa.free(data);
    @memset(data, 'A');
    try tmp.dir.writeFile(io, .{ .sub_path = "t.bin", .data = data });
    const file = try tmp.dir.openFile(io, "t.bin", .{});
    defer file.close(io);
    const stat = try file.stat(io);
    // Cut to 100 bytes after the stat (a log rotated under the scan): the stat's size now runs
    // pages past the end, where a mapping would fault.
    {
        const writer = try tmp.dir.openFile(io, "t.bin", .{ .mode = .read_write });
        defer writer.close(io);
        try writer.setLength(io, 100);
    }
    const r = p.scanFile(file, stat, "t.bin");
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expect(r.hasEvent(.file_changed));
    try testing.expect(!r.hasEvent(.memory));
    try testing.expect(r.flags.environmental);
    try testing.expectEqualStrings("t.bin", r.pathText());
    try testing.expectEqual(@as(u64, stat.size), r.object_size);
}

test "a refused decoder window makes the result limited, and environmental" {
    // layerscan's "a layer scan takes decoder windows from the budget it is given".
    const gpa = testing.allocator;
    const io = testing.io;
    const eicar = builtin_rules.eicar;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "builtin.zavdb", true, &.{});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    // A zstd frame declaring a 2 MiB window (over the 1 MiB that needs a token), holding EICAR
    // as one raw last block.
    var frame: std.ArrayList(u8) = .empty;
    defer frame.deinit(gpa);
    try frame.appendSlice(gpa, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x00, 11 << 3 });
    var bh: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh, @intCast((eicar.len << 3) | 1), .little);
    try frame.appendSlice(gpa, &bh);
    try frame.appendSlice(gpa, eicar);

    // Each root has a pool of its own, and a decoder never waits on it: only this scan's own
    // ancestors hold its tokens, and they cannot give one back while it waits.
    const own = p.scanSource(.{ .memory = frame.items }, "e.zst");
    try testing.expectEqual(result_mod.Verdict.found, own.verdict);
    try testing.expect(!own.flags.environmental);
    try testing.expectEqual(@as(u32, 0), p.walker.options.budget_wait_ms);

    // A shared pool another worker has exhausted: nothing is decoded, and the result says so.
    var shared = budget_mod.Budget.init(budget_mod.default_capacity);
    p.budget = &shared;
    p.budget_wait_ms = 1;
    const held = shared.tryAcquire(budget_mod.default_capacity).?;
    const refused = p.scanSource(.{ .memory = frame.items }, "e.zst");
    try testing.expectEqual(result_mod.Verdict.limited, refused.verdict);
    try testing.expectEqual(@as(?limits.Event, .big_window_budget), refused.limitEvent());
    try testing.expect(refused.hasEvent(.big_window_budget));
    try testing.expect(refused.flags.environmental);
    try testing.expectEqualStrings("e.zst", refused.pathText());
    held.release();
    // Once it is free again the window comes from it, and goes back.
    const again = p.scanSource(.{ .memory = frame.items }, "e.zst");
    try testing.expectEqual(result_mod.Verdict.found, again.verdict);
    try testing.expect(shared.peak.load(.monotonic) > 2 * 1024 * 1024);
    try testing.expectEqual(@as(u64, 0), shared.used.load(.monotonic));
    // A shared pool with no wait given waits the walker's default for other workers.
    p.budget_wait_ms = null;
    _ = p.scanSource(.{ .memory = frame.items }, "e.zst");
    try testing.expectEqual((Walker.Options{}).budget_wait_ms, p.walker.options.budget_wait_ms);
}

test "an OLE2 VBA module is matched as the source text it decompresses to" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // "hello hello hello hello" exists only in the decompressed module: the stream is LZ-compressed.
    var engine = try testEngine(tmp.dir, "vba.zavdb", false, &.{.{ "t.ndb", "Test.Vba.Text:0:*:68656c6c6f2068656c6c6f2068656c6c6f2068656c6c6f\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const bytes = try fixture("macro.doc");
    try testing.expect(std.mem.indexOf(u8, bytes, "hello hello hello hello") == null);
    const r = p.scanSource(.{ .memory = bytes }, "macro.doc");
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expectEqualStrings("Test.Vba.Text", r.nameText());
    try testing.expectEqualStrings("macro.doc/Macros/VBA/macro/Module1", r.pathText());
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    try testing.expect(try sameVerdict(scanner, &engine, p, bytes, "macro.doc"));
}

test "an allowlisted file is not reported, not even by a body signature" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const eicar = builtin_rules.eicar;
    const body_line = "Test.Eicar.Body:0:*:58354f2150254041505b345c505a58\n";
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    {
        var engine = try testEngine(tmp.dir, "fp.zavdb", true, &.{ .{ "local.fp", "44d88612fea8a8f36de82e1278abb02f:68:Allow.Eicar\n" }, .{ "t.ndb", body_line } });
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expectEqual(result_mod.Verdict.clean, p.scanSource(.{ .memory = eicar }, "eicar.com").verdict);
        try testing.expect(try sameVerdict(scanner, &engine, p, eicar, "eicar.com"));
    }
    {
        // Without the allowlist the body signature is behind the hash, and reported only after it.
        var engine = try testEngine(tmp.dir, "nofp.zavdb", false, &.{.{ "t.ndb", body_line }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        try testing.expectEqualStrings("Test.Eicar.Body", p.scanSource(.{ .memory = eicar }, "eicar.com").nameText());
    }
}

test "PE section and import hashes, and logical signatures, are reported with their kind and span" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const sample = fixtures.exes[0].bytes;
    // .text is the 512 bytes at 0x200 (hashscan's test of scanPe).
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(sample[0x200..0x400], &md5, .{});
    var line_buf: [128]u8 = undefined;
    const mdb = try std.fmt.bufPrint(&line_buf, "512:{s}:Test.Section.Text\n", .{std.fmt.bytesToHex(md5, .lower)});
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    for ([_]struct { file: []const u8, text: []const u8, name: []const u8, kind: result_mod.Kind, start: u64, end: u64 }{
        .{ .file = "t.mdb", .text = mdb, .name = "Test.Section.Text", .kind = .pe_section_hash, .start = 0x200, .end = 0x400 },
        .{ .file = "t.imp", .text = "98c88d882f01a3f6ac1e5f7dfd761624:39:Test.Import.Clam\n", .name = "Test.Import.Clam", .kind = .pe_import_hash, .start = 0, .end = 0 },
        // "MZ" and "PE\0\0": the span is the match of one of them, the last it touched.
        .{ .file = "t.ldb", .text = "Test.Pe.Ldb;Engine:51-255,Target:1;0&1;4d5a;50450000\n", .name = "Test.Pe.Ldb", .kind = .logical, .start = 0x80, .end = 0x84 },
    }, 0..) |case, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "pe{d}.zavdb", .{n}), false, &.{.{ case.file, case.text }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        const r = p.scanSource(.{ .memory = sample }, "pe32.exe");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqualStrings(case.name, r.nameText());
        try testing.expectEqual(case.kind, r.kind);
        try testing.expectEqual(@backingInt(types.ClType.msexe), r.object_type);
        if (case.kind != .logical) {
            try testing.expectEqual(case.start, r.offset);
            try testing.expectEqual(case.end, r.end);
        } else {
            const span = sample[r.offset..r.end];
            try testing.expect(std.mem.eql(u8, span, "MZ") or std.mem.eql(u8, span, "PE\x00\x00"));
        }
        try testing.expect(try sameVerdict(scanner, &engine, p, sample, "pe32.exe"));
    }
}

test "a body pass or a .cdb record that a limit kept from deciding makes the result limited" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        // A PCRE subsig that runs out of regex steps, with nothing else found.
        var engine = try testEngine(tmp.dir, "re.zavdb", false, &.{.{ "t.ldb", "Test.Pcre;Engine:81-255,Target:0;0&1;6161;0/[ab]*[ab]*[ab]*c/\n" }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        const data: [4096]u8 = @splat('a');
        try testing.expectEqual(result_mod.Verdict.clean, p.scanSource(.{ .memory = &data }, "a.bin").verdict);
        p.regex.?.setStepBudget(1);
        const r = p.scanSource(.{ .memory = &data }, "a.bin");
        try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
        try testing.expectEqual(@as(?limits.Event, .regex_steps), r.limitEvent());
        try testing.expectEqual(result_mod.Kind.none, r.kind);
        try testing.expectEqualStrings("a.bin", r.pathText());
    }
    {
        // A .cdb filename regex that runs out of steps: the container is limited at the member.
        var engine = try testEngine(tmp.dir, "cdbre.zavdb", false, &.{.{ "t.cdb", "Cdb.Re:CL_TYPE_ZIP:*:^eicar\\.com$:*:*:*:*:*:*\n" }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        const bytes = try fixture("stored.zip");
        try testing.expectEqualStrings("Cdb.Re", p.scanSource(.{ .memory = bytes }, "s.zip").nameText());
        p.regex.?.setStepBudget(1);
        const r = p.scanSource(.{ .memory = bytes }, "s.zip");
        try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
        try testing.expectEqual(@as(?limits.Event, .regex_steps), r.limitEvent());
        try testing.expect(std.mem.startsWith(u8, r.pathText(), "s.zip/"));
        try testing.expectEqual(@as(u8, 0), r.depth);
    }
}

test "limits the pipeline applies itself are events: HTML cut and notags, depth, prefixes" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const eicar = builtin_rules.eicar;
    var engine = try testEngine(tmp.dir, "lim.zavdb", true, &.{.{ "t.ndb", "Test.Html.Probe:3:*:7a617670726f6265\nTest.Html.NoTags:3:*:5a41564e4f54414753\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.spill_dir = tmp.dir;
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();

    // MaxHTMLNormalize: the forms are made from the first bytes only, and the cut is an event.
    const page = "<html><body>" ++ rep('x', 100) ++ " ZAVPROBE</body></html>";
    try testing.expectEqualStrings("Test.Html.Probe", p.scanSource(.{ .memory = page }, "p.html").nameText());
    p.limits = .{ .max_html_normalize = 64 };
    const cut = p.scanSource(.{ .memory = page }, "p.html");
    try testing.expectEqual(result_mod.Verdict.clean, cut.verdict);
    try testing.expect(cut.hasEvent(.html_normalize));

    // MaxHTMLNoTags: an href is in the notags form in its own case, and only there.
    const href = "<html><a href=\"ZAVNOTAGS\">x</a></html>";
    p.limits = .{};
    try testing.expectEqualStrings("Test.Html.NoTags", p.scanSource(.{ .memory = href }, "a.html").nameText());
    p.limits = .{ .max_html_notags = 4 };
    const notags = p.scanSource(.{ .memory = href }, "a.html");
    try testing.expectEqual(result_mod.Verdict.clean, notags.verdict);
    try testing.expect(notags.hasEvent(.html_notags));
    p.limits = .{};

    // Objects are scanned to depth 8; the children of one there are not, and that is an event.
    {
        const at8 = try nestedZips(gpa, "eicar.com", eicar, 8);
        defer gpa.free(at8);
        const r = p.scanSource(.{ .memory = at8 }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqual(@as(u8, 8), r.depth);
        try testing.expect(!r.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, at8, "z.zip"));
        const at9 = try nestedZips(gpa, "eicar.com", eicar, 9);
        defer gpa.free(at9);
        const deep = p.scanSource(.{ .memory = at9 }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.clean, deep.verdict);
        try testing.expect(deep.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, at9, "z.zip"));
    }
    // The same for an HTML page there: its data URIs and its JavaScript file are not scanned.
    for ([_]struct { html: []const u8, shallow: usize, found: bool }{
        // A data URI is a mail file whose attachment is a level below it.
        .{ .html = "<html><body><a href=\"data:application/octet-stream;base64," ++ eicar_b64 ++ "\">x</a></body></html>", .shallow = 6, .found = true },
        .{ .html = "<html><script>var a = 1;</script></html>", .shallow = 7, .found = false },
    }) |case| {
        const html = case.html;
        const shallow = try nestedZips(gpa, "p.html", html, case.shallow);
        defer gpa.free(shallow);
        const above = p.scanSource(.{ .memory = shallow }, "z.zip");
        try testing.expect(!above.hasEvent(.recursion));
        try testing.expectEqual(case.found, above.verdict == .found);
        const at8 = try nestedZips(gpa, "p.html", html, 8);
        defer gpa.free(at8);
        const r = p.scanSource(.{ .memory = at8 }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
        try testing.expect(r.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, at8, "z.zip"));
    }

    // Data URIs past MaxScanSize end the normalisation, and say so (no member is scanned here,
    // so nothing else raises it).
    {
        const uri = "<img src=\"data:,a\">";
        const many = "<html>" ++ repStr(uri, 100) ++ "</html>";
        p.limits = .{ .max_scan_size = many.len + 16, .max_files = 0 };
        const r = p.scanSource(.{ .memory = many }, "u.html");
        try testing.expect(r.hasEvent(.scan_size));
        p.limits = .{};
    }

    // A member of an object scanned as a prefix is marked as one too.
    {
        var head: [3 * 512]u8 = @splat(0);
        tarHeader(head[0..512], "eicar.com", eicar.len);
        @memcpy(head[512..][0..eicar.len], eicar);
        tarHeader(head[1024..1536], "pad.bin", 100_000);
        const frame = try zstdRun(gpa, &head, 0, 100_000);
        defer gpa.free(frame);
        p.limits = .{ .max_file_size = 70_000 };
        const r = p.scanSource(.{ .memory = frame }, "t.tar.zst");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expect(std.mem.endsWith(u8, r.pathText(), "/eicar.com"));
        try testing.expectEqual(@as(u8, 2), r.depth);
        try testing.expect(r.flags.truncated);
        p.limits = .{};
        try testing.expect(!p.scanSource(.{ .memory = frame }, "t.tar.zst").flags.truncated);
    }
}

test "a large HTML page is normalised in scratch whole, with nothing past its middle lost" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "big.zavdb", false, &.{.{ "t.ndb", "Test.Html.Tail:3:*:7a617670726f6265\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const size = 16 * 1024 * 1024;
    const page = try gpa.alloc(u8, size);
    defer gpa.free(page);
    const head = "<html><body>";
    const tail = " ZAVPROBE</body></html>";
    @memcpy(page[0..head.len], head);
    var i: usize = head.len;
    while (i < size - tail.len) : (i += 1) page[i] = if (i % 8 == 7) ' ' else 'w';
    @memcpy(page[size - tail.len ..], tail);
    const r = p.scanSource(.{ .memory = page }, "big.html");
    try testing.expect(!r.hasEvent(.memory));
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expectEqualStrings("Test.Html.Tail", r.nameText());
    try testing.expectEqual(result_mod.Stream.html_nocomment, r.stream);
}

test "signature names: cut to the field with a flag, and none for a record the metadata lacks" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const long_name = "Test." ++ rep('L', 295);
    const longer_name = "Test." ++ rep('M', 1195);
    var engine = try testEngine(tmp.dir, "names.zavdb", false, &.{.{ "t.ndb", long_name ++ ":0:*:5a41564c4f4e47\n" ++ longer_name ++ ":0:*:5a41564d4f5245\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    for ([_][2][]const u8{ .{ "ZAVLONG and more", long_name }, .{ "ZAVMORE and more", longer_name } }) |case| {
        const r = p.scanSource(.{ .memory = case[0] }, "n.bin");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expect(r.flags.name_truncated);
        try testing.expectEqual(@as(u16, result_mod.name_len), r.name_len);
        try testing.expectEqualStrings(case[1][0..result_mod.name_len], r.nameText());
    }
    // A signature id the metadata has no record of: no name, and not a cut one.
    var r: Result = .{};
    r.setName(engine.body.meta, 0xffff_fff0);
    try testing.expectEqual(@as(u16, 0), r.name_len);
    try testing.expect(!r.flags.name_truncated);
    for (r.name) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "a HandlerType re-scan happens once, however the handlers chain" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // The raw bytes hand the file to HTML, and its HTML forms hand it back to text, whose raw
    // pass would hand it to HTML again.
    var engine = try testEngine(tmp.dir, "chain.zavdb", false, &.{.{ "t.ldb", "Test.ToHtml;Engine:51-255,Target:0,HandlerType:CL_TYPE_HTML;0;48414e444c455250524f4245\n" ++
        "Test.ToText;Engine:51-255,Target:3,HandlerType:CL_TYPE_TEXT_ASCII;0;68616e646c657270726f6265\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const sample = "\x00\x01\x02HANDLERPROBE <html><body>x</body></html>\x00";
    const r = p.scanSource(.{ .memory = sample }, "h.bin");
    try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
    const scanner = try layerscan.Scanner.init(gpa, io);
    defer scanner.deinit();
    try testing.expect(try sameVerdict(scanner, &engine, p, sample, "h.bin"));
}

test "a collector that cannot double grows to exactly what it needs" {
    var mem: [10_000]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&mem);
    const a = fba.allocator();
    var c: Collector(u8) = .{};
    const chunk: [6000]u8 = @splat('x');
    try testing.expect(c.append(a, &chunk));
    // Doubling asks for 12,000 bytes of 10,000; 7,000 fit.
    try testing.expect(c.append(a, chunk[0..1000]));
    try testing.expectEqual(@as(usize, 7000), c.len);
    try testing.expect(!c.append(a, &chunk));
}
