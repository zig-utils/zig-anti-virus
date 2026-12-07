//! The scan pipeline (P6.03): one worker's scan of a top-level object and of everything inside
//! it, with the per-object scan model of engine/layerscan.zig (its header lists the rules) and
//! a fixed-size `Result`.
//!
//! - One `Walker`, one `Tracker` and one big-window pool per root: MaxScanSize, MaxFiles and the
//!   scan deadline count across the whole tree, and objects are scanned to `layerscan.max_depth`.
//! - Every object becomes one contiguous, read-only view: a memory slice, a subslice of its
//!   parent, a stream child materialised once (`Walker.materialize`, scratch or a spill file),
//!   or a file range mapped read-only and guarded (`rt/vm.mapGuarded`). The pipeline installs
//!   its own `ParseFn`: per object it types the whole view and plans its passes, feeds the view
//!   to the walker, finishes the passes, then walks its children with `fmt/scan.walk`, so
//!   recursion goes through the same `Walker.child` the format parsers use.
//! - The raw pass is fused (`Raw`): each block the walker feeds steps the body scan over every
//!   absolute 64 KiB sub-block it completes, then goes through the whole-file hashers and the
//!   text and HTML normalisers, so the view is read once for all of them. `Walker.feed` stays
//!   the one place MaxScanSize and the deadline are counted. The passes that need the whole
//!   object (the body scan's end, the forms, a HandlerType re-scan) then run on the resident
//!   view. What the matcher reports depends on the bytes alone, never on the block size.
//! - An object's own passes end before its children begin, and its view outlives them, so one
//!   matcher context per worker is enough (`busy` holds it to that in debug builds).
//! - Results resolve in slot order, layerscan's: whole-file hash, PE section and import hashes,
//!   the raw pass (with the HandlerType re-scan), the HTML forms, data URIs, the JavaScript
//!   form and its text child, the text form, the GIF's HTML scan, then the children with `.cdb`
//!   hits ahead of the member they name. The first non-clean slot wins, a limited one included.
//!   Slots resolve in that order, so the first non-clean one met is final, and the walk stops
//!   there. A pass the fused loop ran ahead of a decided slot is dropped unfinished, and raises
//!   no events.
//! - Limits that libclamav does not turn into verdicts are events, never silent: a hash fed
//!   other than the object's size, a type-magic budget that ran out, HTML input cut at
//!   MaxHTMLNormalize, data URIs cut at MaxScanSize, a notags form over MaxHTMLNoTags, a capped
//!   import table, a form that could not be kept, and children (data URIs and the JavaScript
//!   file included) past `max_depth`.
//! - A root file that reads back shorter than its stat, or not at all, is `limited` by
//!   `file_changed`: its bytes are never mapped past the end the read found.
//! - A file truncated while it is mapped (the root over 1 MiB, a spilled child or form) reads as
//!   zeros from the page that faulted (rt/fault.zig) instead of ending the process. The scan
//!   then notes `file_changed`, as it does when the root's closing stat differs from its
//!   opening one in size or modification time; either makes the result environmental, and
//!   a scan that would otherwise be clean is `limited` by `file_changed`. A
//!   detection that may rest on those zeros is `limited` by `file_changed`: a body match whose
//!   span reaches the first zero page, a hash or a logical signature over a mapping that was
//!   hit (a logical verdict can rest on any subsig, or on one being absent), and anything found
//!   in a form, decoded child or other object made from a view that was hit, where the bytes
//!   cannot be traced back. A body match wholly before the first zero page stands.
//! - A scan cache (engine/scan_cache.zig) is asked about a root file after its descriptor's
//!   own stat and before its first byte is read; a hit is clean and `cached`, with nothing read.
//!   On a miss the cache may refuse, still before the read, to take this scan's result. Only an
//!   admitted clean result with no event, not environmental, of a file whose closing stat
//!   matches its opening one in size, modification time and change time, is inserted.
//!
//! `init` is the only call that allocates: the worker's 64 MiB scratch reservation, with a
//! fixed region below every scan for the bodyscan scratch, the logical state, the regex
//! scratch, the executable header arrays and the HTML normalisers.
const std = @import("std");
const builtin = @import("builtin");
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
const archive = @import("../fmt/archive.zig");
const tar_fmt = @import("../fmt/tar.zig");
const cpio_fmt = @import("../fmt/cpio.zig");
const collect = @import("../fmt/collect.zig");
const pe = @import("../fmt/pe.zig");
const elf = @import("../fmt/elf.zig");
const macho = @import("../fmt/macho.zig");
const html_norm = @import("../fmt/html_norm.zig");
const text_norm = @import("../fmt/text_norm.zig");
const vm = @import("../match/verify_vm.zig");
const logical = @import("../match/logical.zig");
const regex_pool = @import("../match/regex_pool.zig");
const hashidx = @import("../match/hashidx.zig");
const rt_vm = @import("../rt/vm.zig");
const fault = @import("../rt/fault.zig");
const io_small = @import("../rt/io_small.zig");
const scan_cache = @import("scan_cache.zig");

pub const Engine = layerscan.Engine;
pub const Result = result_mod.Result;
const Walker = container.Walker;
const Error = container.Error;

/// Scratch a stream child may not take from the rest of the scan: past this it spills.
pub const scratch_floor: usize = 16 * 1024 * 1024;

/// Scratch a normalised form starts with, at most: past what it starts with it spills, so
/// forms of a page at MaxHTMLNormalize never need scratch the size of the page. A form that
/// cannot spill grows in scratch instead, as it was kept before the fused loop.
pub const form_reserve: usize = 1024 * 1024;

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
    /// Its view, while its object is scanned.
    view: []const u8 = &.{},
    /// Its view is not part of its parent's: decoded, or made from it (a form's data URI, its
    /// JavaScript file, an extracted script).
    derived: bool = false,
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

/// The bytes a form collector holds, as one slice: its scratch buffer, or its spill file
/// mapped (into `map`, unmapped by the form's owner). Null when the spill cannot be read back.
fn formBytes(p: *Pipeline, c: *const collect.Collector, map: *?rt_vm.Guarded) ?[]const u8 {
    const sp = c.spill orelse return c.buf[0..c.len];
    return p.fileView(sp.source().file, map, false) catch null;
}

/// One HTML normalisation and its four outputs, in the page's frame: the nocomment and notags
/// forms and the JavaScript file in collectors that start in scratch and spill past it, and
/// the data URI files back to back. It is fed a block at a time on the raw pass of a page (or
/// of a GIF holding HTML), or a whole view at once for a HandlerType re-scan; both cut the
/// input into the same chunks (html_norm.zig). What stops it is noted only when the forms are
/// used, so a page a hash decided raises nothing here.
const Forms = struct {
    p: *Pipeline,
    /// nocomment, notags, the JavaScript file.
    out: [3]collect.Collector,
    /// Data URI files back to back, and where each ends.
    durls: collect.Collector,
    durl_ends: Collector(usize) = .{},
    sinks: [3]FormSink,
    /// Input offered so far, and whether it went past MaxHTMLNormalize. Both are counted after
    /// the normalisation ended too, so a page longer than the limit is cut however it ended.
    seen: u64 = 0,
    cut: bool = false,
    /// A sink ended the normalisation: nothing more is fed.
    ended: bool = false,
    /// Why it ended, noted when the forms are used.
    events: std.EnumSet(limits.Event) = .empty,
    /// Spilled outputs mapped for matching: the three forms, then the data URIs.
    maps: [4]?rt_vm.Guarded = @splat(null),

    /// Start normalising `len` bytes of input. `f` stays in place until `deinit`.
    fn start(f: *Forms, p: *Pipeline, len: u64) void {
        const lim = p.tracker.limits;
        const w = &p.walker;
        // Each output starts with room for about its input, up to `form_reserve`, when scratch
        // has room for all four; past that it spills, or grows in scratch if it cannot. A notags form is kept to one byte over
        // MaxHTMLNoTags, which is enough to know it is not matched.
        const want: usize = @intCast(@min(@min(len, lim.max_html_normalize) + 4096, form_reserve));
        const cap = if (w.scratchRoom(4 * want)) want else 0;
        const opts: collect.Collector.Options = .{ .capacity = cap, .max = std.math.maxInt(u64), .quiet = true, .grow = true };
        f.* = .{
            .p = p,
            .out = .{
                .initOptions(w, opts),
                .initOptions(w, .{ .capacity = cap, .max = lim.max_html_notags +| 1, .quiet = true, .grow = true }),
                .initOptions(w, opts),
            },
            .durls = .initOptions(w, opts),
            .sinks = .{ .{ .forms = f, .i = 0 }, .{ .forms = f, .i = 1 }, .{ .forms = f, .i = 2 } },
        };
        p.js.* = .{ .out = .{ .ctx = &f.sinks[2], .write = FormSink.write } };
        p.html.* = .init(.{
            .nocomment = .{ .ctx = &f.sinks[0], .write = FormSink.write },
            .notags = .{ .ctx = &f.sinks[1], .write = FormSink.write },
            .scripts = p.js.pieces(),
            .data_uris = .{ .ctx = f, .begin = DurlSink.begin, .data = DurlSink.data, .end = DurlSink.end },
        });
    }

    /// The next bytes of the input, up to MaxHTMLNormalize in all.
    fn feed(f: *Forms, bytes: []const u8) void {
        const room = f.p.tracker.limits.max_html_normalize -| f.seen;
        f.seen +|= bytes.len;
        if (bytes.len > room) f.cut = true;
        if (f.ended) return;
        const take = bytes[0..@intCast(@min(bytes.len, room))];
        if (take.len == 0) return;
        // A sink that stops it leaves the rest of the input unread, however it is fed.
        f.p.html.feed(take) catch {
            f.ended = true;
        };
    }

    /// The end of the input. The normaliser is free for another page once this returns.
    fn end(f: *Forms) void {
        f.p.html.finish() catch {};
    }

    const Used = struct {
        nocomment: []const u8 = &.{},
        notags: []const u8 = &.{},
        js: []const u8 = &.{},
        durls: []const u8 = &.{},
    };

    /// The forms to match, with the limits that shaped them noted.
    fn use(f: *Forms) Used {
        const p = f.p;
        if (f.cut) p.tracker.note(.html_normalize);
        var it = f.events.iterator();
        while (it.next()) |ev| p.tracker.note(ev);
        var u: Used = .{ .nocomment = f.form(0), .js = f.form(2), .durls = f.form(3) };
        // MaxHTMLNoTags: a notags form over the limit is not matched.
        if (f.out[1].size() > p.tracker.limits.max_html_notags) p.tracker.note(.html_notags) else u.notags = f.form(1);
        return u;
    }

    fn form(f: *Forms, i: usize) []const u8 {
        const c = if (i == 3) &f.durls else &f.out[i];
        return formBytes(f.p, c, &f.maps[i]) orelse {
            f.p.tracker.note(.memory);
            return &.{};
        };
    }

    fn deinit(f: *Forms) void {
        for (&f.out) |*c| c.deinit();
        f.durls.deinit();
        for (f.maps) |m| if (m) |mapping| f.p.unmap(mapping);
    }
};

const FormSink = struct {
    forms: *Forms,
    i: usize,

    fn write(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const s: *FormSink = @ptrCast(@alignCast(ctx));
        const c = &s.forms.out[s.i];
        c.append(bytes);
        // A notags form past its bound is only counted; one that cannot be stored ends it.
        if (c.stopped == .memory) {
            s.forms.events.insert(.memory);
            return error.Stop;
        }
    }
};

const DurlSink = struct {
    fn begin(_: *anyopaque) error{Stop}!void {}

    fn data(ctx: *anyopaque, bytes: []const u8) error{Stop}!void {
        const f: *Forms = @ptrCast(@alignCast(ctx));
        if (f.durls.size() + bytes.len > f.p.tracker.limits.max_scan_size) {
            // It ends the whole normalisation, every form after this point with it.
            f.events.insert(.scan_size);
            return error.Stop;
        }
        f.durls.append(bytes);
        if (f.durls.stopped == .memory) {
            f.events.insert(.memory);
            return error.Stop;
        }
    }

    fn end(ctx: *anyopaque) error{Stop}!void {
        const f: *Forms = @ptrCast(@alignCast(ctx));
        if (!f.durl_ends.append(f.p.scratch.allocator(), &.{@intCast(f.durls.size())})) {
            f.events.insert(.memory);
            return error.Stop;
        }
    }
};

/// The text normaliser for target 7, with clamscan's rounds on this host's page size.
fn textNormalizer() text_norm.Normalizer {
    return .{ .seams = .{ .pages = .{ .page = @intCast(std.heap.pageSize()) } } };
}

/// The text form (target 7) of an object, normalised a block at a time on its raw pass.
const TextForm = struct {
    norm: text_norm.Normalizer,
    out: collect.Collector,
    map: ?rt_vm.Guarded = null,

    fn start(t: *TextForm, p: *Pipeline, len: usize) void {
        // The form is never longer than its input.
        const want = @min(len, form_reserve);
        const cap = if (p.walker.scratchRoom(want)) want else 0;
        t.* = .{ .norm = textNormalizer(), .out = .initOptions(&p.walker, .{ .capacity = cap, .max = std.math.maxInt(u64), .quiet = true, .grow = true }) };
    }

    fn feed(t: *TextForm, bytes: []const u8) void {
        const c = &t.out;
        // Straight into the scratch buffer while it has room, else through a block here.
        if (c.spill == null and !c.full and c.buf.len - c.len >= bytes.len) {
            c.len += t.norm.feed(bytes, c.buf[c.len..]);
            return;
        }
        var block: [4096]u8 = undefined;
        var rest = bytes;
        while (rest.len != 0 and !c.full) {
            const n = @min(rest.len, block.len);
            c.append(block[0..t.norm.feed(rest[0..n], &block)]);
            rest = rest[n..];
        }
    }

    /// The form, or null with `memory` noted when it could not be kept.
    fn form(t: *TextForm, p: *Pipeline) ?[]const u8 {
        if (t.out.stopped == null) if (formBytes(p, &t.out, &t.map)) |bytes| return bytes;
        p.tracker.note(.memory);
        return null;
    }

    fn deinit(t: *TextForm, p: *Pipeline) void {
        t.out.deinit();
        if (t.map) |m| p.unmap(m);
    }
};

/// What an object's own passes are, decided on its whole view before its bytes are fed.
const Plan = struct {
    kind: enum {
        /// Fed for the walker's accounting only: under `min_scan_size`, IGNORED, or a PE
        /// overlay or resource holding no archive.
        none,
        /// A PE overlay or resource holding an archive: only its members are scanned.
        slice,
        /// An HTML page's JavaScript file (`Mode.js_text`).
        js_text,
        /// Typed, hashed and matched.
        object,
    },
    type: types.ClType = .any,
    /// Pre-retype base type whose raw/text pass runs before scanning as `type` (P6.25, #112).
    prior: ?types.ClType = null,
    /// The type magics ran out of verify budget: noted once the object has been fed.
    ftm_exhausted: bool = false,
    /// A GIF with an HTML magic in it: its raw pass feeds the HTML normaliser too.
    html_in: bool = false,
};

/// The fused raw pass of one object: begun on the whole view before its bytes are fed, run on
/// every block the walker feeds (`Pipeline.onData`), and finished by the object's passes. It
/// lives in place on `parseObject`'s frame.
const Raw = struct {
    obj: *const container.Object,
    view: []const u8,
    /// The prefix of the view fed so far: blocks arrive in order.
    fed: usize = 0,
    hashes: ?hashscan.FileHashes = null,
    /// The raw body pass is begun and not finished.
    matching: bool = false,
    session: bodyscan.Session = undefined,
    budget: vm.Budget = .{},
    text_on: bool = false,
    text: TextForm = undefined,
    html_on: bool = false,
    html: Forms = undefined,

    fn initInPlace(r: *Raw, obj: *const container.Object, view: []const u8) void {
        r.obj = obj;
        r.view = view;
        r.fed = 0;
        r.hashes = null;
        r.matching = false;
        r.budget = .{};
        r.text_on = false;
        r.html_on = false;
    }

    fn begin(r: *Raw, p: *Pipeline, plan: Plan) void {
        const view = r.view;
        const t = plan.type;
        const raw_type = plan.prior orelse t;
        if (plan.kind == .object and layerscan.hashesObject(t, plan.prior)) {
            r.hashes = hashscan.FileHashes.init(&p.engine.hashes, view.len);
        }
        const raw_text = ftm.isText(raw_type);
        // HTML typed from its head is never matched raw; a stage-4 re-type from ASCII keeps its
        // target-0 raw pass (`raw_type == .text_ascii`).
        if (raw_type != .html) {
            const target: u8 = if (raw_text) 0 else layerscan.targetOf(raw_type);
            const info: vm.FileInfo = if (raw_text) .{ .size = view.len } else layerscan.objectInfo(p.io, p.exe, raw_type, view);
            const file: bodyscan.File = .{ .info = info, .target = target, .container = p.frames[p.tracker.depth].container };
            p.beginPass();
            r.session.begin(&p.engine.body, view, file, &r.budget, &p.tracker, &p.state, .auto, null, p.body_scratch);
            r.matching = true;
        }
        // Normalised text (target 7) runs for text objects and for text re-typed past the head
        // to non-HTML types (MHTML, ISO 9660, UDF), not for ASCII re-typed to HTML.
        if (raw_text and t != .html) {
            r.text_on = true;
            r.text.start(p, view.len);
        }
        if (t == .html or plan.html_in) {
            r.html_on = true;
            r.html.start(p, view.len);
        }
    }

    /// One block the walker fed: the body scan over every absolute sub-block it completes,
    /// then the hashers and the normalisers over the same bytes.
    fn data(r: *Raw, p: *Pipeline, bytes: []const u8) void {
        std.debug.assert(bytes.ptr == r.view.ptr + r.fed);
        r.fed += bytes.len;
        // The matcher is this object's own pass, or idle.
        std.debug.assert(p.busy == r.matching);
        if (r.matching) r.session.step(r.fed);
        if (r.hashes) |*h| h.update(bytes);
        if (r.text_on) r.text.feed(bytes);
        if (r.html_on) r.html.feed(bytes);
    }

    /// The view has all been fed.
    fn endFeed(r: *Raw) void {
        std.debug.assert(r.fed == r.view.len);
        if (r.html_on) r.html.end();
    }

    /// The body pass's verdict, its session finished.
    fn finish(r: *Raw, p: *Pipeline) anyerror!bodyscan.Verdict {
        std.debug.assert(r.matching);
        defer {
            r.matching = false;
            p.endPass();
        }
        return r.session.finish();
    }

    /// A body pass not finished (a hash decided the object, or the feed stopped) is dropped
    /// as it is: `finish` notes the limits, so nothing it ran into is noted.
    fn deinit(r: *Raw, p: *Pipeline) void {
        if (r.matching) {
            r.matching = false;
            p.endPass();
        }
        if (r.text_on) r.text.deinit(p);
        if (r.html_on) r.html.deinit();
    }
};

/// Counters per root: for the single-matcher invariant, read by tests (that no walk of
/// children begins while a body pass runs is asserted where it begins, `children`), and for
/// what the scan mapped and spilled, read by the differential suite's stream-stress mode.
pub const Probe = struct {
    /// Blocks the walker fed, of any object or derived stream.
    feeds: u64 = 0,
    /// Those fed while a body pass ran: only the fused loop's, to the object it is matching.
    busy_feeds: u64 = 0,
    /// Walks of an object's children.
    walks: u64 = 0,
    /// Guarded mappings released after a fault made part of them zero, and whether the root's
    /// was one of them.
    zeroed_maps: u32 = 0,
    root_zeroed: bool = false,
    /// Whether the root's own file was mapped guarded, rather than read into scratch.
    root_mapped: bool = false,
    /// Stream children of at least one byte decoded into scratch, rather than spilled and
    /// mapped (spills are the walker's `spills`).
    held: u32 = 0,
};

/// Seams for tests, absent from other builds.
const Seams = if (builtin.is_test) struct {
    /// Called with each object's file range once it is mapped, before it is fed (`depth` 0 is
    /// the root's own file, deeper ones spills).
    mapped: ?struct {
        ctx: *anyopaque,
        call: *const fn (ctx: *anyopaque, file: Source.FileRange, depth: u8) void,
    } = null,
    /// Nothing can be mapped safely, as for a Windows file off local fixed volumes.
    unguarded: bool = false,
    /// Scratch has no room to read a file into.
    no_room: bool = false,
    /// The root's closing stat fails.
    stat_fails: bool = false,
    /// Make cache queries on macOS and Windows too (`scan_cache.queryAnywhere`), where only
    /// Linux makes them otherwise (P6.04 decision D1).
    platform: bool = false,
    /// Stats of a root file the pipeline made: its opening stat or query, and its closing stat.
    stats: u32 = 0,
} else struct {};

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
    /// Where large stream children and forms spill.
    spill_dir: Io.Dir,
    /// Match, hash and normalise each object's raw bytes as they are fed. False does it all
    /// once the view has been fed, as the pipeline did before the fused loop: the reference
    /// the fused loop is tested against, which gives the same `Result` byte for byte.
    fused: bool = true,
    /// The block size views are fed to the walker in. Results do not depend on it; tests vary
    /// it to show that.
    feed_block: usize = container.block_len,
    /// A root file of more bytes than this is mapped rather than read into scratch. Results do
    /// not depend on it: the differential suite's stream-stress mode sets 0, so every root
    /// file goes through the guarded mapping (the read `Walker.scan` makes of a file of 1 MiB
    /// or less is then given back unused).
    file_in_memory_max: u64 = io_small.file_in_memory_max,
    /// A stream child of more bytes than this is spilled and mapped rather than decoded into
    /// scratch (`Walker.Options.memory_child_max`). Results do not depend on it either:
    /// stream-stress mode sets 0, so every stream child goes through spill-and-map.
    memory_child_max: u64 = container.memory_child_max,
    scratch: scratch_mod.Scratch,
    /// End of the engine-independent fixed region (before engine-dependent regex scratch).
    fixed_base: usize = 0,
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
    /// The raw pass of the object being fed.
    raw: ?*Raw = null,
    /// A body pass is running: the bodyscan scratch and the logical state are in use. At most
    /// one runs at a time, and never while children are walked (asserted in debug builds).
    busy: bool = false,
    probe: Probe = .{},
    seams: Seams = .{},
    settled: bool = false,
    result: Result = .{},
    /// The file `scanFile` was given and its stat then, checked again once the scan ends.
    root_file: ?Io.File = null,
    root_stat: Io.File.Stat = undefined,
    /// The root's closing stat matched its opening one in size, modification time and change
    /// time: what the scan cache needs to insert a result. The change time is not compared for
    /// `file_changed`, which stays as it was without a cache.
    root_unchanged: bool = false,
    /// The scan cache admitted the root on its miss (`scan_cache.Cache.admit`), or has no
    /// admission rule.
    root_admitted: bool = false,
    /// The root's mapping while it is mapped, as addresses.
    root_map: ?struct { lo: usize, hi: usize } = null,
    /// Where in the root's file the detection's bytes are, when they are in its mapping.
    root_span: ?struct { lo: u64, hi: u64 } = null,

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
        p.body_scratch.initInPlace();
        p.state = try .init(a);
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
        p.fixed_base = p.scratch.mark();
        try p.rebindEngine(engine);
        return p;
    }

    /// Rebind this pipeline to a newly reloaded database engine in place, reusing the existing
    /// scratch reservation with zero heap allocations. Must be called between scans.
    pub fn rebindEngine(p: *Pipeline, engine: *const Engine) !void {
        std.debug.assert(!p.busy);
        p.scratch.release(p.fixed_base);
        p.engine = engine;
        p.regex = null;
        if (engine.body.regexes) |pool| {
            const a = p.scratch.allocator();
            const mem = try a.alignedAlloc(u8, .@"8", pool.scratchBytes(256));
            p.regex = try regex_pool.Scratch.initBuffer(mem, pool, 256);
        }
        p.base = p.scratch.mark();
    }

    pub fn deinit(p: *Pipeline) void {
        p.scratch.deinit();
        p.gpa.destroy(p);
    }

    /// Return touched scratch pages above the fixed setup region (and `default_keep`) to the OS.
    /// Safe to call between scans when the owning worker goes idle.
    pub fn trim(p: *Pipeline) void {
        p.scratch.release(p.base);
        p.scratch.discardAbove(@max(scratch_mod.default_keep, p.base));
    }

    /// Scan `src`, named `name` (the first element of every path).
    pub fn scanSource(p: *Pipeline, src: Source, name: []const u8) Result {
        p.beginRoot();
        p.walker.scan(src, name) catch {};
        return p.endRoot(name);
    }

    /// Scan an open file of `stat.size` bytes. A file of 1 MiB or less is read once into
    /// scratch; a larger one is mapped read-only. A file that reads back shorter than `stat`
    /// is `limited` by `file_changed`, and so is a scan that would be clean when the file's size
    /// or modification time is not `stat`'s once the scan ends.
    pub fn scanFile(p: *Pipeline, file: Io.File, stat: Io.File.Stat, name: []const u8) Result {
        return p.scanFileCached(file, stat, name, null);
    }

    /// `scanFile` through a scan cache. The cache is asked about the file once its descriptor's
    /// own stat (`scan_cache.queryOf`) is known and before the file is read: a hit is a clean
    /// result with `flags.cached` and nothing read, mapped or fed. On a miss it is asked, still
    /// before the read, whether this scan may be inserted (`Cache.admit`); a clean result is
    /// inserted when it was and nothing kept it from being one (`scan_cache.insertable`). A
    /// file with no query, or whose descriptor's stat is not the version `stat` names (another
    /// inode, size, modification or change time: a name replaced between the caller's stat and
    /// its open), is scanned as if there were no cache. Null is `scanFile`, the same result
    /// byte for byte.
    pub fn scanFileCached(p: *Pipeline, file: Io.File, stat: Io.File.Stat, name: []const u8, cache: ?scan_cache.Cache) Result {
        const q: ?scan_cache.Query = blk: {
            if (cache == null) break :blk null;
            const qd = p.cacheQuery(file) catch break :blk null;
            break :blk if (scan_cache.sameVersion(qd.stat, stat)) qd.q else null;
        };
        return p.scanQueried(file, stat, q, name, cache);
    }

    /// `scanFileCached` with the opening stat and the cache's query from one stat of the
    /// descriptor, where the caller has no stat of its own.
    pub fn scanFileStat(p: *Pipeline, file: Io.File, name: []const u8, cache: ?scan_cache.Cache) Io.File.StatError!Result {
        if (cache == null) return p.scanQueried(file, try p.openingStat(file), null, name, null);
        const qd = try p.cacheQuery(file);
        return p.scanQueried(file, qd.stat, qd.q, name, cache);
    }

    /// `scanFileCached` with `q`, the query of `file`'s descriptor at `stat` (or null for no
    /// query), already made: the cache is asked about it, and on a miss the file is scanned as
    /// `scanMissed` scans it.
    pub fn scanQueried(p: *Pipeline, file: Io.File, stat: Io.File.Stat, q: ?scan_cache.Query, name: []const u8, cache: ?scan_cache.Cache) Result {
        p.beginRoot();
        if (cache) |c| if (q) |*x| if (c.probe(c.ctx, x)) return .{ .flags = .{ .cached = true } };
        return p.scanUnprobed(file, stat, q, null, name, cache);
    }

    /// `scanQueried` for a caller that asked the cache about `q` itself and was told it missed
    /// (`cache.ScanCache.scanFileWithDelta`): the cache is not asked again. `admitted` is the
    /// cache's answer to `admit` for this miss when the caller asked it, before its own first
    /// read of the file; null asks it here. The file is read, and a clean result is inserted
    /// under `q` as `scanFileCached` inserts it.
    pub fn scanMissed(p: *Pipeline, file: Io.File, stat: Io.File.Stat, q: ?scan_cache.Query, admitted: ?bool, name: []const u8, cache: ?scan_cache.Cache) Result {
        p.beginRoot();
        return p.scanUnprobed(file, stat, q, admitted, name, cache);
    }

    fn scanUnprobed(p: *Pipeline, file: Io.File, stat: Io.File.Stat, q: ?scan_cache.Query, admitted: ?bool, name: []const u8, cache: ?scan_cache.Cache) Result {
        if (cache) |c| if (q) |*x| {
            p.root_admitted = admitted orelse if (c.admit) |admit| admit(c.ctx, file, x) else true;
        };
        p.root_file = file;
        p.root_stat = stat;
        p.walker.scan(.{ .file = .{ .file = file, .len = stat.size } }, name) catch {};
        const r = p.endRoot(name);
        if (cache) |c| if (q) |*x| if (p.root_admitted and scan_cache.insertable(&r, p.root_unchanged)) c.insert(c.ctx, x);
        return r;
    }

    /// The root's descriptor's stat and its scan-cache query under this pipeline's database
    /// and options: one system call.
    pub fn cacheQuery(p: *Pipeline, file: Io.File) Io.File.StatError!scan_cache.Queried {
        const opts = p.cacheOptions(p.engine);
        const id = p.engine.database.identity();
        if (builtin.is_test) {
            p.seams.stats += 1;
            if (p.seams.platform) return scan_cache.queryAnywhere(p.io, file, id, opts);
        }
        return scan_cache.queryOf(p.io, file, id, opts);
    }

    /// The scan-cache options (`scan_cache.options`) of a scan by this pipeline under `engine`:
    /// its limits and the engine's PUA reporting.
    pub fn cacheOptions(p: *const Pipeline, engine: *const Engine) u64 {
        return scan_cache.options(p.limits, engine.body.detect_pua, engine.hashes.detect_pua, layerscan.max_depth);
    }

    /// The scan-cache key of `file`'s descriptor under this pipeline's database and options,
    /// when the file has one and the descriptor is the version `stat` names (`sameVersion`).
    pub fn cacheKey(p: *Pipeline, file: Io.File, stat: Io.File.Stat) ?scan_cache.CacheKey {
        const qd = p.cacheQuery(file) catch return null;
        if (!scan_cache.sameVersion(qd.stat, stat)) return null;
        return if (qd.q) |q| q.key else null;
    }

    fn openingStat(p: *Pipeline, file: Io.File) Io.File.StatError!Io.File.Stat {
        if (builtin.is_test) p.seams.stats += 1;
        return file.stat(p.io);
    }

    fn beginRoot(p: *Pipeline) void {
        std.debug.assert(!p.busy);
        p.scratch.release(p.base);
        p.tracker = .init(p.limits);
        p.own_budget = .init(budget_mod.default_capacity);
        p.next = .object;
        p.script = .{};
        p.meter_trips = 0;
        p.raw = null;
        p.probe = .{};
        p.settled = false;
        p.result = .{};
        p.root_file = null;
        p.root_unchanged = false;
        p.root_admitted = false;
        p.root_map = null;
        p.root_span = null;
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
                .memory_child_max = p.memory_child_max,
            },
        };
    }

    fn endRoot(p: *Pipeline, name: []const u8) Result {
        if (p.root_file) |file| p.closingStat(file);
        var r = p.result;
        r.events = result_mod.eventBits(p.tracker.raised);
        // Bytes that changed under the scan cannot vouch for the file (design section 8): a
        // scan that found nothing in them is limited, not clean.
        if (r.verdict == .clean and r.hasEvent(.file_changed)) {
            r.verdict = .limited;
            r.limit = @backingInt(limits.Event.file_changed);
            r.object_size = p.frames[0].size;
            r.object_type = @backingInt(p.frames[0].child_type);
            r.setPath(name);
        }
        for ([_]limits.Event{ .scan_time, .big_window_budget, .file_changed }) |ev| {
            if (r.hasEvent(ev)) r.flags.environmental = true;
        }
        return r;
    }

    /// The root file stat again: a size or modification time other than the opening stat's
    /// notes `file_changed`. A detection in the root's mapping whose span reaches past a new,
    /// shorter end is `limited` by it: the tail of the last page past the end reads zero with
    /// no fault, so no guard saw it. A stat that fails cannot say the file is as it was (an
    /// NFS file replaced on the server fails with ESTALE): it counts as one cut to nothing.
    fn closingStat(p: *Pipeline, file: Io.File) void {
        p.root_file = null;
        const size: u64 = if (p.statAgain(file)) |st| blk: {
            if (st.size == p.root_stat.size and st.mtime.nanoseconds == p.root_stat.mtime.nanoseconds) {
                p.root_unchanged = st.ctime.nanoseconds == p.root_stat.ctime.nanoseconds;
                return;
            }
            break :blk st.size;
        } else |_| 0;
        p.tracker.note(.file_changed);
        const span = p.root_span orelse return;
        if (p.result.verdict != .found or span.hi <= size) return;
        const r = &p.result;
        r.verdict = .limited;
        r.limit = @backingInt(limits.Event.file_changed);
        r.kind = .none;
        r.sig = result_mod.no_sig;
        r.offset = 0;
        r.end = 0;
        r.name = @splat(0);
        r.name_len = 0;
        r.flags.name_truncated = false;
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
        /// The bytes `start` and `end` are offsets in: the view, or the form matched.
        bytes: []const u8,
    };

    /// Whether the current object or any enclosing object up to the root is allowlisted by a
    /// whole-file `.fp`/`.sfp` entry, computed lazily only when a detection fires (P6.36, #123).
    fn isAllowlisted(p: *const Pipeline, depth: u8) bool {
        var i: usize = @as(usize, depth) + 1;
        while (i > 0) {
            i -= 1;
            const v = p.frames[i].view;
            if (v.len > 0 and hashscan.isAllowedFile(&p.engine.hashes, v)) return true;
        }
        return false;
    }

    /// A detection in the object being scanned. One that may rest on zeros a guarded mapping
    /// put where its file was cut is `limited` by `file_changed` instead. Non-hash detections
    /// consult whole-file allowlists lazily so clean files pay nothing (P6.36, #123).
    fn found(p: *Pipeline, h: Hit) Error!void {
        if (p.zeroedUnder(h)) {
            p.tracker.note(.file_changed);
            return p.limited(.file_changed, h.type, h.stream);
        }
        if (h.kind != .file_hash and p.isAllowlisted(p.tracker.depth)) return;
        return p.settle(.{ .verdict = .found, .kind = h.kind, .sig = h.sig, .start = h.start, .end = h.end, .type = h.type, .stream = h.stream, .path = p.walker.path.get(), .depth = p.tracker.depth });
    }

    /// Whether `h` may rest on zero pages (rt/fault.zig). From the detection outward: its span,
    /// then the view a form was made from, then for each derived object the view it was made
    /// from, up to the root. Any of them in a guarded mapping whose first zero page it reaches
    /// decides. Only a body match rests on its span alone: a hash covers the whole view, and a
    /// logical signature's span is only the last subsig match it touched, while its verdict
    /// can rest on any other subsig, or on one being absent, anywhere in the view. On the way,
    /// the span's place in the root's mapping is recorded for the closing stat.
    fn zeroedUnder(p: *Pipeline, h: Hit) bool {
        if (p.settled or h.bytes.len == 0) return false;
        const base = @intFromPtr(h.bytes.ptr);
        const whole = h.kind != .body;
        var lo = base + if (whole) 0 else @as(usize, @intCast(h.start));
        var hi = base + if (whole) h.bytes.len else @as(usize, @intCast(h.end));
        var d = p.tracker.depth;
        var form = h.stream != .raw;
        while (true) {
            if (fault.find(lo)) |g| {
                if (g.first) |first| if (hi > first) return true;
                if (p.root_map) |m| if (p.root_span == null and lo >= m.lo and hi <= m.hi) {
                    p.root_span = .{ .lo = lo - m.lo, .hi = hi - m.lo };
                };
            }
            if (form) {
                form = false;
            } else {
                if (d == 0) return false;
                if (!p.frames[d].derived) {
                    d -= 1;
                    continue;
                }
                d -= 1;
            }
            const v = p.frames[d].view;
            lo = @intFromPtr(v.ptr);
            hi = lo + v.len;
        }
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
        var mapping: ?rt_vm.Guarded = null;
        defer if (mapping) |m| p.unmap(m);
        var positional = src;
        // A root file `Walker.scan` read whole, mapped in its place: the read found the end its
        // stat gave, so it is mapped as a larger root is rather than read again.
        var read_whole = false;
        if (src == .stream) {
            const st = src.stream;
            // Large sequential archives (.tar, .cpio) whose decoded size is known stream directly
            // through a Tee + archive.Cursor instead of materialising to an unlinked spill file
            // and mapping it back (#124 / P6.37). `.cdb` container-size pins receive `known_size`
            // directly, and whole-file hashes run inline on the streamed bytes.
            if (mode == .object and d < layerscan.max_depth) {
                if (st.knownLen()) |known_size| {
                    if (known_size > w.options.memory_child_max and known_size <= p.tracker.limits.max_file_size) {
                        if (try p.tryStreamKnownSizeArchive(obj, st, known_size)) return;
                    }
                }
            }
            const trips = p.meter_trips;
            mat = try w.materialize(st.reader, st.len_hint) orelse return w.drain(st.reader);
            try w.drain(st.reader);
            // A decoder that outgrew a limit left the prefix it produced: scanned as it is.
            if (p.meter_trips != trips) frame.truncated = true;
            positional = mat.?.source;
            if (positional == .memory and positional.memory.len > 0) p.probe.held += 1;
        } else if (d == 0 and src == .memory and src.memory.len > p.file_in_memory_max) {
            // The root file `Walker.scan` read whole into scratch, past a lowered
            // `file_in_memory_max`: given back, and mapped as a larger root is.
            if (p.root_file) |file| {
                w.free(src.memory);
                positional = .{ .file = .{ .file = file, .len = src.memory.len } };
                read_whole = true;
            }
        }
        const view: []const u8 = switch (positional) {
            .memory => |m| m,
            // A file range here is the root's own file or a spill the walker wrote.
            .file => |f| p.fileView(f, &mapping, mat == null and !read_whole) catch |err| switch (err) {
                error.OutOfMemory => {
                    w.limit(.memory);
                    return;
                },
                // A root that cannot be mapped safely nor read whole.
                error.Unmappable => return p.hashOnly(f),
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
        frame.view = view;
        if (d > 0) {
            const parent = p.frames[d - 1].view;
            const at = @intFromPtr(view.ptr);
            frame.derived = at < @intFromPtr(parent.ptr) or at + view.len > @intFromPtr(parent.ptr) + parent.len;
        }
        if (mapping) |m| {
            if (d == 0) {
                p.root_map = .{ .lo = @intFromPtr(m.bytes.ptr), .hi = @intFromPtr(m.bytes.ptr) + m.bytes.len };
                p.probe.root_mapped = true;
            }
            if (builtin.is_test) if (p.seams.mapped) |h| h.call(h.ctx, positional.file, d);
        }
        try w.begin(obj);
        const plan = p.planObject(obj, view, mode);
        if (!p.fused or plan.kind == .none or plan.kind == .slice) {
            try p.feedView(obj, view);
            return p.passes(obj, view, plan, null);
        }
        // The raw pass runs as the view is fed: the walker accounts for every byte
        // (MaxScanSize, the deadline) and hands each block to `onData`. Allocate `Raw` in the
        // worker's scratch arena so it does not repeat on every recursive stack frame (up to 17 deep).
        const raw = w.scratch.allocator().create(Raw) catch {
            try p.feedView(obj, view);
            return p.passes(obj, view, plan, null);
        };
        raw.initInPlace(obj, view);
        defer raw.deinit(p);
        raw.begin(p, plan);
        p.raw = raw;
        const fed = p.feedView(obj, view);
        p.raw = null;
        try fed;
        raw.endFeed();
        return p.passes(obj, view, plan, raw);
    }

    /// Stream a large sequential archive (`.tar` or `.cpio`) whose uncompressed size is known
    /// without materialising it to a spill file (#124). Returns `true` when the stream was
    /// consumed and scanned here, or `false` (leaving all bytes unread in `st.reader`) when the
    /// object needs random access or non-archive handling.
    fn tryStreamKnownSizeArchive(p: *Pipeline, obj: *container.Object, st: Source.Stream, known_size: u64) Error!bool {
        const w = &p.walker;
        const r = st.reader;
        const probe_len = @min(detect.head_len, r.buffer.len);
        if (probe_len < 16) return false;
        r.fill(probe_len) catch |e| switch (e) {
            error.EndOfStream => {},
            error.ReadFailed => return if (w.halt != null) error.Halted else false,
        };
        const head = r.buffered();
        if (head.len < limits.min_scan_size) return false;
        const fmt = detect.detect(head);
        if (fmt != .tar and fmt != .cpio) return false;

        var budget: vm.Budget = .{};
        const classified = p.engine.classifyWith(head, &budget);
        const t = layerscan.objectType(classified, head);
        switch (t) {
            .posix_tar, .old_tar, .cpio_newc, .cpio_crc, .cpio_odc, .cpio_old => {},
            else => return false,
        }

        const d = p.tracker.depth;
        const frame = &p.frames[d];
        frame.size = known_size;
        frame.view = &.{};
        frame.derived = true;
        obj.format = fmt;
        try w.begin(obj);
        if (budget.exhausted) p.tracker.note(.verify_steps);

        const tee_buf = w.alloc(u8, container.block_len) orelse return false;
        defer w.free(tee_buf);

        const HashTee = struct {
            w: *Walker,
            obj: *const container.Object,
            inner: *Io.Reader,
            hashes: ?hashscan.FileHashes,
            seen: u64 = 0,
            interface: Io.Reader,

            pub fn fill(self: *@This(), dest: []u8) Io.Reader.Error!usize {
                const n = container.readSome(self.inner, dest) catch |e| switch (e) {
                    error.EndOfStream => return 0,
                    error.ReadFailed => return error.ReadFailed,
                };
                self.seen +|= n;
                if (self.hashes) |*fh| fh.update(dest[0..n]);
                self.w.feed(self.obj, dest[0..n]) catch return error.ReadFailed;
                return n;
            }
        };

        var hash_tee: HashTee = .{
            .w = w,
            .obj = obj,
            .inner = r,
            .hashes = hashscan.FileHashes.init(&p.engine.hashes, known_size),
            .interface = .{ .vtable = container.fillVTable(HashTee), .buffer = tee_buf, .seek = 0, .end = 0 },
        };

        p.probe.walks += 1;
        frame.child_type = t;
        frame.cdb_type = layerscan.cdbRootType(t);
        frame.walking = true;
        var cursor: archive.Cursor = .{
            .w = w,
            .reader = &hash_tee.interface,
            .container_type = t,
            .container_size = known_size,
        };
        const walked = switch (fmt) {
            .tar => tar_fmt.walk(w, &cursor),
            .cpio => cpio_fmt.walk(w, &cursor),
            else => unreachable,
        };
        frame.walking = false;
        walked catch |err| {
            if (p.settled) return err;
        };
        if (frame.window_refused) return p.limited(.big_window_budget, t, .raw);
        if (p.settled) return true;
        if (w.halt != null) return error.Halted;

        // Drain any remaining tar/cpio trailer bytes so MaxScanSize and whole-file hashes see
        // the complete decompressed stream.
        try w.drain(&hash_tee.interface);
        if (p.settled) return true;

        if (hash_tee.hashes) |*fh| {
            if (hash_tee.seen == known_size) {
                switch (fh.finish(&p.engine.hashes)) {
                    .infected => |sig| {
                        try p.found(.{
                            .kind = .file_hash,
                            .sig = sig,
                            .start = 0,
                            .end = known_size,
                            .type = t,
                            .bytes = &.{},
                        });
                        return true;
                    },
                    .allowed => return true,
                    .limited => |ev| p.tracker.note(ev),
                    .clean => {},
                }
            }
        }
        return true;
    }

    /// Feed `view` to the walker in `feed_block` pieces.
    fn feedView(p: *Pipeline, obj: *const container.Object, view: []const u8) Error!void {
        const n = @max(p.feed_block, 1);
        var rest = view;
        while (rest.len != 0) {
            const k = @min(rest.len, n);
            try p.walker.feed(obj, rest[0..k]);
            rest = rest[k..];
        }
    }

    /// A positional file range as a view: mapped and guarded, or read into scratch when it
    /// cannot be mapped. A root of `io_small.file_in_memory_max` bytes or less reaches here only
    /// when its one read in `Walker.scan` came up short or failed: it is read again and never
    /// mapped, since a mapping at its stat size would fault past the end that read found. A
    /// read that fails gives its buffer back. `Unmappable` is a root that cannot be mapped
    /// safely here and does not fit scratch.
    fn fileView(p: *Pipeline, f: Source.FileRange, mapping: *?rt_vm.Guarded, root: bool) error{ OutOfMemory, ReadFailed, Unmappable }![]const u8 {
        const end = std.math.cast(usize, f.offset + f.len) orelse return error.OutOfMemory;
        const off: usize = @intCast(f.offset);
        if (!root or f.len > io_small.file_in_memory_max) {
            const unguarded = if (p.mapGuarded(f.file.handle, end)) |m| {
                mapping.* = m;
                return m.bytes[off..end];
            } else |err| err == error.Unguarded;
            // A large read takes no more scratch than a materialised child may.
            if (!p.roomFor(end - off)) return if (root and unguarded) error.Unmappable else error.OutOfMemory;
        }
        const a = p.scratch.allocator();
        const buf = try a.alloc(u8, end - off);
        (Source{ .file = f }).readAllAt(p.io, 0, buf) catch {
            a.free(buf);
            return error.ReadFailed;
        };
        return buf;
    }

    fn mapGuarded(p: *const Pipeline, handle: Io.File.Handle, len: usize) rt_vm.GuardError!rt_vm.Guarded {
        if (builtin.is_test and p.seams.unguarded) return error.Unguarded;
        return rt_vm.mapGuarded(handle, len);
    }

    fn statAgain(p: *Pipeline, file: Io.File) Io.File.StatError!Io.File.Stat {
        if (builtin.is_test) p.seams.stats += 1;
        if (builtin.is_test and p.seams.stat_fails) return error.Unexpected;
        return file.stat(p.io);
    }

    fn roomFor(p: *const Pipeline, n: usize) bool {
        if (builtin.is_test and p.seams.no_room) return false;
        return p.walker.scratchRoom(n);
    }

    /// Release a guarded mapping. One a fault made partly zero notes `file_changed`.
    fn unmap(p: *Pipeline, m: rt_vm.Guarded) void {
        const root = if (p.root_map) |r| r.lo == @intFromPtr(m.bytes.ptr) else false;
        if (root) p.root_map = null;
        if (rt_vm.unmapGuarded(m) == null) return;
        p.tracker.note(.file_changed);
        p.probe.zeroed_maps += 1;
        if (root) p.probe.root_zeroed = true;
    }

    /// A root that cannot be mapped safely (`rt_vm.mapGuarded`: a Windows file off local fixed
    /// volumes, a system with no fault guard) and does not fit scratch: only its whole-file
    /// hashes are looked up, from positional reads a block at a time. Nothing else in it is
    /// scanned, so unless a hash decides it, it is `limited` by `big_window_budget`.
    fn hashOnly(p: *Pipeline, f: Source.FileRange) Error!void {
        const w = &p.walker;
        p.frames[0].size = f.len;
        w.limit(.big_window_budget);
        const e = p.engine;
        var fh = hashscan.FileHashes.init(&e.hashes, f.len) orelse return p.limited(.big_window_budget, .any, .raw);
        const a = p.scratch.allocator();
        const block = a.alloc(u8, container.block_len) catch return p.limited(.big_window_budget, .any, .raw);
        defer a.free(block);
        const src: Source = .{ .file = f };
        var at: u64 = 0;
        while (at < f.len) {
            const n = src.readAt(p.io, at, block[0..@intCast(@min(block.len, f.len - at))]) catch 0;
            if (n == 0) break;
            fh.update(block[0..n]);
            at += n;
        }
        if (at != f.len) {
            w.limit(.file_changed);
            return p.limited(.file_changed, .any, .raw);
        }
        switch (fh.finish(&e.hashes)) {
            // Read, not mapped: no guard to ask.
            .infected => |sig| return p.settle(.{ .verdict = .found, .kind = .file_hash, .sig = sig, .end = f.len, .type = .any, .path = w.path.get(), .depth = 0 }),
            .allowed => return,
            .limited => |ev| p.tracker.note(ev),
            .clean => {},
        }
        return p.limited(.big_window_budget, .any, .raw);
    }

    /// The object's passes, decided on its whole view: its type, and whether it is scanned at
    /// all. Nothing here has side effects: what the typing ran into is noted by `passes`.
    fn planObject(p: *Pipeline, obj: *const container.Object, view: []const u8, mode: Mode) Plan {
        if (view.len < limits.min_scan_size) return .{ .kind = .none };
        if (mode == .js_text) return .{ .kind = .js_text, .type = .text_ascii };
        // A PE overlay or resource contributes only the members of an archive it holds.
        const d = p.tracker.depth;
        if (d > 0 and p.frames[d - 1].child_type == .msexe and obj.kind == .slice) {
            const t = layerscan.embeddedArchiveType(p.engine, view) orelse return .{ .kind = .none };
            return .{ .kind = .slice, .type = t };
        }
        var budget: vm.Budget = .{};
        const classified = p.engine.classifyWith(view, &budget);
        const t = layerscan.objectType(classified, view);
        return .{
            // An IGNORED object is not scanned at all, not even its whole-file hashes.
            .kind = if (t == .ignored) .none else .object,
            .type = t,
            .prior = layerscan.priorType(classified),
            .ftm_exhausted = budget.exhausted,
            .html_in = t == .gif and p.engine.htmlIn(view),
        };
    }

    /// The object's passes once it has been fed, in slot order: with `raw` the fused loop has
    /// run the raw pass's hashing, matching and normalising, and they are finished here;
    /// without it they run now over the view.
    fn passes(p: *Pipeline, obj: *container.Object, view: []const u8, pl: Plan, raw: ?*Raw) Error!void {
        // The type magics ran out of verify budget: typed on what they decided.
        if (pl.ftm_exhausted) p.tracker.note(.verify_steps);
        switch (pl.kind) {
            .none => return,
            .slice => return p.children(obj, view, pl.type),
            .js_text => return p.scanAs(obj, view, .text_ascii, false, raw),
            .object => {},
        }
        const e = p.engine;
        const t = pl.type;
        const hashed: ?hashscan.Verdict = if (!layerscan.hashesObject(t, pl.prior))
            null
        else if (raw) |r|
            (if (r.hashes) |*fh| fh.finish(&e.hashes) else null)
        else if (hashscan.FileHashes.init(&e.hashes, view.len)) |fh_init| h: {
            var fh = fh_init;
            fh.update(view);
            break :h fh.finish(&e.hashes);
        } else null;
        var hash_hit: ?u32 = null;
        if (hashed) |v| switch (v) {
            .infected => |sig| hash_hit = sig,
            // An allowlisted file: nothing in it is reported.
            .allowed => return,
            .limited => |ev| p.tracker.note(ev),
            .clean => {},
        };
        if (pl.prior) |prior| {
            var handler: ?types.ClType = null;
            if (ftm.isText(prior) and t == .html) {
                try p.rawBody(view, 0, .{ .size = view.len }, prior, prior, &handler, raw);
            } else {
                try p.matchAs(view, prior, prior, &handler, raw);
            }
            if (handler) |h| {
                try p.scanAs(obj, view, h, false, null);
            } else {
                try p.scanAs(obj, view, t, true, if (t == .html) raw else null);
            }
        } else {
            try p.scanAs(obj, view, t, true, raw);
        }
        // Whole-file hashes report after the object's raw body pass and container members
        // (P6.26, #113).
        if (hash_hit) |sig| {
            return p.found(.{ .kind = .file_hash, .sig = sig, .start = 0, .end = view.len, .type = t, .bytes = view });
        }
    }

    /// Match `view` as an object of type `t`, then its children. `rescan` allows one
    /// HandlerType re-scan, which replaces this type's children with the handler's. `raw` is
    /// the fused raw pass, for the first type only: a re-scan runs over the resident view.
    fn scanAs(p: *Pipeline, obj: *container.Object, view: []const u8, t: types.ClType, rescan: bool, raw: ?*Raw) Error!void {
        var handler: ?types.ClType = null;
        try p.matchAs(view, t, t, &handler, raw);
        if (handler) |h| if (rescan) return p.scanAs(obj, view, h, false, null);
        // A GIF with an HTML magic anywhere in it is scanned as HTML too, after its raw match.
        // Its owner type stays `.gif` so a HandlerType:CL_TYPE_GIF signature matching the HTML
        // forms alerts (P6.28, #115).
        if (t == .gif and if (raw) |r| r.html_on else p.engine.htmlIn(view)) {
            var html_handler: ?types.ClType = null;
            try p.matchAs(view, .html, .gif, &html_handler, raw);
            if (html_handler) |h| if (rescan) return p.scanAs(obj, view, h, false, null);
        }
        return p.children(obj, view, t);
    }

    fn matchAs(p: *Pipeline, view: []const u8, t: types.ClType, owner: types.ClType, handler: *?types.ClType, raw: ?*Raw) Error!void {
        const w = &p.walker;
        const d = p.tracker.depth;
        if (t == .html) {
            // Never matched raw: its forms with target 3, its data URIs as children, its
            // JavaScript file with target 3 and as a text child. Forms made here go back to
            // scratch when they have been matched, before the object's siblings or a second
            // pass; the fused loop's live in the object's frame.
            const forms_mark = p.scratch.mark();
            defer p.scratch.release(forms_mark);
            var own: Forms = undefined;
            const forms: *Forms = if (raw != null and raw.?.html_on) &raw.?.html else f: {
                own.start(p, view.len);
                own.feed(view);
                own.end();
                break :f &own;
            };
            defer if (forms == &own) own.deinit();
            const u = forms.use();
            try p.body(u.nocomment, 3, .{ .size = u.nocomment.len }, t, owner, handler, .html_nocomment);
            try p.body(u.notags, 3, .{ .size = u.notags.len }, t, owner, handler, .html_notags);
            const ends = forms.durl_ends.items();
            // Children past the depth are not scanned: say so rather than pass them as clean.
            if (d >= layerscan.max_depth and (ends.len > 0 or u.js.len > 0)) p.tracker.note(.recursion);
            if (d < layerscan.max_depth and ends.len > 0) {
                p.frames[d].child_type = .html;
                var start: usize = 0;
                for (ends, 0..) |end, i| {
                    var name_buf: [32]u8 = undefined;
                    const name = std.fmt.bufPrint(&name_buf, "data/{d}", .{i}) catch unreachable;
                    // A data URI file the forms could not keep whole is not there to scan.
                    if (end > u.durls.len) break;
                    try w.child(name, .{ .memory = u.durls[start..end] }, .member);
                    start = end;
                }
            }
            if (u.js.len > 0) {
                try p.body(u.js, 3, .{ .size = u.js.len }, t, owner, handler, .html_js);
                if (d < layerscan.max_depth) {
                    p.frames[d].child_type = .html;
                    p.next = .js_text;
                    defer p.next = .object;
                    try w.child("javascript", .{ .memory = u.js }, .script);
                }
            }
            return;
        }
        if (ftm.isText(t)) {
            try p.rawBody(view, 0, .{ .size = view.len }, t, owner, handler, raw);
            if (raw) |r| if (r.text_on) {
                const form = r.text.form(p) orelse return;
                return p.body(form, 7, .{ .size = form.len }, t, owner, handler, .text_norm);
            };
            const a = p.scratch.allocator();
            // The form is the last allocation when it has been matched, so it goes back then.
            const out = a.alloc(u8, view.len) catch {
                p.tracker.note(.memory);
                return;
            };
            defer a.free(out);
            const n = layerscan.normalizeTextInto(view, out);
            return p.body(out[0..n], 7, .{ .size = n }, t, owner, handler, .text_norm);
        }
        if (raw) |r| if (r.matching) {
            // The fused loop parsed the executable's headers before the feed.
            if (t == .msexe) try p.peHashes(view, t);
            return p.rawBody(view, 0, .{ .size = view.len }, t, owner, handler, r);
        };
        const target = layerscan.targetOf(t);
        const info = layerscan.objectInfo(p.io, p.exe, t, view);
        if (t == .msexe) try p.peHashes(view, t);
        return p.body(view, target, info, t, owner, handler, .raw);
    }

    /// The raw body pass: the fused loop's, finished now, or one over the view.
    fn rawBody(p: *Pipeline, view: []const u8, target: u8, info: vm.FileInfo, t: types.ClType, owner: types.ClType, handler: *?types.ClType, raw: ?*Raw) Error!void {
        const r = raw orelse return p.body(view, target, info, t, owner, handler, .raw);
        if (!r.matching) return p.body(view, target, info, t, owner, handler, .raw);
        return p.judge(r.finish(p), view, t, owner, handler, .raw);
    }

    /// Section (.mdb/.msb) and import (.imp) hashes, for a PE whose headers libclamav reads.
    fn peHashes(p: *Pipeline, view: []const u8, t: types.ClType) Error!void {
        const info = pe.parse(p.io, .{ .memory = view }, p.exe.pe_sections) catch return;
        if (info.matchBroken()) return;
        var block: [0]u8 = .{};
        switch (hashscan.scanPe(p.io, &p.engine.hashes, .{ .memory = view }, &info, &block)) {
            .infected => |sig| {
                const span = p.peHashSpan(view, &info, sig);
                return p.found(.{ .kind = span.kind, .sig = sig, .start = span.start, .end = span.end, .type = t, .bytes = view });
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

    /// The body stage over one form of the object, run now. A HandlerType signature for
    /// another type is recorded in `handler` instead of alerting.
    fn body(p: *Pipeline, data: []const u8, target: u8, info: vm.FileInfo, t: types.ClType, owner: types.ClType, handler: *?types.ClType, stream: result_mod.Stream) Error!void {
        if (data.len < limits.min_scan_size) return;
        var budget: vm.Budget = .{};
        const file: bodyscan.File = .{ .info = info, .target = target, .container = p.frames[p.tracker.depth].container };
        p.beginPass();
        const v = bodyscan.scanBufferScratch(&p.engine.body, data, file, &budget, &p.tracker, &p.state, .auto, null, p.body_scratch);
        p.endPass();
        return p.judge(v, data, t, owner, handler, stream);
    }

    /// Take the bodyscan scratch and a fresh logical state for one body pass.
    fn beginPass(p: *Pipeline) void {
        std.debug.assert(!p.busy);
        p.busy = true;
        p.state.reset();
        p.state.regex_scratch = if (p.regex) |*rs| rs else null;
    }

    fn endPass(p: *Pipeline) void {
        std.debug.assert(p.busy);
        p.busy = false;
    }

    /// What a body pass's verdict over `bytes` means for the scan.
    fn judge(p: *Pipeline, verdict: anyerror!bodyscan.Verdict, bytes: []const u8, t: types.ClType, owner: types.ClType, handler: *?types.ClType, stream: result_mod.Stream) Error!void {
        // The body stage returns no error today; one would be a limit here, never a clean.
        const v = verdict catch {
            p.tracker.note(.logical_state);
            return p.limited(.logical_state, t, stream);
        };
        switch (v) {
            .clean => {},
            .limited => |ev| return p.limited(ev, t, stream),
            .infected => |det| switch (p.engine.handlerAction(det.sig, t, owner)) {
                .alert => {
                    const kind: result_mod.Kind = if (p.isLogical(det.sig)) .logical else .body;
                    return p.found(.{ .kind = kind, .sig = det.sig, .start = det.start, .end = det.end, .type = t, .stream = stream, .bytes = bytes });
                },
                .rescan => |h| {
                    if (handler.* == null) handler.* = h;
                    return;
                },
                .suppress => return,
            },
        }
    }

    fn isLogical(p: *const Pipeline, sig: u32) bool {
        const table = p.engine.body.ldb orelse return false;
        for (table.records) |r| if (r.sig == sig) return true;
        return false;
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
        // The object's own passes have all ended.
        p.probe.walks += 1;
        std.debug.assert(!p.busy);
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
    // The visitor: the raw pass of the object being fed, extracted scripts, and notices.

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
        p.probe.feeds += 1;
        if (p.busy) {
            // A body pass runs only for the object the fused loop is feeding.
            p.probe.busy_feeds += 1;
            std.debug.assert(p.raw != null and p.raw.?.obj == obj);
        }
        if (p.raw) |r| if (r.obj == obj) return r.data(p, bytes);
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
            // The record was parsed from the container's view: if a cut made any of it zero,
            // the record may be the zeros'.
            .found => |sig| if (p.zeroedUnder(.{ .kind = .container_meta, .sig = sig, .type = frame.child_type, .bytes = frame.view })) blk: {
                p.tracker.note(.file_changed);
                break :blk .{ .verdict = .limited, .limit = .file_changed, .type = frame.child_type, .path = n.path, .depth = d };
            } else if (p.isAllowlisted(d))
                return
            else
                .{ .verdict = .found, .kind = .container_meta, .sig = sig, .type = frame.child_type, .path = n.path, .depth = d },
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
    try testing.expectEqualStrings("Diff.Scan.Ignored.Raw", r.nameText());
    try testing.expectEqual(result_mod.Kind.body, r.kind);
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

test "large known-size tar.gz scans through a stream without spilling, keeping cdb size pins and detections (#124)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    // Build a 10 MiB ustar tar containing 20 x 512 KiB clean members + an EICAR member, then
    // wrap it in a single-member stored-block gzip stream with an exact RFC 1952 ISIZE trailer.
    const member_count: usize = 20;
    const member_len: usize = 512 * 1024;
    const eicar = builtin_rules.eicar;
    const eicar_padded = (eicar.len + 511) & ~@as(usize, 511);
    const tar_len: usize = member_count * (512 + member_len) + 512 + eicar_padded + 1024;

    const tar_buf = try gpa.alloc(u8, tar_len);
    defer gpa.free(tar_buf);
    @memset(tar_buf, 0);
    var tar_off: usize = 0;
    for (0..member_count) |i| {
        var name_buf: [32]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "part-{d:0>2}.bin", .{i}) catch unreachable;
        tarHeader(tar_buf[tar_off..][0..512], name, member_len);
        @memset(tar_buf[tar_off + 512 ..][0..member_len], 'A');
        tar_off += 512 + member_len;
    }
    tarHeader(tar_buf[tar_off..][0..512], "eicar.com", eicar.len);
    @memcpy(tar_buf[tar_off + 512 ..][0..eicar.len], eicar);

    // Valid RFC 1952 gzip wrapping stored deflate blocks (10 MiB compresses cleanly in microseconds).
    const max_block: usize = 65535;
    const n_blocks = (tar_len + max_block - 1) / max_block;
    const gz = try gpa.alloc(u8, 10 + n_blocks * 5 + tar_len + 8);
    defer gpa.free(gz);
    @memcpy(gz[0..10], &[_]u8{ 0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3 });
    var pos: usize = 10;
    var off: usize = 0;
    var crc = std.hash.Crc32.init();
    crc.update(tar_buf);
    while (off < tar_len) {
        const chunk = @min(max_block, tar_len - off);
        const last: u8 = if (off + chunk == tar_len) 1 else 0;
        gz[pos] = last;
        std.mem.writeInt(u16, gz[pos + 1 ..][0..2], @intCast(chunk), .little);
        std.mem.writeInt(u16, gz[pos + 3 ..][0..2], ~@as(u16, @intCast(chunk)), .little);
        pos += 5;
        @memcpy(gz[pos..][0..chunk], tar_buf[off..][0..chunk]);
        pos += chunk;
        off += chunk;
    }
    std.mem.writeInt(u32, gz[pos..][0..4], crc.final(), .little);
    std.mem.writeInt(u32, gz[pos + 4 ..][0..4], @intCast(tar_len), .little);

    // 1. EICAR inside the 10 MiB tar.gz is detected with ZERO spill files created.
    {
        var engine = try testEngine(tmp.dir, "targz_eicar.zavdb", true, &.{});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        p.spill_dir = tmp.dir;
        const spills_before = @import("source.zig").Spill.counts.created.load(.monotonic);
        const r = p.scanSource(.{ .memory = gz }, "big.tar.gz");
        const spills_after = @import("source.zig").Spill.counts.created.load(.monotonic);
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqualStrings("big.tar.gz/big.tar/eicar.com", r.pathText());
        try testing.expectEqual(@as(u32, 0), p.walker.spills);
        try testing.expectEqual(spills_before, spills_after);
    }

    // 2. `.cdb` container-size pin on the 10 MiB tar.gz matches without spilling or raising container_size_unknown.
    {
        var cdb_line_buf: [160]u8 = undefined;
        const cdb_line = std.fmt.bufPrint(&cdb_line_buf, "Big.TarGz.Cdb:CL_TYPE_POSIX_TAR:{d}:^eicar\\.com$:*:*:*:*:*:*\n", .{tar_len}) catch unreachable;
        var engine = try testEngine(tmp.dir, "targz_cdb.zavdb", false, &.{.{ "t.cdb", cdb_line }});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        p.spill_dir = tmp.dir;
        const spills_before = @import("source.zig").Spill.counts.created.load(.monotonic);
        const r = p.scanSource(.{ .memory = gz }, "big.tar.gz");
        const spills_after = @import("source.zig").Spill.counts.created.load(.monotonic);
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqualStrings("Big.TarGz.Cdb", r.nameText());
        try testing.expectEqual(result_mod.Kind.container_meta, r.kind);
        try testing.expect(!r.hasEvent(.container_size_unknown));
        try testing.expectEqual(@as(u32, 0), p.walker.spills);
        try testing.expectEqual(spills_before, spills_after);
    }

    // 3. Compare known-size streaming (0 spills) against unknown-size spill (1 spill) on the
    //    same 10 MiB tar.gz payload and verify identical verdicts.
    {
        var engine = try testEngine(tmp.dir, "targz_cmp.zavdb", true, &.{});
        defer engine.close(gpa);
        const p = try Pipeline.init(gpa, io, &engine);
        defer p.deinit();
        p.spill_dir = tmp.dir;

        const t0 = Io.Clock.awake.now(io);
        const streamed = p.scanSource(.{ .memory = gz }, "big.tar.gz");
        const stream_us: u64 = @intCast(@divTrunc(t0.durationTo(Io.Clock.awake.now(io)).nanoseconds, 1000));
        try testing.expectEqual(result_mod.Verdict.found, streamed.verdict);
        try testing.expectEqual(@as(u32, 0), p.walker.spills);

        // Zero ISIZE to simulate the pre-#124 unknown-size spill path.
        const saved_isize = gz[gz.len - 4 ..][0..4].*;
        defer gz[gz.len - 4 ..][0..4].* = saved_isize;
        @memset(gz[gz.len - 4 ..][0..4], 0);

        const t1 = Io.Clock.awake.now(io);
        const spilled = p.scanSource(.{ .memory = gz }, "big.tar.gz");
        const spill_us: u64 = @intCast(@divTrunc(t1.durationTo(Io.Clock.awake.now(io)).nanoseconds, 1000));
        try testing.expectEqual(result_mod.Verdict.found, spilled.verdict);
        try testing.expectEqualStrings(streamed.pathText(), spilled.pathText());
        try testing.expectEqual(@as(u32, 1), p.walker.spills);
        std.debug.print("tar.gz 10 MiB: stream={d}us (0 spills, 0 spill bytes) vs spill={d}us (1 spill, {d} spill bytes)\n", .{ stream_us, spill_us, tar_len });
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

    // Objects are scanned to layerscan.max_depth; the children of one there are not, and that is an event.
    {
        const at_max = try nestedZips(gpa, "eicar.com", eicar, layerscan.max_depth);
        defer gpa.free(at_max);
        const r = p.scanSource(.{ .memory = at_max }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.found, r.verdict);
        try testing.expectEqual(layerscan.max_depth, r.depth);
        try testing.expect(!r.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, at_max, "z.zip"));
        const past_max = try nestedZips(gpa, "eicar.com", eicar, layerscan.max_depth + 1);
        defer gpa.free(past_max);
        const deep = p.scanSource(.{ .memory = past_max }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.clean, deep.verdict);
        try testing.expect(deep.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, past_max, "z.zip"));
    }
    // The same for an HTML page there: its data URIs and its JavaScript file are not scanned.
    for ([_]struct { html: []const u8, shallow: usize, found: bool }{
        // A data URI is a mail file whose attachment is a level below it.
        .{ .html = "<html><body><a href=\"data:application/octet-stream;base64," ++ eicar_b64 ++ "\">x</a></body></html>", .shallow = layerscan.max_depth - 2, .found = true },
        .{ .html = "<html><script>var a = 1;</script></html>", .shallow = layerscan.max_depth - 1, .found = false },
    }) |case| {
        const html = case.html;
        const shallow = try nestedZips(gpa, "p.html", html, case.shallow);
        defer gpa.free(shallow);
        const above = p.scanSource(.{ .memory = shallow }, "z.zip");
        try testing.expect(!above.hasEvent(.recursion));
        try testing.expectEqual(case.found, above.verdict == .found);
        const at_max = try nestedZips(gpa, "p.html", html, layerscan.max_depth);
        defer gpa.free(at_max);
        const r = p.scanSource(.{ .memory = at_max }, "z.zip");
        try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
        try testing.expect(r.hasEvent(.recursion));
        try testing.expect(try sameVerdict(scanner, &engine, p, at_max, "z.zip"));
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

// -----------------------------------------------------------------------------------------------
// The fused loop against the seal-time reference

/// The fused pipeline's result for `bytes` at each feed block size in `feeds`, against the
/// seal-time reference's (`Pipeline.fused` off), byte for byte. False with the first
/// difference printed.
fn sameResults(fused: *Pipeline, seal: *Pipeline, bytes: []const u8, name: []const u8, feeds: []const usize) !bool {
    const want = seal.scanSource(.{ .memory = bytes }, name);
    for (feeds) |n| {
        fused.feed_block = n;
        const got = fused.scanSource(.{ .memory = bytes }, name);
        if (std.mem.eql(u8, std.mem.asBytes(&want), std.mem.asBytes(&got))) continue;
        std.debug.print("{s}, feed {d}: seal {t} {s} {d}..{d} events {x} at {s}; fused {t} {s} {d}..{d} events {x} at {s}\n", .{
            name,       n,           want.verdict,    want.nameText(), want.offset,
            want.end,   want.events, want.pathText(), got.verdict,     got.nameText(),
            got.offset, got.end,     got.events,      got.pathText(),
        });
        return false;
    }
    return true;
}

const Sample = struct { name: []const u8, bytes: []const u8 };

/// Seeded bytes no signature of the fused tests holds, with `marks` (offset, bytes) written over them.
fn filler(a: std.mem.Allocator, len: usize, seed: u64, marks: []const struct { usize, []const u8 }) ![]u8 {
    const out = try a.alloc(u8, len);
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(out);
    const head = "ZAVMIX\x00\x01";
    @memcpy(out[0..@min(len, head.len)], head[0..@min(len, head.len)]);
    for (marks) |m| @memcpy(out[m[0]..][0..m[1].len], m[1]);
    return out;
}

/// `len` bytes of words and spaces, with `marks` written over them.
fn words(a: std.mem.Allocator, prefix: []const u8, len: usize, suffix: []const u8, marks: []const struct { usize, []const u8 }) ![]u8 {
    const out = try a.alloc(u8, prefix.len + len + suffix.len);
    @memcpy(out[0..prefix.len], prefix);
    for (out[prefix.len..][0..len], 0..) |*b, i| b.* = if (i % 9 == 8) ' ' else if (i % 61 == 60) '\n' else 'a' + @as(u8, @intCast(i % 23));
    @memcpy(out[prefix.len + len ..], suffix);
    for (marks) |m| @memcpy(out[m[0]..][0..m[1].len], m[1]);
    return out;
}

const fused_body = "ZAVFUSED";
const fused_eicar_head = builtin_rules.eicar[0..24];

/// Objects for the fused loop: sizes on both sides of the 64 KiB sub-blocks, and body,
/// logical, PCRE and EICAR matches that start on, end on and straddle them, as files of their
/// own, as text, HTML, a GIF holding HTML, and inside archives.
fn fusedMix(a: std.mem.Allocator) ![]Sample {
    var out: std.ArrayList(Sample) = .empty;
    const sb = bodyscan.sub_block;
    for ([_]usize{ 6, 100, 4096, sb - 1, sb, sb + 1, 2 * sb - 1, 2 * sb, 2 * sb + 1, 200_000 }, 0..) |len, i| {
        try out.append(a, .{ .name = "plain.bin", .bytes = try filler(a, len, i, &.{}) });
    }
    for ([_]usize{ sb - 1, sb, 2 * sb - 1, sb - fused_body.len, 2 * sb - fused_body.len }, 0..) |at, i| {
        try out.append(a, .{ .name = "body.bin", .bytes = try filler(a, 200_000, 100 + i, &.{.{ at, fused_body }}) });
        try out.append(a, .{ .name = "eicar.bin", .bytes = try filler(a, 200_000, 200 + i, &.{.{ at, builtin_rules.eicar }}) });
    }
    // Logical: both subsigs, each across a boundary; one alone is clean.
    try out.append(a, .{ .name = "ldb.bin", .bytes = try filler(a, 200_000, 300, &.{ .{ sb - 3, "ZAVLOGA" }, .{ 2 * sb - 2, "ZAVLOGB" } }) });
    try out.append(a, .{ .name = "ldb-half.bin", .bytes = try filler(a, 200_000, 301, &.{.{ 2 * sb - 2, "ZAVLOGB" }}) });
    // PCRE: the trigger before a boundary, the regex match over it.
    try out.append(a, .{ .name = "pcre.bin", .bytes = try filler(a, 200_000, 302, &.{.{ sb - 5, "ZAVPCRE4242X" }}) });
    try out.append(a, .{ .name = "eicar.com", .bytes = builtin_rules.eicar });
    // Text: the target 7 form's match straddles a boundary in the raw bytes.
    try out.append(a, .{ .name = "t.txt", .bytes = try words(a, "", 140_000, "\n", &.{.{ sb - 6, "ZAV TEXT\t\t\r\n PROBE" }}) });
    try out.append(a, .{ .name = "clean.txt", .bytes = try words(a, "", 140_000, "\n", &.{}) });
    // HTML: a probe past two sub-blocks, a script, and a data URI holding EICAR.
    const html_tail = "<script>var zavjs = 1;</script><a href=\"data:application/octet-stream;base64," ++ eicar_b64 ++ "\">x</a> ZAVHTMLPROBE</body></html>";
    try out.append(a, .{ .name = "p.html", .bytes = try words(a, "<html><body>", 140_000, html_tail, &.{}) });
    try out.append(a, .{ .name = "durl.html", .bytes = try words(a, "<html><body>", 70_000, "<a href=\"data:application/octet-stream;base64," ++ eicar_b64 ++ "\">x</a></body></html>", &.{}) });
    try out.append(a, .{ .name = "plain.html", .bytes = try words(a, "<html><body>", 140_000, "</body></html>", &.{.{ sb + 5, "<b>ZAVHTMLPROBE</b>" }}) });
    // A GIF holding HTML past the first sub-block, matched raw and as HTML.
    const gif_html = "<html><body>ZAVHTMLPROBE hi</body></html>";
    const gif = try a.alloc(u8, 70_000 + gif_html.len);
    @memset(gif, 0);
    @memcpy(gif[0..6], "GIF89a");
    @memcpy(gif[70_000..], gif_html);
    try out.append(a, .{ .name = "x.gif", .bytes = gif });
    // Archives: a zip of several of the above, a gzip, and three nested zips.
    const zip = try storedZip(a, &.{ .{ "a.bin", out.items[10].bytes }, .{ "t.txt", out.items[24].bytes }, .{ "p.html", out.items[26].bytes } });
    try out.append(a, .{ .name = "mix.zip", .bytes = zip });
    try out.append(a, .{ .name = "b.bin.gz", .bytes = try gzipStored(a, out.items[16].bytes) });
    try out.append(a, .{ .name = "n.zip", .bytes = try nestedZips(a, "e.bin", out.items[13].bytes, 3) });
    try out.append(a, .{ .name = "eicar.zip", .bytes = try storedZip(a, &.{ .{ "clean.bin", out.items[0].bytes }, .{ "eicar.com", builtin_rules.eicar } }) });
    return out.toOwnedSlice(a);
}

test "the fused loop gives the seal-time result byte for byte, at any feed block size" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const mix = try fusedMix(a);
    // A file hash for an object a body signature also matches, past its first sub-block.
    const hashed = try filler(a, 140_000, 400, &.{.{ bodyscan.sub_block - 1, fused_body }});
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(hashed, &md5, .{});
    const hdb = try std.fmt.allocPrint(a, "{s}:{d}:Test.Fused.Hash\n", .{ std.fmt.bytesToHex(md5, .lower), hashed.len });
    const ndb = try std.fmt.allocPrint(a, "Test.Fused.Body:0:*:{x}\nTest.Fused.Eicar:0:*:{x}\nTest.Fused.Html:3:*:{x}\nTest.Fused.Text:7:*:{x}\n", .{ fused_body, fused_eicar_head, "zavhtmlprobe", "zav text probe" });
    const ldb = "Test.Fused.Ldb;Engine:51-255,Target:0;0&1;5a41564c4f4741;5a41564c4f4742\n" ++
        "Test.Fused.Pcre;Engine:81-255,Target:0;0&1;5a4156504352;0/ZAVPCRE[0-9]+X/\n";
    const ftm_lines = "0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GIF\n1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
    const sets = [_][]const [2][]const u8{
        &.{},
        &.{ .{ "t.ndb", ndb }, .{ "t.ldb", ldb }, .{ "t.hdb", hdb } },
        &.{ .{ "t.ndb", ndb }, .{ "t.ldb", ldb }, .{ "t.hdb", hdb }, .{ "t.ftm", ftm_lines } },
    };
    const lim: limits.Limits = .{ .max_scan_time_ms = 0 };
    var compared: usize = 0;
    var differences: usize = 0;
    var found: usize = 0;
    for (sets, 0..) |set, n| {
        var name_buf: [16]u8 = undefined;
        var engine = try testEngine(tmp.dir, try std.fmt.bufPrint(&name_buf, "f{d}.zavdb", .{n}), true, set);
        defer engine.close(gpa);
        const fused = try Pipeline.init(gpa, io, &engine);
        defer fused.deinit();
        const seal = try Pipeline.init(gpa, io, &engine);
        defer seal.deinit();
        for ([_]*Pipeline{ fused, seal }) |q| {
            q.limits = lim;
            q.spill_dir = tmp.dir;
        }
        seal.fused = false;
        // The mix at every feed size, a byte at a time included; the fixtures at a few.
        const all_feeds = [_]usize{ container.block_len, 1, 4093, std.math.maxInt(usize) };
        for (mix) |s| {
            compared += 1;
            if (!try sameResults(fused, seal, s.bytes, s.name, &all_feeds)) differences += 1;
            if (seal.scanSource(.{ .memory = s.bytes }, s.name).verdict == .found) found += 1;
        }
        compared += 1;
        if (!try sameResults(fused, seal, hashed, "hashed.bin", &all_feeds)) differences += 1;
        const feeds = [_]usize{ container.block_len, 4093, std.math.maxInt(usize) };
        for (fixtures.archives) |x| {
            compared += 1;
            if (!try sameResults(fused, seal, x.bytes, x.name, &feeds)) differences += 1;
        }
        for (fixtures.exes) |x| {
            compared += 1;
            if (!try sameResults(fused, seal, x.bytes, x.name, &feeds)) differences += 1;
        }
        for (doc_fixtures.docs) |x| {
            compared += 1;
            if (!try sameResults(fused, seal, x.bytes, x.name, &feeds)) differences += 1;
        }
        inline for (.{ "gzip", "bzip2", "xz", "lzma", "zstd", "bomb", "lzfse" }) |group| {
            for (@field(fixtures, group ++ "_vectors")) |v| {
                compared += 1;
                if (!try sameResults(fused, seal, v.compressed, group ++ ".bin", &feeds)) differences += 1;
            }
        }
        if (n != 1) continue;
        // The mix finds what it was built to, where it was put.
        fused.feed_block = container.block_len;
        const sb = bodyscan.sub_block;
        for ([_]struct { usize, []const u8, result_mod.Kind, result_mod.Stream, ?u64 }{
            .{ 10, "Test.Fused.Body", .body, .raw, sb - 1 },
            .{ 11, "Test.Fused.Eicar", .body, .raw, sb - 1 },
            .{ 12, "Test.Fused.Body", .body, .raw, sb },
            .{ 14, "Test.Fused.Body", .body, .raw, 2 * sb - 1 },
            .{ 20, "Test.Fused.Ldb", .logical, .raw, null },
            .{ 22, "Test.Fused.Pcre", .logical, .raw, null },
            .{ 23, "Test.Fused.Eicar", .body, .raw, 0 },
            .{ 24, "Test.Fused.Text", .body, .text_norm, null },
            .{ 26, "Test.Fused.Html", .body, .html_nocomment, null },
            .{ 27, "Test.Fused.Eicar", .body, .raw, 0 },
        }) |want| {
            const r = fused.scanSource(.{ .memory = mix[want[0]].bytes }, mix[want[0]].name);
            testing.expectEqualStrings(want[1], r.nameText()) catch |err| {
                std.debug.print("mix {d} ({s}): {s}\n", .{ want[0], mix[want[0]].name, r.pathText() });
                return err;
            };
            try testing.expectEqual(want[2], r.kind);
            try testing.expectEqual(want[3], r.stream);
            if (want[4]) |at| try testing.expectEqual(at, r.offset);
        }
        try testing.expect(fused.scanSource(.{ .memory = mix[21].bytes }, "ldb-half.bin").verdict == .clean);
        const r = fused.scanSource(.{ .memory = hashed }, "hashed.bin");
        try testing.expectEqualStrings("Test.Fused.Body", r.nameText());
        try testing.expectEqual(result_mod.Kind.body, r.kind);
    }
    try testing.expect(compared > 3 * 150);
    try testing.expect(found > 40);
    try testing.expectEqual(@as(usize, 0), differences);
}

test "an HTML page at MaxHTMLNormalize is normalised whole, its forms spilled, the payload at its end found" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "big.zavdb", false, &.{.{ "t.ndb", "Test.Html.Tail:3:*:7a617670726f6265\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.spill_dir = tmp.dir;
    // 40 MiB: its nocomment form alone is more than half the worker's scratch.
    const size: usize = @intCast(p.limits.max_html_normalize);
    try testing.expect(2 * size > scratch_mod.default_reservation);
    const page = try gpa.alloc(u8, size);
    defer gpa.free(page);
    const head = "<html><body>";
    const tail = " ZAVPROBE</body></html>";
    @memcpy(page[0..head.len], head);
    for (page[head.len .. size - tail.len], head.len..) |*b, i| b.* = if (i % 8 == 7) ' ' else 'w';
    @memcpy(page[size - tail.len ..], tail);
    const r = p.scanSource(.{ .memory = page }, "big.html");
    try testing.expect(!r.hasEvent(.memory));
    try testing.expect(!r.hasEvent(.html_normalize));
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expectEqualStrings("Test.Html.Tail", r.nameText());
    try testing.expectEqual(result_mod.Stream.html_nocomment, r.stream);
    // Its notags form is over MaxHTMLNoTags: kept to a byte past it, and not matched.
    try testing.expect(r.hasEvent(.html_notags));
    // A byte more, and the payload's last byte past the cut: not found, and said so.
    const longer = try gpa.alloc(u8, size + 1);
    defer gpa.free(longer);
    @memcpy(longer[0..size], page);
    @memset(longer[size - tail.len ..], ' ');
    @memcpy(longer[size - 7 ..], "ZAVPROBE");
    const cut = p.scanSource(.{ .memory = longer }, "big.html");
    try testing.expectEqual(result_mod.Verdict.clean, cut.verdict);
    try testing.expect(cut.hasEvent(.html_normalize));
}

test "the matcher runs for one object at a time, never while children are walked" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "busy.zavdb", true, &.{.{ "t.ndb", "Test.Busy.Body:0:*:5a41564255535950524f4245\n" }});
    defer engine.close(gpa);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    // Three levels of members over several sub-blocks each.
    const inner = try filler(a, 3 * bodyscan.sub_block, 7, &.{});
    const mid = try storedZip(a, &.{ .{ "a.bin", try filler(a, 200_000, 8, &.{}) }, .{ "inner.bin", inner } });
    const outer = try storedZip(a, &.{ .{ "b.bin", try filler(a, 150_000, 9, &.{}) }, .{ "mid.zip", mid }, .{ "t.txt", try words(a, "", 100_000, "\n", &.{}) } });
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    const r = p.scanSource(.{ .memory = outer }, "o.zip");
    try testing.expectEqual(result_mod.Verdict.clean, r.verdict);
    // Set while each object's raw pass was fed, clear before each walk (asserted), clear at
    // the end.
    try testing.expect(p.probe.busy_feeds > 0);
    try testing.expectEqual(@as(u64, 2), p.probe.walks);
    try testing.expect(!p.busy);
    // A detection ends the walk with the flag clear too.
    const hit = try storedZip(a, &.{ .{ "b.bin", try filler(a, 150_000, 9, &.{}) }, .{ "p.bin", try filler(a, 150_000, 10, &.{.{ bodyscan.sub_block - 3, "ZAVBUSYPROBE" }}) } });
    try testing.expectEqualStrings("Test.Busy.Body", p.scanSource(.{ .memory = hit }, "h.zip").nameText());
    try testing.expect(!p.busy);
    // The seal-time path runs its passes after the feed: never busy while a block is fed.
    p.fused = false;
    _ = p.scanSource(.{ .memory = outer }, "o.zip");
    try testing.expect(p.probe.feeds > 0);
    try testing.expectEqual(@as(u64, 0), p.probe.busy_feeds);
    try testing.expectEqual(@as(u64, 2), p.probe.walks);
    try testing.expect(!p.busy);
}

test "body reports before file hash, and an allowlisted object drops its unfinished pass with no events" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    // Under libclamav's reporting order (P6.26, #113), raw body reports before whole-file hash;
    // an allowlisted file drops its unfinished fused body pass before `finish` notes any limits.
    const data = try filler(a, 3 * bodyscan.sub_block + 17, 11, &.{ .{ 100, fused_body }, .{ 200, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" } });
    const pcre = try filler(a, 2 * bodyscan.sub_block + 5, 12, &.{.{ 200, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }});
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(data, &md5, .{});
    var md5_pcre: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(pcre, &md5_pcre, .{});
    const hdb = try std.fmt.allocPrint(a, "{s}:{d}:Test.Fused.Hash\n{s}:{d}:Test.Fused.HashPcre\n", .{ std.fmt.bytesToHex(md5, .lower), data.len, std.fmt.bytesToHex(md5_pcre, .lower), pcre.len });
    const fp = try std.fmt.allocPrint(a, "{s}:{d}:Allow.Pcre\n", .{ std.fmt.bytesToHex(md5_pcre, .lower), pcre.len });
    const ndb = try std.fmt.allocPrint(a, "Test.Fused.Body:0:*:{x}\n", .{fused_body});
    const ldb = "Test.Pcre;Engine:81-255,Target:0;0&1;6161;0/[ab]*[ab]*[ab]*c/\n";
    var engine = try testEngine(tmp.dir, "hb.zavdb", false, &.{ .{ "t.hdb", hdb }, .{ "t.fp", fp }, .{ "t.ndb", ndb }, .{ "t.ldb", ldb } });
    defer engine.close(gpa);
    const fused = try Pipeline.init(gpa, io, &engine);
    defer fused.deinit();
    const seal = try Pipeline.init(gpa, io, &engine);
    defer seal.deinit();
    seal.fused = false;
    for ([_]*Pipeline{ fused, seal }) |q| {
        q.limits = .{ .max_scan_time_ms = 0 };
        q.regex.?.setStepBudget(1);
    }
    const r = fused.scanSource(.{ .memory = data }, "h.bin");
    try testing.expectEqual(result_mod.Kind.body, r.kind);
    try testing.expectEqualStrings("Test.Fused.Body", r.nameText());
    try testing.expectEqual(@as(u64, 100), r.offset);
    try testing.expectEqual(@as(u32, 0), r.events);
    try testing.expect(try sameResults(fused, seal, data, "h.bin", &.{ container.block_len, 1000, std.math.maxInt(usize) }));
    const hp = fused.scanSource(.{ .memory = pcre }, "p.bin");
    try testing.expectEqual(result_mod.Verdict.clean, hp.verdict);
    try testing.expectEqual(@as(u32, 0), hp.events);
    try testing.expect(try sameResults(fused, seal, pcre, "p.bin", &.{ container.block_len, 1000 }));
    // Without the body match or allowlist, the PCRE limit decides.
    var other = try a.dupe(u8, data);
    other[other.len - 1] ^= 1;
    @memset(other[100..][0..fused_body.len], 'q');
    const limited_r = fused.scanSource(.{ .memory = other }, "h.bin");
    try testing.expectEqual(result_mod.Verdict.limited, limited_r.verdict);
    try testing.expectEqual(@as(?limits.Event, .regex_steps), limited_r.limitEvent());
    try testing.expect(try sameResults(fused, seal, other, "h.bin", &.{ container.block_len, 1000 }));
}

/// A directory no spill can be made in: deleted while open. Skips the test on a host that
/// does not delete an open directory.
fn goneDir(tmp: *std.testing.TmpDir) !Io.Dir {
    const io = testing.io;
    try tmp.dir.createDir(io, "gone", .default_dir);
    const gone = try tmp.dir.openDir(io, "gone", .{});
    errdefer gone.close(io);
    tmp.dir.deleteDir(io, "gone") catch return error.SkipZigTest;
    if (@import("source.zig").Spill.create(io, gone)) |created| {
        var s = created;
        s.close(io);
        return error.SkipZigTest;
    } else |_| {}
    return gone;
}

test "a text or HTML form past form_reserve is spilled, or grown in scratch when it cannot spill, and matched whole" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const ndb = try std.fmt.allocPrint(a, "Test.Fused.Html:3:*:{x}\nTest.Fused.Text:7:*:{x}\n", .{ "zavhtmlprobe", "zav text probe" });
    var engine = try testEngine(tmp.dir, "big.zavdb", false, &.{.{ "t.ndb", ndb }});
    defer engine.close(gpa);
    const gone = try goneDir(&tmp);
    defer gone.close(io);
    const fused = try Pipeline.init(gpa, io, &engine);
    defer fused.deinit();
    const seal = try Pipeline.init(gpa, io, &engine);
    defer seal.deinit();
    seal.fused = false;
    // Three times form_reserve, each payload well past it: text through the normaliser's
    // block once the form is past its scratch, and an HTML page through its sinks.
    const n = 3 * form_reserve;
    const text = try words(a, "", n, "\n", &.{.{ n - 100, "ZAV TEXT\t\t\r\n PROBE" }});
    const page = try words(a, "<html><body>", n, " ZAVHTMLPROBE</body></html>", &.{});
    for ([_]Io.Dir{ tmp.dir, gone }) |dir| {
        for ([_]*Pipeline{ fused, seal }) |q| {
            q.limits = .{ .max_scan_time_ms = 0 };
            q.spill_dir = dir;
        }
        for ([_]struct { []const u8, []const u8, []const u8, result_mod.Stream }{
            .{ text, "t.txt", "Test.Fused.Text", .text_norm },
            .{ page, "p.html", "Test.Fused.Html", .html_nocomment },
        }) |c| {
            fused.feed_block = container.block_len;
            const r = fused.scanSource(.{ .memory = c[0] }, c[1]);
            try testing.expectEqualStrings(c[2], r.nameText());
            try testing.expectEqual(c[3], r.stream);
            try testing.expectEqual(@as(u32, 0), r.events);
            try testing.expect(try sameResults(fused, seal, c[0], c[1], &.{ container.block_len, 4093, std.math.maxInt(usize) }));
        }
    }
}

test "a page past MaxHTMLNormalize is cut, even when its normalisation ran out of memory first" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "cut.zavdb", false, &.{.{ "t.ndb", "Test.Html.Probe:3:*:7a617670726f6265\n" }});
    defer engine.close(gpa);
    const gone = try goneDir(&tmp);
    defer gone.close(io);
    const fused = try Pipeline.init(gpa, io, &engine);
    defer fused.deinit();
    const seal = try Pipeline.init(gpa, io, &engine);
    defer seal.deinit();
    seal.fused = false;
    // Each root has 192 KiB of scratch, and no spill can be made: the forms of a page past
    // 256 KiB stop with `memory` long before its last block, the one past the limit.
    const max: usize = 512 * 1024;
    for ([_]*Pipeline{ fused, seal }) |q| {
        q.limits = .{ .max_scan_time_ms = 0, .max_html_normalize = max };
        q.spill_dir = gone;
        _ = try q.scratch.allocator().alloc(u8, q.scratch.region.len - q.scratch.used() - 192 * 1024);
        q.base = q.scratch.used();
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const page = try words(arena.allocator(), "<html><body>", max + 1000, " ZAVPROBE</body></html>", &.{});
    fused.feed_block = container.block_len;
    const r = fused.scanSource(.{ .memory = page }, "p.html");
    try testing.expect(r.hasEvent(.memory));
    try testing.expect(r.hasEvent(.html_normalize));
    try testing.expect(try sameResults(fused, seal, page, "p.html", &.{ container.block_len, 4093, std.math.maxInt(usize) }));
}

test "an HTML page or a GIF decided before its forms are used raises nothing the forms ran into" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const page = try words(a, "<html><body>", 3000, "</body></html>", &.{});
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(page, &md5, .{});
    const hdb = try std.fmt.allocPrint(a, "{s}:{d}:Test.Probe.Hash\n", .{ std.fmt.bytesToHex(md5, .lower), page.len });
    const ndb = try std.fmt.allocPrint(a, "Test.Fused.Body:0:*:{x}\n", .{fused_body});
    const ftm_lines = "0:0:474946:GIF:CL_TYPE_ANY:CL_TYPE_GIF\n1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n";
    var engine = try testEngine(tmp.dir, "dec.zavdb", false, &.{ .{ "t.hdb", hdb }, .{ "t.ndb", ndb }, .{ "t.ftm", ftm_lines } });
    defer engine.close(gpa);
    // ASCII text matched raw in its first sub-block, re-typed to HTML past byte 1024.
    const late_html_tail = "<html><body>" ++ rep('w', 200) ++ "</body></html>";
    const late_html = try a.alloc(u8, 2000 + late_html_tail.len);
    @memset(late_html, 'a');
    @memcpy(late_html[100..][0..fused_body.len], fused_body);
    @memcpy(late_html[2000..], late_html_tail);
    // A GIF matched raw in its first sub-block, with HTML past it.
    const gif_html = "<html><body>" ++ rep('w', 200) ++ "</body></html>";
    const gif = try a.alloc(u8, 70_000 + gif_html.len);
    @memset(gif, 0);
    @memcpy(gif[0..6], "GIF89a");
    @memcpy(gif[100..][0..fused_body.len], fused_body);
    @memcpy(gif[70_000..], gif_html);
    try testing.expect(engine.htmlIn(gif));
    const fused = try Pipeline.init(gpa, io, &engine);
    defer fused.deinit();
    const seal = try Pipeline.init(gpa, io, &engine);
    defer seal.deinit();
    seal.fused = false;
    // Both forms are cut and their notags forms over the limit, were they used.
    for ([_]*Pipeline{ fused, seal }) |q| {
        q.limits = .{ .max_scan_time_ms = 0, .max_html_normalize = 64, .max_html_notags = 16 };
        q.spill_dir = tmp.dir;
    }
    const feeds = [_]usize{ container.block_len, 1000, std.math.maxInt(usize) };
    fused.feed_block = container.block_len;
    // An HTML page typed from its head is never matched against whole-file hashes (P6.26, #113).
    const html_head = fused.scanSource(.{ .memory = page }, "p.html");
    try testing.expectEqual(result_mod.Verdict.clean, html_head.verdict);
    try testing.expect(try sameResults(fused, seal, page, "p.html", &feeds));
    // Re-typed ASCII->HTML decided by raw pass raises no HTML form events.
    const late_raw = fused.scanSource(.{ .memory = late_html }, "late.txt");
    try testing.expectEqualStrings("Test.Fused.Body", late_raw.nameText());
    try testing.expectEqual(@as(u32, 0), late_raw.events);
    try testing.expect(try sameResults(fused, seal, late_html, "late.txt", &feeds));
    const raw = fused.scanSource(.{ .memory = gif }, "x.gif");
    try testing.expectEqualStrings("Test.Fused.Body", raw.nameText());
    try testing.expectEqual(@as(u32, 0), raw.events);
    try testing.expect(try sameResults(fused, seal, gif, "x.gif", &feeds));
    // Undecided, the same page and GIF have their forms used, and the limits noted.
    const other = try a.dupe(u8, page);
    other[20] = 'q';
    fused.feed_block = container.block_len;
    const used = fused.scanSource(.{ .memory = other }, "p.html");
    try testing.expectEqual(result_mod.Verdict.clean, used.verdict);
    try testing.expect(used.hasEvent(.html_normalize));
    try testing.expect(try sameResults(fused, seal, other, "p.html", &feeds));
    @memset(gif[100..][0..fused_body.len], 0);
    fused.feed_block = container.block_len;
    try testing.expect(fused.scanSource(.{ .memory = gif }, "x.gif").hasEvent(.html_normalize));
    try testing.expect(try sameResults(fused, seal, gif, "x.gif", &feeds));
}

/// A seam that truncates the file an object at `depth` is mapped from, once it is mapped and
/// before it is fed: a file cut under the scan, at a known point, with no timing involved.
const CutWhenMapped = struct {
    depth: u8,
    len: u64,
    cuts: u32 = 0,

    fn install(c: *CutWhenMapped, p: *Pipeline) void {
        p.seams.mapped = .{ .ctx = c, .call = call };
    }

    fn call(ctx: *anyopaque, f: Source.FileRange, depth: u8) void {
        const c: *CutWhenMapped = @ptrCast(@alignCast(ctx));
        if (depth != c.depth) return;
        f.file.setLength(testing.io, c.len) catch unreachable;
        c.cuts += 1;
    }
};

/// `n` bytes with no zero and no run of text in them, so a match on zeros can only be on zeros
/// the cut left.
fn binaryFill(out: []u8) void {
    for (out, 0..) |*b, i| b.* = @truncate(0x80 | (i *% 7 +% 3));
}

/// Write `data` as `name` and scan it as a file, opened for writing so the seam can cut it.
fn scanWritten(p: *Pipeline, dir: Io.Dir, name: []const u8, data: []const u8) !Result {
    const io = testing.io;
    try dir.writeFile(io, .{ .sub_path = name, .data = data });
    const file = try dir.openFile(io, name, .{ .mode = .read_write });
    defer file.close(io);
    return p.scanFile(file, try file.stat(io), name);
}

test "a root file cut while it is mapped reads zeros past the cut: file_changed, environmental, no crash" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const before = "ZAVBEFOREPROBE";
    const at_cut = "ZAVCUTPROBE";
    // The second signature needs four zero bytes after its text: the file has none, so only
    // the zeros a cut leaves can complete it.
    const ndb = std.fmt.comptimePrint("Test.Cut.Before:0:*:{x}\nTest.Cut.Zeros:0:*:{x}00000000\n", .{ before, at_cut });
    var engine = try testEngine(tmp.dir, "cut.zavdb", false, &.{.{ "t.ndb", ndb }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };

    // 2 MiB, cut at 1 MiB: page aligned on every host, and past `file_in_memory_max`, so mapped.
    const n = 2 * 1024 * 1024;
    const cut = 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[4096..][0..before.len], before);
    @memcpy(data[cut - at_cut.len ..][0..at_cut.len], at_cut);

    // Uncut: the first signature is found, the second cannot match, and nothing is noted.
    const whole = try scanWritten(p, tmp.dir, "whole.bin", data);
    try testing.expectEqual(result_mod.Verdict.found, whole.verdict);
    try testing.expectEqualStrings("Test.Cut.Before", whole.nameText());
    try testing.expectEqual(@as(u32, 0), whole.events);
    try testing.expect(!whole.flags.environmental);
    try testing.expectEqual(@as(u32, 0), p.probe.zeroed_maps);

    var seam: CutWhenMapped = .{ .depth = 0, .len = cut };
    seam.install(p);
    defer p.seams.mapped = null;
    // Cut: the detection before the cut stands, with the change noted.
    const kept = try scanWritten(p, tmp.dir, "kept.bin", data);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.found, kept.verdict);
    try testing.expectEqualStrings("Test.Cut.Before", kept.nameText());
    try testing.expectEqual(@as(u64, 4096), kept.offset);
    try testing.expectEqual(@as(u64, n), kept.object_size);
    try testing.expect(kept.hasEvent(.file_changed));
    try testing.expect(kept.flags.environmental);
    try testing.expect(p.probe.root_zeroed);
    try testing.expectEqual(@as(u32, 1), p.probe.zeroed_maps);

    // Without the first signature, the second matches on the cut's zeros: limited, not found.
    var cut_engine = try testEngine(tmp.dir, "cut2.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Cut.Zeros:0:*:{x}00000000\n", .{at_cut}) }});
    defer cut_engine.close(gpa);
    const q = try Pipeline.init(gpa, io, &cut_engine);
    defer q.deinit();
    q.limits = .{ .max_scan_time_ms = 0 };
    try testing.expectEqual(result_mod.Verdict.clean, (try scanWritten(q, tmp.dir, "clean.bin", data)).verdict);
    seam.install(q);
    const past = try scanWritten(q, tmp.dir, "past.bin", data);
    try testing.expectEqual(@as(u32, 2), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, past.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), past.limitEvent());
    try testing.expectEqual(result_mod.no_sig, past.sig);
    try testing.expectEqualStrings("", past.nameText());
    try testing.expectEqualStrings("past.bin", past.pathText());
    try testing.expect(past.flags.environmental);
    try testing.expect(q.probe.root_zeroed);
}

test "a match on the zeros a cut leaves inside its last page, which no fault reports, is limited by the closing stat" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const at_cut = "ZAVCUTPROBE";
    var engine = try testEngine(tmp.dir, "tail.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Cut.Zeros:0:*:{x}00000000\n", .{at_cut}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    const n = 2 * 1024 * 1024;
    // Mid-page: the rest of that page reads zero with no fault, and the first page that faults
    // is the next one, past the match.
    const cut = 1024 * 1024 + 100;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[cut - at_cut.len ..][0..at_cut.len], at_cut);
    var seam: CutWhenMapped = .{ .depth = 0, .len = cut };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "tail.bin", data);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqualStrings("", r.nameText());
    try testing.expectEqual(@as(u64, 0), r.end);
    try testing.expect(r.flags.environmental);
    try testing.expect(p.probe.root_zeroed);
}

test "a whole-file hash over a mapping a cut made partly zero is limited, even when the zeros match" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // The file ends in zeros, so the bytes read after the cut are the bytes it had: the digest
    // still matches, but what was hashed was not the file.
    const n = 2 * 1024 * 1024;
    const cut = 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data[0..cut]);
    @memset(data[cut..], 0);
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(data, &md5, .{});
    const hdb = try std.fmt.allocPrint(gpa, "{x}:{d}:Test.Cut.Hash\n", .{ md5, n });
    defer gpa.free(hdb);
    var engine = try testEngine(tmp.dir, "hash.zavdb", false, &.{.{ "t.hdb", hdb }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };

    const whole = try scanWritten(p, tmp.dir, "whole.bin", data);
    try testing.expectEqual(result_mod.Kind.file_hash, whole.kind);
    try testing.expectEqualStrings("Test.Cut.Hash", whole.nameText());
    try testing.expectEqual(@as(u32, 0), whole.events);

    var seam: CutWhenMapped = .{ .depth = 0, .len = cut };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "cut.bin", data);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expect(r.flags.environmental);
}

test "nested guards: a spilled child cut while the root's mapping is guarded too" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const at_cut = "ZAVCUTPROBE";
    var engine = try testEngine(tmp.dir, "nest.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Cut.Zeros:0:*:{x}00000000\n", .{at_cut}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = tmp.dir;
    // A child past `memory_child_max`, so it spills and is mapped, inside a root past
    // `file_in_memory_max`, so it is mapped too.
    const n = container.memory_child_max + 1024 * 1024;
    const cut = 4 * 1024 * 1024;
    const child = try gpa.alloc(u8, n);
    defer gpa.free(child);
    binaryFill(child);
    @memcpy(child[cut - at_cut.len ..][0..at_cut.len], at_cut);
    const gz = try gzipStored(gpa, child);
    defer gpa.free(gz);

    const whole = try scanWritten(p, tmp.dir, "nest.bin.gz", gz);
    try testing.expectEqual(result_mod.Verdict.clean, whole.verdict);
    try testing.expectEqual(@as(u32, 0), whole.events);

    var seam: CutWhenMapped = .{ .depth = 1, .len = cut };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "nest.bin.gz", gz);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqualStrings("nest.bin.gz/nest.bin", r.pathText());
    try testing.expectEqual(@as(u8, 1), r.depth);
    try testing.expect(r.flags.environmental);
    // Only the spill's mapping was made zero; the root's, guarded all along, was not.
    try testing.expectEqual(@as(u32, 1), p.probe.zeroed_maps);
    try testing.expect(!p.probe.root_zeroed);
}

test "a container record (.cdb) parsed from a spill a cut made partly zero is limited" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // The body signature never matches; it makes the raw pass read every view whole, past the
    // cut, before the members are walked.
    var engine = try testEngine(tmp.dir, "meta.zavdb", false, &.{
        .{ "t.cdb", "Cdb.First:CL_TYPE_POSIX_TAR:*:^first\\.com$:*:*:*:*:*:*\n" },
        .{ "t.ndb", std.fmt.comptimePrint("Test.Never:0:*:{x}\n", .{"ZAVNEVERPROBE"}) },
    });
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = tmp.dir;
    // A gzipped tar past `memory_child_max`, so the tar spills and is mapped: a small member
    // the record names, then a large one.
    const big = container.memory_child_max + 1024 * 1024;
    const tar = try gpa.alloc(u8, 4 * 512 + big + 1024);
    defer gpa.free(tar);
    @memset(tar, 0);
    tarHeader(tar[0..512], "first.com", 100);
    binaryFill(tar[512..612]);
    tarHeader(tar[1024..1536], "big.bin", big);
    binaryFill(tar[1536..][0..big]);
    const gz = try gzipStored(gpa, tar);
    defer gpa.free(gz);
    // Clear ISIZE so the stream's size is unknown and `Pipeline` materialises to a spill
    // (known-size tar.gz streams directly without spilling since #124).
    std.mem.writeInt(u32, gz[gz.len - 4 ..][0..4], 0, .little);

    const whole = try scanWritten(p, tmp.dir, "meta.tar.gz", gz);
    try testing.expectEqual(result_mod.Verdict.found, whole.verdict);
    try testing.expectEqual(result_mod.Kind.container_meta, whole.kind);
    try testing.expectEqualStrings("Cdb.First", whole.nameText());
    try testing.expectEqual(@as(u32, 0), whole.events);

    // The spill is cut in the second member's data. The record is before the cut and the root
    // never changes, but what the walk parsed the record from is no longer what was decoded.
    var seam: CutWhenMapped = .{ .depth = 1, .len = 4 * 1024 * 1024 };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "meta.tar.gz", gz);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqualStrings("meta.tar.gz/meta.tar/first.com", r.pathText());
    try testing.expect(r.flags.environmental);
    try testing.expectEqual(@as(u32, 1), p.probe.zeroed_maps);
    try testing.expect(!p.probe.root_zeroed);
}

test "stream-stress mode maps every root file and spills every stream child, with the same result" {
    // Only where a file is mapped guarded; elsewhere a small root is read, not mapped.
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe = "ZAVSTRESSPROBE";
    var engine = try testEngine(tmp.dir, "stress.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Stress:0:*:{x}\n", .{probe}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = tmp.dir;
    const Count = struct {
        p: *Pipeline,
        at: [2]u32 = @splat(0),
        /// Scratch in use once the root is mapped: the read the mapping replaced given back.
        root_used: ?usize = null,
        fn call(ctx: *anyopaque, _: Source.FileRange, depth: u8) void {
            const c: *@This() = @ptrCast(@alignCast(ctx));
            if (depth < c.at.len) c.at[depth] += 1;
            if (depth == 0) c.root_used = c.p.scratch.used();
        }
    };
    // The probe straddles the end of the first stored block, so only the decoded child has it
    // whole.
    var child: [70000]u8 = undefined;
    binaryFill(&child);
    @memcpy(child[65535 - 7 ..][0..probe.len], probe);
    const gz = try gzipStored(gpa, &child);
    defer gpa.free(gz);

    var plain: Count = .{ .p = p };
    p.seams.mapped = .{ .ctx = &plain, .call = Count.call };
    const a = try scanWritten(p, tmp.dir, "stress.bin.gz", gz);
    try testing.expectEqual([2]u32{ 0, 0 }, plain.at);
    try testing.expectEqual(result_mod.Verdict.found, a.verdict);
    try testing.expectEqualStrings("stress.bin.gz/stress.bin", a.pathText());
    try testing.expectEqual(@as(u32, 0), p.walker.spills);
    // The counters stream-stress mode is checked by (tools/diff/zav_diff.zig).
    try testing.expect(!p.probe.root_mapped);
    try testing.expectEqual(@as(u32, 1), p.probe.held);

    var stressed: Count = .{ .p = p };
    p.seams.mapped = .{ .ctx = &stressed, .call = Count.call };
    p.file_in_memory_max = 0;
    p.memory_child_max = 0;
    const b = try scanWritten(p, tmp.dir, "stress.bin.gz", gz);
    try testing.expectEqual([2]u32{ 1, 1 }, stressed.at);
    try testing.expectEqual(@as(u32, 1), p.walker.spills);
    try testing.expect(p.probe.root_mapped);
    try testing.expectEqual(@as(u32, 0), p.probe.held);
    try testing.expect(std.mem.eql(u8, std.mem.asBytes(&a), std.mem.asBytes(&b)));
    // The root's read is given back before the mapping takes its place: the scan holds less
    // scratch than the file's size while the root is scanned from the mapping.
    try testing.expect(stressed.root_used.? < p.base + gz.len);
}

test "a root that changes size under the scan, with no fault, is noted by the closing stat" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe = "ZAVBEFOREPROBE";
    var engine = try testEngine(tmp.dir, "grow.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Grow:0:*:{x}\n", .{probe}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    // Grown after it is mapped: nothing faults, and the bytes scanned were the file's.
    const n = 2 * 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[100..][0..probe.len], probe);
    var seam: CutWhenMapped = .{ .depth = 0, .len = n + 4096 };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "grow.bin", data);
    try testing.expectEqual(result_mod.Verdict.found, r.verdict);
    try testing.expect(r.hasEvent(.file_changed));
    try testing.expect(r.flags.environmental);
    try testing.expectEqual(@as(u32, 0), p.probe.zeroed_maps);
}

test "a root that cannot be mapped safely nor read into scratch has only its hashes looked up" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe = "ZAVBEFOREPROBE";
    const n = 2 * 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[100..][0..probe.len], probe);
    var md5: [16]u8 = undefined;
    std.crypto.hash.Md5.hash(data, &md5, .{});
    const hdb = try std.fmt.allocPrint(gpa, "{x}:{d}:Test.Unmapped.Hash\n", .{ md5, n });
    defer gpa.free(hdb);
    var engine = try testEngine(tmp.dir, "un.zavdb", false, &.{ .{ "t.hdb", hdb }, .{ "t.ndb", std.fmt.comptimePrint("Test.Unmapped.Body:0:*:{x}\n", .{probe}) } });
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    p.seams.unguarded = true;
    // Read into scratch instead: scanned whole, raw body before whole-file hash (P6.26, #113).
    const read = try scanWritten(p, tmp.dir, "a.bin", data);
    try testing.expect(!p.probe.root_mapped);
    try testing.expectEqual(result_mod.Kind.body, read.kind);
    try testing.expectEqualStrings("Test.Unmapped.Body", read.nameText());
    try testing.expectEqual(@as(u32, 0), read.events);
    // On a local fixed volume (without the unguarded seam), a file above file_in_memory_max is
    // mapped directly at runtime on POSIX and Windows alike (P6.38, #125).
    if (fault.supported or builtin.os.tag == .windows) {
        p.seams.unguarded = false;
        const mapped = try scanWritten(p, tmp.dir, "a.bin", data);
        try testing.expect(p.probe.root_mapped);
        try testing.expectEqual(result_mod.Kind.body, mapped.kind);
        try testing.expectEqualStrings("Test.Unmapped.Body", mapped.nameText());
        p.seams.unguarded = true;
    }
    // No room either: the hash alone decides it, and the budget is noted.
    p.seams.no_room = true;
    const hashed = try scanWritten(p, tmp.dir, "a.bin", data);
    try testing.expectEqual(result_mod.Verdict.found, hashed.verdict);
    try testing.expectEqualStrings("Test.Unmapped.Hash", hashed.nameText());
    try testing.expect(hashed.hasEvent(.big_window_budget));
    try testing.expect(hashed.flags.environmental);
    // A file no hash names is limited: its body was never scanned.
    data[0] ^= 1;
    const unread = try scanWritten(p, tmp.dir, "b.bin", data);
    try testing.expectEqual(result_mod.Verdict.limited, unread.verdict);
    try testing.expectEqual(@as(?limits.Event, .big_window_budget), unread.limitEvent());
    try testing.expectEqual(@as(u64, n), unread.object_size);
}

test "a logical signature over a mapping a cut made partly zero is limited, though its span is before the cut" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const present = "ZAVPRESENTPROBE";
    const absent = "ZAVABSENTPROBE";
    // True when the second subsig is absent: the cut takes it away, and the span the detection
    // reports is the first subsig's, far before the cut.
    const ldb = std.fmt.comptimePrint("Test.Cut.Absent;Engine:51-255,Target:0;0&1=0;{x};{x}\n", .{ present, absent });
    var engine = try testEngine(tmp.dir, "absent.zavdb", false, &.{.{ "t.ldb", ldb }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    const n = 2 * 1024 * 1024;
    const cut = 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[100..][0..present.len], present);
    @memcpy(data[cut + cut / 2 ..][0..absent.len], absent);

    const whole = try scanWritten(p, tmp.dir, "whole.bin", data);
    try testing.expectEqual(result_mod.Verdict.clean, whole.verdict);
    try testing.expectEqual(@as(u32, 0), whole.events);

    var seam: CutWhenMapped = .{ .depth = 0, .len = cut };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "cut.bin", data);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expect(r.flags.environmental);
    try testing.expect(p.probe.root_zeroed);
}

test "a detection in a mapped root whose closing stat fails is limited, as if the file were cut" {
    // Only where a file is mapped guarded (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe = "ZAVBEFOREPROBE";
    var engine = try testEngine(tmp.dir, "nostat.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.NoStat:0:*:{x}\n", .{probe}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    const n = 2 * 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    binaryFill(data);
    @memcpy(data[100..][0..probe.len], probe);

    const kept = try scanWritten(p, tmp.dir, "a.bin", data);
    try testing.expectEqual(result_mod.Verdict.found, kept.verdict);
    try testing.expectEqual(@as(u32, 0), kept.events);
    // Nothing faulted and nothing changed that the scan can see, but nothing says the file
    // is as it was either: a mid-page cut would look the same.
    p.seams.stat_fails = true;
    const r = try scanWritten(p, tmp.dir, "a.bin", data);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expect(r.flags.environmental);
    try testing.expectEqual(@as(u32, 0), p.probe.zeroed_maps);
}

test "a match in a text form made from a mapping a cut made partly zero is limited" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "form.zavdb", false, &.{.{ "t.ndb", "Test.Text.Norm:7:*:7a61762070726f6265\n" }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    const line = "lorem ipsum dolor sit amet, plain text\n";
    const n = 2 * 1024 * 1024;
    const data = try gpa.alloc(u8, n);
    defer gpa.free(data);
    for (data, 0..) |*b, i| b.* = line[i % line.len];
    const sample = "Hello ZAV \t\r\n PROBE world";
    @memcpy(data[100..][0..sample.len], sample);

    const whole = try scanWritten(p, tmp.dir, "whole.txt", data);
    try testing.expectEqual(result_mod.Verdict.found, whole.verdict);
    try testing.expectEqual(result_mod.Stream.text_norm, whole.stream);
    try testing.expectEqual(@as(u32, 0), whole.events);

    // The match's offsets are in the form, which is not the mapping: what decides is that the
    // form was made from a view the cut reached.
    var seam: CutWhenMapped = .{ .depth = 0, .len = 1024 * 1024 };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "cut.txt", data);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expect(r.flags.environmental);
    try testing.expect(p.probe.root_zeroed);
}

test "a match in a child decoded from a mapping a cut made partly zero is limited" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const probe = "ZAVBEFOREPROBE";
    var engine = try testEngine(tmp.dir, "decoded.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Decoded:0:*:{x}\n", .{probe}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    // A child under `memory_child_max`, so it is decoded into scratch, not mapped, inside a
    // root past `file_in_memory_max`, so the root is mapped.
    const n = 2 * 1024 * 1024;
    const child = try gpa.alloc(u8, n);
    defer gpa.free(child);
    binaryFill(child);
    // Across the end of the first stored block, so the root holds it only split by the next
    // block's header: it is found in the child alone.
    @memcpy(child[65535 - 5 ..][0..probe.len], probe);
    const gz = try gzipStored(gpa, child);
    defer gpa.free(gz);

    const whole = try scanWritten(p, tmp.dir, "dec.bin.gz", gz);
    try testing.expectEqual(result_mod.Verdict.found, whole.verdict);
    try testing.expectEqual(@as(u8, 1), whole.depth);
    try testing.expectEqual(@as(u32, 0), whole.events);

    var seam: CutWhenMapped = .{ .depth = 0, .len = 1024 * 1024 };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "dec.bin.gz", gz);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqual(@as(u8, 1), r.depth);
    try testing.expect(r.flags.environmental);
    try testing.expect(p.probe.root_zeroed);
}

test "a spill a cut made partly zero, with nothing found, is limited by file_changed" {
    // Only where a file is mapped guarded and can be cut while it is (not Windows).
    if (!fault.supported) return error.SkipZigTest;
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine = try testEngine(tmp.dir, "quiet.zavdb", false, &.{.{ "t.ndb", std.fmt.comptimePrint("Test.Never:0:*:{x}\n", .{"ZAVNEVERPROBE"}) }});
    defer engine.close(gpa);
    const p = try Pipeline.init(gpa, io, &engine);
    defer p.deinit();
    p.limits = .{ .max_scan_time_ms = 0 };
    p.spill_dir = tmp.dir;
    const n = container.memory_child_max + 1024 * 1024;
    const child = try gpa.alloc(u8, n);
    defer gpa.free(child);
    binaryFill(child);
    const gz = try gzipStored(gpa, child);
    defer gpa.free(gz);

    const whole = try scanWritten(p, tmp.dir, "quiet.bin.gz", gz);
    try testing.expectEqual(result_mod.Verdict.clean, whole.verdict);
    try testing.expectEqual(@as(u32, 0), whole.events);
    try testing.expect(!whole.flags.environmental);

    // The root never changes and nothing is found: only releasing the spill's mapping can say
    // that what was scanned was not what was decoded.
    var seam: CutWhenMapped = .{ .depth = 1, .len = 4 * 1024 * 1024 };
    seam.install(p);
    const r = try scanWritten(p, tmp.dir, "quiet.bin.gz", gz);
    try testing.expectEqual(@as(u32, 1), seam.cuts);
    try testing.expectEqual(result_mod.Verdict.limited, r.verdict);
    try testing.expectEqual(@as(?limits.Event, .file_changed), r.limitEvent());
    try testing.expectEqualStrings("quiet.bin.gz", r.pathText());
    try testing.expect(r.hasEvent(.file_changed));
    try testing.expect(r.flags.environmental);
    try testing.expectEqual(@as(u32, 1), p.probe.zeroed_maps);
    try testing.expect(!p.probe.root_zeroed);
}
