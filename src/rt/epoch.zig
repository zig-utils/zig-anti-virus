//! Epoch-based reclamation for lock-free database reloads (docs/DESIGN.md section 7).
//!
//! Each worker owns a cache-line-padded epoch slot (`align(128)`). On entering a scan, the
//! worker publishes the current global epoch and loads the active `*layerscan.Engine` pointer.
//! Reload maps and validates the new `.zavdb`, builds a ~4 KiB `Engine` struct of section
//! pointers, swaps the active pointer atomically, bumps the global epoch, and retires the old
//! engine. The old mapping is unmapped once every busy worker's epoch is past the retirement
//! epoch, so a reload never duplicates private data and never disrupts in-flight scans.
const std = @import("std");
const Io = std.Io;
const db = @import("../db/root.zig");
const layerscan = @import("../engine/layerscan.zig");
const scan = @import("../engine/scan.zig");
const result_mod = @import("../engine/result.zig");

const Allocator = std.mem.Allocator;

/// Cache-line-padded per-worker epoch slot. Zero means the worker is idle (outside any scan);
/// a non-zero value pins the epoch observed when the scan started.
pub const Slot = struct {
    local: std.atomic.Value(u64) align(128) = .init(0),
};

/// Global epoch counter paired with fixed per-worker local epoch slots.
pub const Domain = struct {
    global: std.atomic.Value(u64) align(128) = .init(1),
    slots: []Slot,

    pub fn init(gpa: Allocator, worker_count: usize) !Domain {
        const count = @max(worker_count, 1);
        const slots = try gpa.alloc(Slot, count);
        @memset(slots, .{});
        return .{ .slots = slots };
    }

    pub fn deinit(d: *Domain, gpa: Allocator) void {
        gpa.free(d.slots);
        d.slots = &.{};
    }

    pub fn workerCount(d: *const Domain) usize {
        return d.slots.len;
    }

    pub fn currentEpoch(d: *const Domain) u64 {
        return d.global.load(.acquire);
    }

    /// Publish the worker as active in the current global epoch.
    /// The `.seq_cst` store orders the slot publication ahead of the caller's subsequent load of
    /// the active engine pointer and establishes a total order against a reclaimer scanning slots.
    pub fn enter(d: *Domain, worker_id: usize) u64 {
        std.debug.assert(worker_id < d.slots.len);
        const e = d.global.load(.acquire);
        d.slots[worker_id].local.store(e, .seq_cst);
        return e;
    }

    /// Mark the worker idle so any retired database older than the next active epoch may be unmapped.
    pub fn leave(d: *Domain, worker_id: usize) void {
        std.debug.assert(worker_id < d.slots.len);
        d.slots[worker_id].local.store(0, .release);
    }

    /// Advance the global epoch after an atomic pointer swap, returning the epoch being retired.
    pub fn advance(d: *Domain) u64 {
        return d.global.fetchAdd(1, .seq_cst);
    }

    /// Smallest non-zero epoch currently pinned by any worker, or `maxInt(u64)` if all are idle.
    pub fn minActiveEpoch(d: *const Domain) u64 {
        var min_epoch: u64 = std.math.maxInt(u64);
        for (d.slots) |*slot| {
            const local = slot.local.load(.seq_cst);
            if (local != 0 and local < min_epoch) min_epoch = local;
        }
        return min_epoch;
    }

    /// True when no active worker can still hold a pointer retired at `retired_epoch`.
    pub fn isReclaimable(d: *const Domain, retired_epoch: u64) bool {
        return retired_epoch < d.minActiveEpoch();
    }
};

/// Atomic reload trigger flag safe to set from a POSIX signal handler (e.g. SIGHUP/SIGUSR2)
/// or from a RELOAD daemon command.
pub const SignalFlag = struct {
    pending: std.atomic.Value(bool) align(128) = .init(false),

    pub fn request(f: *SignalFlag) void {
        f.pending.store(true, .release);
    }

    pub fn isPending(f: *const SignalFlag) bool {
        return f.pending.load(.acquire);
    }

    pub fn take(f: *SignalFlag) bool {
        return f.pending.swap(false, .acq_rel);
    }
};

/// Lightweight file-identity watcher for a database path inside a directory.
/// Detects atomic renames or in-place updates by comparing inode, size, and mtime.
pub const DirWatch = struct {
    inode: Io.File.INode = 0,
    size: u64 = 0,
    mtime_ns: i96 = 0,
    initialized: bool = false,

    pub fn init(io: Io, dir: Io.Dir, path: []const u8) !DirWatch {
        const st = try dir.statFile(io, path, .{});
        return .{
            .inode = st.inode,
            .size = st.size,
            .mtime_ns = st.mtime.nanoseconds,
            .initialized = true,
        };
    }

    /// Returns true if the target file's stat changed since the last observation, updating the
    /// stored identity.
    pub fn pollChanged(w: *DirWatch, io: Io, dir: Io.Dir, path: []const u8) !bool {
        const st = try dir.statFile(io, path, .{});
        const mtime_ns = st.mtime.nanoseconds;
        if (!w.initialized) {
            w.* = .{ .inode = st.inode, .size = st.size, .mtime_ns = mtime_ns, .initialized = true };
            return true;
        }
        if (st.inode == w.inode and st.size == w.size and mtime_ns == w.mtime_ns) return false;
        w.inode = st.inode;
        w.size = st.size;
        w.mtime_ns = mtime_ns;
        return true;
    }
};

pub const ReloadOutcome = struct {
    epoch: u64,
    reclaimed: usize,
    pending: usize,
};

/// Epoch-reclaimed container holding the active read-only `*layerscan.Engine` mapping.
/// Workers call `enter(worker_id)` / `guard.leave()` without locks; reloads serialize via
/// `reload_lock`, swap the active pointer atomically, and unmap retired databases once every
/// worker has moved past the swap epoch.
pub const EngineStore = struct {
    const Retired = struct {
        engine: *layerscan.Engine,
        retired_at: u64,
    };

    pub const Guard = struct {
        domain: *Domain,
        worker_id: usize,
        epoch: u64,
        engine: *const layerscan.Engine,

        pub fn leave(g: Guard) void {
            g.domain.leave(g.worker_id);
        }
    };

    gpa: Allocator,
    io: Io,
    domain: Domain,
    open_opts: db.reader.OpenOptions,
    detect_pua: bool,
    current: std.atomic.Value(*layerscan.Engine) align(128),
    reload_lock: Io.Mutex align(128) = .init,
    retired: std.ArrayList(Retired) = .empty,
    reloads_completed: std.atomic.Value(u64) = .init(0),
    reclaimed_total: std.atomic.Value(u64) = .init(0),

    pub fn open(
        gpa: Allocator,
        io: Io,
        dir: Io.Dir,
        path: []const u8,
        open_opts: db.reader.OpenOptions,
        detect_pua: bool,
        worker_count: usize,
    ) !*EngineStore {
        const eng = try openEngine(gpa, io, dir, path, open_opts, detect_pua);
        errdefer closeEngine(gpa, eng);

        var domain = try Domain.init(gpa, worker_count);
        errdefer domain.deinit(gpa);

        const store = try gpa.create(EngineStore);
        store.* = .{
            .gpa = gpa,
            .io = io,
            .domain = domain,
            .open_opts = open_opts,
            .detect_pua = detect_pua,
            .current = .init(eng),
        };
        return store;
    }

    /// All workers must have left their epoch guards before calling `deinit`.
    pub fn deinit(s: *EngineStore) void {
        s.reload_lock.lockUncancelable(s.io);
        for (s.retired.items) |entry| {
            closeEngine(s.gpa, entry.engine);
        }
        s.retired.deinit(s.gpa);
        const active = s.current.load(.acquire);
        closeEngine(s.gpa, active);
        s.reload_lock.unlock(s.io);
        s.domain.deinit(s.gpa);
        s.gpa.destroy(s);
    }

    /// Lock-free worker entry: pins the worker's epoch slot and returns the active engine.
    /// Guaranteed not to be unmapped until `guard.leave()` is called.
    pub fn enter(s: *EngineStore, worker_id: usize) Guard {
        const epoch = s.domain.enter(worker_id);
        const engine = s.current.load(.seq_cst);
        return .{
            .domain = &s.domain,
            .worker_id = worker_id,
            .epoch = epoch,
            .engine = engine,
        };
    }

    /// Map and validate a new `.zavdb`, swap the active pointer atomically, bump the global
    /// epoch, retire the previous engine, and unmap any retired engines no worker can observe.
    /// On error, the active database is untouched.
    pub fn reload(s: *EngineStore, dir: Io.Dir, path: []const u8) !ReloadOutcome {
        const next = try openEngine(s.gpa, s.io, dir, path, s.open_opts, s.detect_pua);
        errdefer closeEngine(s.gpa, next);

        s.reload_lock.lockUncancelable(s.io);
        defer s.reload_lock.unlock(s.io);

        try s.retired.ensureUnusedCapacity(s.gpa, 1);
        const old = s.current.swap(next, .seq_cst);
        const retired_epoch = s.domain.advance();
        s.retired.appendAssumeCapacity(.{ .engine = old, .retired_at = retired_epoch });
        _ = s.reloads_completed.fetchAdd(1, .monotonic);

        const reclaimed = s.reclaimLocked();
        return .{
            .epoch = retired_epoch + 1,
            .reclaimed = reclaimed,
            .pending = s.retired.items.len,
        };
    }

    /// Reclaim any retired mappings whose epoch is older than every active worker.
    pub fn reclaim(s: *EngineStore) usize {
        s.reload_lock.lockUncancelable(s.io);
        defer s.reload_lock.unlock(s.io);
        return s.reclaimLocked();
    }

    pub fn pendingReclaimCount(s: *EngineStore) usize {
        s.reload_lock.lockUncancelable(s.io);
        defer s.reload_lock.unlock(s.io);
        return s.retired.items.len;
    }

    fn reclaimLocked(s: *EngineStore) usize {
        const min_active = s.domain.minActiveEpoch();
        var reclaimed: usize = 0;
        var i: usize = 0;
        while (i < s.retired.items.len) {
            if (s.retired.items[i].retired_at < min_active) {
                const entry = s.retired.swapRemove(i);
                closeEngine(s.gpa, entry.engine);
                reclaimed += 1;
            } else {
                i += 1;
            }
        }
        if (reclaimed > 0) {
            _ = s.reclaimed_total.fetchAdd(reclaimed, .monotonic);
        }
        return reclaimed;
    }

    fn openEngine(
        gpa: Allocator,
        io: Io,
        dir: Io.Dir,
        path: []const u8,
        open_opts: db.reader.OpenOptions,
        detect_pua: bool,
    ) !*layerscan.Engine {
        const eng = try gpa.create(layerscan.Engine);
        errdefer gpa.destroy(eng);
        eng.* = try layerscan.Engine.open(gpa, io, dir, path, open_opts);
        eng.setDetectPua(detect_pua);
        return eng;
    }

    fn closeEngine(gpa: Allocator, eng: *layerscan.Engine) void {
        eng.close(gpa);
        gpa.destroy(eng);
    }
};

fn buildTestDb(
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    filename: []const u8,
    sig_name: []const u8,
    hex_body: []const u8,
    version: u64,
) !void {
    const Compiler = @import("../compile/compiler.zig").Compiler;
    var c = Compiler.init(gpa);
    defer c.deinit();
    const line = try std.fmt.allocPrint(gpa, "{s}:0:*:{s}\n", .{ sig_name, hex_body });
    defer gpa.free(line);
    try c.addFile("test.ndb", line);
    _ = try c.write(io, dir, filename, .{ .db_version = version });
}

test "epoch domain pads slots to cache lines and pins until worker leaves" {
    try std.testing.expectEqual(@as(usize, 128), @alignOf(Slot));
    // Engine holds only section slices and small lookup tables (well under the 2 MiB reload budget).
    try std.testing.expect(@sizeOf(layerscan.Engine) <= 64 * 1024);

    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // DB v1 matches "ALPHA-PAYLOAD", DB v2 matches "BETA-PAYLOAD".
    try buildTestDb(gpa, io, tmp.dir, "v1.zavdb", "Test.Alpha", "414c5048412d5041594c4f4144", 1);
    try buildTestDb(gpa, io, tmp.dir, "v2.zavdb", "Test.Beta", "424554412d5041594c4f4144", 2);

    const store = try EngineStore.open(gpa, io, tmp.dir, "v1.zavdb", .{ .allow_unsigned = true }, false, 2);
    defer store.deinit();

    // Worker 0 starts a scan before the reload.
    const g0 = store.enter(0);
    try std.testing.expectEqual(@as(u64, 1), g0.engine.database.header().db_version);

    // Reload swaps to v2 while worker 0 is still inside v1.
    const outcome = try store.reload(tmp.dir, "v2.zavdb");
    try std.testing.expectEqual(@as(u64, 2), outcome.epoch);
    try std.testing.expectEqual(@as(usize, 0), outcome.reclaimed);
    try std.testing.expectEqual(@as(usize, 1), outcome.pending);

    // Worker 1 enters after the swap and immediately sees v2.
    const g1 = store.enter(1);
    try std.testing.expectEqual(@as(u64, 2), g1.engine.database.header().db_version);

    // Worker 0 finishes against v1 (must still detect Alpha, not Beta).
    const p0 = try scan.Pipeline.init(gpa, io, g0.engine);
    defer p0.deinit();
    const r0 = p0.scanSource(.{ .memory = "xxALPHA-PAYLOADxx" }, "a.bin");
    try std.testing.expectEqual(result_mod.Verdict.found, r0.verdict);
    try std.testing.expectEqualStrings("Test.Alpha", r0.nameText());
    g0.leave();

    // Now v1 is reclaimable even while worker 1 is still active in epoch 2.
    try std.testing.expectEqual(@as(usize, 1), store.reclaim());
    try std.testing.expectEqual(@as(usize, 0), store.pendingReclaimCount());

    // Worker 1 finishes against v2 (must detect Beta, not Alpha).
    const p1 = try scan.Pipeline.init(gpa, io, g1.engine);
    defer p1.deinit();
    const r1 = p1.scanSource(.{ .memory = "xxBETA-PAYLOADxx" }, "b.bin");
    try std.testing.expectEqual(result_mod.Verdict.found, r1.verdict);
    try std.testing.expectEqualStrings("Test.Beta", r1.nameText());
    g1.leave();
}

test "failed reload leaves active database untouched" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try buildTestDb(gpa, io, tmp.dir, "good.zavdb", "Test.Alpha", "414c5048412d5041594c4f4144", 1);
    try tmp.dir.writeFile(io, .{ .sub_path = "corrupt.zavdb", .data = "not a zavdb" });

    const store = try EngineStore.open(gpa, io, tmp.dir, "good.zavdb", .{ .allow_unsigned = true }, false, 1);
    defer store.deinit();

    try std.testing.expect(std.meta.isError(store.reload(tmp.dir, "corrupt.zavdb")));
    try std.testing.expect(std.meta.isError(store.reload(tmp.dir, "missing.zavdb")));

    const g = store.enter(0);
    defer g.leave();
    try std.testing.expectEqual(@as(u64, 1), g.engine.database.header().db_version);
    try std.testing.expectEqual(@as(usize, 0), store.pendingReclaimCount());
}

test "100 reloads under sustained multi-threaded scan load with zero failed scans" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try buildTestDb(gpa, io, tmp.dir, "a.zavdb", "Test.Alpha", "414c5048412d5041594c4f4144", 10);
    try buildTestDb(gpa, io, tmp.dir, "b.zavdb", "Test.Beta", "424554412d5041594c4f4144", 20);

    const num_workers: usize = 4;
    const store = try EngineStore.open(gpa, io, tmp.dir, "a.zavdb", .{ .allow_unsigned = true }, false, num_workers);
    defer store.deinit();

    const Shared = struct {
        store: *EngineStore,
        io: Io,
        stop: std.atomic.Value(bool) = .init(false),
        scans_ok: std.atomic.Value(u64) = .init(0),
        failures: std.atomic.Value(u64) = .init(0),
        saw_v10: std.atomic.Value(u64) = .init(0),
        saw_v20: std.atomic.Value(u64) = .init(0),
    };
    var shared: Shared = .{ .store = store, .io = io };

    const WorkerFn = struct {
        fn run(ctx: *Shared, worker_id: usize) void {
            const g_init = ctx.store.enter(worker_id);
            const p = scan.Pipeline.init(std.heap.page_allocator, ctx.io, g_init.engine) catch {
                g_init.leave();
                _ = ctx.failures.fetchAdd(1, .monotonic);
                return;
            };
            g_init.leave();
            defer p.deinit();

            var bound: *const layerscan.Engine = p.engine;
            while (!ctx.stop.load(.acquire)) {
                const g = ctx.store.enter(worker_id);
                defer g.leave();

                if (g.engine != bound) {
                    p.rebindEngine(g.engine) catch {
                        _ = ctx.failures.fetchAdd(1, .monotonic);
                        return;
                    };
                    bound = g.engine;
                }

                const ver = g.engine.database.header().db_version;
                const payload = if (ver == 10) "stream-ALPHA-PAYLOAD-end" else "stream-BETA-PAYLOAD-end";
                const expected = if (ver == 10) "Test.Alpha" else "Test.Beta";
                const r = p.scanSource(.{ .memory = payload }, "instream");
                if (r.verdict != .found or !std.mem.eql(u8, r.nameText(), expected)) {
                    _ = ctx.failures.fetchAdd(1, .monotonic);
                    return;
                }
                if (ver == 10) _ = ctx.saw_v10.fetchAdd(1, .monotonic) else _ = ctx.saw_v20.fetchAdd(1, .monotonic);
                _ = ctx.scans_ok.fetchAdd(1, .monotonic);
            }
        }
    };

    var threads: [num_workers]std.Thread = undefined;
    for (0..num_workers) |i| {
        threads[i] = try std.Thread.spawn(.{}, WorkerFn.run, .{ &shared, i });
    }

    // Perform 100 live reloads alternating between DB A and DB B while workers scan continuously.
    for (0..100) |step| {
        const file = if (step % 2 == 0) "b.zavdb" else "a.zavdb";
        _ = try store.reload(tmp.dir, file);
    }

    shared.stop.store(true, .release);
    for (&threads) |*t| t.join();

    _ = store.reclaim();
    try std.testing.expectEqual(@as(u64, 0), shared.failures.load(.acquire));
    try std.testing.expect(shared.scans_ok.load(.acquire) >= num_workers);
    try std.testing.expectEqual(@as(u64, 100), store.reloads_completed.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), store.pendingReclaimCount());
    try std.testing.expectEqual(@as(u64, 100), store.reclaimed_total.load(.acquire));
}

test "signal flag and directory watch detect reload triggers" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var sig: SignalFlag = .{};
    try std.testing.expect(!sig.isPending());
    sig.request();
    try std.testing.expect(sig.isPending());
    try std.testing.expect(sig.take());
    try std.testing.expect(!sig.take());

    try tmp.dir.writeFile(io, .{ .sub_path = "db.zavdb", .data = "v1" });
    var watch = try DirWatch.init(io, tmp.dir, "db.zavdb");
    try std.testing.expect(!try watch.pollChanged(io, tmp.dir, "db.zavdb"));

    // Simulate atomic database replacement via temp file + rename.
    try tmp.dir.writeFile(io, .{ .sub_path = "db.zavdb.new", .data = "v2-updated" });
    try Io.Dir.rename(tmp.dir, "db.zavdb.new", tmp.dir, "db.zavdb", io);
    try std.testing.expect(try watch.pollChanged(io, tmp.dir, "db.zavdb"));
    try std.testing.expect(!try watch.pollChanged(io, tmp.dir, "db.zavdb"));
}
