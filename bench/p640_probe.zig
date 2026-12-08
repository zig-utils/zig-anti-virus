//! P6.40 Linux 6.5+ runtime qualification probe (`zig build p640-probe`).
//!
//! Exercises:
//! - 10,000-file cold vs warm scan (for `strace -c -e trace=openat,read,pread64,mmap`)
//! - `/proc/self/smaps_rollup` `Private_Dirty` guarded `ScanCache` vs `MAP_PRIVATE` control
//! - Live write-notify verification (open `O_WRONLY` writer + shared writable `mmap`) on ext4/XFS/btrfs
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const zav = @import("zav");
const cache_mod = zav.engine.cache;
const scan_cache = zav.engine.scan_cache;
const scan_mod = zav.engine.scan;
const Compiler = zav.compile.compiler.Compiler;

const ClockCtx = struct {
    now_ns: i64,
    fn now(ctx: ?*anyopaque) i64 {
        return @as(*const ClockCtx, @ptrCast(@alignCast(ctx.?))).now_ns;
    }
};

fn readPrivateDirtyKiB(io: Io) !u64 {
    const cwd = Io.Dir.cwd();
    var buf: [4096]u8 = undefined;
    const data = try cwd.readFile(io, "/proc/self/smaps_rollup", &buf);
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "Private_Dirty:")) {
            const rest = std.mem.trim(u8, line["Private_Dirty:".len..], " \t");
            var parts = std.mem.tokenizeScalar(u8, rest, ' ');
            const num = parts.next() orelse return 0;
            return try std.fmt.parseInt(u64, num, 10);
        }
    }
    return 0;
}

fn runWarmOrCold(gpa: std.mem.Allocator, io: Io, dir_path: []const u8, cache_path: []const u8, db_path: []const u8, warm: bool, count: usize) !void {
    if (builtin.os.tag != .linux) return error.Unsupported;
    const cwd = Io.Dir.cwd();
    var dir = try cwd.openDir(io, dir_path, .{});
    defer dir.close(io);
    var eng = try scan_mod.Engine.open(gpa, io, cwd, db_path, .{ .allow_unsigned = true });
    defer eng.close(gpa);
    const pipe = try scan_mod.Pipeline.init(gpa, io, &eng);
    defer pipe.deinit();

    var future_clock: ClockCtx = .{ .now_ns = cache_mod.wallClockNs() + 120 * std.time.ns_per_s };
    var sc = try cache_mod.ScanCache.open(io, cwd, cache_path, .{
        .bucket_count = 32768,
        .now_ns_fn = ClockCtx.now,
        .now_ns_ctx = &future_clock,
    });
    defer sc.close();

    var hits: usize = 0;
    var misses: usize = 0;
    var name_buf: [32]u8 = undefined;
    for (0..count) |i| {
        const name = std.fmt.bufPrint(name_buf[0 .. name_buf.len - 1], "f_{d:0>5}.txt", .{i}) catch unreachable;
        name_buf[name.len] = 0;
        const rel_z: [*:0]const u8 = name_buf[0..name.len :0];
        if (warm) {
            var probe_st = std.mem.zeroes(std.os.linux.Statx);
            var mask = Io.Threaded.linux_statx_request;
            mask.BTIME = true;
            mask.SUBVOL = true;
            mask.MNT_ID = true;
            mask.MNT_ID_UNIQUE = true;
            const rc = std.os.linux.statx(dir.handle, rel_z, 0, mask, &probe_st);
            if (std.os.linux.errno(rc) != .SUCCESS) return error.StatxFailed;
            if (scan_cache.fromStatx(&probe_st, eng.database.identity(), pipe.cacheOptions(&eng))) |q| {
                if (sc.probe(&q.key)) {
                    hits += 1;
                    continue;
                }
            }
        }
        const f = try dir.openFile(io, name, .{});
        defer f.close(io);
        const st = try f.stat(io);
        const r = pipe.scanFileCached(f, st, name, sc.asScanCache());
        if (r.verdict != .clean) return error.UnexpectedVerdict;
        if (r.flags.cached) hits += 1 else misses += 1;
    }
    std.debug.print("mode={s} count={d} hits={d} misses={d}\n", .{ if (warm) "warm" else "cold", count, hits, misses });
    if (warm and hits != count) return error.WarmCacheMissed;
}

fn runDirtyTest(io: Io, cache_path: []const u8, control: bool) !void {
    if (builtin.os.tag != .linux) return error.Unsupported;
    const cwd = Io.Dir.cwd();
    const buckets: usize = 65536;
    if (control) {
        const file_size: usize = 4096 + buckets * 256;
        const f = try cwd.createFile(io, cache_path, .{ .read = true, .truncate = true, .permissions = .fromMode(0o600) });
        defer f.close(io);
        try f.setLength(io, file_size);
        const ptr = try posix.mmap(null, file_size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE }, f.handle, 0);
        defer posix.munmap(ptr);
        const before = try readPrivateDirtyKiB(io);
        var off: usize = 0;
        while (off < file_size) : (off += 4096) {
            const slot: *volatile u8 = &ptr[off];
            slot.* = @truncate(off >> 12);
        }
        const after = try readPrivateDirtyKiB(io);
        std.debug.print("smaps_control_private_dirty_kib={d} delta_kib={d}\n", .{ after, after -| before });
        if (after -| before < 6 * 1024) return error.ControlDirtyTooSmall;
        return;
    }
    var future_clock: ClockCtx = .{ .now_ns = cache_mod.wallClockNs() + 120 * std.time.ns_per_s };
    var sc = try cache_mod.ScanCache.open(io, cwd, cache_path, .{
        .bucket_count = buckets,
        .now_ns_fn = ClockCtx.now,
        .now_ns_ctx = &future_clock,
    });
    defer sc.close();
    const before = try readPrivateDirtyKiB(io);
    for (0..100_000) |i| {
        const key: scan_cache.CacheKey = .{
            .dev = 1,
            .ino = @intCast(i + 1),
            .size = 4096,
            .mtime_ns = 1_700_000_000 * std.time.ns_per_s + 12345,
            .ctime_ns = 1_700_000_000 * std.time.ns_per_s + 12345,
            .btime_ns = 1_700_000_000 * std.time.ns_per_s + 12345,
            .db_id = 1,
            .options = 0,
        };
        sc.insert(&key);
    }
    const after = try readPrivateDirtyKiB(io);
    std.debug.print("smaps_guarded_private_dirty_kib={d} delta_kib={d}\n", .{ after, after -| before });
    if (after -| before > 2 * 1024) return error.GuardedDirtyTooLarge;
}

fn runWriteNotify(gpa: std.mem.Allocator, io: Io, mount_dir: []const u8, label: []const u8, allow_loop_mount: bool) !void {
    if (builtin.os.tag != .linux) return error.Unsupported;
    const cwd = Io.Dir.cwd();
    var dir = try cwd.openDir(io, mount_dir, .{});
    defer dir.close(io);

    var c = Compiler.init(gpa);
    defer c.deinit();
    _ = try c.write(io, dir, "wn.zavdb", .{ .db_version = 1 });
    var eng = try scan_mod.Engine.open(gpa, io, dir, "wn.zavdb", .{ .allow_unsigned = true });
    defer eng.close(gpa);
    const pipe = try scan_mod.Pipeline.init(gpa, io, &eng);
    defer pipe.deinit();

    var future_clock: ClockCtx = .{ .now_ns = cache_mod.wallClockNs() + 120 * std.time.ns_per_s };
    var sc = try cache_mod.ScanCache.open(io, dir, "wn.zavc", .{
        .bucket_count = 1024,
        .now_ns_fn = ClockCtx.now,
        .now_ns_ctx = &future_clock,
        .allow_mount_for_test = allow_loop_mount,
    });
    defer sc.close();

    // 1. Open writer holds O_WRONLY fd -> must NOT be inserted; writing EICAR afterwards scans FOUND.
    try dir.writeFile(io, .{ .sub_path = "open_writer.bin", .data = "clean payload 000000000000000000000000000000000000000000000000000000000000" });
    {
        const wfd = try dir.openFile(io, "open_writer.bin", .{ .mode = .write_only });
        defer wfd.close(io);
        const rfd = try dir.openFile(io, "open_writer.bin", .{});
        defer rfd.close(io);
        const st = try rfd.stat(io);
        const r1 = pipe.scanFileCached(rfd, st, "open_writer.bin", sc.asScanCache());
        if (r1.verdict != .clean) return error.ExpectedCleanFirst;
        const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        try wfd.writePositionalAll(io, eicar, 0);
        const st2 = try rfd.stat(io);
        const r2 = pipe.scanFileCached(rfd, st2, "open_writer.bin", sc.asScanCache());
        if (r2.verdict != .found) return error.MissedEicarAfterOpenWriter;
    }

    // 2. Shared writable mmap -> must NOT be cached; writing EICAR via mapping scans FOUND.
    try dir.writeFile(io, .{ .sub_path = "mmap_writer.bin", .data = "clean payload 000000000000000000000000000000000000000000000000000000000000" });
    {
        const rw = try dir.openFile(io, "mmap_writer.bin", .{ .mode = .read_write });
        defer rw.close(io);
        const mapped = try posix.mmap(null, 68, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, rw.handle, 0);
        defer posix.munmap(mapped);
        const rfd = try dir.openFile(io, "mmap_writer.bin", .{});
        defer rfd.close(io);
        const st = try rfd.stat(io);
        const r1 = pipe.scanFileCached(rfd, st, "mmap_writer.bin", sc.asScanCache());
        if (r1.verdict != .clean) return error.ExpectedCleanMmap;
        const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        @memcpy(mapped[0..eicar.len], eicar);
        const st2 = try rfd.stat(io);
        const r2 = pipe.scanFileCached(rfd, st2, "mmap_writer.bin", sc.asScanCache());
        if (r2.verdict != .found) return error.MissedEicarAfterSharedMmap;
    }
    std.debug.print("write_notify_{s}=PASS\n", .{label});
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.next();
    const cmd = args.next() orelse return error.MissingCmd;
    if (std.mem.eql(u8, cmd, "setup")) {
        const dir_path = args.next().?;
        const db_path = args.next().?;
        const count = try std.fmt.parseInt(usize, args.next().?, 10);
        const cwd = Io.Dir.cwd();
        try cwd.createDirPath(io, dir_path);
        var dir = try cwd.openDir(io, dir_path, .{});
        defer dir.close(io);
        var c = Compiler.init(gpa);
        defer c.deinit();
        _ = try c.write(io, cwd, db_path, .{ .db_version = 1 });
        var name_buf: [32]u8 = undefined;
        for (0..count) |i| {
            const name = std.fmt.bufPrint(&name_buf, "f_{d:0>5}.txt", .{i}) catch unreachable;
            try dir.writeFile(io, .{ .sub_path = name, .data = "unchanged clean corpus payload for p640 strace verification\n" });
        }
    } else if (std.mem.eql(u8, cmd, "cold")) {
        try runWarmOrCold(gpa, io, args.next().?, args.next().?, args.next().?, false, try std.fmt.parseInt(usize, args.next().?, 10));
    } else if (std.mem.eql(u8, cmd, "warm")) {
        try runWarmOrCold(gpa, io, args.next().?, args.next().?, args.next().?, true, try std.fmt.parseInt(usize, args.next().?, 10));
    } else if (std.mem.eql(u8, cmd, "dirty-guarded")) {
        try runDirtyTest(io, args.next().?, false);
    } else if (std.mem.eql(u8, cmd, "dirty-control")) {
        try runDirtyTest(io, args.next().?, true);
    } else if (std.mem.eql(u8, cmd, "write-notify")) {
        const mount_dir = args.next().?;
        const label = args.next().?;
        const allow_loop = std.mem.eql(u8, args.next() orelse "0", "1");
        try runWriteNotify(gpa, io, mount_dir, label, allow_loop);
    }
}
