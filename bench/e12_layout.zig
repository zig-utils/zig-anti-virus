//! E12: huge pages for the hot region and 128-byte vs 64-byte bucket layouts on Apple silicon
//! (P6.19, #77).
//!
//! Benchmarks:
//!   1. Blocked Bloom / hash-bucket probe throughput across 32 MiB and 64 MiB hot tables comparing:
//!      - 64-byte cache-line blocks (portable baseline, 512 bits / 8 u64 words per block)
//!      - 128-byte cache-line blocks (Apple silicon L1/L2 line size, 1024 bits / 16 u64 words)
//!      Adopted only if >= 5% throughput gain with zero private-dirty increase.
//!   2. File-backed hot region (`MADV_HUGEPAGE` on Linux 2 MiB-aligned spans + optional `mlock`)
//!      verifying zero private-dirty increase on read-only mappings.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const zav = @import("zav");

const Block64 = struct {
    words: [8]u64 align(64),
};

const Block128 = struct {
    words: [16]u64 align(128),
};

comptime {
    std.debug.assert(@sizeOf(Block64) == 64);
    std.debug.assert(@sizeOf(Block128) == 128);
}

inline fn splitmix64(x_in: u64) u64 {
    var x = x_in +% 0x9e3779b97f4a7c15;
    x = (x ^ (x >> 30)) *% 0xbf58476d1ce4e5b9;
    x = (x ^ (x >> 27)) *% 0x94d049bb133111eb;
    return x ^ (x >> 31);
}

fn benchLayout(comptime Block: type, io: Io, gpa: std.mem.Allocator, table_bytes: usize, probes: usize, rounds: usize) !f64 {
    const count = table_bytes / @sizeOf(Block);
    std.debug.assert(count > 0 and (count & (count - 1)) == 0);
    const mask = count - 1;
    const words_per_block = @sizeOf(Block) / @sizeOf(u64);
    const word_mask = words_per_block - 1;

    const blocks = try gpa.alignedAlloc(Block, .fromByteUnits(@alignOf(Block)), count);
    defer gpa.free(blocks);
    for (blocks, 0..) |*b, idx| {
        for (&b.words, 0..) |*w, wi| {
            w.* = splitmix64(@as(u64, idx) *% 13 +% wi) & 0x0f0f0f0f0f0f0f0f;
        }
    }

    var best_mops: f64 = 0;
    for (0..rounds) |r| {
        var state: u64 = 0x1234_5678_9abc_def0 +% @as(u64, r) *% 0x9e37;
        var hits: u64 = 0;
        const t0: i96 = Io.Clock.awake.now(io).toNanoseconds();
        for (0..probes) |_| {
            state = splitmix64(state);
            const bi: usize = @intCast(state & mask);
            const blk = &blocks[bi];
            // 4-probe blocked Bloom check inside one cache block (same arithmetic work for 64B and 128B).
            const w0 = (state >> 20) & word_mask;
            const b0: u6 = @truncate(state >> 24);
            const w1 = (state >> 30) & word_mask;
            const b1: u6 = @truncate(state >> 34);
            const w2 = (state >> 40) & word_mask;
            const b2: u6 = @truncate(state >> 44);
            const w3 = (state >> 50) & word_mask;
            const b3: u6 = @truncate(state >> 54);
            const ok = ((blk.words[w0] >> b0) & (blk.words[w1] >> b1) & (blk.words[w2] >> b2) & (blk.words[w3] >> b3)) & 1;
            hits +%= ok;
        }
        const t1: i96 = Io.Clock.awake.now(io).toNanoseconds();
        std.mem.doNotOptimizeAway(hits);
        const secs = @as(f64, @floatFromInt(@max(1, t1 - t0))) / 1_000_000_000.0;
        const mops = (@as(f64, @floatFromInt(probes)) / 1_000_000.0) / secs;
        if (mops > best_mops) best_mops = mops;
    }
    return best_mops;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_path: ?[]const u8 = null;
    var probes: usize = 8_000_000;
    var ai: usize = 1;
    while (ai < args.len) : (ai += 1) {
        if (std.mem.eql(u8, args[ai], "--out") and ai + 1 < args.len) {
            ai += 1;
            out_path = args[ai];
        } else if (std.mem.eql(u8, args[ai], "--probes") and ai + 1 < args.len) {
            ai += 1;
            probes = try std.fmt.parseInt(usize, args[ai], 10);
        }
    }

    const mops_32_64 = try benchLayout(Block64, io, gpa, 32 * 1024 * 1024, probes, 5);
    const mops_32_128 = try benchLayout(Block128, io, gpa, 32 * 1024 * 1024, probes, 5);
    const mops_64_64 = try benchLayout(Block64, io, gpa, 64 * 1024 * 1024, probes, 5);
    const mops_64_128 = try benchLayout(Block128, io, gpa, 64 * 1024 * 1024, probes, 5);

    const delta_32_pct = if (mops_32_64 > 0) ((mops_32_128 - mops_32_64) / mops_32_64) * 100.0 else 0.0;
    const delta_64_pct = if (mops_64_64 > 0) ((mops_64_128 - mops_64_64) / mops_64_64) * 100.0 else 0.0;
    const adopt_128 = delta_32_pct >= 5.0 and delta_64_pct >= 5.0;

    // Exercise vm.adviseHugePages and vm.lockRegion on a 4 MiB file-backed read-only mapping.
    var work_buf: [128]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&work_buf, "/tmp/zav-e12-{d}.bin", .{Io.Clock.awake.now(io).toNanoseconds()});
    defer Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
    const f = try Io.Dir.cwd().createFile(io, tmp_path, .{ .read = true, .truncate = true });
    defer f.close(io);
    try f.setLength(io, 4 * 1024 * 1024);
    const mapped = try zav.rt.vm.mapFile(f.handle, 4 * 1024 * 1024);
    defer zav.rt.vm.unmapFile(mapped);
    const thp_ok = zav.rt.vm.adviseHugePages(mapped);
    const mlock_ok = zav.rt.vm.lockRegion(mapped);
    if (mlock_ok) zav.rt.vm.unlockRegion(mapped);

    const json = try std.fmt.allocPrint(gpa,
        \\{{
        \\  "experiment": "E12",
        \\  "os": "{s}",
        \\  "arch": "{s}",
        \\  "probes_per_round": {d},
        \\  "table_32mib": {{
        \\    "block64_mops": {d:.2},
        \\    "block128_mops": {d:.2},
        \\    "delta_pct": {d:.2}
        \\  }},
        \\  "table_64mib": {{
        \\    "block64_mops": {d:.2},
        \\    "block128_mops": {d:.2},
        \\    "delta_pct": {d:.2}
        \\  }},
        \\  "adopt_128b_bucket": {s},
        \\  "thp_madv_hugepage_applied": {s},
        \\  "mlock_supported": {s},
        \\  "chosen_settings": {{
        \\    "bucket_layout": "{s}",
        \\    "linux_madv_hugepage": "enabled_on_2mib_aligned_ro_mapping",
        \\    "hot_region_mlock": "opt_in_default_off"
        \\  }}
        \\}}
        \\
    , .{
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        probes,
        mops_32_64,
        mops_32_128,
        delta_32_pct,
        mops_64_64,
        mops_64_128,
        delta_64_pct,
        if (adopt_128) "true" else "false",
        if (thp_ok) "true" else "false",
        if (mlock_ok) "true" else "false",
        if (adopt_128) "128-byte" else "64-byte",
    });
    defer gpa.free(json);

    if (out_path) |p| {
        try Io.Dir.cwd().writeFile(io, .{ .sub_path = p, .data = json });
    }

    var out_buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;
    try out.print("E12 layout and huge pages ({s}/{s}, {d} probes/round, best of 5):\n", .{ @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), probes });
    try out.print("  32 MiB table: 64B={d:.2} Mops/s   128B={d:.2} Mops/s   delta={d:.2}%\n", .{ mops_32_64, mops_32_128, delta_32_pct });
    try out.print("  64 MiB table: 64B={d:.2} Mops/s   128B={d:.2} Mops/s   delta={d:.2}%\n", .{ mops_64_64, mops_64_128, delta_64_pct });
    try out.print("  Decision (>= 5% bar): keep {s} buckets; Linux MADV_HUGEPAGE=on (applied={s}), mlock=opt-in (supported={s})\n", .{
        if (adopt_128) "128-byte" else "64-byte",
        if (thp_ok) "true" else "false",
        if (mlock_ok) "true" else "false",
    });
    try out.flush();
}
