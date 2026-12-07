//! Virtual memory the engine manages itself: read-only file mappings for databases, and reserved
//! anonymous regions for scratch. One implementation per OS family, so the callers stay free of
//! `posix.mmap`, which does not exist on Windows.
//!
//! Files a scan reads are mapped guarded (`mapGuarded`): such a file can be truncated while it is
//! read, and rt/fault.zig answers the fault that makes with zero pages instead of letting it end
//! the process.
//!
//! `std.Io.File.MemoryMap` is not used for databases: when mapping fails it falls back to reading
//! the file into the heap, which would turn a 200 MB database into private memory without saying
//! so. A failed mapping here is an error.
const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const windows = std.os.windows;
const fault = @import("fault.zig");

const is_windows = builtin.os.tag == .windows;

pub const Mapping = []align(std.heap.page_size_min) const u8;
pub const Region = []align(std.heap.page_size_min) u8;

pub const MapError = error{ AccessDenied, MapFailed, OutOfMemory };

/// In test builds, the calls here a warm scan must not make or must undo, counted
/// (engine/scan_test.zig): reservations and their releases, file mappings, guarded or not,
/// and their unmaps. Other builds have no counters and count nothing.
pub const counts = if (builtin.is_test) struct {
    pub var reserves: std.atomic.Value(u64) = .init(0);
    pub var releases: std.atomic.Value(u64) = .init(0);
    pub var maps: std.atomic.Value(u64) = .init(0);
    pub var unmaps: std.atomic.Value(u64) = .init(0);

    /// File mappings open now, the engine's databases included.
    pub fn openMaps() u64 {
        return maps.load(.monotonic) -% unmaps.load(.monotonic);
    }
} else struct {};

inline fn tally(comptime name: []const u8) void {
    if (builtin.is_test) _ = @field(counts, name).fetchAdd(1, .monotonic);
}

/// Map `len` bytes of an open file, read-only. Pages are shared with the page cache and never
/// copied: the mapping costs no private memory however large the file is.
pub fn mapFile(handle: std.Io.File.Handle, len: usize) MapError!Mapping {
    if (len == 0) return error.MapFailed;
    if (is_windows) {
        var section: windows.HANDLE = windows.INVALID_HANDLE_VALUE;
        switch (windows.ntdll.NtCreateSection(
            &section,
            .{ .SPECIFIC = .{ .SECTION = .{ .QUERY = true, .MAP_READ = true } }, .STANDARD = .{ .RIGHTS = .REQUIRED } },
            null,
            null, // the whole file
            .{ .READONLY = true },
            .{ .COMMIT = true },
            handle,
        )) {
            .SUCCESS => {},
            .ACCESS_DENIED => return error.AccessDenied,
            else => return error.MapFailed,
        }
        // The view keeps the section alive; the handle is not needed past mapping.
        defer _ = windows.ntdll.NtClose(section);
        var base: ?*anyopaque = null;
        var view_len: windows.SIZE_T = len;
        switch (windows.ntdll.NtMapViewOfSection(section, windows.current_process, @ptrCast(&base), null, 0, null, &view_len, .Unmap, .{}, .{ .READONLY = true })) {
            .SUCCESS => {},
            .ACCESS_DENIED, .SECTION_PROTECTION => return error.AccessDenied,
            else => return error.MapFailed,
        }
        const ptr: [*]align(std.heap.page_size_min) const u8 = @ptrCast(@alignCast(base.?));
        tally("maps");
        return ptr[0..len];
    }
    const m = posix.mmap(null, len, .{ .READ = true }, .{ .TYPE = .PRIVATE }, handle, 0) catch |e| return switch (e) {
        error.AccessDenied, error.PermissionDenied => error.AccessDenied,
        error.OutOfMemory => error.OutOfMemory,
        else => error.MapFailed,
    };
    tally("maps");
    return m;
}

pub fn unmapFile(mapping: Mapping) void {
    tally("unmaps");
    if (is_windows) {
        _ = windows.ntdll.NtUnmapViewOfSection(windows.current_process, @ptrCast(@constCast(mapping.ptr)));
        return;
    }
    posix.munmap(mapping);
}

/// A read-only mapping of a file that may shrink while it is read. Pages the file loses under
/// it read as zeros (rt/fault.zig), and `zeroedFrom` says from where.
pub const Guarded = struct {
    bytes: Mapping,
    token: fault.Token,

    /// The offset from which the mapping reads zeros the file never held, or null.
    pub fn zeroedFrom(g: Guarded) ?usize {
        if (is_windows) return null;
        return fault.zeroedFrom(g.token);
    }
};

pub const GuardError = MapError || error{
    /// The file cannot be mapped safely here: a Windows file not on a local fixed volume, a
    /// system with no fault guard, or a thread already holding `fault.max_guards`. Read it.
    Unguarded,
};

/// Map `len` bytes of an open file, read-only, guarded on the calling thread until
/// `unmapGuarded`, which the same thread calls.
///
/// The mapping is shared on macOS and private elsewhere (`fault.map_type`): on macOS a private
/// mapping of a file truncated under it keeps reading the bytes the file lost and never faults,
/// where a shared one faults as Linux does for either. On Linux it stays private, as unguarded
/// mappings are, because some filesystems refuse a shared one. Read-only, the two cost the same.
pub fn mapGuarded(handle: std.Io.File.Handle, len: usize) GuardError!Guarded {
    if (len == 0) return error.MapFailed;
    if (is_windows) {
        // A mapped view keeps a file on a local volume from being truncated; a file on a
        // network share or removable media can still lose its pages, and Windows raises an
        // in-page error no handler here answers.
        if (!localFixed(handle)) return error.Unguarded;
        return .{ .bytes = try mapFile(handle, len), .token = 0 };
    }
    if (!fault.supported) return error.Unguarded;
    const m = posix.mmap(null, len, .{ .READ = true }, .{ .TYPE = fault.map_type }, handle, 0) catch |e| return switch (e) {
        error.AccessDenied, error.PermissionDenied => error.AccessDenied,
        error.OutOfMemory => error.OutOfMemory,
        else => error.MapFailed,
    };
    const token = fault.guard(@intFromPtr(m.ptr), len) orelse {
        posix.munmap(m);
        return error.Unguarded;
    };
    // A scan feeds it front to back: read ahead of it. Only advice, so a refusal changes nothing.
    posix.madvise(@constCast(m.ptr), m.len, posix.MADV.SEQUENTIAL) catch {};
    tally("maps");
    return .{ .bytes = m, .token = token };
}

/// Release a guarded mapping. Returns `zeroedFrom` as it was at the end.
pub fn unmapGuarded(g: Guarded) ?usize {
    if (is_windows) {
        unmapFile(g.bytes);
        return null;
    }
    const zeroed = fault.unguard(g.token);
    posix.munmap(g.bytes);
    tally("unmaps");
    return zeroed;
}

/// Whether a Windows file is on a local fixed disk, as GetDriveType's DRIVE_FIXED: a disk
/// device that is neither removable nor remote. Asked of the handle, so no path is needed.
fn localFixed(handle: windows.HANDLE) bool {
    const DeviceInfo = extern struct { device_type: u32, characteristics: u32 };
    const file_device_disk = 0x07;
    const file_removable_media = 0x01;
    const file_remote_device = 0x10;
    var iosb: windows.IO_STATUS_BLOCK = undefined;
    var info: DeviceInfo = undefined;
    if (windows.ntdll.NtQueryVolumeInformationFile(handle, &iosb, &info, @sizeOf(DeviceInfo), .Device) != .SUCCESS) return false;
    return info.device_type & 0xffff == file_device_disk and info.characteristics & (file_removable_media | file_remote_device) == 0;
}

/// Reserve `len` bytes of zeroed, writable memory. Nothing is resident, or counted as private
/// memory, until a page is first touched.
pub fn reserve(len: usize) error{OutOfMemory}!Region {
    if (is_windows) {
        // Committed up front so touching a page needs no further call, which Windows charges
        // against the commit limit but not the working set: pages still arrive zeroed on demand.
        var base: ?*anyopaque = null;
        var size: windows.SIZE_T = len;
        if (windows.ntdll.NtAllocateVirtualMemory(windows.current_process, @ptrCast(&base), 0, &size, .{ .COMMIT = true, .RESERVE = true }, .{ .READWRITE = true }) != .SUCCESS)
            return error.OutOfMemory;
        const ptr: [*]align(std.heap.page_size_min) u8 = @ptrCast(@alignCast(base.?));
        tally("reserves");
        return ptr[0..len];
    }
    var flags: posix.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true };
    if (@hasField(posix.MAP, "NORESERVE")) flags.NORESERVE = true;
    const region = posix.mmap(null, len, .{ .READ = true, .WRITE = true }, flags, -1, 0) catch return error.OutOfMemory;
    tally("reserves");
    return region;
}

pub fn release(region: Region) void {
    tally("releases");
    if (is_windows) {
        var base: ?*anyopaque = region.ptr;
        var size: windows.SIZE_T = 0;
        _ = windows.ntdll.NtFreeVirtualMemory(windows.current_process, @ptrCast(&base), &size, .{ .RELEASE = true });
        return;
    }
    posix.munmap(region);
}

/// How many Darwin discards fell back to MADV_FREE_REUSABLE (pages then hidden from
/// phys_footprint until reused).
pub var discard_fallbacks: std.atomic.Value(u64) = .init(0);

/// Return the pages of `range` (page-aligned, inside a reserved region) to the system. The range
/// stays usable; its contents afterwards are unspecified (zero, except on Darwin's fallback
/// below, which may keep the old bytes), so callers must not read it before writing.
pub fn discard(range: Region) void {
    if (range.len == 0) return;
    // Darwin replaces whole pages with MAP_FIXED: a length that is not a page multiple would
    // drop the bytes after it on the last page, where madvise only advised.
    std.debug.assert(std.mem.isAligned(range.len, std.heap.pageSize()));
    if (is_windows) {
        // Decommit frees the pages; committing again hands back zeroed ones on first touch.
        var base: ?*anyopaque = range.ptr;
        var size: windows.SIZE_T = range.len;
        if (windows.ntdll.NtFreeVirtualMemory(windows.current_process, @ptrCast(&base), &size, .{ .DECOMMIT = true }) != .SUCCESS) return;
        base = range.ptr;
        size = range.len;
        _ = windows.ntdll.NtAllocateVirtualMemory(windows.current_process, @ptrCast(&base), 0, &size, .{ .COMMIT = true }, .{ .READWRITE = true });
        return;
    }
    if (builtin.os.tag.isDarwin()) {
        // Not MADV_FREE_REUSABLE: it takes the pages out of phys_footprint, but pages touched
        // again are only charged after MADV_FREE_REUSE, so a trimmed scratch arena would hide
        // its next working set from the memory metric (DESIGN section 8; measured in
        // docs/experiments/P5-adversarial-memory.md). Fresh zero pages mapped over the range
        // free the old ones at once and are charged again on first touch.
        var flags: posix.MAP = .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true };
        if (@hasField(posix.MAP, "NORESERVE")) flags.NORESERVE = true;
        if (posix.mmap(range.ptr, range.len, .{ .READ = true, .WRITE = true }, flags, -1, 0)) |_| return else |_| {}
        // The mapping could not be replaced (out of map entries or memory; XNU keeps the old
        // one): fall back to the advice, which brings back the undercount above until the
        // pages are reused. Counted so it does not go unseen.
        _ = discard_fallbacks.fetchAdd(1, .monotonic);
        posix.madvise(range.ptr, range.len, std.c.MADV.FREE_REUSABLE) catch {};
        return;
    }
    posix.madvise(range.ptr, range.len, posix.MADV.DONTNEED) catch {};
}

pub const huge_page_size: usize = 2 * 1024 * 1024;

/// Advise Linux to back any 2 MiB-aligned interior span of a read-only mapping with transparent
/// huge pages (`MADV_HUGEPAGE`). File-backed THP stays shared/clean and adds zero private-dirty
/// memory. Returns true when the advisory call succeeded on at least one 2 MiB span.
pub fn adviseHugePages(bytes: []const u8) bool {
    if (builtin.os.tag != .linux) return false;
    const start = @intFromPtr(bytes.ptr);
    const end = start + bytes.len;
    const aligned_start = std.mem.alignForward(usize, start, huge_page_size);
    const aligned_end = std.mem.alignBackward(usize, end, huge_page_size);
    if (aligned_end <= aligned_start) return false;
    const ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(aligned_start);
    posix.madvise(ptr, aligned_end - aligned_start, posix.MADV.HUGEPAGE) catch return false;
    return true;
}

/// Optional `mlock` for a read-only hot database region under memory pressure (opt-in so normal
/// deployments stay inside default RLIMIT_MEMLOCK). Returns true on success.
pub fn lockRegion(bytes: []const u8) bool {
    if (is_windows or bytes.len == 0) return false;
    const page = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, @intFromPtr(bytes.ptr), page);
    const end = std.mem.alignForward(usize, @intFromPtr(bytes.ptr) + bytes.len, page);
    if (end <= start) return false;
    return std.c.mlock(@ptrFromInt(start), end - start) == 0;
}

pub fn unlockRegion(bytes: []const u8) void {
    if (is_windows or bytes.len == 0) return;
    const page = std.heap.pageSize();
    const start = std.mem.alignBackward(usize, @intFromPtr(bytes.ptr), page);
    const end = std.mem.alignForward(usize, @intFromPtr(bytes.ptr) + bytes.len, page);
    if (end <= start) return;
    _ = std.c.munlock(@ptrFromInt(start), end - start);
}

test "a file mapping sees the file's bytes" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var data: [9000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 31);
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = &data });
    const file = try tmp.dir.openFile(io, "f", .{});
    defer file.close(io);
    const mapping = try mapFile(file.handle, data.len);
    defer unmapFile(mapping);
    try std.testing.expectEqualSlices(u8, &data, mapping);
}

test "mapGuarded maps a file on a local fixed volume" {
    if (!fault.supported and !is_windows) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var data: [9000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 37 +% 5);
    try tmp.dir.writeFile(io, .{ .sub_path = "fixed.bin", .data = &data });
    const file = try tmp.dir.openFile(io, "fixed.bin", .{});
    defer file.close(io);
    if (is_windows) try std.testing.expect(localFixed(file.handle));
    const g = try mapGuarded(file.handle, data.len);
    try std.testing.expectEqualSlices(u8, &data, g.bytes);
    try std.testing.expectEqual(@as(?usize, null), unmapGuarded(g));
}

test "a guarded mapping sees the file's bytes, and zeros from where the file was cut" {
    if (!fault.supported) return error.SkipZigTest;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const page = std.heap.pageSize();
    const data = try std.testing.allocator.alloc(u8, 4 * page + 100);
    defer std.testing.allocator.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31 | 1);
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = data });
    const file = try tmp.dir.openFile(io, "f", .{ .mode = .read_write });
    defer file.close(io);
    const g = try mapGuarded(file.handle, data.len);
    try std.testing.expectEqualSlices(u8, data, g.bytes);
    try std.testing.expectEqual(@as(?usize, null), g.zeroedFrom());
    try file.setLength(io, 2 * page);
    try std.testing.expectEqualSlices(u8, data[0 .. 2 * page], g.bytes[0 .. 2 * page]);
    try std.testing.expect(std.mem.allEqual(u8, g.bytes[2 * page ..], 0));
    try std.testing.expectEqual(@as(?usize, 2 * page), g.zeroedFrom());
    try std.testing.expectEqual(@as(?usize, 2 * page), unmapGuarded(g));
}

test "test builds count reservations, mappings and what gives them back" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f", .data = "counted" });
    const file = try tmp.dir.openFile(io, "f", .{});
    defer file.close(io);
    const reserves = counts.reserves.load(.monotonic);
    const releases = counts.releases.load(.monotonic);
    const open = counts.openMaps();
    const maps = counts.maps.load(.monotonic);
    const region = try reserve(std.heap.pageSize());
    try std.testing.expectEqual(reserves + 1, counts.reserves.load(.monotonic));
    release(region);
    try std.testing.expectEqual(releases + 1, counts.releases.load(.monotonic));
    const m = try mapFile(file.handle, 7);
    try std.testing.expectEqual(open + 1, counts.openMaps());
    unmapFile(m);
    if (mapGuarded(file.handle, 7)) |g| {
        try std.testing.expectEqual(open + 1, counts.openMaps());
        _ = unmapGuarded(g);
    } else |err| if (err != error.Unguarded) return err;
    try std.testing.expectEqual(open, counts.openMaps());
    try std.testing.expect(counts.maps.load(.monotonic) > maps);
}

test "a reserved region is zeroed, writable, and usable after a discard" {
    const page = std.heap.pageSize();
    const region = try reserve(16 * page);
    defer release(region);
    try std.testing.expect(std.mem.allEqual(u8, region[0 .. 4 * page], 0));
    @memset(region, 0x5a);
    const tail: Region = @alignCast(region[4 * page ..]);
    discard(tail);
    @memset(tail, 7);
    try std.testing.expectEqual(@as(u8, 7), region[region.len - 1]);
    try std.testing.expectEqual(@as(u8, 0x5a), region[0]);
}

test "discarded pages leave the footprint and are charged again when touched" {
    // phys_footprint is the macOS memory metric; Linux's MADV_DONTNEED has no such accounting.
    if (!builtin.os.tag.isDarwin()) return error.SkipZigTest;
    const footprint = struct {
        fn get() u64 {
            var info: std.c.task_vm_info_data_t = undefined;
            var count: std.c.mach_msg_type_number_t = std.c.TASK.VM.INFO_COUNT;
            if (std.c.task_info(std.c.mach_task_self(), std.c.TASK.VM.INFO, @ptrCast(&info), &count) != 0) return 0;
            return info.phys_footprint;
        }
    }.get;
    const len = 8 * 1024 * 1024;
    const region = try reserve(2 * len);
    defer release(region);
    const half: Region = region[0..len];
    @memset(half, 1);
    const touched = footprint();
    discard(half);
    const trimmed = footprint();
    try std.testing.expect(touched -| trimmed >= len - len / 8);
    // The next working set counts again.
    @memset(half, 2);
    try std.testing.expect(footprint() -| trimmed >= len - len / 8);
}
