//! Root of one CPU-variant object of the stage-one kernel. build.zig compiles it once per entry
//! in src/hash/variants.zig with that variant's CPU model and an options module naming it, and
//! the copies link into one binary as `zav_stage1_<name>` (match/prefilter.zig dispatches).
const std = @import("std");
const kernel = @import("stage1.zig");
const name = @import("zav_stage1_variant").name;

// Keep each standalone CPU-variant object free of std.debug's 256 KiB threadlocal
// signal stack so linking all variants never bloats a consumer's static TLS.
pub const panic = std.debug.no_panic;

comptime {
    @export(&kernel.runArgs, .{ .name = "zav_stage1_" ++ name });
}
