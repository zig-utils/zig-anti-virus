//! zavd: clamd-compatible protocol, native zavp/1 protocol, connections, clamd.conf.
//! See docs/DESIGN.md for the design this module implements.

pub const clamd_conf = @import("clamd_conf.zig");
pub const clamd_proto = @import("clamd_proto.zig");
pub const native_proto = @import("native_proto.zig");

test {
    _ = clamd_conf;
    _ = clamd_proto;
    _ = native_proto;
}
