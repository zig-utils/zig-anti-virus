//! zavd: clamd-compatible protocol, native zavp/1 protocol, connections, clamd.conf.
//! See docs/DESIGN.md for the design this module implements.

pub const clamd_proto = @import("clamd_proto.zig");

test {
    _ = clamd_proto;
}
