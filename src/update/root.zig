//! Signature and feed updates: fetch, out-of-process compile, atomic swap.
//! See docs/DESIGN.md for the design this module implements.

pub const updater = @import("updater.zig");

test {
    _ = updater;
    _ = @This();
}
