//! Real-time protection: fanotify (Linux), FSEvents and Endpoint Security (macOS).
//! See docs/DESIGN.md for the design this module implements.
pub const fanotify = @import("fanotify.zig");
pub const fsevents = @import("fsevents.zig");

test {
    _ = fanotify;
    _ = fsevents;
}
