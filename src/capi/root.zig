//! C ABI (include/zav.h) for embedding, used by the Bun binding and real-time watchers.
//! See docs/DESIGN.md section 9.3 for the design this module implements.
pub const core = @import("core.zig");

pub const Status = core.Status;
pub const Verdict = core.Verdict;
pub const OpenFlags = core.OpenFlags;
pub const ScanFlags = core.ScanFlags;
pub const JobKind = core.JobKind;
pub const OpenOpts = core.OpenOpts;
pub const Result = core.Result;
pub const Job = core.Job;
pub const Completion = core.Completion;
pub const EngineHandle = core.EngineHandle;
pub const ScratchHandle = core.ScratchHandle;
pub const StreamHandle = core.StreamHandle;
pub const QueueHandle = core.QueueHandle;

test {
    _ = core;
}
