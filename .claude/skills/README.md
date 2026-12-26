# Project skills

Packaged workflows for developing and verifying `zig-anti-virus` (`zav`/`zavd`).

| Skill | Use it for |
| --- | --- |
| [`zav-development`](zav-development/SKILL.md) | Engine/daemon architecture, `docs/DESIGN.md` contracts, Zig pin checks, Guardian issue workflow, ReviewOS CI. |
| [`signature-and-format-engines`](signature-and-format-engines/SKILL.md) | `src/fmt/` hostile-input parsers, signature compiler, `zig build diff` vs libclamav, PCRE2 `e13`, E1–E14 experiments. |
| [`c-abi-ffi-and-fuzzing`](c-abi-ffi-and-fuzzing/SKILL.md) | `zig build lib`, C ABI headers, Bun FFI `ts/`, macOS `es-helper`, deterministic fuzzing (`-Dfuzz-target`). |

`.agents/skills` symlinks to this directory so all agent tools share one copy.
