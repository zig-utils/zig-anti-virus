---
name: c-abi-ffi-and-fuzzing
description: Maintain zig-anti-virus C ABI (src/capi/, include/), Bun FFI bindings (ts/), macOS Endpoint Security helper (es-helper), and deterministic fuzzing. Use when changing exported C symbols, running zig build lib, zig build es-helper, bun test ts, or zig build fuzz.
---

# C ABI, Bun FFI, macOS Endpoint Security, and fuzzing

## 1. Build and verify the C ABI and Bun binding

```bash
zig build lib -Doptimize=fast       # static + shared libzav and include/ headers
zig build test                      # includes C smoke test
bun test ts                         # Bun FFI binding against zig-out
zig build es-helper                 # macOS Endpoint Security helper
```

- Keep [`src/capi/`](../../../src/capi/), [`include/`](../../../include/), and
  [`ts/`](../../../ts/) strictly synchronized whenever adding or modifying
  versioned `_v1` symbols, option structs, or status codes.
- Never commit compiled binaries or shared libraries.

## 2. Deterministic and targeted fuzzing

```bash
zig build fuzz -Dfuzz-iterations=100000 -Dfuzz-seed=1
zig build fuzz -Dfuzz-target=<substr> -Dfuzz-iterations=50000 -Dfuzz-seed=1
zig build test -Doptimize=safe
```

Run both deterministic fuzzing and `-Doptimize=safe` whenever modifying format
unpackers (`src/fmt/`), `.zavdb` mmap readers (`src/db/`), or C ABI pointer
boundaries (`src/capi/`).
