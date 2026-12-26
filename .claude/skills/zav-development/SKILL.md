---
name: zav-development
description: Develop and maintain zig-anti-virus (zav / zavd), the mmap-first Guardian anti-malware engine and clamd-compatible daemon. Use when editing src/engine, src/db, src/daemon, src/cli, src/rt, src/host, src/cve, checking docs/DESIGN.md contracts, verifying the Zig pin, picking ready Guardian issues, or reading ReviewOS CI verdicts.
---

# zig-anti-virus (`zav` / `zavd`) development

`zav` is the mmap-first anti-malware scan engine and daemon behind Guardian
(`stacksjs/guardian`). Read [`docs/DESIGN.md`](../../../docs/DESIGN.md) and
[`AGENTS.md`](../../../AGENTS.md) before touching any hot path — `DESIGN.md`
owns `.zavdb` layouts, memory accounting, and CI performance budgets.

## 1. Architecture map

- Database & compiler: [`src/db/`](../../../src/db/) (`.zavdb` 4096-byte header, hash tables, pattern sections), [`src/compile/`](../../../src/compile/) (hex-signature IR, atom selection, PCRE/YARA/Guardian rules), [`src/cve/`](../../../src/cve/) (`.zavcve`)
- Scanning hot path: [`src/engine/`](../../../src/engine/), [`src/match/`](../../../src/match/), [`src/hash/`](../../../src/hash/), [`src/simd/`](../../../src/simd/)
- Format unpackers & normalizers: [`src/fmt/`](../../../src/fmt/) (PE, ELF, Mach-O, ZIP, CAB, 7z, PDF, MIME, OLE, scripts)
- Runtime, daemon, and host watchers: [`src/rt/`](../../../src/rt/), [`src/daemon/`](../../../src/daemon/) (`clamd`-compatible `zavd`), [`src/watch/`](../../../src/watch/), [`src/host/`](../../../src/host/), [`src/update/`](../../../src/update/)
- C ABI & Bun FFI: [`src/capi/`](../../../src/capi/), [`include/`](../../../include/), [`ts/`](../../../ts/)

## 2. Toolchain and dependency rules

- Zig `0.17.0-dev.1857` is pinned across `build.zig.zon`, `deps.yaml`, CI, and
  `README.md`. Provide it via `pantry install` and verify alignment with:
  ```bash
  bun scripts/check-pin.ts
  ```
- Dependencies in `build.zig.zon` must be Pantry registry tarballs with hashes,
  never relative paths. `zig-bench` is lazy and fetched only when `-Dbench=true`.

## 3. Core build & test commands

```bash
zig build                          # zav and zavd binaries
zig build -Dmulticall=true         # multi-call zav binary
zig build -Dscanner-only=true      # compact CLI without host/audit/cve/bench
zig build test                     # full module tree, C ABI, C smoke test
zig build test-unit -Dtest-filter=<substr>
zig build test -Doptimize=safe
```

## 4. Issue order, CI, and commits

- Work the lowest open `ready` Guardian issue in phase order from
  `stacksjs/guardian#2`. Scope is the work; Acceptance criteria define done.
- GitHub Actions may be disabled — CI runs on ReviewOS (`ReviewOS / CI` and
  `ReviewOS / Differential` commit statuses).
- Push small conventional commits directly to `origin/main` as the human author
  with `Closes #N` when finishing an issue and no `Co-Authored-By` trailers.
