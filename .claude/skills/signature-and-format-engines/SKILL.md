---
name: signature-and-format-engines
description: Work on zav signature compilation, ClamAV/YARA/PCRE matching, container/archive/executable parsers (src/fmt/), and libclamav differential verification. Use when editing src/fmt/, src/compile/, src/match/, or running zig build diff, diff-tool, e13, census, bytecode-census, prefilter, or adversarial-mem.
---

# Signature matching, format parsers, and differential verification

## 1. Hostile-input invariants for `src/fmt/`

Every container/archive/executable unpacker (`ZIP`, `CAB`, `7z`, `PE`, `ELF`,
`Mach-O`, `PDF`, `OLE`, `MIME`) parses untrusted, actively adversarial files:

- Enforce strict nesting depth, expansion ratio, entry count, and memory caps
  from [`docs/DESIGN.md`](../../../docs/DESIGN.md). Never buffer unbounded
  decompressed payloads in RAM.
- Embedded archive header scans (e.g. ZIP/CAB/7z inside polyglots) must remain
  linear-time and bounded so crafted inputs cannot trigger quadratic rescans.
- Every parser fix must add a regression test and exercise the corresponding
  fuzz target.

## 2. Differential and corpus verification

```bash
zig build diff-tool                 # build zav-diff
zig build diff                      # compare zav vs recorded libclamav verdicts on both engines
zig build e13 -- <CORPUS>           # compare zig-regex byte mode vs PCRE2 (-Dpcre2=<prefix>)
zig build census -- <files.cvd>     # count ClamAV signatures
zig build bytecode-census -- <files.cvd>
zig build prefilter -- <cmd> <db> <corpus...>
zig build gram-model -- <corpus...>
zig build adversarial-mem -- --threads 2 --engine all
```

## 3. Performance experiments (`E1`–`E14`)

Targeted experiment runners exist directly in `build.zig` — use them instead of
ad-hoc harnesses:

- `zig build e1 -- <db> <cvd-dir> <corpus...>` (hash index lookup & skipped hashing)
- `zig build pipeline-bench -- <db> <corpus...>` (per-core stage throughput)
- `zig build e5-memory`, `zig build e6-io`, `zig build e10-cache`,
  `zig build e11-fanotify`, `zig build e12-layout`, `zig build e14-concurrency`
- `zig build bench -Dbench=true -- zig-out/bench.json`
