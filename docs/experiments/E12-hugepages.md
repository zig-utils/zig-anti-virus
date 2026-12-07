# E12: Huge pages for the hot region and 128-byte layouts (P6.19)

Evaluates file-backed transparent huge pages (`MADV_HUGEPAGE`), optional `mlock` of the hot `.zavdb` region, and 128-byte vs 64-byte bucket layouts on Apple silicon against the adoption bar (>= 5% throughput gain and zero private-dirty increase).

## Method

- Harness: `zig build e12-layout -Doptimize=ReleaseFast -- --out bench/results/e12-layout-apple-arm64.json` (`bench/e12_layout.zig`)
- Tables: 32 MiB and 64 MiB hot tables (exceeding L2/LLC to match `.zavdb` prefilter/hash lookup pressure), 8,000,000 random 4-probe blocked lookups per round, best of 5 rounds
- Compares 64-byte blocks (512-bit, portable baseline) vs 128-byte blocks (1024-bit, Apple silicon cache line)
- Exercises `vm.adviseHugePages` (`MADV_HUGEPAGE` on 2 MiB-aligned read-only spans on Linux) and `vm.lockRegion` (`mlock`/`munlock`) on a 4 MiB read-only file mapping
- Result file: [`bench/results/e12-layout-apple-arm64.json`](../../bench/results/e12-layout-apple-arm64.json)

## Results (macOS aarch64, ReleaseFast)

| Hot table size | 64-byte blocks (Mops/s) | 128-byte blocks (Mops/s) | Delta | >= +5% bar |
|---|---:|---:|---:|---|
| 32 MiB | 36.33 | 36.06 | -0.73% | **NO (keep 64B)** |
| 64 MiB | 36.94 | 36.56 | -1.04% | **NO (keep 64B)** |

## Chosen settings (recorded in `docs/DESIGN.md`)

1. **Read-only bucket layout: keep 64-byte blocks.** A 64-byte aligned block already sits completely within a single 128-byte Apple silicon cache line, so widening blocks to 128 bytes produces -0.73% to -1.04% (no speedup). Mutable per-worker synchronization slots (e.g., `epoch.Slot`) remain 128-byte aligned to avoid false sharing.
2. **Linux file-backed transparent huge pages (`MADV_HUGEPAGE`): enabled by default (`OpenOptions.advise_huge_pages = true`).** `vm.adviseHugePages` applies `MADV_HUGEPAGE` only to 2 MiB-aligned interior spans of the read-only `.zavdb` mapping; it adds zero private-dirty memory and silently falls back when the kernel or filesystem does not support file-backed THP. Scratch arenas never use huge pages.
3. **Hot-region `mlock`: opt-in (`OpenOptions.lock_hot_region = false`).** Exposed through `vm.lockRegion` / `vm.unlockRegion` for hosts under severe page-cache pressure while keeping default installations safely within `RLIMIT_MEMLOCK`.
