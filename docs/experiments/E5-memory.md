# E5: Idle, nominal, and peak memory, and the reload delta (P6.16)

Measures `zavd` external-process memory across idle (16 workers), nominal mixed load, worst-case 16-worker pressure, 100 consecutive live `RELOAD`s under sustained load, and 500,000 sustained `ScanCache` inserts.

## Method

- Harness: `zig build e5-memory -Doptimize=ReleaseFast -- --out bench/results/e5-memory-apple-arm64.json` (`bench/e5_memory.zig`)
- Daemon: `zig-out/bin/zavd` (multi-worker pool upgraded in `src/cli/zavd.zig`, `MaxThreads 16`, `MaxConnectionQueueLength 2048`, shared `BigWindowBudget`, `EngineStore` with 16 epoch slots)
- Database: `zig-out/bench-data/pipeline.zavdb` (read-only mmap via `src/db/reader.zig`)
- Sampler: external process sampling via `proc_pid_rusage` (`ri_phys_footprint` as private-dirty and `ri_resident_size` as RSS on macOS; `/proc/<pid>/smaps_rollup` `Private_Dirty`, `Rss`, and `Pss` on Linux)
- Result file: [`bench/results/e5-memory-apple-arm64.json`](../../bench/results/e5-memory-apple-arm64.json)

## Results (macOS aarch64, ReleaseFast, 16 workers)

| Phase | Private-dirty | RSS | Target | Verdict |
|---|---:|---:|---:|---|
| Idle (16 workers) | 5.22 MiB | 5.95 MiB | <= 24 MiB | **PASS** |
| Nominal mixed load (8 clients, 8,892 scans, 0 errors) | 22.11 MiB | 23.08 MiB | <= 64 MiB | **PASS** |
| Peak 16-worker pressure (16 clients x 2 MiB streams, 445 scans, 0 errors) | 30.88 MiB | 49.53 MiB | informational | **PASS** |
| 100 live `RELOAD`s under sustained load (100/100 ok, 0 scan errors) | +1.45 MiB (30.86 -> 32.31 MiB) | - | <= 2 MiB | **PASS** |
| `ScanCache` 500,000 inserts (`MAP_SHARED` `scan-cache.zavc`) | +0.00 MiB (3.92 -> 3.92 MiB) | - | flat | **PASS** |

## Analysis

1. **Idle footprint (5.22 MiB with 16 workers):** Each worker allocates a virtual scratch reservation (`Scratch.init`) that remains demand-paged until touched, plus a 512 KiB thread stack. The mapped `.zavdb` stays in clean, file-backed pages, leaving idle private-dirty 4.6x below the 24 MiB ceiling.
2. **Nominal and peak footprint (22.11 MiB nominal, 30.88 MiB under 16-worker pressure):** Per-worker scratch arenas reset to `base` between scans without heap allocations, and large `INSTREAM` payloads spill through `StreamScan` rather than accumulating in private memory.
3. **100 consecutive live reloads (+1.45 MiB delta):** `EngineStore.reload` swaps the active `*layerscan.Engine` pointer atomically and reclaims retired mappings via epoch tracking (`src/rt/epoch.zig`). Even across 100 back-to-back reloads while 4 clients continuously scan, private-dirty rises by 1.45 MiB (well within the 2 MiB budget) with zero scan errors.
4. **Scan-cache dirty pages (+0.00 MiB over 500,000 inserts):** Because `ScanCache` uses `MAP_SHARED` over `scan-cache.zavc` and calls `msync(MS_ASYNC)` every 256 writes, sustained inserts dirty only shared file-backed pages and add zero private-dirty memory.
