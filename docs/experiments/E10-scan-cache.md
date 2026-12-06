# E10: Scan-Cache Fault Injection and Warm-Rescan Speedup (P6.18)

- Host: Apple Silicon (arm64, macOS, APFS)
- Build: ReleaseFast (`zig build e10-cache`)
- Harness: `bench/e10_cache.zig` (fault-injection test also wired into `zig build test` / CI)

## Fault-Injection Suite

Pass line: **0 stale CLEAN verdicts**.

| Scenario | Injection | Result |
|---|---|---|
| Racy timestamps | Scan file modified 0.5 s before wall clock (< 2 s racy window), overwrite with infected payload, rescan | **PASS** (0 stale CLEAN; racy entry skipped, infection detected) |
| Inode reuse | Cache clean file, unlink and recreate with same length and infected payload | **PASS** (0 stale CLEAN; new ctime/inode invalidates cache, infection detected) |
| Coarse-timestamp filesystems | `isCoarseFsName` (`msdos`, `vfat`, `fat`, `exfat`, `hfs`, `hfsplus`, `ext3`) and Linux `isCoarseFsMagic` (`0x4d44`, `0x2011bab0`, `0x4244`, `0x482b`) | **PASS** (all refused from caching) |
| Clock jumps | Backward wall-clock step (`mtime > now`) and forward step | **PASS** (backward step rejected as racy; forward step preserves exact metadata checks) |
| Crash during write (torn seqlock) | Set `slot.seq |= 1` (simulating `SIGKILL` mid-write) | **PASS** (0 stale CLEAN; treated as cache miss) |
| Payload corruption (bit flips) | Flip bits across every payload byte `[8..32]` (`ino`, `fingerprint`, `db_version`, `verdict`) | **PASS** (0 stale CLEAN; IEEE CRC-32 rejects every corrupted entry) |
| Delta rescan parity | Simulated daily update `v1 -> v2` adding a new signature matching a file cached clean under `v1` | **PASS** (0 stale CLEAN; `delta_v1_v2` detects `1/1`, identical to full `v2` scan) |

## Warm-Rescan and Delta-Rescan Measurements

Corpus: 256 files x 256 KiB (64 MiB), 1,000-rule `.zavdb` base (`v1`) + daily added rule (`v2`), APFS warm page cache, single core.

| Measurement | Elapsed | Speedup vs baseline | Verdicts |
|---|---:|---:|---|
| Cold scan (`v1`, populates `scan-cache.zavc`) | 249.71 ms | 1.0x | 256 clean |
| Warm cached rescan (`v1`, 0 file reads) | 3.70 ms | **67.5x** | 256 cached clean |
| Full scan (`v2`, no delta) | 329.28 ms | 1.0x | 255 clean, 1 found |
| Delta rescan (`v1 -> v2`, chained delta DB) | 304.34 ms | 1.08x | 255 clean (promoted to `v2`), 1 found |

## Verdict

- **Pass line met**: 0 stale CLEAN results across all fault-injection scenarios and **67.5x** warm-rescan speedup (pass line: >= 20x).
- Note on delta ratio: on a synthetic 1,000-rule DB with no hash table or container overhead, both full and delta scans are bounded by single-pass memory bandwidth; on full ClamAV databases (3.6M+ signatures with whole-file hash tables and multi-MiB prefilters), delta rescanning additionally eliminates whole-file hashing and L2/L3 prefilter pressure.
