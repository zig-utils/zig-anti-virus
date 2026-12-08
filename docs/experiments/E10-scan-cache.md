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

## Linux 6.5+ Hardened Cache Kernel Evidence (P6.40)

Measured on Ubuntu 24.04 (`Linux 7.0.0-1020-azure x86_64`, real non-loop `/dev/nvme0n1p1 ext4`, plus loopback `XFS` and `btrfs`) via `zig build p640-probe` (`bench/p640_probe.zig`) and `zig build test-unit -Doptimize=ReleaseSafe -Dtest-filter=cache` (workflow run `stacksjs/guardian` `47970174526`):

| Check | Measured Result | Gate |
|---|---|---|
| E10 fault injection on Linux (`./zig-out/bin/e10-cache`) | 0 stale CLEAN across racy timestamps, inode reuse, coarse FS, clock jumps, torn seqlocks, and bit flips | **PASS** |
| E10 warm rescan on Linux (256 files x 256 KiB, 1,000 rules) | `cold=335.90 ms`, `warm=1.97 ms` (**170.1x** speedup); `delta_v1_v2` found `1/1` | **PASS** (>= 20x) |
| 10,000-file `strace -c -e openat,read,pread64,mmap` (real NVMe `ext4`) | Cold: `50,023` calls (`30,008 openat`, `20,002 read`, `11 mmap`, `2 pread64`, `0/10,000` hits). Warm: **`20` calls** (`5 openat`, `1 read`, `11 mmap`, `3 pread64`, **`10,000/10,000` hits, 0 corpus opens/reads**) | **PASS** |
| `/proc/self/smaps_rollup` `Private_Dirty` (64k buckets / 16 MiB cache) | Guarded `ScanCache` (`posix_fallocate` + `sync_file_range` + `msync(MS_SYNC)` every 128 inserts): **`+2,044 KiB` (< 2 MiB)** (`2,432 KiB` total) vs unguarded `MAP_PRIVATE` control **`+16,388 KiB`** (`16,764 KiB` total) | **PASS** (< 2 MiB) |
| Live `write-notify` invalidation (`ext4`, `XFS`, `btrfs`) | `write_notify_ext4=PASS`, `write_notify_xfs=PASS`, `write_notify_btrfs=PASS` (cache clean -> overwrite with EICAR -> immediate detection, 0 stale CLEAN) | **PASS** |
| Linux `ReleaseSafe` unit tests (`-Dtest-filter=cache`) | **58/58 passed** (`2 s`, `MaxRSS: 37M`) including SIGBUS truncation recovery, symlink/hardlink/perms/header/v2 rejection, host/malware slot isolation, single-bit flip rejection, and abandoned odd-seqlock sweep | **PASS** |

## Verdict

- **Pass line met**: 0 stale CLEAN results across all fault-injection scenarios on both macOS APFS (**67.5x** warm speedup) and Linux 7.0 `ext4` (**170.1x** warm speedup, `50,023 -> 20` syscalls over 10,000 files, `+2,044 KiB` `< 2 MiB` `Private_Dirty`, `ext4`/`XFS`/`btrfs` write-notify PASS, 58/58 `ReleaseSafe` cache unit tests PASS).
- Note on delta ratio: on a synthetic 1,000-rule DB with no hash table or container overhead, both full and delta scans are bounded by single-pass memory bandwidth; on full ClamAV databases (3.6M+ signatures with whole-file hash tables and multi-MiB prefilters), delta rescanning additionally eliminates whole-file hashing and L2/L3 prefilter pressure.
