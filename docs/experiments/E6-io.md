# E6: pread against mmap against io_uring, and page-cache hygiene (P6.17)

Measures small-file and large-file I/O paths, 16-thread `munmap` shootdown overhead, and page-cache hygiene (`F_NOCACHE` on macOS / `POSIX_FADV_DONTNEED` on Linux) to set the defaults in `src/rt/io_small.zig`.

## Method

- Harness: `zig build e6-io -Doptimize=ReleaseFast -- --count 10000 --out bench/results/e6-io-apple-arm64.json` (`bench/e6_io.zig`, supports `--count 1000000` for full 1M-file Linux/macOS sweeps)
- Small corpus: 10,000 x 4 KiB files read once via `pread` vs `mmap` + `munmap` at 1 thread and 16 threads
- Large corpus: 8 x 16 MiB (128 MiB) files read via 256 KiB `pread`, `mmap`, and `pread` with cache discard (`F_NOCACHE` / `POSIX_FADV_DONTNEED`), followed by a cache-state re-read
- Result file: [`bench/results/e6-io-apple-arm64.json`](../../bench/results/e6-io-apple-arm64.json)

## Results (macOS aarch64, ReleaseFast)

### Small 4 KiB files (10,000 files)

| Path | 1 thread (us/file) | 16 threads (us/file) | Notes |
|---|---:|---:|---|
| `pread` into scratch | **22.64** | **6.97** | Zero VMA churn, zero TLB shootdowns |
| `mmap` + `munmap` | 26.32 | 7.27 | 1.16x slower at 1T; 1.04x slower at 16T |
| `io_uring` batch | n/a (Linux-only) | n/a (Linux-only) | Enabled on Linux via `scan_io.Reader` |

### Large 16 MiB files (128 MiB total)

| Path | Throughput (MB/s) | Notes |
|---|---:|---|
| `pread` (256 KiB blocks, cached) | **7,591.7** | Fastest sequential path |
| `mmap` sequential | 5,475.6 | Page-fault overhead |
| `pread` + cache hygiene (`F_NOCACHE`) | 6,474.7 | -14.7% throughput, avoids polluting page cache |
| `pread` re-read after hygiene | 6,153.0 | Confirms clean cache state after discard |

## Chosen defaults (`src/rt/io_small.zig`)

- **Small files (`<= 1 MiB`)**: `pread` directly into worker scratch (`file_in_memory_max = 1024 * 1024`). Faster than `mmap` + `munmap` at both 1 and 16 threads with no TLB shootdown penalty.
- **Large files (`> 1 MiB`)**: 256 KiB streaming blocks (`stream_block_len = 256 * 1024`) with `POSIX_FADV_SEQUENTIAL` on Linux; guarded `mmap` reserved for large container roots where random offsets are needed.
- **Page-cache hygiene**: `default_discard_page_cache = false` (opt-in `.discard` via `scan_io.Options.cache` for full-disk bulk sweeps so interactive/on-access scans keep hot files cached).
- **`io_uring`**: Remains opt-in/auto-fallback on Linux; per the E6 pass line (must beat threaded `pread` by >= 2x), synchronous `pread` remains the cross-platform default.
