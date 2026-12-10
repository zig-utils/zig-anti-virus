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

## Per-worker private-dirty

Measures what one `zavd` scan worker adds to private-dirty memory, to replace the estimate in DESIGN section 8 ("about 2.4 MiB plus regex scratch [E] ... trimmed when idle").

### Method

- **Harness:** `bench/e5_memory.zig` has three extra options. The default E5 run above is unchanged.
  - `--per-worker --threads N --db DB` starts `zavd` with `MaxThreads N` (same `clamd.conf` as E5) and drives it from 2N concurrent clients (at least 4), so the connection queue never drains. Each client walks the mix in order; every third pass over the mix sends a `SCAN` of each item's file, the other passes an `INSTREAM` of its bytes. The load runs for at least 8 s and until N x 3 x 143 scans are done. Runs did 1,416 to 21,498 scans per worker on average (total scans divided by N; there is no per-worker counter). `STATS` polled during the load reported `live` = 2N in every run (it counts a busy worker twice, once in the pool and once per connection), so all N workers were busy at once.
  - Samples: before the load (median of 10 samples over 1 s after start-up), every 100 ms during it, and 15 s after it stops (median of 10 samples). The **plateau** is the median of the last quarter of the load samples; **max** is the largest load sample.
  - `--snapshot CMD` runs `CMD <zavd pid> <label>` and waits for it after the idle sample, 4 s into the load (the clients keep scanning), and after the post-load sample. The daemon split below used it with `vmmap -pages` on macOS and with a reader of `/proc/<pid>/smaps` and `/proc/<pid>/pagemap` on Linux.
  - `--probe --db DB` opens the same database in process, builds one scan pipeline with the limits `zavd` derives from that `clamd.conf`, scans every mix item from memory with it, and reports the pages of the pipeline's scratch reservation that are resident (`mincore`) at init, after the mix and after `Pipeline.trim`, split into the engine-independent fixed carve, the engine's regex carve and the per-scan region above them. It also counts regex program loads per item.
- **Mix (143 items, 5.43 MiB):** the repository's own format fixtures (`src/fmt/fixtures`: gzip, bzip2, xz, lzma, zstd and lzfse vectors, archives, PE, ELF, Mach-O, NSIS and UPX executables, PDF, RTF, 7z and Office documents), generated HTML pages (48 KiB and 4 KiB, with scripts, entities and data URIs), 128 KiB of JavaScript, a mail with the HTML page and a zip as base64 parts, 64 KiB of text, 512 KiB of binary, a 3 MiB random file and EICAR. Left out as not steady-state: decompression bombs, the recursion and quine cases, stacked zstd windows and the 64 MiB / 128 MiB window vectors (the big-window budget and P5.20 cover them). 34% to 41% of replies were `FOUND`: the built-in signatures find 49 of the 143 items (EICAR in the fixtures and the mix's own EICAR among them), and the full database finds 9 more that ClamAV signatures match, 58 in all. Under the full database, 7 items (the mail, two zips, two Office files, a PDF and an RTF) load PCRE programs, 327 loads in all.
- **Fit:** ordinary least squares of each run's private-dirty against N over every run (N = 1, 2, 4, 8, 16). The slope is the per-worker cost, the intercept the shared part. Fits over N >= 2 only (N = 1 runs the single-worker path on the accept thread) move the slopes by at most 0.07 MiB. The result files hold every run's values, so the fits can be recomputed.
- **Databases:**
  - Full ClamAV set (main 63, daily 28204, bytecode 339): 3,641,109 signatures (3,212,888 hash rules), 293.4 MiB `.zavdb`, 1,273 regex programs.
  - `pipeline.zavdb` for comparison: built-in signatures only, 2.04 MiB, no regex section.
- **Platforms:**
  - macOS: arm64 laptop (10 cores, 16 GB), macOS 26.7.3, ReleaseFast, 16 KiB pages, `phys_footprint`. 3 repetitions per worker count and database.
  - Linux: a container on a Linux 7.0.5 aarch64 VM on the same host (10 vCPUs, 8 GB VM, 6 GiB container limit), ReleaseFast cross-compiled for `aarch64-linux-gnu`, 4 KiB pages, `Private_Dirty` from `smaps_rollup`. 2 repetitions per worker count and database.
  - The host was shared with other work, and it was swapping: 12,606 to 14,207 MiB of swap in use and one-minute load averages of 7.1 to 10.0 when the daemon split ran (the sweep's load was not recorded). `phys_footprint` counts compressed pages, so the macOS metric holds under swapping. Memory does not depend on load; scan counts do.
- **Result files:** [`bench/results/e5-per-worker-apple-arm64.json`](../../bench/results/e5-per-worker-apple-arm64.json), [`bench/results/e5-per-worker-linux-aarch64.json`](../../bench/results/e5-per-worker-linux-aarch64.json) (every run, medians, ranges, fits, probe output, daemon split).

To reproduce:

```sh
zav compile -o full.zavdb main.cvd daily.cvd bytecode.cvd     # built-in signatures included
zig build -Doptimize=ReleaseFast                              # zig-out/bin/zavd
zig build e5-memory -Doptimize=ReleaseFast -- --per-worker --threads N --db full.zavdb   # N = 1 2 4 8 16, 3 runs each
zig build e5-memory -Doptimize=ReleaseFast -- --probe --db full.zavdb
# Linux: build both with -Dtarget=aarch64-linux-gnu, copy them and the database in, run `sync`, then run as above.
```

The `sync` matters on Linux; see the first caveat.

### Results: full ClamAV database

Private-dirty in MiB, median over runs, with the range in brackets.

| Workers | macOS idle | macOS loaded (plateau) | macOS max | macOS 15 s after | Linux idle | Linux loaded (plateau) | Linux max | Linux 15 s after |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2.89 | 5.34 [5.06-5.44] | 5.88 | 5.19 | 1.80 | 3.77 [3.69-3.86] | 8.32 | 4.26 |
| 2 | 3.86 | 8.95 [8.70-9.28] | 10.28 | 8.67 | 2.74 | 7.21 [7.14-7.29] | 14.19 | 6.93 |
| 4 | 5.66 | 14.64 [13.88-15.83] | 17.50 | 13.55 | 4.52 | 15.49 [14.55-16.43] | 22.17 | 14.11 |
| 8 | 9.33 | 27.19 [26.77-27.81] | 30.80 | 25.09 | 8.07 | 28.42 [27.86-28.98] | 39.29 | 25.46 |
| 16 | 16.34 | 53.41 [52.77-54.05] | 56.92 | 46.94 | 15.16 | 52.32 [50.75-53.89] | 71.65 | 48.33 |

| Fit (MiB) | macOS slope per worker | macOS intercept | R^2 | Linux slope per worker | Linux intercept | R^2 |
|---|---:|---:|---:|---:|---:|---:|
| Idle, before any scan | 0.90 | 2.04 | 0.9998 | 0.89 | 0.95 | 1.0000 |
| Loaded, plateau | **3.19** | 2.16 | 0.9989 | **3.23** | 1.45 | 0.9948 |
| Loaded, max sample | 3.34 | 3.48 | 0.9988 | 4.18 | 5.24 | 0.9953 |
| 15 s after the load | 2.91 | 2.33 | 0.9664 | 2.94 | 1.60 | 0.9984 |

The slope is the whole process's private-dirty per added worker: scratch, thread stack, and the C heap that connections and in-flight requests use.

### Results: built-in database (no regex section)

| Fit (MiB) | macOS slope per worker | macOS intercept | Linux slope per worker | Linux intercept |
|---|---:|---:|---:|---:|
| Idle, before any scan | 0.24 | 1.16 | 0.23 | 0.26 |
| Loaded, plateau | 1.84 | 1.66 | 1.98 | 1.29 |
| 15 s after the load | 1.69 | 1.57 | 1.59 | 0.96 |

Per-worker-count medians for this database are in the result files.

### Where a worker's memory goes in `zavd`

`zavd` at 8 workers on the full database, 3 runs per platform, through `--snapshot`. Per-worker figures are means over the 24 workers, with the range in brackets; process figures are the range over the 3 runs. The load snapshot is taken while workers scan, so its parts are not one instant (on Linux they can differ from the process total by up to 5.6 MiB); the idle and post-load parts add up to the total.

Linux, from `smaps` and `pagemap` (MiB):

| | Idle | Loaded (4 s in) | 15 s after |
|---|---:|---:|---:|
| Scratch per worker | 0.84 | 2.25 [1.91-2.93] | 2.24 [1.89-2.93] |
| of it: fixed carve | 0.19 | 1.02 | 1.02 |
| of it: regex carve | 0.65 | 0.77 | 0.77 |
| of it: per-scan region | 0.01 | 0.46 [0.12-1.14] | 0.45 [0.10-1.14] |
| Thread stack per worker | 0.01 | 0.24 | 0.24 |
| Main thread stack | 0.13 | 0.13 | 0.13 |
| C heap (allocator arenas and brk heap), whole process | 0.30-0.31 | 3.25-3.37 | 3.80-4.07 |
| Other anonymous mappings, whole process | 0.71 | 0.71 | 0.71 |
| File-backed dirty pages (binary data, `INSTREAM` spill files), whole process | 0.05 | 0.05-3.05 | 0.05 |
| Process total | 8.06-8.07 | 25.03-31.78 | 24.04-25.65 |

macOS, from `vmmap -pages` (dirty plus compressed pages; MiB). With 16 KiB pages `vmmap` reports each scratch reservation in sub-regions; the first one covers the fixed and regex carves plus the first 0.10 MiB of the per-scan region, so the carves cannot be separated exactly:

| | Idle | Loaded (4 s in) | 15 s after |
|---|---:|---:|---:|
| Scratch per worker | 0.84 | 2.40 [1.92-2.95] | 2.40 [1.89-3.12] |
| of it: fixed and regex carves (first sub-region) | 0.84 | 1.89 | 1.89 |
| of it: per-scan region above it | 0.00 | 0.51 [0.03-1.06] | 0.51 [0.00-1.23] |
| Thread stack per worker | 0.02 | 0.25 | 0.25 |
| Main thread stack | 0.14 | 0.14 | 0.14 |
| `malloc` regions, whole process | 1.20-1.25 | 6.38-6.69 | 6.44-6.92 |
| Rest (page tables, data segments, other), whole process | 0.91-1.05 | 0.89-1.07 | 0.95-1.13 |
| Process total (`phys_footprint`) | 9.20-9.31 | 28.00-29.80 | 27.20-30.30 |

The harness's own samples in these runs: plateau 26.74 to 28.91 MiB on Linux and 28.50 to 29.25 MiB on macOS (the macOS sweep's N = 8 range is 26.77 to 27.81), 15 s after 24.04 to 25.65 and 27.17 to 30.25 MiB.

### In-process probe (one pipeline, scanning from memory)

Resident pages of the probe's scratch reservation, MiB, macOS figures. Linux agrees to within 0.02 MiB except where noted.

| Database | When | Fixed carve (2.32 MiB reserved) | Regex carve | Per-scan region | Total |
|---|---|---:|---:|---:|---:|
| Full ClamAV | at init | 0.19 | 0.66 | 0 (Linux 0.01) | 0.84 |
| Full ClamAV | after the mix | 1.03 | 0.77 | 1.31 | **3.11** (Linux 3.12) |
| Full ClamAV | after `Pipeline.trim` | 1.03 | 0.77 | 0 (Linux 0.02) | 1.80 |
| Built-in | after the mix | 0.47 | - | 1.33 | 1.80 |
| Built-in | after `Pipeline.trim` | 0.47 | - | 0 (Linux 0.02) | 0.47 |

- The regex carve the full database sizes is 6.00 MiB per worker (6,290,496 bytes: DFA scratch for 256 cached states, backtracking scratch and a 256-slot program cache, for 1,273 programs). Binding the engine touches 0.65 to 0.66 MiB of it; the mix's 327 PCRE program loads take it to 0.77 MiB. The rest stays untouched unless a larger program runs.
- The highest scratch offset any mix item reached was 10.81 MiB under the full database (the mail), but pages in between are not all touched: resident is what counts.
- The pipeline struct itself (15,072 bytes) is on the heap.
- The probe's fixed and regex figures match what `zavd`'s workers hold. Its per-scan region (1.31 MiB) does not: the daemon's workers hold 0.45 to 0.51 MiB there on average. The probe scans every item from memory on one pipeline; the daemon serves `SCAN` and `INSTREAM` requests and spills larger `INSTREAM` payloads to files (the Linux snapshots show the spill-file mappings). That is the likely reason; it was not measured.

### Analysis

1. **Per-worker steady state is 3.2 MiB on the full database under this mix** (plateau slope 3.19 MiB macOS, 3.23 MiB Linux, R^2 >= 0.99), against the 2.4 MiB plus regex scratch estimate. That slope is the whole process's cost per added worker, not scratch alone. In `zavd` at 8 workers under load, a worker holds 2.25 MiB (Linux) to 2.40 MiB (macOS) of scratch, 0.24 to 0.25 MiB of thread stack, and the C heap grows by about 0.38 MiB (Linux) and 0.67 MiB (macOS) per worker over idle: 2.9 and 3.3 MiB in all, close to the slopes. On Linux the scratch is 1.02 MiB of the fixed carve, 0.77 MiB of regex scratch and 0.46 MiB of per-scan region on average (0.12 to 1.14 MiB between workers). The 2.4 MiB figure is the fixed carve's reservation (2.32 MiB), not what is resident: 1.02 MiB of it is.
2. **Regex scratch:** 0.65 to 0.66 MiB per worker from the moment the engine is bound (the idle slope is 0.90 MiB with the full database and 0.24 MiB without a regex section, a 0.66 MiB difference on both platforms, matching the probe and the daemon split), 0.77 MiB after a mix that runs PCRE subsigs, and bounded by the 6.00 MiB carve the database sizes. The loaded slope difference between the two databases (3.19 - 1.84 = 1.35 MiB on macOS) is consistent with the probe's difference: 0.77 MiB of regex scratch plus 0.56 MiB more of the fixed carve touched by real signatures.
3. **Idle before any scan:** 0.9 MiB per worker on the full database (0.84 MiB of it scratch, in the daemon and in the probe), 0.24 MiB on the built-in one.
4. **"Trimmed when idle" did not hold for `zavd` in these runs** (now fixed; see [After the idle trim](#after-the-idle-trim)). `zavd`'s workers never called `Pipeline.trim`; only the C API's queue wires it, as an idle hook of `rt/pool.zig`, which `zavd` did not use. Between scans a worker only released its scratch to the mark and kept the pages. The daemon split shows it: 15 s after the load each worker still holds 2.24 MiB (Linux) and 2.40 MiB (macOS) of scratch, against 0.84 MiB before the load. Process totals after a longer idle vary and do not settle the question on their own: at 8 workers after 60 s, one Linux run fell from 28.60 to 23.76 MiB; on macOS one run rose from 29.50 to 31.11 MiB and a second fell from 28.92 to 23.86 MiB. In that second run, `vmmap` about 20 s into the idle still showed 2.05 to 2.81 MiB of scratch per worker and about 1.4 MiB in `malloc` regions, against 6.4 to 6.9 MiB of `malloc` 15 s after the load in the split runs, so the falls are most likely the C allocator returning heap. That was not tracked within one run. Had `Pipeline.trim` run, the probe shows a worker would keep 1.80 MiB on the full database (`Pipeline.trim` gives back only pages above the fixed and regex carves, which are larger than its 2 MiB `default_keep`) and 0.47 MiB on the built-in one.
5. **Transient peaks:** the max-sample slope is higher than the plateau slope (3.34 MiB macOS, 4.18 MiB Linux). The likely causes are per-connection heap for in-flight `INSTREAM`s and, on Linux, spill-file pages that count as private-dirty until written back (0.05 to 3.05 MiB in the load snapshots); the peaks themselves were not broken down.
6. **Shared part:** the intercepts (1.5 to 2.2 MiB loaded) are the engine and process state; database pages stay clean (RSS was about 200 MiB at idle on the full database, private-dirty under 3 MiB at one worker).

### After the idle trim

A `zavd` worker that has served a connection and then waits 1 s with nothing queued now calls `Pipeline.trim` once (`src/daemon/workers.zig`; the single-worker daemon does the same from its accept loop). The full-database sweep was rerun with that build: 2 runs per worker count on macOS, 1 on Linux, otherwise as above. Private-dirty 15 s after the load, MiB, median:

| Workers | macOS before | macOS after | Linux before | Linux after |
|---:|---:|---:|---:|---:|
| 1 | 5.19 | 4.73 | 4.26 | 3.25 |
| 2 | 8.67 | 7.26 | 6.93 | 6.16 |
| 4 | 13.55 | 10.63 | 14.11 | 11.21 |
| 8 | 25.09 | 24.42 | 25.46 | 20.84 |
| 16 | 46.94 | 40.87 | 48.33 | 39.75 |

| Fit, 15 s after the load (MiB) | Slope per worker | Intercept | R^2 |
|---|---:|---:|---:|
| macOS before | 2.91 | 2.33 | 0.9664 |
| macOS after | **2.46** | 2.33 | 0.9608 |
| Linux before | 2.94 | 1.60 | 0.9984 |
| Linux after | **2.42** | 1.26 | 0.9996 |

- The trim gives back 0.45 MiB (macOS) and 0.52 MiB (Linux) per worker, the size of the per-scan region the daemon split measured (0.45 to 0.51 MiB). That is all a trim can return: `Pipeline.trim` keeps everything below `Pipeline.base`, the fixed and regex carves (1.8 MiB resident on the full database), because the next scan needs them.
- What a worker still holds when idle is those carves, its thread stack, and its share of the C heap. Before the first scan it holds 0.9 MiB, so the carves' first-scan growth (1.02 MiB of the fixed carve against 0.19, 0.77 MiB of regex scratch against 0.65) stays resident.
- The loaded figures did not change: plateau slopes 3.25 (macOS) and 3.18 MiB (Linux) against 3.19 and 3.23 before, and idle-before-scan slopes 0.90 and 0.89, within the spread of the first sweep.
- The macOS fit is looser at 8 workers (24.42 MiB after, 25.09 before), where the swapping host made the first sweep vary most too.
- Result files: `clamav_full_idle_trim` in both result JSONs.

### Caveats

- **Freshly written databases count as private-dirty on Linux.** In the first Linux sweep the database had just been copied into the container. Until the kernel wrote it back, its dirty page-cache pages counted as `Private_Dirty` in `zavd`'s mapping (179.36 and 192.82 MiB at idle). Those two runs (full database, 1 and 2 workers) are excluded and were rerun after `sync`. The same would show right after a database is compiled and swapped in, until writeback.
- The mix is the repository's fixtures plus generated files, not a real filesystem (the benign corpora were not available offline). A worker's resident scratch is the high-water of the largest objects it has scanned, so larger archives and documents than these raise the per-scan region and the 3.2 MiB with it; the adversarial bound is P5.20's.
- Linux ran in a container on a VM on the same host, not on bare-metal Linux.
- The macOS metric is `phys_footprint`, the Linux one `Private_Dirty` alone (P5.20 shows the DESIGN sum double-counts anonymous pages).
- Two and three repetitions per point in the sweep, three runs at one worker count for the daemon split; spreads are in the tables. The macOS split runs sat above the sweep's N = 8 range; `vmmap` suspends the process while it reads it, and the host was swapping.
- The long-idle totals are single runs per platform and setting (two on macOS), not a sweep.
