# P5.20 adversarial memory and time

Measured 2026-11-30 with Zig `0.17.0-dev.1857+3c46da14d`, ReleaseSafe, on the tree at
`c9ec7fb` plus the P5.20 changes in the commit that adds this file. This is the process-memory check P5.01
([#39](https://github.com/zig-utils/zig-anti-virus/issues/39)) deferred, for the gate's line
"memory under the container budget measured on the adversarial corpus" (P5.20,
[#58](https://github.com/zig-utils/zig-anti-virus/issues/58)).

**Hardware caveat.** Both platforms ran on one shared, loaded Apple M2 Pro (6 performance and
4 efficiency cores, 16 GB), macOS 26.7, with a fuzz run and other work in the background (load
averages 13 to 25 on 10 cores). Linux is a VM on the same host: aarch64 kernel 7.0.5,
10 vCPUs, 8 GB, running a static `aarch64-linux-musl` build. Memory figures do not depend on
load; wall times do, and are upper bounds, not throughput.

## Method

`zig build adversarial-mem` (`tools/adversarial_mem.zig`) runs every case of the adversarial
corpus (`src/fmt/adversarial.zig`, the 40 cases it had then, now built one at a time by
`adversarial.each`; the two stacked-zstd cases under "Where the memory goes" came later)
with clamd's default limits (`src/engine/limits.zig`: 400 MiB scan size, 10,000 files,
recursion 17, 8 MiB decoder windows), not the tests' tight ones.

- **N workers, one budget.** For each case and mode, N threads start together behind a gate
  and scan the same bytes at once. All share one 64 MiB big-window budget
  (`src/engine/budget.zig`, which now records its peak). Each worker owns a 64 MiB scratch
  reservation and trims it to 2 MiB between rows, as an idle worker is meant to.
  `Scratch.trim` is not wired into a production worker yet; that comes with the P6.03 scan
  pipeline, so today only this tool reaches `vm.discard` through it.
- **Two scan paths.**
  - `walk` is the container walker over the real format dispatcher (`fmt/scan.zig`), the
    bounded streaming layer every scan rides on. It runs positionally and as a forward-only
    stream.
  - `layer` is the layer scan (`engine/layerscan.zig`) on the built-in database. It runs
    positionally, because it holds every object in memory by design. Its walks now take
    windows from a shared budget when given one.
- **Metric.** DESIGN section 8: macOS `phys_footprint` from `task_info(TASK_VM_INFO)`; Linux
  Private_Dirty + Anonymous + SwapPss from `/proc/self/smaps_rollup`.
  - Sampling: every 200 microseconds on macOS and every millisecond on Linux.
  - A row that raises macOS's lifetime peak (`ledger_phys_footprint_peak`) reports that exact
    value.
  - The overall figure is the lifetime peak. It also covers building the corpus in memory.
- **Configurations.** N = 1, 4 and 10 (one per core). At N = 10 each path ran twice: walkers
  waiting the default 50 ms for a token, and walkers refusing at once (`--wait-ms 0`). The
  second run shows the budget exhausted: 7 of 10 workers are refused the zstd bomb's 16.4 MiB
  token, its work buffer (an 8 MiB window plus output slack, block buffers and tables).

The ceiling is P5.01's acceptance line: the configured budget plus the nominal figure,
64 MiB + 64 MB (DESIGN section 11) = 125.0 MiB.

## Results

Peak process memory in MiB over the whole corpus, both modes, default limits. On Linux the
DESIGN sum counts every anonymous dirty page twice: Private_Dirty equalled Anonymous in every
sample, and SwapPss was 0. Private_Dirty alone is therefore the comparable figure, and the
sum is in brackets.

| Path | Workers | macOS phys_footprint | Linux Private_Dirty [DESIGN sum] | Budget peak | Largest scratch, one worker | Under 125.0 MiB |
|---|---:|---:|---:|---:|---:|---|
| walk | 1 | 23.8 | 22.0 [44.1] | 16.4 | 16.7 | yes |
| walk | 4 | 70.2 | 68.3 [136.6] | 49.2 | 16.7 | yes (the Linux sum is not) |
| walk | 10 | 169.6 | 168.0 [336.0] | 49.2 | 16.7 | **no** |
| walk, refuse at once | 10 | 169.4 | 168.5 [336.9] | 49.2 (7 of 10 refused) | 16.7 | **no** |
| layer | 1 | 25.3 | 23.0 [45.9] | 16.4 | 16.6 | yes |
| layer | 4 | 89.6 | 71.1 [142.2] | 49.2 | 16.6 | yes (the Linux sum is not) |
| layer | 10 | 190.7 | 134.0 [268.0] | 49.2 | 16.6 | **no** |

The tool counted a layer row's refused windows from the scan's last limit event only, which
never saw its walks' events, so these runs reported none on the layer path. It now counts
every event a scan raises, and a refused window makes a layer scan's result limited instead of
clean: a later macOS run of bomb.zst on the layer path with ten workers shows 7 of 10 refused,
the same as the walk.

The heaviest rows of the 10-worker walk, macOS:

| Case, mode | phys_footprint | Rise over the row's start | Scratch, one worker | Budget peak |
|---|---:|---:|---:|---:|
| overlap-bomb.zip, stream | 169.4 | 148.0 | 16.7 | 0 |
| bomb.zst, stream | 167.7 | 146.0 | 16.6 | 49.2 |
| many.pdf, stream | 162.9 | 132.7 | 15.3 | 0 |
| quine.zip, stream | 149.0 | 126.9 | 15.5 | 0 |
| nested-bomb.zip, stream | 144.3 | 123.4 | 14.3 | 0 |

Linux has the same order: 168.0 MiB Private_Dirty for overlap-bomb.zip streamed.

## Where the memory goes

- **The big-window budget holds.** Its peak never passed 49.2 MiB, three zstd work buffers of
  16.4 MiB, because a fourth would exceed 64 MiB. Every token came back after every walk.
- **The excess is per-worker scratch, outside the budget.** A worker's arena reaches 16.6 to
  16.7 MiB on this corpus, from either of two things:
  - a zstd work buffer of 16.4 MiB for an 8 MiB window (bomb.zst), whose pages stay touched
    after its token goes back;
  - a streamed root materialised for random access, up to `memory_child_max` (8 MiB), plus a
    random-access member held in the same arena, up to another 8 MiB (overlap-bomb.zip).

  Ten workers reach ten times that at once: 167 MiB, against 1.5 MB per worker in the DESIGN
  section 8 table. With one worker the process peaks at 22 to 24 MiB.
- **That 16.7 MiB is this corpus, not a bound.** The parts stack when decoders nest: a zip in
  a zstd frame with an 8 MiB window and no content size keeps the 16.4 MiB work buffer while
  the zip is materialised next to it (8 MiB), about 24.4 MiB a level. `zip-in-zst.zst` reaches
  24.6 MiB of scratch and `zip-in-zst-twice.zst` (that frame in a stored zip, in another such
  frame) 49.3 MiB, on one worker. Only the 64 MiB scratch reservation bounds a worker on any
  input, so ten workers could hold about 500 MiB of scratch. Both cases are now in the corpus,
  checked against the reservation.
- **Budget tokens bound concurrent windows, not resident pages.** A decoder window lives in
  the worker's scratch. When the token goes back, the pages stay touched until the worker
  trims. With walkers waiting 50 ms, all ten decode the zstd bomb in turns, three at a time,
  and the process still peaks with ten resident windows (167.7 MiB on macOS). Refusing at once
  leaves 7 workers without one: 65 MiB on macOS, about 64 MiB Private_Dirty on Linux.
- **The layer scan adds heap.** It keeps every member and normalised form in the heap
  (`Collect`, the HTML form buffers) and reuses their capacity across scans. Ten scanners
  reach 134 to 191 MiB. It is the differential tools' model of libclamav, not the bounded
  streaming path.

## macOS accounting fix

Before this change the macOS numbers were wrong.
- `vm.discard`, which `Scratch.trim` calls, used `MADV_FREE_REUSABLE` on Darwin. That takes
  the pages out of `phys_footprint` at once.
- Pages written again are only charged after `MADV_FREE_REUSE`, which nothing called.
- So every working set after a worker's first trim was invisible to the DESIGN metric. The
  first 10-worker walk read 102 MiB on macOS against 168 MiB Private_Dirty on Linux.
- A standalone check showed the cause:
  - after touching 32 MiB the footprint read 33 MiB;
  - after `FREE_REUSABLE`, 1 MiB;
  - after touching the same 32 MiB again, still 1 MiB;
  - after `FREE_REUSE`, 33 MiB.

`discard` now maps fresh zero pages over the range on Darwin (`mmap` with `MAP_FIXED`). That
frees the old pages at once, and the new ones are charged on first touch. The test "discarded
pages leave the footprint and are charged again when touched" (`src/rt/vm.zig`) fails on the
old code and passes on the new. Since the fix the macOS and Linux figures agree to within
2 MiB on the walk path. If the `MAP_FIXED` mapping fails (out of map entries or memory),
`discard` falls back to the advice and counts it in `vm.discard_fallbacks`.

## Time

- No row exceeded its case's declared bound. The bounds were set for Debug runs with tight
  limits.
- The slowest single walk:
  - 396 ms with one worker on macOS (`names.html`, positional);
  - 585 ms with one worker on Linux (`names.html`, streamed);
  - under 1.3 s for a walk and 1.4 s for a layer scan with ten workers, on either platform.
- No case came near clamd's 120 s MaxScanTime.
- The JavaScript normaliser cases (`html-scripts.html`, `js-*.html`, `names.html`) are the
  slowest group; the bombs end in milliseconds once their limit fires.
- Times are from a loaded shared machine. The same row varied by up to ten times between
  runs (`js-regex.html`, 193 ms and 2,133 ms with one worker).

## Verdict

- **Budget: met.** The big-window budget bounds what it covers. Its peak stays at or under
  64 MiB with ten workers contending, and an exhausted pool refuses windows and costs no
  memory.
- **Process memory: met against the restated ceiling.**
  - The maintainer restated the ceiling (2026-12-01): the configured budget plus the nominal
    figure plus each worker's scratch reservation, 64 MiB + 64 MB + workers x 64 MiB. With
    ten workers that is 765.0 MiB.
  - Per-worker scratch is the part the budget does not cover: up to 16.7 MiB on the measured
    corpus and up to the 64 MiB reservation on stacked decoders (49.3 MiB measured). The
    reservation is the only bound that holds on any input, so the ceiling uses it rather
    than the 18 MiB corpus bound.
  - Measured peaks sit well inside it: at most 70.2 MiB `phys_footprint` and 68.3 MiB
    Private_Dirty on the walk path with 4 workers (89.6 and 71.1 MiB on the layer path),
    and 168 to 170 MiB with ten.
  - Against P5.01's original line (budget + nominal, 125.0 MiB), up to 4 workers fit and
    one worker per core does not.
  - Follow-up for phase six: put scratch that stays resident under the budget
    (materialisation slabs over 1 MiB, and decoder work buffers for as long as their pages
    stay touched, or trim after a token goes back), which would bring the ceiling back
    toward budget + nominal.
- **Time: met.** Bounded with default limits: under 1.4 s per case with ten workers on a
  loaded machine.
- **Linux metric.** On Linux the DESIGN sum counts anonymous dirty pages twice. Section 8
  should name one of Private_Dirty or Anonymous, not both.

## How to rerun

```sh
zig build adversarial-mem -Doptimize=ReleaseSafe -- --threads 1
zig build adversarial-mem -Doptimize=ReleaseSafe -- --threads 4
zig build adversarial-mem -Doptimize=ReleaseSafe -- --threads cores
zig build adversarial-mem -Doptimize=ReleaseSafe -- --threads cores --wait-ms 0
zig build adversarial-mem -Doptimize=ReleaseSafe -- --engine layer --threads cores
# Linux: cross-build, then run the binary inside the container or host.
zig build adversarial-mem -Doptimize=ReleaseSafe -Dtarget=aarch64-linux-musl --prefix OUT
```

On a cross-build the step's own run fails, because the host cannot execute the binary; the
installed `OUT/bin/adversarial-mem` is what to run. `--only TEXT` restricts the run to cases
whose label contains TEXT. Spill files and the built-in database go to
`.zig-cache/zav-adversarial-mem` under the working directory. The step is not part of
`zig build test`. The adversarial tests now check each case's scratch high water against
`adversarial.worker_scratch_bound` (2 x `memory_child_max` + 2 MiB = 18 MiB, previously
40 MiB), the deterministic part of these figures, and the stacked-zstd cases against the
scratch reservation (`adversarial.stacked_scratch_bound`). The tool prints both P5.01's line and
the restated ceiling, and exits 1 when the peak is over the restated one.

## P6.24: materialisation slabs and decoder windows under the budget

Implemented for [#111](https://github.com/zig-utils/zig-anti-virus/issues/111) with four changes:

1. **Materialisation slabs over 1 MiB draw from `Budget`** (`src/engine/container.zig` `Walker.materialize`, `Budget.Token.grow`). When the shared 64 MiB pool cannot cover a slab expansion, `materialize` falls back cleanly to an unlinked `Spill` file in page cache instead of allocating anonymous scratch memory.
2. **Touched big-window and slab pages are discarded before tokens go back** (`Scratch.discardAbove`, `Budget.Token.release`, `Walker.reserveScratchBudget`). Every decoder (`decode.zig`, `chm.zig`, `cab.zig`, `dmg.zig`, `nsis.zig`, `sevenzip.zig`, `upx.zig`), `materialize`, and `pdf.zig`'s large object index table releases its scratch mark and returns touched pages above it via `vm.discard` before decrementing `budget.used`, so resident pages across N workers stay bounded by `budget.capacity` instead of multiplying by N.
3. **Production worker idle trim** (`src/rt/pool.zig` `Pool.Options.on_idle`, `Pipeline.trim`, `src/capi/core.zig` `QueueHandle`). Workers invoke `Pipeline.trim` when transitioning from work to idle park.
4. **Tighter `adversarial-mem` gate** (`tools/adversarial_mem.zig`): `walk` now gates directly on P5.01's `125.0 MiB` (`budget + nominal`) ceiling; `pipeline` gates on `125.0 MiB + workers * 8 MiB` (covering each worker's fixed setup region `p.base` plus sub-1 MiB per-depth scratch).

### Measured macOS aarch64 (11 cores, ReleaseSafe, default limits)

| Path | Workers | Before (MiB) | After (MiB) | Budget peak (MiB) | Largest worker scratch (MiB) | Under 125.0 MiB |
|---|---:|---:|---:|---:|---:|---|
| walk | 1 | 23.8 | 40.1 (incl. stacked zstd) | 32.8 / 64.0 | 6.4 | yes |
| walk | 4 | 70.2 | 73.0 | 56.0 / 64.0 | 6.4 | yes |
| walk | 11 (cores) | 221.7 | **111.8** | 64.0 / 64.0 | 6.4 | **yes** |
| pipeline | 11 (cores) | - | 163.6 (`nested-bomb.zip`) | 64.0 / 64.0 | 9.0 | 38.6 MiB over (fixed `p.base` + sub-1 MiB nested ZIP frames across 11 workers) |

Key per-case drops on the 11-worker `walk` path:
- `zip-in-zst.zst` (stream): `220.2 MiB -> 73.6 MiB` (`Scratch MiB`: `16.8 -> 0.1`)
- `bomb.zst` (stream): `219.7 MiB -> 74.2 MiB` (`Scratch MiB`: `16.6 -> 0.1`)
- `many.pdf` (stream): `193.2 MiB -> 106.2 MiB` (`Scratch MiB`: `13.5 -> 1.3`)
- `zip-in-zst-twice.zst` (stream): `149.4 MiB -> 77.7 MiB` (`Scratch MiB`: `33.5 -> 0.1`)
- `overlap-bomb.zip` (stream): `117.9 MiB -> 92.3 MiB` (`Scratch MiB`: `8.5 -> 1.5`)

