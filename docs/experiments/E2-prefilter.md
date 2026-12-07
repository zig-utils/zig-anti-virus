# E2: the stage-one prefilter on the real atom set

Issue: zig-utils/zig-anti-virus#33. Pass line (docs/DESIGN.md section 14): the PE partition at
least 1 GB/s per core including stage two, and at least 3x clamd's raw throughput.

## Setup

- Database: ClamAV main 63, daily 28187 and bytecode 339, `zav compile` (1,628,243 verify
  programs; 392,145 searched through the prefilter after deferral, 1,178,274 deferred, 57,818
  pinned to offsets).
- Corpora: B1 (8,398 files, 356 MB), B2 (12 files, 366 MB), S1 (2,752 mails, 15 MB), from
  bench/corpus. Files are typed by magic only (MZ, ELF, Mach-O, OLE2, PDF; the rest type 0).
- `zig build prefilter -- stages|scan|census <db> <dirs>`: one thread, the whole file in memory,
  best of three passes for `stages`. `zig build bench`: stage one per tier over 1 MiB of random
  bytes with 100k random atoms of one length per partition.
- aarch64: Apple M3 Pro (6 performance cores, 16 MB L2 per cluster, 64 KB L1D), macOS 27.2.
  Other agents were compiling on the same machine throughout (load average 8 to 20 on 11
  cores), so times carry noise of up to 2x; the counters do not.
- x86_64: the `Benchmarks` job of CI (GitHub `ubuntu-latest`, AMD EPYC 9V74, Linux, native
  build), per tier only; the run's `bench-results` artifact has the rest.

## The structure measured

Per partition (target type, plus type 0): split-block Bloom filters (zig-regex `literals.Sbbf`,
16 bits per gram) for stride 8 (tier A), stride 4 (tier B), stride 1 (tier C), 3-byte and 2-byte
grams (tier D); a 64 KiB gate indexed by the first two bytes of every stride-one gram; one atom
table shared by every partition. PE partition (1):

| filter | atoms | grams | bytes | bits set |
|---|---:|---:|---:|---:|
| stride 8 | 284,804 | 1,628,545 | 3.26 MB | 39.4% |
| stride 4 | 74,192 | 255,046 | 510 KB | 39.3% |
| stride 1 | 8,566 | 7,395 | 15 KB | 39.3% |
| 3-gram | 2,297 | 126 | 2 KB | 5.9% |
| 2-gram | 27 | 18 | 2 KB | 0.9% |

Atom table: 1,048,576 slots (28.6% used), 396,964 entries, 331,709 checks, 22.7 MB. The whole
PREFILTER section is 32 MB, in the hot region.

## Results

Stage one alone and with stage two (no verify), B1, aarch64:

| | MB/s per core | candidates per MB | probes per MB |
|---|---:|---:|---:|
| sampled filters only (strides 8 and 4) | 2,261 | 1,731 | 10,485 |
| stride-one filters only, bit-test gate | 927 | 295 | 295 |
| stride-one filters only, byte gate | 1,318 | 295 | 295 |
| all filters, no gate | 269 | 9,232 | 29,061 |
| all filters, bit-test gate | 556 | 2,026 | 10,780 |
| **all filters, byte gate (shipped)** | **762 to 878** | 2,021 | 10,741 |
| all filters, byte gate, stages 1 and 2 | 692 to 703 | | |

The whole body scan (anchored index, prefilter, verify VM, deferred pass, logical evaluation),
best observed per core: B1 280 to 325 MB/s, B2 150 to 165 MB/s, S1 150 to 185 MB/s.

Per tier over 1 MiB of random data (`zig build bench`, MB/s per core):

| | tier A (stride 8, 100k atoms) | tier B (stride 4, 100k) | tier C (stride 1 behind the gate, 100k) | tier D (3-gram, 2k) | tiers A and B |
|---|---:|---:|---:|---:|---:|
| aarch64, M3 Pro | 1,676 | 1,218 | 468 | 2,112 | 2,185 |
| x86_64, EPYC 9V74 | 2,065 | 954 | 334 | 971 | 2,063 |

A tier C of 100k random atoms fills the gate (its 2-byte prefixes cover most of the 65,536
values), the worst case for the stride-one path; the real PE partition's gate passes 5.9% of B1
positions.

## Runtime-variant follow-up (2026-11-18)

Commits `299cd68` and `cb8f848` replaced the two sampled filters with one stride-3
filter, batched the gate passes and linked a stage-one object for every hash CPU variant.
The tables above describe the earlier layout and are retained as the bake-off baseline.

Synthetic stage-one throughput, MB/s per core over 1 MiB of random bytes, best of five:

| variant | stride 3, 11-byte atoms | stride 3, 7-byte atoms | stride 1 gated, 5-byte | tier D, 3-gram | strides 8+4 |
|---|---:|---:|---:|---:|---:|
| x86_64 baseline | 1,122 | 819 | 169 | 1,746 | 1,061 |
| x86_64 v2 | 1,655 | 1,043 | 195 | 1,772 | 1,652 |
| x86_64 v3 | 1,903 | 1,081 | 217 | 1,822 | 2,751 |
| x86_64 v3+sha | 1,869 | 1,069 | 213 | 1,787 | 2,712 |
| aarch64 baseline | 2,421 | 1,403 | 248 | 2,143 | 2,152 |
| aarch64+crypto | 2,390 | 1,383 | 246 | 2,141 | 2,160 |

The x86_64 rows are from the [successful CI run for cb8f848](https://github.com/zig-utils/zig-anti-virus/actions/runs/44406911252),
Benchmarks job, AMD EPYC 9V45 96-Core Processor, Linux. The ARM rows were measured
locally on Apple M3 Pro, macOS 27.2.1, with Zig 0.17.0-dev.1857 and a ReleaseFast
build of `ef2971f` plus the benchmark-reporting changes described below. Both ARM
objects use the generic CPU model; their crypto feature differences do not accelerate
this kernel. Differences between those rows include run-to-run noise.

The reference unit test in `src/match/prefilter.zig` calls every variant the runner can
execute, across sampled strides, gates, unaligned buffers and tails. That CI run passed
all CPU-variant jobs, including x86_64 v2, v3 and the aarch64 runner. A fresh local
`prefilter kernel` check also compared both ARM variants with the scalar reference over
B1, B2 and S1 plus equal-sized random buffers: 11,162 files, 1,473.7 MB total,
3,030,822 candidates, no differences.

A vpshufb/tbl first-byte prefilter in front of the gate (#109) was measured by counting what it
would pass rather than built: the PE partition's gate holds stride-one grams starting with 82
distinct first bytes and 116 distinct second bytes, and on B1's 43 PE files a first-byte class
test passes 62.0% of positions and a second-byte one 67.8% (`prefilter -- stages` prints both),
so a 16-lane class test would let almost every 16-position step through to the gate loads it
was meant to avoid. The gate itself costs about 0.25 ns per byte (measured with its passes
discarded); its passes, now batched, cost about 9 ns each at 0.94% of positions.

Real-atom measurements on the same ARM machine, main 63 + daily 28187 + bytecode 339,
compiled from current source, best of five passes. Every file is forced through the PE
partition with `--partition 1`; stage two is atom-table confirmation, without the VM.
The synthetic benchmark ran concurrently, so these are observations from a shared
machine, not isolated latency guarantees.

| corpus | MB | stage 1 baseline | stage 1+2 baseline | stage 1 crypto | stage 1+2 crypto | candidates/MB | probes/MB | verifies/MB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| B1, 8,398 files | 355.9 | 1,205.0 | 971.0 | 1,221.8 | 946.1 | 4,333.5 | 10,925.4 | 551.0 |
| B2, 12 files | 366.4 | 1,202.7 | 787.7 | 1,169.1 | 762.3 | 9,331.7 | 26,052.3 | 477.3 |
| S1, 2,752 files | 14.5 | 1,031.6 | 597.6 | 1,007.3 | 600.9 | 18,086.3 | 53,649.3 | 1,726.9 |

Rates are decimal MB/s per core. Counters agree between variants. These forced-PE
counters are not directly comparable with the earlier tables' magic-selected partitions.
The stride-one gate passes 0.73%, 0.92% and 0.40% of positions respectively. Current PE
filters hold 365,514 stride-3 atoms, 1,005 stride-one 4-byte atoms, 2,372 3-byte atoms and
32 2-byte atoms. PREFILTER occupies 26,536,768 bytes, including a 22,084,736-byte shared
atom table; its longest chain is 40. The bounded expansion and sparse-gram work in #107,
and the text-aware model in #108 (since done), remain outstanding.

The real-atom stage-one-plus-two pass line remains **unmet in this measurement**.
Synthetic stage-one rows above 1 GB/s do not establish that pass line, or the 3x clamd
comparison. The runtime-variant implementation and reference checks satisfy #109's
kernel coverage. The real-database x86_64 and clamd measurements for #33 are under "Hosted
measurements" below.

To reproduce, use `zig build prefilter -Doptimize=ReleaseFast -- stages <db> <corpus>
--partition 1 --rounds 5` and `prefilter kernel <db> <B1> <B2> <S1>`. `stages` now reports
both stages for every runnable variant. `zig build bench -- <results.json>` now keeps
all variant names in its JSON artifact; previously only console output kept those rows.

## PE partition after short-atom expansion

The Apple M3 Pro scanned the full B1 and B2 corpora with the PE partition forced
(8,410 files, 722.3 MB). The database used ClamAV main 63 and daily 28187. This
run used ReleaseFast with Zig `0.17.0-dev.1857+3c46da14d` and the best of five
rounds. The benchmark ran alongside other work on the same machine.

| ARM kernel | Stage one MB/s | Stages one and two MB/s | Candidates per MB |
|---|---:|---:|---:|
| aarch64_crypto | 1,142.1 | 683.3 | 6,837.4 |
| aarch64_baseline | 1,179.0 | 854.5 | 6,837.4 |

Both kernels recorded 18,565.9 probes and 509 verifies per MB. The stride-one
gate passed 0.83% of positions. Both runs fell short of the 1 GB/s target for
the two stages together. The hosted runs below cover Linux x86_64 and clamd.

### Hosted measurements

The manual `Prefilter benchmark` workflow measures B1 and B2 separately on
native Linux x86_64 and aarch64 runners. It pins each benchmark process to one
allowed logical CPU and records the CPU topology, Zig version, commit, and CVD
checksums. The timed stage-one-plus-two loop uses the same disabled telemetry
setting as a normal scan. A separate pass records candidate and probe counts.
Earlier tables include the cost of collecting those counters during the timed
pass. The workflow uploads measurements only. Compare CVD checksums when
interpreting results from the two runners.

The same workflow can time raw `SCAN` requests through a local socket using
`bench/e2/clamd_raw.py`. ClamAV uses one scan thread, the same CPU affinity
and main and daily CVDs, with caching, bytecode and the optional format scanners
disabled. Each round counts the same nonempty files as the prefilter run and
requires an `OK` for each. Its timing includes the socket round trip, file open,
and clamd's raw matching. The prefilter timing starts with bytes already in
memory and ends after stage two.

A local run with this timing method over combined B1 and B2 measured 850.9 MB/s
for the ARM crypto kernel and 850.1 MB/s for the ARM baseline through stages
one and two. The candidate, probe and verify counts per MB matched the previous
combined run. The 1 GB/s target remains unmet on this ARM measurement.

The [native Linux run](https://github.com/zig-utils/zig-anti-virus/actions/runs/44454816241)
used Zig 0.17.0-dev.1857+3c46da14d and identical main and daily CVDs on both
runners. Each figure is the best of five rounds on one logical CPU, using the
active kernel reported by the run. Both stages operated on the same PE partition
of the full compiled database.

| CPU | Corpus | Stage 1 (MB/s) | Stages 1+2 (MB/s) | Candidates/MB | Probes/MB | Verifies/MB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| AMD EPYC 9V74, x86_64 v3 SHA | B1 | 653.3 | 555.2 | 4,308.2 | 10,900.1 | 546.8 |
| AMD EPYC 9V74, x86_64 v3 SHA | B2 | 647.0 | 454.4 | 9,294.4 | 26,013.2 | 472.3 |
| Arm Neoverse-N2, aarch64 crypto | B1 | 426.3 | 380.5 | 4,308.2 | 10,900.1 | 546.8 |
| Arm Neoverse-N2, aarch64 crypto | B2 | 407.2 | 318.2 | 9,294.4 | 26,013.2 | 472.3 |

B1 provided 8,398 nonempty files (355.9 MB) and B2 provided 12 (366.4 MB).
The x86_64 guest reported four logical CPUs with two threads per core. The
Arm guest reported four logical CPUs with one thread per core. The artifacts
contain measurements for every runnable kernel. Candidate, probe and verify
counts agreed across architectures and kernels. The Linux runs missed the
1 GB/s pass line in both corpora. The alternative designs are measured under
"Against the other designs". A controlled SMT comparison and cache-miss counts
need an x86_64 host where SMT can be switched off and the hardware counters
read. Neither the hosted runners nor the Apple machines here allow both, so
these moved to P6.15 (zig-utils/zig-anti-virus#73).

The [raw clamd comparison](https://github.com/zig-utils/zig-anti-virus/actions/runs/44456035934)
used ClamAV 1.5.4 and the same CVD checksums as the first native run. This
x86_64 guest ran on an Intel Xeon 6975P-C with two threads per core. The Arm
guest again ran on Neoverse-N2 with one thread per core. Rates are the best
of five prefilter rounds and three raw clamd rounds from that run.

| CPU | Corpus | PE stages 1+2 (MB/s) | clamd raw scan (MB/s) |
| --- | --- | ---: | ---: |
| Intel Xeon 6975P-C, x86_64 v3 SHA | B1 | 553.4 | 3.8 |
| Intel Xeon 6975P-C, x86_64 v3 SHA | B2 | 457.4 | 7.3 |
| Arm Neoverse-N2, aarch64 crypto | B1 | 360.3 | 2.6 |
| Arm Neoverse-N2, aarch64 crypto | B2 | 301.8 | 4.5 |

Each stage-one-plus-two rate exceeded three times its raw clamd baseline.
Each stayed below 1 GB/s per core. P6.15 covers end-to-end throughput.

### Self-hosted x86_64

The same workflow ran on the self-hosted CI runner, a shared cloud vCPU (Intel
Xeon Skylake, IBRS on, no TSX) pinned to one CPU, at commit 06a8b77. The counts
per MB equal the bake-off's below, so the database matches. This part is older
and slower than the hosted runners' EPYC and Xeon 6975P-C, so its rows are not
comparable with theirs.

| Corpus (PE partition) | Stage 1, x86-64 v3 / v2 / baseline (MB/s) | Stages 1+2, v3 / v2 / baseline (MB/s) | Candidates/MB | Probes/MB | Verifies/MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| B1 | 251.5 / 220.9 / 182.3 | 214.3 / 180.4 / 139.7 | 4,184 | 10,521 | 550 |
| B2 | 256.4 / 216.6 / 168.0 | 185.9 / 158.1 / 135.4 | 9,160 | 25,623 | 466 |

The whole scan ran at 156.1 MB/s on B1, 120.7 on B2 and 39.8 on S1. That run
still used the tools' former 2^20 per-search regex budget (6 B1 files and 1 B2
file hit it; the tools use production budgets since). The clamd half of the
workflow failed to install on this run, so there is no clamd figure for this
part. The 11 B1 detections are the encrypted OLE2 documents that clamscan
reports only with `--detect-pua`. Since then, zav reports them only with
`--detect-pua` too.

Against the M2 Pro's stage one on B1 below (1,089 MB/s), this part is 4.3x
slower. Approximately, that is two factors (2.6 x 1.67 = 4.3):
- **Core, about 2.6x:** the hosted EPYC 9V74 ran stage one on B1 at 653 MB/s,
  against 251.5 here. That run used the v3+SHA kernel, an older database (3%
  more candidates per MB) and a commit before table version 2, so this is not
  the core alone.
- **The rest, about 1.67x:** EPYC against M2 Pro. It mixes ISA, kernel shape
  and core.

The kernel variant is already taken: v3 is 1.38x over baseline on this part and
is the one dispatched.

Stage two costs more per probe here. On B1 it adds 1/214.3 - 1/251.5 = 0.69 ns
per byte over 10,521 probes per MB, about 66 ns a probe, against about 15 ns on
the M2 Pro for the same probes. That is consistent with each probe missing to a
shared L3 or DRAM, but no miss counters were read (P6.15,
zig-utils/zig-anti-virus#73). If it holds, fewer probes per candidate matter
more than cheaper probe code.

## Where stages one and two spend their time (2026-11-22)

Apple M3 Pro, Zig 0.17.0-dev.1857, ReleaseFast, main 63 + daily 28187 + bytecode 339. The
machine was shared with other work (load average 5 to 20), and full-corpus rounds varied by up
to 40% between runs. Comparisons below are therefore the best of 30 rounds over B1's 43 PE
files (40 MB, `--partition 1`), where short rounds land on performance cores, run in
interleaved pairs; they are relative figures, not isolated latencies. Counters come from
`prefilter -- stages` and the new `prefilter -- stage2` (stage two alone over recorded stage-one
candidates, with the stride-3 candidate grams and the atoms that own them).

**Stage two** (full B1 and B2, forced PE partition, per MB): 18,120 table probes, of which
5,376 find a slot; those read 45,381 entries (36 of another filter kind, 848 of another target,
44,496 of the right kind and target whose window then fails) for 510 verifies. Chains are long
because keys are shared up to the crowded-key limit (32): the 15 hottest chains take 22% of the
reads. Timed alone, the probes cost 214 us per MB and probes plus chains 326 us per MB (about
12 ns a probe, 2.5 ns an entry). Changes:

- Table version 2 keeps each entry's 8-byte window inline (32-byte entries) instead of a
  24-byte check reached through an index, so a chain walk reads entries in order and nothing
  else: ATOM_TABLE 22.1 -> 21.0 MB, PREFILTER 26.5 -> 25.5 MB. Stages one and two, old / new:
  1,082.6 / 1,093.9 and 1,082.4 / 1,113.3 MB/s.
- Stage two requests the slots of the candidate 12 ahead before probing: 1,062.4 / 1,067.9 and
  1,053.7 / 1,077.7 MB/s without / with; stage two alone 326 -> 302 us per MB.
- Half the slots (58.6% load, 4 MB less) was slower: old / new 1,070.1 / 1,010.1 and
  1,083.7 / 1,061.0 MB/s. A probe that finds nothing (70% of them) walks about twice as many
  slots. Not kept.

**Stage one** is about 0.8 ns per byte, and the stride-one gate is almost half of it: without
the gate (a timing-only build) stage one runs at 2,276 MB/s against 1,245 to 1,301; with the
gate's loads but no passes appended, 1,373. The gate's loads cost 0.29 ns per byte and its
passes 0.09. Three cheaper gate loops were measured and dropped: flags packed four bits apart
into one word with passes taken from it (1,206 to 1,212 against 1,221 to 1,233), one 8-byte
load per 8 positions (1,148 to 1,170 against 1,125 to 1,233) and an 8 KiB bitset gate (933 to
1,020 against 1,299 to 1,301). The loop is bound by its instructions per position, not by the
gate's cache lines.

Fewer positions is what works: reading the gate at even positions only (timing only) gives
1,566 to 1,576 MB/s. A stride-2 gate is correct for every gated atom of three bytes or more
(its 2-byte keys at offsets 0 and 1). It is not built because of the 2-byte atoms: 30 PE-partition
entries on 21 keys with 12 first bytes, among them `00` and `ff`, need every position. Compiled
without 2-byte atoms (`prefilter -- compile --no-q2`), 11 programs (10 PE) are left with no atom
at all and would be scanned whole: programs of 2-byte literals between gaps and wildcards, such
as `538b??8b??908b??8b...`, `8185{8}81ad{8}b8{4}f7a5` and UTF-16 letters at `{10-20}` gaps. A
nibble-bucket (Teddy) test for those 21 keys alone would cost an estimated 0.05 to 0.08 ns per
byte, most of the 0.11 to 0.15 a stride-2 gate saves.

**Candidates.** The stride-3 candidates sit on 147,956 distinct grams; the top 10, 100, 1,000
and 10,000 carry 10.6, 31.0, 64.3 and 92.0% of them. The hottest, `00c00000`, `0000c000` and
`07000000` (57 to 102 per MB), each sit in a single atom window: zero-padded structures such as
`09000000000000000700000006000000...` and UTF-16 strings, literals with no rare 4-byte window.
A longer gram would make those atoms selective, but a second sampled filter costs a second block
test per sampled position.

**Where this leaves the pass line** (M3 Pro, stages one and two, PE partition): B1's PE files
run at 1.05 to 1.11 GB/s per core with table version 2. Full B1 and B2 forced through the PE
partition ran at 0.86 to 0.88 GB/s with version 1 (load about 6); later full runs of both
versions under heavier load were not repeatable. Either way that measurement stays below the line. The hosted x86_64 numbers above
predate these changes; the self-hosted x86_64 run above (06a8b77) includes them.

## Against the other designs (2026-12-01)

`tools/prefilter.zig` builds each alternative from the PE partition's own keys
and times it next to `stages`.

**Setup:**
- **Machine:** Apple M2 Pro, shared with other work (load average 4 to 130),
  ReleaseFast, one thread. The earlier sections name an M3 Pro; figures taken
  from them below say so.
- **Database:** main 63 and daily 28197.
- **Runs:** `--partition 1`, best of five passes. Each corpus ran twice with
  every variant interleaved, and the table gives the better run.

**The keys** (`--keys window`) are the PE partition's stage-two programs:
- 365,465 stride-3 atoms, 1,008 stride-one 4-byte, 2,345 3-byte and 30 2-byte.
- Each is keyed by the window its filter holds: a stride-3 atom by its 6-byte
  window, a stride-one atom by its table gram. Case variants and masked-byte
  expansions are included.
- That gives 319,064 distinct keys: 21 of 2 bytes, 183 of 3, 380 of 4 and
  318,480 of 6.

The FDR, double-array and zig-regex matchers find the same whole-key matches,
1,499.5 per MB on B1 and 2,817.6 on B2. That checks the matchers against each
other, not the key set, which all of them share. The key set is checked against
stage two in two ways:
- **Stride one:** the 2- and 3-byte matches equal stage two's q2 and q3
  candidates. The 4-byte matches equal its s1 candidates to within 0.1 per MB,
  the s1 filter's false positives.
- **Six-byte windows:** these are checked by reading the code against
  `prefilter_build.zig`'s `windowOf`, not by a measured count.

`--keys anchor` keys each program by its whole anchor literal instead, as ClamAV
does. That gives 338,134 distinct keys, up to 8,000 bytes long. 555 programs
are left out because their anchor folds case.

| Design | B1 MB/s | B2 MB/s | Size, build |
| --- | ---: | ---: | --- |
| Split-block, stage 1 | 1,089.4 | 1,043.2 | |
| Split-block, stages 1+2 | 926.5 | 709.6 | |
| FDR shift-or, 16-bit reach table, with confirm | 196.9 | 195.0 | 512 KiB, 0.02 s |
| FDR shift-or, 13-bit reach table, with confirm | 17.5 | 16.3 | 64 KiB |
| Double-array Aho-Corasick, whole keys | 130.4 | 123.9 | 21.5 MiB, 0.1 s |
| Double-array Aho-Corasick, depth 4, with confirm | 125.1 | 118.8 | 21.5 MiB, 0.1 s |
| Double-array Aho-Corasick, anchor keys, depth 4, with confirm | 50.1 | 63.3 | 19.8 MiB |
| zig-regex sparse Aho-Corasick | 75.4 | 75.6 | 47.7 MiB, 0.2 s |
| zig-regex sparse Aho-Corasick, complete rows to depth 3 | 39.1 | 31.7 | 343.5 MiB |
| zig-regex sparse Aho-Corasick, anchor keys | 66.0 | 65.1 | 356.4 MiB, 4 s |
| Split-block sampled filters with Teddy for stride one (stage one only) | 242.0 | 232.5 | |

Split-block stages one and two beat the best alternative (FDR) by 4.7x on B1 and
3.6x on B2.

- **FDR** shifts at up to 1.24 GB/s, and its confirm step is what loses. The
  six-byte keys fill five buckets of about 63,700 each. With a 16-bit reach table
  they pass 217,000 bucket candidates per MB on B1, against stage one's 4,184.
  With a 13-bit table they pass 3.5 bucket candidates per byte.
- **Aho-Corasick** takes a state transition on every byte.
  - The double-array prototype runs at 119 to 130 MB/s. Its cells are 16
    bytes, 1.2 to 2.4 per state after placement.
  - zig-regex's sparse layout runs at 65 to 76 MB/s. Complete rows to depth 2
    or 3 (103 to 344 MiB) cut that to between a third and a half. The table's
    size suggests cache misses, but no counters were collected.
  - Anchor keys are worse still: 9.96 million states. Cut at depth 4, they pass
    176,000 candidates per MB on B1.
- **Teddy** takes at most 64 literals. Every partition has 35,000 or more
  stride-3 atoms, so Teddy can only stand in for the stride-one gate.
  - Over the 584 stride-one grams it needs ten searchers and costs 3.6 to 4.0 ns
    a byte. That is about eight to nine times the gate's share of stage one
    (0.40 to 0.54 ns a byte, stage one as built minus the sampled filters alone).
  - Over the 21 two-byte keys alone it costs 0.13 to 0.15 ns a byte. That is
    above the 0.05 to 0.08 estimated under "Where stages one and two spend their
    time", and about the 0.11 to 0.15 a stride-2 gate would save there (both M3
    Pro figures). The stride-2 gate stays unbuilt.

zig-regex's own benchmarks on 100k and 400k random binary literals agree (its
docs/BENCHMARKS.md). Dense Aho-Corasick is not built past 256 MiB. Sparse
Aho-Corasick scans 400k literals at 40 MB/s.

To reproduce, run `zig build prefilter -Doptimize=ReleaseFast -- ac|dac|fdr|teddy
<db> <corpus> --partition 1 --rounds 5`. The options are `--keys window|anchor`
(ac, dac), `--shallow-depth N --shallow-kib N` (ac), `--depth N` (dac) and
`--domain N` (fdr).

## Decision

**Stage one:** split-block Bloom filters by tier, with tier-D deferral and the
stride-one gate.

**Measured alternatives:** FDR, double-array and sparse Aho-Corasick, and Teddy
in place of the gate. Each loses on this atom set, by 3.6x or more.

**Prototypes:** they live only in `tools/prefilter.zig`, so these numbers can be
rerun. None is in the scan engine.

**Pass line: 3x clamd met, 1 GB/s missed.**
- **3x clamd:** both raw clamd comparisons (hosted Xeon 6975P-C and
  Neoverse-N2) clear it by a wide margin. clamd was not measured on the other
  machines.
- **1 GB/s:** no full-corpus measurement reaches 1 GB/s per core for the PE
  partition through stage two:

| Machine | B1 MB/s | B2 MB/s |
| --- | ---: | ---: |
| Hosted EPYC 9V74 | 555 | 454 |
| Hosted Xeon 6975P-C | 553 | 457 |
| Hosted Neoverse-N2 | 360 to 381 | 302 to 318 |
| Skylake vCPU | 214 | 186 |
| M2 Pro | 927 | 710 |

The only figures over the line are B1's PE files alone on the M3 Pro (1.05 to
1.11 GB/s, "Where stages one and two spend their time").

**The cost:** the stride-one tier costs nearly half of stage one. On x86_64 the
stage-two probes cost too.

**Remaining follow-ups:**
- zig-utils/zig-anti-virus#107: 4-byte atoms for tier D, which removes most of
  the 3-gram filter.
- P6.15 (zig-utils/zig-anti-virus#73): end-to-end daemon benchmark harness
  (`bench/harness.zig`, `bench/run-bench.ts`, `zav bench --compare`) and
  reproducible x86_64 SMT/cache-miss runner (`bench/e2/smt_perf.sh`).

## SMT on/off and hardware cache-miss harness (x86_64 Linux)

The maintainer's Apple Silicon development host has neither SMT nor unprivileged
Linux `perf_event_open` hardware cache counters, and GitHub hosted runners do
not permit toggling `/sys/devices/system/cpu/smt/control`. To make the P4.16
carry-over reproducible on any bare-metal x86_64 Linux host with two threads per
core, `bench/e2/smt_perf.sh` automates:

1. Recording CPU model, core/thread topology (`lscpu`), L1d/L2/L3 cache sizes,
   and kernel version.
2. Toggling `/sys/devices/system/cpu/smt/control` between `on` and `off` (and
   restoring the original setting on exit).
3. Running `prefilter --partition 1 --rounds 5` over B1 and B2 under
   `perf stat -e cycles,instructions,cache-references,cache-misses,L1-dcache-load-misses,LLC-load-misses`,
   dividing hardware miss counts by corpus MB to report cache misses per MB.

```sh
zig build prefilter -Doptimize=ReleaseFast
sudo bash bench/e2/smt_perf.sh /path/to/full.zavdb ~/.cache/zav/corpus/B1 ~/.cache/zav/corpus/B2
```

The runtime kernel variants (#109) and the text-aware model (#108) are done.
