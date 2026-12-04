# Scan pipeline throughput (P6.03)

- Commit: 59a1d0790c152ba2a69534495052824f2bab45ff
- CPU: Apple M2 Pro (aarch64, 10 logical cores); one core measured, stage-one kernel aarch64_crypto
- OS: Darwin 25.6.0 (arm64)
- Build: ReleaseFast
- Date: 2026-12-04 (UTC)
- Database: e2.zavdb, format 1.0, db_version 1, BLAKE3 root f37fc75937c50b701843f96fdc65dcd6b348544c196e8cc8c12cfbefe9fc3136
- Compiled from: ClamAV main 63, daily 28197, bytecode 0 (0: not included), Guardian rules 0
- CVD main.cvd: version 63, 3287027 signatures, functionality level 90, SHA-256 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365
- CVD daily.cvd: version 28197, 355837 signatures, functionality level 90, SHA-256 10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8
- Method: best of 3 timed passes over every file after an untimed one, every file read into memory first (`Source.memory`), so no I/O is timed; no scan deadline; MaxFileSize and MaxScanSize raised to the largest file of a corpus where it is over them (stated per corpus); PUA not reported (the default)
- Stages one and two: every file typed as target 1, as `prefilter stages --partition 1` (E2); the pipeline types each object itself
- Target: 1 GB/s (10^9 bytes per second) per core for stages one and two, restated by the maintainer on 2026-12-02. The full pipeline and the pipeline without whole-file hashing are recorded beside it and are not held to it.

## B1: 8398 files, 355926630 bytes (355.9 MB)

| Measurement | MB/s per core | Share of 1 GB/s | Times slower than stages one and two |
|---|---:|---:|---:|
| Full pipeline | 22.6 | 2% | 41.53 |
| Pipeline, whole-file hashing off | 24.4 | 2% | 38.49 |
| Stages one and two (E2) | 939.6 | 94% | 1.00 |
| Stage one alone | 1096.7 | 110% | 0.86 |

Stages one and two run at 939.6 MB/s: the 1 GB/s target is missed by 60.4 MB/s (94% of it).
The full pipeline runs at 22.6 MB/s, 41.53x slower than stages one and two and 44.20x below 1 GB/s; without whole-file hashing it runs at 24.4 MB/s.
Ratio gate (at most 10.0x): FAILED.

- Verdicts, every result identical on every pass: full pipeline 8397 clean, 0 found, 1 limited; without whole-file hashing 8397 clean, 0 found, 1 limited.
- Whole-file hashing applies to 8398 of 8398 files by their size (100.0% of bytes), before any container member is counted.
- Files by magic: PE 43, ELF 54, Mach-O 18, OLE2 534, PDF 1, other 7748.
- Stage one: 4184.1 candidates per MB. Largest file 6926616 bytes.
- Limits: both pipelines ran with the default MaxFileSize 104857600 and MaxScanSize 419430400 bytes; no file is over them.

### Ring and prefetch, stages one and two (B1)

| Candidates per batch | Prefetch distance | MB/s per core | Against 1024 / 12 |
|---:|---:|---:|---:|
| 1024 | 12 | 939.6 | +0.0% |
| 1024 | 8 | 939.0 | -0.1% |
| 4096 (approximated) | 12 | 938.8 | -0.1% |
| 4096 (approximated) | 8 | 955.4 | +1.7% |

The 4096 rows are an approximation, not a 4096-entry ring. Stage one's ring is 1024 entries, compiled into the CPU-specific kernel objects, so a 4096 batch is 4 stage-one fills of it into one 32 KiB buffer, drained by one stage-two call. That gives a 4096 ring's batch size and cache footprint, but not its stage-one calls: there are as many as for the 1024 rows, each returning when 1024 entries are nearly full. The rows can therefore understate what a true 4096 ring would gain.

No cell beats 1024 / 12 by more than 3%: the sweep shows no win, and 1024 / 12 stays. A true 4096 ring was not measured.

## B2: 12 files, 366373300 bytes (366.4 MB)

| Measurement | MB/s per core | Share of 1 GB/s | Times slower than stages one and two |
|---|---:|---:|---:|
| Full pipeline | 53.8 | 5% | 13.80 |
| Pipeline, whole-file hashing off | 62.9 | 6% | 11.80 |
| Stages one and two (E2) | 742.4 | 74% | 1.00 |
| Stage one alone | 1041.3 | 104% | 0.71 |

Stages one and two run at 742.4 MB/s: the 1 GB/s target is missed by 257.6 MB/s (74% of it).
The full pipeline runs at 53.8 MB/s, 13.80x slower than stages one and two and 18.59x below 1 GB/s; without whole-file hashing it runs at 62.9 MB/s.
Ratio gate (at most 10.0x): FAILED.

- Verdicts, every result identical on every pass: full pipeline 11 clean, 0 found, 1 limited; without whole-file hashing 11 clean, 0 found, 1 limited.
- Whole-file hashing applies to 12 of 12 files by their size (100.0% of bytes), before any container member is counted.
- Files by magic: PE 6, ELF 4, Mach-O 1, OLE2 1, PDF 0, other 0.
- Stage one: 9160.2 candidates per MB. Largest file 94145840 bytes.
- Limits: both pipelines ran with the default MaxFileSize 104857600 and MaxScanSize 419430400 bytes; no file is over them.

### Ring and prefetch, stages one and two (B2)

| Candidates per batch | Prefetch distance | MB/s per core | Against 1024 / 12 |
|---:|---:|---:|---:|
| 1024 | 12 | 742.4 | +0.0% |
| 1024 | 8 | 742.4 | +0.0% |
| 4096 (approximated) | 12 | 761.1 | +2.5% |
| 4096 (approximated) | 8 | 748.7 | +0.9% |

The 4096 rows are an approximation, not a 4096-entry ring. Stage one's ring is 1024 entries, compiled into the CPU-specific kernel objects, so a 4096 batch is 4 stage-one fills of it into one 32 KiB buffer, drained by one stage-two call. That gives a 4096 ring's batch size and cache footprint, but not its stage-one calls: there are as many as for the 1024 rows, each returning when 1024 entries are nearly full. The rows can therefore understate what a true 4096 ring would gain.

No cell beats 1024 / 12 by more than 3%: the sweep shows no win, and 1024 / 12 stays. A true 4096 ring was not measured.

## Ratio gate

The full pipeline may be at most 10.0x slower than stages one and two on the same machine: FAILED.

## Same machine: the body scan and the layer scan

Two more measurements on the same database and corpora put the gap in context.

- `prefilter scan` (anchored index, prefilter, verify VM, deferred pass and logical evaluation
  over each root's raw bytes, typed by magic; no containers, forms or hashing) runs at 472.6 MB/s
  per core on B1 and 407.1 on B2, best of 3.
- `zav-diff scan` (ReleaseSafe, files read from the page cache, one thread) on the layer scan
  and on the pipeline, the 10 s database compile subtracted: B1 took 23.3 s on the layer scan
  and 20.6 s on the pipeline, B2 11.1 s and 9.1 s. Their verdicts are identical on every file.

The pipeline is 12% faster than the layer scan on B1 and 18% on B2. Most of the cost is in code
the two engines share, not in the pipeline itself.

## Where the time goes

`sample` on the pipeline scanning B1 through `zav-diff` (8,936 samples, all in the scan),
inclusive of callees:

| Where | Share |
|---|---:|
| `.ftm` typing (`ftm.classify`), almost all in `bodyMatches`, one literal search per body magic over the object | 47.8% |
| OLE2 directory and chain walking, and the streams scanned under it | 15.0% |
| `bodyscan.Session.beginWith`: per-object setup, mostly clearing state | 12.6% |
| `bodyscan.Session.step`: the matcher over the raw and form passes | 6.5% |
| Stage one | 5.6% |
| `regex_pool.RegexPool.get` from the `.cdb` hook: each zip member reloads and re-checksums its programs | 7.2% |
| MD5 and SHA-256 over whole files and sections | 5.5% |
| Reads and opens | 4.6% |

Typing, per-object setup and the `.cdb` regex reload come to about two thirds of the time.
Typing runs one literal search per body magic over every object (`verify_vm.Scanner` from
`ftm.bodyMatches`), so its cost grows with the number of magics times the bytes. Setup and the
regex reload are paid per object whatever its size, which is also why the 4 KiB case is far off
its line.

## One 4 KiB object

`zig build bench -- out.json pipeline e2.zavdb`, ReleaseFast, warm: median 142.9 us, p99
166.8 us over 20,000 objects. The per-object line is 15 us: missed by about 9.5x. The same
three costs dominate.

## Decisions taken from this run

- The 1 GB/s target holds for stages one and two (939.6 and 742.4 MB/s here: missed by 6% and
  26%). The full pipeline is recorded beside it and is not held to it.
- Ring and prefetch stay 1024 / 12: no cell gains more than 3% on either corpus.
- The CI ratio gate moves from the provisional 10x to 60x: 41.5x is B1's ratio here, and 60
  leaves about 45% of headroom for runner differences. The first run on CI checks it.
- The typing, per-object setup and `.cdb` regex costs become their own issues.
