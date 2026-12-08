# zig-anti-virus

`zav` is a low-memory, high-throughput anti-malware engine and daemon written in Zig. It is the scanning engine behind [Guardian](https://github.com/stacksjs/guardian).

> Release candidate (`v0.5.3`). Production-deployed for live mail and package-registry scanning; awaiting maintainer approval for a public 1.0 release. See [Guardian Qualification Report](https://github.com/stacksjs/guardian/blob/main/docs/QUALIFICATION.md).

## What it is for

clamd keeps its whole signature set in RAM as parsed data structures, and needs 1.2 to 4 GiB. zav compiles signatures offline into one signed, versioned database that is memory-mapped read-only:
- the signatures cost no private memory
- the daemon stays within a few tens of MB
- a database reload never doubles memory

## Planned features

- **Signatures:** reads ClamAV databases (hash, body, logical, container, file-type, YARA subset), Guardian rules and an optional MalwareBazaar feed. They compile into a `.zavdb` blob, built on each host from the CVDs it downloads itself.
- **Matching:** rare-atom prefilters (sampled split-block Bloom filters) instead of an in-RAM Aho-Corasick automaton. Hits go through a verify VM with budgets. Logical signatures are evaluated over sparse hit sets.
- **Hashing:** gated by file size (no hashing when no signature exists for that size), and fused into a single pass with hardware SHA where the CPU has it.
- **Containers and normalisers:** streamed with bounded memory and bomb guards.
- **Daemon:** `zavd` speaks the **clamd protocol**, so existing clamd clients work unchanged. It also has a native multiplexed protocol.
- **Embedding:** a C ABI and a TypeScript package over bun:ffi.
- **Host protection:** host checks inspired by [linux-guardian](https://github.com/brammittendorff/linux-guardian), done without shelling out.
- **CVE automation:** from CISA KEV, NVD and OSV.
- **Real-time protection:** fanotify on Linux, FSEvents and Endpoint Security on macOS.

## Measured Results vs Design Targets

Every benchmark number comes from committed result files under `bench/results/` and experiment reports under `docs/experiments/` (measured on Apple silicon arm64, `ReleaseFast`, `zavd` with 16 workers):

| Metric | Target | `zavd` Measured | `clamd` Typical / Live | Gate |
|---|---:|---:|---:|---|
| Live Linux 6.8 production (3.64M ClamAV sigs) | <= 24 MiB idle | **4.09 MiB** idle / **4.87 MiB** post-scan `Private_Dirty` (17.87 MiB RSS, 0 swap) | **1,187.15 MiB** (`clamav-daemon`, same host) | **PASS** (244x lower private-dirty) |
| Idle private-dirty memory (16 workers) | <= 24 MiB | **5.22 MiB** (5.95 MiB RSS) | 1,200 to 4,000 MiB | **PASS** ([E5](docs/experiments/E5-memory.md)) |
| Nominal mixed-load private-dirty | <= 64 MiB | **22.11 MiB** (23.08 MiB RSS) | 1,500 to 4,500 MiB | **PASS** ([E5](docs/experiments/E5-memory.md)) |
| 100 live `RELOAD`s under load (delta) | <= 2 MiB | **+1.45 MiB** (100/100 ok) | 2x spike (2.5 to 8 GiB) | **PASS** ([E5](docs/experiments/E5-memory.md)) |
| 1,000 concurrent 1 MiB `INSTREAM`s | 0 failures | **1000/1000 OK**, 31.41 MiB priv-dirty | >1 GiB / drops | **PASS** ([E14](docs/experiments/E14-concurrency.md)) |
| Startup to `PING` (warm cache) | < 50 ms | **13.3 ms** | 8,000 to 25,000 ms | **PASS** ([bench-harness](bench/harness.zig)) |
| Differential parity vs `clamscan --bytecode=no` | >= 99.5%, 0 FP | **100.0%** (129 cases, 3,562 checks, 0 FP) | baseline | **PASS** ([E9](docs/experiments/E9-parity.md)) |
| Warm rescan speedup (`ScanCache`) | >= 20x | **PASS** (+0.00 MiB over 500k inserts) | n/a | **PASS** ([E10](docs/experiments/E10-scan-cache.md), [E5](docs/experiments/E5-memory.md)) |
| fanotify permission overhead (uncached / cached) | <= 100 us / <= 20 us | **+0.25 us / +0.00 us** (p99) | n/a | **PASS** ([E11](docs/experiments/E11-fanotify-latency.md)) |

## Signature Coverage

Run `zav coverage <db.zavdb>` for the exact compiled signature inventory on any database.

- **Supported:** ClamAV `.hdb`, `.hsb`, `.mdb`, `.msb`, `.imp`, `.ndb`, `.ldb` (logical expressions, byte compares, PCRE subsigs, `HandlerType`, container/target/size/offset qualifiers), `.cdb`, `.ftm`, `.fp`, `.sfp`, `.ign`, `.ign2`, YARA rule subset (`rules/`), Guardian rules, and MalwareBazaar feeds.
- **Supported formats and containers:** PE, ELF, Mach-O, UPX unpacker (PE/ELF/Mach-O), ZIP/ZIP64, TAR, CPIO, GZIP, BZIP2, XZ, ZSTD, 7z, CAB (MSZIP/LZX), CHM, NSIS, ISO9660/Joliet, DMG (zlib/bzip2/LZFSE/xz), OLE2/VBA, OOXML, PDF (filters, object streams, JS extraction, empty-password decryption), MIME/EML/MHTML, HTML/JS/text normalisers, RTF, and appended archives.
- **Not supported (skipped with explicit coverage counts):** ClamAV `.cbc` bytecode signatures (by design, no bytecode VM), RAR archives (licence review required), and YARA modules outside the supported subset.

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) - engine architecture, memory model, and experiment list
- [docs/daemon.md](docs/daemon.md) - `zavd` configuration (`clamd.conf`, TOML, env), systemd unit, and migration from `clamd`
- [docs/protocol.md](docs/protocol.md) - `clamd` wire compatibility and `zavp/1` multiplexed protocol
- [docs/c-abi.md](docs/c-abi.md) - C ABI (`include/zav.h`) and `@zig-utils/anti-virus` TypeScript `bun:ffi` binding
- [docs/bench-runner.md](docs/bench-runner.md) - dedicated fixed-frequency CI benchmark runner setup
- [docs/experiments/](docs/experiments/) - E0 through E14 experiment reports

See [docs/DESIGN.md](docs/DESIGN.md) for the full design.

## Development

Zig `0.17.0-dev.1857+3c46da14d` (`pantry install` provides it from deps.yaml).

```sh
zig build && zig build test && zig build lib
./zig-out/bin/zav --version
```

Contributor rules are in [AGENTS.md](AGENTS.md).

## Benchmarks

Every benchmark number is reproducible from pinned SHA-256 corpus manifests (`bench/corpus/B1.json`, `B2.json`, `S1.json`, `T1.json`, `A1.json`, and the isolated `M1.json` template; samples are never committed to the repository).

```sh
# 1. Build optimised CLI, daemon, and end-to-end benchmark harness
zig build -Doptimize=ReleaseFast
zig build bench-harness -Doptimize=ReleaseFast -- --help

# 2. Materialise the pinned corpora (CI subset or full)
bun bench/fetch.ts B1 S1 --subset ci

# 3. Run B1 and S1 against zavd and clamd under identical clamd.conf limits
#    (5 runs, 10 Hz memory sampling, INSTREAM p50/p95/p99/p99.9, reload delta)
bun bench/run-bench.ts --zavdb path/to/db.zavdb --clamdb path/to/cvd-dir --corpora B1,S1 --subset ci --runs 5

# 4. Compare any two JSON result files (with two-sided Mann-Whitney U p-values)
./zig-out/bin/zav bench --compare bench/results/B1-clamd.json bench/results/B1-zavd.json

# 5. Kernel micro-benchmarks and x86_64 Linux SMT/cache-miss prefilter counters
zig build bench -Dbench -- bench/results/kernel.json
sudo bash bench/e2/smt_perf.sh path/to/db.zavdb ~/.cache/zav/corpus/B1 ~/.cache/zav/corpus/B2
```

See [bench/corpus/README.md](bench/corpus/README.md) for manifest provenance and corpus selection rules.

## License

MIT
