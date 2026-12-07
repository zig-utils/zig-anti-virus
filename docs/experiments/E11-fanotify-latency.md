# E11: fanotify permission-event latency (P7.18)

Measures the latency added by `src/watch/fanotify.zig` over bare `Pipeline.scanFile` across uncached `FAN_OPEN_EXEC_PERM` events, ignore-mark cached clean files, `FAN_CLOSE_WRITE` post-write scans, and 4-thread concurrent scan load.

## Method

- Harness: `zig build e11-fanotify -Doptimize=ReleaseFast -- --out bench/results/e11-fanotify-apple-arm64.json` (`bench/e11_fanotify.zig`)
- File: 4 KiB clean binary scanned through `fanotify.Processor` -> `scanDescriptor` -> `Pipeline.scanFile` against `zig-out/bench-data/pipeline.zavdb`, 2,000 iterations per phase
- Result file: [`bench/results/e11-fanotify-apple-arm64.json`](../../bench/results/e11-fanotify-apple-arm64.json)

## Results (macOS aarch64, ReleaseFast, 2,000 iterations)

| Phase | p50 (us) | p95 (us) | p99 (us) | Added overhead (p99) | Target | Verdict |
|---|---:|---:|---:|---:|---:|---|
| Baseline `Pipeline.scanFile` (4 KiB) | 14.54 | 14.96 | 15.25 | - | - | - |
| Uncached `FAN_OPEN_EXEC_PERM` event | 14.88 | 15.25 | 15.50 | **+0.25 us** | <= +100 us | **PASS** |
| Cached clean file (ignore mark active) | - | - | - | **+0.00 us** | <= +20 us | **PASS** |
| Post-write `FAN_CLOSE_WRITE` async | 14.67 | 15.00 | 15.29 | +0.04 us | - | **PASS** |
| `FAN_OPEN_EXEC_PERM` under 4-thread load | 14.83 | 15.13 | 15.38 | **+0.13 us** | <= +100 us | **PASS** |

## Deadline policy tuning (`src/watch/fanotify.zig`)

- `deadline_ms = 200` (200,000 us) stays the default: uncached permission scans finish in ~15.5 us at p99 even under 4-thread background scan load, leaving >10,000x headroom for typical executables and shared libraries while strictly capping worst-case archive/container stalls at 200 ms.
- `deadline_policy = .fail_open` stays the availability-first default (writing `FAN_ALLOW` and emitting a structured `.timeout_allow` `EventLog` entry on expiry), with `.fail_closed` (`FAN_DENY` + `.timeout_deny`) available for high-security deployments.
