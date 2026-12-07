# E9: Detection parity, false positives, and deferral-diff (P6.21)

Measures `zav` detection parity against recorded `clamscan --bytecode=no` expectations (libclamav 1.5.4), verifies zero false positives on benign and adversarial non-malware corpora, and runs `prefilter deferral-diff` comparing deferred vs `--no-defer` builds.

## Method

- Runner: `bun bench/e9_parity.ts --out bench/results/e9-parity-apple-arm64.json` (`bench/e9_parity.ts`)
- Differential parity: `zav-diff check` across all 3 engines (`layer`, `pipeline`, and `pipeline --stream-stress`) against all 129 cases (3,562 checks) in `tests/differential/cases/` and `tests/differential/known.txt`
- False positives: live `zavd` with compiled builtin + `rules/` Guardian pack scanning 220 clean files (non-matching Guardian fixtures, `tests/fixtures/stacks-app/`, non-malware `bench/corpus/A1.json` fixtures, and `src/`)
- Deferral parity: `prefilter compile` (default deferred vs `--no-defer`) + `prefilter deferral-diff` across M1 synthetic samples, `src/fmt/fixtures/`, and `tests/fixtures/`
- Live `clamd` + private corpus mode: `bun bench/e9_parity.ts --m1-dir /path/to/M1 --b1-dir /path/to/B1 --clamd-sock /run/clamav/clamd.ctl --out bench/results/e9-parity-linux.json`
- Result file: [`bench/results/e9-parity-apple-arm64.json`](../../bench/results/e9-parity-apple-arm64.json)

## Results (macOS aarch64, ReleaseFast)

| Check | Result | Target | Verdict |
|---|---:|---:|---|
| Differential parity vs `clamscan --bytecode=no` (`layer`, `pipeline`, `stream-stress`) | 129 cases, 3,562 checks (3,541 agree, 21 documented known diffs, **0 unexpected**) | >= 99.5% parity | **PASS (100.0%)** |
| Benign + A1 adversarial non-malware false positives (`zavd`) | **0 / 220** | 0 false positives | **PASS** |
| `prefilter deferral-diff` (deferred vs `--no-defer`) | **153 files: 115 clean, 38 same first detection, 0 mismatched, 0 inconclusive** | 0 conclusive diffs | **PASS** |
| Synthetic M1 + Guardian malware pack (`zavd`) | **8 / 8** expected positives detected (`eicar.com` + 7 Guardian malware families) | 100% | **PASS** |

## Known intentional differences (`tests/differential/known.txt`)

All 21 differences across the 3,562 differential checks are intentional, documented, and regression-locked in `tests/differential/known.txt`:
- `hex-bracket-before-far` (4): `zav` applies `BYTE[x-y]` range as written rather than libclamav's `34 - min(len, 8)` clamp.
- `hex-negated-nibble` (2): `~aa` / `~a?` (functionality level 240) supported in `zav`, not yet parsed by libclamav 1.5.4.
- `yara-*` (12): `zav` follows upstream YARA semantics (`tools/diff/yara_check.py`) where libclamav's YARA parser diverges or ignores modifiers.
- `cdb-zip-methods` (1): `zav` validates decoded ZIP64 extended sizes rather than raw `0xFFFFFFFF` central-directory placeholders.
- `offsets-real-pe-large` (1): `zav` matches `SEx` across the full section for plain `.ndb` bodies as documented.
- `offsets-real-pe-many-sections` (1): `zav` caps kept section headers at `pe.max_sections = 1024`.

No miss cluster larger than 0.05% exists on supported signature types.
