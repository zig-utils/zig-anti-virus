# P4 gate: every in-scope signature type compiles, matches and passes the differentials

Issue: zig-utils/zig-anti-virus#38 (P4.21). Run on 2026-12-01 with ClamAV main 63, daily 28197 and
bytecode 339, Zig 0.17.0-dev.1857, on an Apple M2 Pro shared with other work.
- **clamscan:** the official ClamAV 1.5.4 macOS package, unpacked the way the differential
  workflow's macOS job does it, always run with `LC_ALL=C`.
- **What ran:** the differential workflow's case suite and its `realdb` steps up to E13,
  by hand. The compile and coverage run below is not a workflow step.
- **What did not run here:** the YARA half of E13, the VBA and `ftm_check` steps, and the
  `formats` job (entry points, offsets.py and the normalisers on system binaries). The CI
  runner runs them on every push.

Nothing derived from the databases is committed.

## Compile and coverage

`zav compile --guardian rules main.cvd daily.cvd bytecode.cvd` takes 13.8 s and peaks at 479 MB
resident (DESIGN.md section 11: 30 s and 1.5 GB at most). `zav coverage` on the result reports
3,641,403 included and 1,228 skipped:

| Included | |
|---|---:|
| `.mdb` / `.msb` | 2,670,853 / 4 |
| `.hsb` | 521,542 |
| `.ldb` and `.ldu` | 322,224 |
| `.ndb` and `.ndu` | 105,895 |
| `.hdb` | 20,486 |
| `.ftm` | 256 |
| `.cdb` | 133 |
| Guardian starter pack | 7 rules in 7 families |
| Built-in EICAR hashes (MD5, SHA-1, SHA-256) | 3 |

| Skipped, by reason | |
|---|---:|
| `unsupported_database`: `.idb` 223, `.pdb` 263, `.wdb` 185, `.crb` 32, `.cfg` 22, `.ign` 1 | 726 |
| `flevel_out_of_range`: `.ndb` 161, `.ftm` 12 | 173 |
| `fuzzy_image_unsupported` (`.ldb`) | 111 |
| `bytecode` (`.cbc`, bytecode is out of scope) | 85 |
| `icon_unsupported` (`.ldb`, `.ldu`) | 81 |
| `ignored` (an `.ign2` entry names it) | 42 |
| `version_info_unsupported` (`.ldb`) | 10 |

`unsupported_database` counts raw non-blank lines, not signatures. Four of them are each file's
`# There must always be one line in the file` comment, and `daily.cfg`'s other 21 are
settings.

No signature is skipped for a reason inside the supported grammar. The `realdb` job's refusal
check (`zav-diff rejects`) lists only the three unsupported `.ldb` features (202 lines).

## Matches

| Check | Result |
|---|---|
| Signature grammar cases: clamscan against the recorded verdicts (`clamav.py`), and zav against the same (`zig build diff`) | 110 cases, 3,416 of 3,416 checks agree with libclamav; zav agrees on every case |
| Hex bodies print back as written (`zav-diff roundtrip`) | 1,618,055 of 1,618,055 |
| PCRE and byte-compare subsignatures, isolated (`realdb.py pcre`, `bytecompare`) | 11,080 of 11,084 checks agree with libclamav; the other 4 are `known-realdb.txt`'s PCRE2 limit cases; 0 signatures refused |
| **Raw-file gate** (`realdb.py gate`, `gate.py`) | **36,554 of 36,554 samples agree**: 34,389 detected by both, 2,165 clean in both |

**How the raw-file gate works:**
- **Signatures:** every target-0 `.ndb`/`.ndu` signature and every `.ldb`/`.ldu` with
  `Target:0`. Each sample holds one signature's bodies at their offsets.
- **Left out:** 580 target-0 signatures. Most are logical signatures whose bodies are
  alternatives at one offset, which a single sample cannot hold. The rest use offset ranges,
  or have no body subsignature the generator builds.
- **Not in the gate:** the 391,376 body and logical signatures for other targets.
  - **Covered by cases:** hashes, `.cdb`, PE, ELF and mail (hash.case, cdb.case, the PE, ELF and
    mail cases, and offsets.py).
  - **No differential yet:** OLE2 (6,035 in main and daily), HTML (4,802), text (2,392),
    Mach-O (2,121), SWF (258), PDF (230), graphics (76) and Java (38). That is P6.29 (#116).
- **Scans:** both sides load the whole main and daily. clamscan runs with
  `--bytecode=no --allmatch --detect-pua=yes`, against zav's layer scan. A sample on which
  `zav-diff` reports a read error fails.
- **Agreement:** a sample agrees when both are clean, or zav's detection is among clamscan's.

## Experiments

| | Pass line (DESIGN.md section 14) | Outcome |
|---|---|---|
| E2 | PE partition at least 1 GB/s per core through stage two | **Missed** on every full-corpus run: on B1 / B2, 0.93 / 0.71 GB/s on this machine, and 0.56 / 0.45 on the hosted EPYC 9V74 (measured before the later stage-one changes). Every alternative is at least 3.6x slower. Follow-ups: #107, and P6.15 (#73) for the SMT and cache-miss counts |
| E3 | At least 10x fewer candidates than prefix selection | **Met**: 45x to 200x |
| E3 | At least 90% of tier D deferred or anchored | **Missed**: 56.8% today. One generated `.ndb` family has neither a partner to defer behind nor an offset to anchor, which caps it there |
| E4 | No crafted input over 50x a stage-one pass over its bytes | **Met**: over two runs, the four inputs sit at 4.2x to 24.3x (7.4 to 20.9 ms/MB in the second); `prefilter worst --max-ratio 50` exits 0 |
| E13 | At least 99% compile with identical results | **Met for ClamAV PCRE**: 1,222 of 1,222 patterns compile in both zig-regex 0.5.0 and PCRE2 10.47. Of 25,256 subjects, none disagree and 1 hits the step budget. The YARA half was not rerun here |

## What the gate needed

**Run 41 (49456f1) failed in two jobs**, both from P5.20:
- **`realdb` failed at the refusal check.** P5.20's POSIX translation of `.cdb` filename regexes
  (6840aed) refused the 19 main.cdb and daily.cdb lines that start with `(?i)`.
  - Black-box, clamscan 1.5.4 accepts one leading `(?i)` and makes the whole regex
    case-insensitive, bracket ranges and word anchors included.
  - It refuses every other `(?` form, and `(?i)` with nothing or only a quantifier after it
    (cdb.case `cdb-regex-nocase`). zav now does the same.
  - Case folds ASCII only, as libclamav does in the C locale.
- **`formats` failed at offsets.py.** clamscan skips a file over 100 MB and reports it OK, so a
  110 MB library (`libLLVM.so.19.1` on the runner) showed every signature as zav-only.
  - offsets.py now raises `--max-filesize` and `--max-scansize` to 1 GiB.
  - It skips, and counts, any file of 1 GiB or more before reading it.
  - A `zav-diff scan` that prints ERROR fails the file.
  - On ELF files padded to 110 MB, the old script reports the same zav-only pattern, and the
    new one agrees on all six.

**The gate also had a blind spot, now mostly closed.**
- **Why:** the sample generator starts every sample with an 8-byte prefix. It therefore built no
  sample for the 1,758 target-0 signatures with a body at offsets 0 to 7, mostly file magics,
  and the gate never exercised file typing.
- **Change:** a sample with such a body now starts with it, and absolute bodies are placed by
  offset before the others. The gate grows from 35,308 samples to 36,554.
- **Still left out:** about 520 of the 1,758. Nearly all are alternatives at one offset (for
  example two archive magics at 0).
- **What that exposed:** four differences, two scan-model rules zav lacked. Each is now in
  scan-model.case, which fails on the old code:
  - **An IGNORED type is not scanned at all, not even its whole-file hash** (an `ID3` tag types
    MP3 as IGNORED). zav matched it raw.
    - **Sweep:** the 193 fixed offset-0 magics of daily.ftm and one offset-0 HTML magic, each
      followed by a target-0 body.
    - **Before the fix:** ten IGNORED types differed.
    - **After it:** only a truncated XZ stream differs, and there clamscan stops with a memory
      error rather than a verdict.
  - **A GIF with an HTML magic anywhere in it is matched raw as a GIF first** (targets 5 and
    0), then scanned as HTML. zav scanned a GIF whose head held the magic only as HTML, and
    one with the magic further on only as a GIF. It missed `Win.Trojan.C99-13`, `-14` and
    `PUA.Html.Trojan.Hidden-3`.
  - `gate.py` now fails a sample on which `zav-diff` reports a read error, instead of counting
    it as clean.

## Follow-ups

Two reviews probed the scan model black-box beyond what the gate builds. The raw-file gate
does not reach any of these, and each was tracked as a follow-up issue:
- **P6.25 (#112):** resolved in commit `6b20be9` (pre-retype raw/text passes kept for stage-4
  HTML/MHTML/ISO 9660 and UDF re-types; GIF+HTML+UDF typed UDF with no HTML pass).
- **P6.26 (#113):** resolved in commit `22fd5a0` (HTML typed from head skips whole-file hashes;
  reporting order without `--allmatch` places body and container members ahead of whole-file
  hashes, and target-specific matches ahead of target-0 matches in the same buffer).
- **P6.27 (#114):** resolved in commit `732ded3` (ZIP, CAB and 7z archives appended to or
  embedded in GIF, PNG, JPEG, text and binary data are unpacked and scanned).
- **P6.28 (#115):** resolved in commit `13a29bc` (HandlerType differentials in `ldb.case`;
  `HandlerType:CL_TYPE_HTML` never alerts on its own, and `HandlerType:CL_TYPE_GIF` alerts on
  the HTML forms of a GIF or an HTML file re-scanned as a GIF).
- **P6.29 (#116):** resolved. `tests/differential/cases/targets.case` now covers body (`.ndb`)
  and logical (`.ldb`) signatures for all eight additional targets: OLE2 (2), HTML (3),
  graphics (5), text (7), Mach-O (9, including `EP+0`, `S0+0` and `EntryPoint` TDB), PDF (10),
  SWF (11) and Java (12), alongside the existing target-0, PE (1), mail (4) and ELF (6) suites.
  `tools/diff/realdb.py gate` now picks one non-colliding alternative per OR group in logical
  expressions (recovering same-offset OR-group signatures) and accepts `--targets` (default `0`,
  or `all` for targets `0,2,3,5,7,9,10,11,12`).
- **P6.30 (#117):** a `.cdb` regex with an unmatched `)` loads in libclamav and is refused by zav. No
  database line has one.
