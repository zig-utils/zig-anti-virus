# Differential testing against libclamav

zav reproduces libclamav's signature semantics, and the ClamAV documentation leaves much of
them out. This suite pins them down by running the same signatures and samples through
`clamscan` and through zav.

- `tests/differential/cases/*.case`: signatures, samples and the verdicts libclamav gives.
- `tests/differential/known.txt`: the intentional differences, each with its reason. Nothing is
  excluded silently: an entry that stops occurring fails the check.
- `zav-diff` (`tools/diff/zav_diff.zig`, `zig build diff-tool`): zav's side. `zav-diff check`
  compiles each signature on its own, scans each sample and compares with the case files. It
  runs in `zig build test` (and `zig build diff`), so a change to zav's semantics fails locally
  without ClamAV.
- `clamav.py`: libclamav's side. It materialises the cases with `zav-diff materialize`, runs
  `clamscan --allmatch` once per signature and checks the recorded verdicts. `--record`
  rewrites the case files with what clamscan says, which is how expectations are written.
- `.github/workflows/differential.yml`: both sides on Linux with the official ClamAV release
  named in the workflow.

## Case files

```
case hex-nibbles                         one case: signatures plus samples
ndb Diff.Hex.High:0:*:41424344a?45464748 a signature: ndb ndu ldb ldu hdb hsb mdb msb imp cdb
yara rule R { ... }                      a one-line YARA rule (or `yara <<` ... `>>`)
ndb! Diff.Bad:0:*:4142                   a signature libclamav refuses to load
ftm 0:0:4d5a:PE:CL_TYPE_ANY:CL_TYPE_MSEXE   context (ftm fp sfp ign2) goes into every database
sample bin "ABCD\xa0EFGH" bin => Diff.Hex.High
sample pe "AB" pad(0x600) => OK
```

Sample terms: `"text"` with `\xHH \0 \n \r \t \\ \"`, `x"41 42"` hex, `N*TERM` repetition,
`bin` (8 bytes with NULs, so libclamav types the file as binary data and scans only its raw
bytes), `pad(N)` (zero bytes up to offset N), `pe` or `pe(EP)` (a valid PE32 header with
.text at file 0x200 / RVA 0x1000 and .data at 0x400 / 0x2000; pad to 0x600), and
`fixture(NAME)` or `fixture(NAME, SKIP)`: a committed file from `src/fmt/fixtures`
(`NAME.bin` when it exists, else `NAME`), without its first SKIP bytes. Real containers and
executables come from there: `fixture(archive-stored.zip)`, `fixture(docs/lzma.7z)`,
`fixture(mail/qp_obfuscated.eml)`, and `fixture(exe-pe32.exe, 31)`, which drops the 31-byte
`exe_prefix` every `exe-` fixture starts with. `zav-diff check` and `materialize` read them
relative to the working directory unless `--fixtures DIR` says otherwise (`clamav.py --fixtures`
passes it on). `=> OK` or
`=> NAME...` is the set of signatures that match, as `clamscan --allmatch` names them (without
`.UNOFFICIAL`; YARA rules as `YARA.<rule>`).

Each signature is compiled and scanned on its own on both sides, so one signature's semantics
never depend on another's. Write a case with `=> ?`, then:

```sh
zig build diff-tool
python3 tools/diff/clamav.py --record tests/differential/cases   # fill in libclamav's verdicts
zig build diff                                                   # see where zav differs
```

Locally, `CLAMSCAN` and `CLAMAV_CERTS` point at a ClamAV build (the official macOS .pkg
unpacks with `pkgutil --expand-full`; give its binaries an rpath to their libraries).
clamscan runs with `LC_ALL=C`, since `(W)` follows the C library's `isalnum`.

## What the cases found

Every difference was fixed in zav or listed in `known.txt`:

- `(B)`, `(L)` and `(W)` are zero-width lookarounds at the start and end of a body and consume
  one byte in the middle; `(B)` accepts different bytes before a match, after it and inside it
  (`boundary.case`).
- A gap maximum of 0 means no maximum (`{0}`, `{-0}`, `{n-0}`); `{3-1}` loads and never matches.
- Every part needs two consecutive literal bytes; plain .ndb literals under three bytes are
  refused where libclamav uses Boyer-Moore; `[x-y]` needs a single byte on one side.
- Files of five bytes or fewer are not scanned.

### Container metadata (.cdb)

`cdb.case` runs .cdb signatures over the committed container fixtures. What libclamav 1.5.4
does, beyond its documentation (all of it is what zav does now, except the ZIP64 entry in
`known.txt`):

- Res1 and Res2 take any text and are never compared: a ZIP member matches whatever CRC Res1
  names. FilePos 0, a reversed range (`y-x`, which matches nothing) and MinFL above MaxFL load.
  CL_TYPE_ANY stands for any container, like `*`.
- The filename regex is POSIX extended: `\d`, `\w` and `\b` are the letters, `\1` the digit,
  `(?` groups and lazy quantifiers do not load. It is searched anywhere in the name,
  case-sensitively.
- Without --allmatch, of two records matching one member the one loaded last is reported;
  with it, both are.
- Names, positions and sizes depend on the container:

  | Container | Name | FilePos | FileSizeInContainer |
  | --- | --- | --- | --- |
  | ZIP, OOXML | full path; directories are checked | from 1, directories count | stored size |
  | tar | the header's 100-byte name field only | from 1, entries with data | the size |
  | cpio | the name; all but directories, symbolic links included | from 1, every entry | the size |
  | CAB | stored name, backslashes kept | from 0 | 0 |
  | 7z | stored name; AES-encrypted files too, as not encrypted | from 0, every file | 0 |
  | ISO 9660 | each record's own name (no Rock Ridge), directories too | 0 | the size |
  | mail | filename with all but letters, digits and `.` made `_`, else `attachment` or `mixedtextportion` | 0 | decoded size |

- DMG partitions, CHM files, OLE2 streams, NSIS files and gzip, xz and bzip2 streams are not
  checked. A tar inside gzip is checked as a tar, with the decompressed size as ContainerSize,
  and a ZIP in a PE resource as a ZIP.
- `clamscan --debug` prints a `CDBNAME:` line with the type, name, sizes, encryption flag and
  position of each member it checks, which is the quickest way to see these.

### Fixed offsets on real executables

`offsets-real.case` runs EP, Sx, SEx, SL, absolute and EOF-n signatures over the committed PE
and ELF fixtures and small ELF files with NOBITS sections; `offsets.py` runs the same kinds of
signature over any PE and ELF files (below). What libclamav 1.5.4 does (all of it is what zav
does now, except the first item, which is in `known.txt`):

- SEx lets a match start from the section's first byte to one past its last. An empty section
  (the ELF null section at index 0, a PE section without raw data) still has its first byte,
  so SE0 on an ELF file matches at offset 0. For a plain .ndb body (no wildcard), on a PE file
  of 256 KiB or more, SEx matches only at the section's first byte.
- ELF sections are every section header, the null one at index 0 included, and NOBITS sections
  keep their sh_offset and sh_size (which may run past the end of the file); SL is the last
  header, whatever its type.
- An ELF file without program headers, or with e_entry 0, has its entry point at offset 0.
  Otherwise the entry point maps through the first program header of any type whose memory
  range (p_vaddr up to p_vaddr + p_memsz) holds it, past p_filesz too: a PT_NOTE, a .bss tail,
  the p_filesz 0 segments of an objcopy --only-keep-debug file.
- A PE entry point RVA below SizeOfHeaders rounded up to a multiple of SectionAlignment is its
  own file offset while it is inside the file, ahead of a section that starts below it;
  otherwise the first section whose raw data holds it maps it. The optional header magic is not
  checked. The section count, SL and the entry point's section come from every section header,
  however many.
- When libclamav cannot read an executable's headers, only absolute and `*` offsets resolve,
  whatever the signature's target: not EP, Sx, SEx or SL, not even EOF-n, and EntryPoint and
  NumberOfSections never hold, and PE section hashes (.mdb, .msb) and import hashes (.imp) do
  not match. For a PE file: no PE header (a DOS executable), no sections, an entry point
  nothing maps (at or past the end of the file, or past the header area and in no section's
  raw data), a section table past the end of the file, or a section VirtualAddress or
  VirtualSize with the top bit set. For an ELF file: headers that do not parse (EI_DATA 0 or
  3), a section header entry size other than the class's even with no section headers
  (llvm-objcopy --strip-sections leaves it 0), a program header entry size other than the
  class's with program headers, program or section headers past the end of the file, or a
  non-zero entry point in no program header's memory range. A section that only starts past
  the end of the file is not enough.
- A target-0 signature with an EP or section offset does not load.

## Whole databases and normalisers

- `gate.py` (P4.21 gate): samples built from the target-0 bodies of the real databases
  (`realdb.py gate`), scanned with the whole databases by clamscan and by `zav-diff scan`, which
  uses the engine's layer scan (`src/engine/layerscan.zig`): file typing with the database's type
  magics, IGNORED types not scanned, HTML through its normalised forms only, HandlerType
  re-scans. A body at an absolute offset under 8 starts its sample (the file magics, which type
  it); other targets' signatures are counted and left out. Every file must agree.
- `formats.py` and `offsets.py`: executables. `formats.py` compares entry points and PE section
  ranges with what `clamscan --debug` prints. `offsets.py` writes signatures for each PE and ELF
  file at the offsets `zav-diff info` resolves (EP+n, EP-n, maxshift windows, Sx+n for every
  section, SEx, SL+n, absolute, EOF-n, target-0 and wrong-target controls, a negative control
  one byte on from each), scans with `clamscan --allmatch` and `zav-diff scan --per-sig`, and
  fails on any signature only one side reports. UPX-packed files are skipped, since libclamav
  unpacks them and scans the result too. A file whose headers zav cannot parse is compared
  too, as `unresolved`. `offsets.py` fails when no PE or ELF file was compared (`--min`), when
  `zav-diff info` fails or leaves a file out, and when a run passes `--timeout`. CI runs both
  over `build_corpus.sh`, `gen_pe.py` and `gen_elf.py` output (layouts where libclamav's
  offsets are easy to get wrong) and the runner's system binaries.
- `norm.py`: zav's normalisers against the files `clamscan --leave-temps` keeps: the text form
  (target 7) and, for HTML, nocomment.html, notags.html and `javascript`. `gen_html.py` writes
  stress documents that reach every state of libclamav's HTML normaliser, chunk cuts included.

### MIME messages

The `mail.case` differential checks target-4 matching on an intact message and
whole-file hash matching on a decoded attachment. Both tools agreed on the two
case messages and all 2,752 messages in the manifest-backed S1 corpus using the
case's signatures. The named-attachment path and the zig-mime evasion fixtures
are covered in `src/fmt/mime.zig`.

### Phase-three archive members

`zav-diff members FILE...` walks positional sources through the format dispatcher
with the default limits. Each JSON line lists the objects with their paths, sizes,
and CRC32 checksums, plus any notices and the walk's stop reason. Use ClamAV 1.5.4
with `--leave-temps --bytecode=no` and a signature that does not match the files.
Compare extracted member sizes and CRC32 values with the retained temporary files.
ClamAV also retains normalization artifacts, which should be excluded from member
counts. For NSIS, compare the `nulsft-tmp.*` outputs with the immediate children of
zav's `overlay` object. The parser walk checks extraction. The scan pipeline in
[Guardian P6.03](https://github.com/zig-utils/zig-anti-virus/issues/61) covers
end-to-end matching on the extracted children.

| Input | Member comparison against ClamAV 1.5.4 |
| --- | --- |
| CAB, MSZIP and LZX fixtures | All 7 members agreed by size and CRC32. |
| ISO 9660, primary, Joliet and Rock Ridge fixtures | All 9 file members agreed. zav also emitted the Joliet fixture's El Torito boot image. |
| DMG, mixed-codec UDIF fixture | The 512-byte first partition agreed. The second was 31,744 bytes in zav and 20,480 in ClamAV. |
| CHM, generated LZX fixture | zav emitted 6 file members. ClamAV recognized the format and retained no members. |
| NSIS, generated deflate and bzip2 fixtures | All 16 immediate members agreed, including the installer headers. |
| NSIS, generated LZMA fixtures | ClamAV retained one of four members for the non-solid case and none for the solid case. |

On the [Python 3.10.11 Windows help file](https://www.python.org/downloads/release/python-31011/),
all 554 nonempty CHM members from zav matched ClamAV's saved output and 7-Zip
17.05 by size and CRC32. 7-Zip also emitted the zero-byte `#ITBITS` entry.
The CHM's SHA-256 is `e66d2ce1b8a1cd16ae31e6f0e60ad1ce5edcf7851890bdee9333bfc52eb95561`.

On the [Notepad++ 8.8.9 x64 installer](https://github.com/notepad-plus-plus/notepad-plus-plus/releases/tag/v8.8.9),
zav matched all 256 immediate NSIS outputs retained by ClamAV. The parser also
emitted an empty data block and descended into a nested ZIP. 7-Zip identifies
the installer as solid LZMA. Its SHA-256 is
`2dd5473736ef51e4340cae005e3fc8cdf0e42ec649bc6ed186484a79be409928`.
Detection parity by format still needs a corpus run.

### Inline JavaScript

The HTML `javascript` form folds ASCII case after normalization. ClamAV 1.5.4
numbers names declared with `var`, function names, and function parameters.
At the end of a function, aliases from the enclosing scope are visible again.
`let` and `const` declarations keep their names. The HTML form discards block
comments and strips `//` delimiters while tokenizing their text. Integer
suffixes are separate tokens and decimal literals use six significant digits.
The lexer skips backticks, `#`, `@`, and backslashes between tokens. It preserves
them inside strings when the escape rules allow. The emitted HTML JavaScript
form maps ASCII whitespace to spaces and NUL to byte `01`, including inside
folded strings.

On 674 script-bearing pages derived from the B1 manifest, function scoping
and line-comment tokenization raised exact agreement from 29 to 86 pages.
Numeric and punctuation handling raised it to 149 pages, and string whitespace
raised it to 176. Both other HTML forms agreed on all 674 pages. Remaining
differences include slash handling in line comments and spacing around `++`.
The JavaScript comparison still fails with `--strict-js`.

### Named HTML references

`src/fmt/html_named_refs.zig` is generated by `html_named_refs.py`, black-box: every
candidate name from the WHATWG `entities.json` and the W3C ISO 8879 and HTML/MathML entity
sets (`html-entities-sources.sha256` pins the W3C snapshots) is written into one document,
and `clamscan --leave-temps` shows in `nocomment.html` which names it decodes and to which
code point. 743 of 2,216 candidates decode; names are case-sensitive and unknown names are
written back in lower case. See docs/clean-room.md.
