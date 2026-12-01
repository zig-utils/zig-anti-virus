#!/usr/bin/env python3
"""Fixed-offset signatures on real executables: zav against clamscan, signature by signature.

  offsets.py [--clamscan PATH] [--certs DIR] [--zav-diff PATH] [--work DIR] [--tmp DIR] [--limit N]
             [--min N] [--timeout SECONDS] PATH...

PATHs are files or directories (searched recursively). For every PE and ELF file, zav's layout
(`zav-diff info`: the entry point EP-relative signatures resolve against and the section
ranges) gives the offsets, and each signature's body is the 8 bytes the file holds at the
offset it names: EP+n, EP-n, a maxshift
window after EP, Sx+n for every section x (the ELF null section and NOBITS sections included),
SEx, SL+n, absolute offsets, EOF-n, a logical signature over two of them and the EntryPoint and
NumberOfSections conditions. Every fixed offset also gets a negative control one byte further on,
the absolute offsets a target-0 control, and the entry point a wrong-target control. `clamscan --allmatch` and
`zav-diff scan --per-sig` then scan the file with the same signatures, and the names they report
must be the same set. So a difference in where either side puts an offset shows up as a
signature only one of them reports. A file whose headers libclamav cannot read (`unresolved`)
gets the same signatures from the layout zav reads, and only the absolute ones may match; one
whose headers zav cannot parse at all is `unresolved` with no layout, and gets the absolute and
EOF-n signatures.

SEx bodies carry one wildcard byte: libclamav 1.5.4 narrows SEx to the section's first byte for
a plain .ndb body (its Boyer-Moore matcher) once a PE file is 256 KiB or larger, a known
difference (tests/differential/cases/offsets-real.case) that would otherwise show on most
real PE files.

clamscan's own size limits (100 MB a file and 400 MB scanned by default) would leave a large
library unscanned and reported OK, so both are raised to 1 GiB, and a file of 1 GiB or more
(which `zav-diff` does not read either) is skipped and counted before anything reads it. A
`zav-diff scan` that prints ERROR fails the file.

UPX-packed files are skipped: libclamav unpacks them and scans the unpacked file too, with
offsets of its own. Mach-O is left to formats.py (libclamav resolves its entry point only from a
thread state). Exit 0 when every file agrees, 1 otherwise: also when fewer than --min PE and
ELF files were compared (1 by default, so a wrong path or an empty corpus fails), when
`zav-diff info` fails or leaves a file out, or when a clamscan or zav-diff run takes longer
than --timeout seconds.

zav-diff compiles and writes a database for every signature: --tmp on a tmpfs (/dev/shm) saves
most of the time its fsync costs.
"""
import argparse
import os
import re
import subprocess
import sys

# clamscan's --max-filesize and --max-scansize for every run, and the largest file compared.
LIMIT_MB = 1024

FOUND = re.compile(r"^(.*): (.+) FOUND$")
MAGIC = (b"MZ", b"\x7fELF")
TARGET = {"pe": 1, "elf": 6}
BODY = 8
# Sections that get Sx and SEx signatures: the official databases name sections up to S38 or so.
MAX_SECTIONS = 64


class Timeout(Exception):
    pass


def run(cmd, timeout):
    try:
        return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ, LC_ALL="C"), timeout=timeout)
    except subprocess.TimeoutExpired:
        raise Timeout("%s took longer than %d s" % (os.path.basename(cmd[0]), timeout))


def files_under(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
            continue
        for d, _, names in os.walk(p):
            for n in sorted(names):
                f = os.path.join(d, n)
                if os.path.islink(f) or not os.path.isfile(f):
                    continue
                try:
                    with open(f, "rb") as fh:
                        head = fh.read(4)
                except OSError:
                    continue
                if head.startswith(MAGIC):
                    yield f


def upx_packed(data):
    """UPX's own marks: the l_info magic, or PE sections named UPX0/UPX1."""
    return b"UPX!" in data or (data[:2] == b"MZ" and b"UPX0\0" in data[:4096])


def signatures(fmt, ep, sections, data):
    """[(ext, line)] for one file: each body is the BODY bytes at the offset the signature names,
    so it matches exactly when that side resolves the offset where zav-diff info says it is."""
    t = TARGET[fmt]
    other = 6 if t == 1 else 1
    size = len(data)
    out = []

    def body(off):
        if off < 0 or off + BODY > size:
            return None
        return data[off:off + BODY].hex()

    def ndb(name, target, offset, at, wildcard=False):
        b = body(at)
        if b is not None:
            if wildcard:
                b = b[:8] + "??" + b[10:]
            out.append(("ndb", "Off.%s:%d:%s:%s" % (name, target, offset, b)))

    def fixed(name, offset, at, target=t):
        """A signature at `at` and its negative control: the same body one byte further on."""
        ndb(name, target, offset, at)
        if body(at) is not None:
            out.append(("ndb", "Off.%sNeg:%d:%s:%s" % (name, target, bump(offset), body(at))))

    if ep is not None:
        fixed("Ep", "EP+0", ep)
        fixed("EpPlus16", "EP+16", ep + 16)
        if ep >= BODY:
            fixed("EpMinus8", "EP-8", ep - BODY)
        # A maxshift window: the body 8 bytes on from EP, inside EP+0,16 and outside EP+0,4.
        ndb("EpShift", t, "EP+0,16", ep + 8)
        ndb("EpShiftShort", t, "EP+0,4", ep + 8)
        # A control: the other executable target. (Target 0 with an EP or section offset is a
        # database error in libclamav, so the target-0 controls are the absolute offsets below.)
        ndb("EpWrongTarget", other, "EP+0", ep)
        out.append(("ldb", "Off.TdbEntryPoint;Engine:51-255,Target:%d,EntryPoint:%d-%d;0;%s" % (t, ep, ep, data[:BODY].hex())))
    else:
        # No entry point: an EP signature whose body is at offset 0 must not match on either side.
        ndb("EpNone", t, "EP+0", 0)
    for i, (off, sz) in enumerate(sections[:MAX_SECTIONS]):
        fixed("S%d" % i, "S%d+0" % i, off)
        # Sx+n with n > 0 for the first sections only: n adds the same to every section's offset.
        if i < 3 and sz >= 2 * BODY:
            k = min(sz - BODY, 24)
            fixed("S%dPlus%d" % (i, k), "S%d+%d" % (i, k), off + k)
        # SEx: anywhere in the section; the body from its middle (its start when shorter than BODY).
        mid = off + max(0, (sz - BODY) // 2)
        ndb("SE%d" % i, t, "SE%d" % i, mid, True)
        # Just past the section's end: does a match have to lie inside it?
        ndb("SE%dPastEnd" % i, t, "SE%d" % i, off + sz + 1, True)
    if sections:
        off, sz = sections[-1]
        fixed("SL", "SL+0", off)
        if sz >= 2 * BODY:
            k = min(sz - BODY, 24)
            fixed("SLPlus%d" % k, "SL+%d" % k, off + k)
        n = len(sections)
        out.append(("ldb", "Off.TdbSections;Engine:51-255,Target:%d,NumberOfSections:%d-%d;0;%s" % (t, n, n, data[:BODY].hex())))
    if ep is not None and len(sections) > 1 and body(ep) and body(sections[1][0]):
        out.append(("ldb", "Off.Ldb;Engine:51-255,Target:%d;0&1;EP+0:%s;S1+0:%s" % (t, body(ep), body(sections[1][0]))))
    mid = (size // 2) & ~7
    fixed("Abs0", "0", 0, 0)
    fixed("AbsMid", str(mid), mid, 0)
    fixed("AbsMidTarget", str(mid), mid)
    ndb("AbsShift", 0, "%d,16" % mid, mid + 8)
    fixed("Eof8", "EOF-8", size - BODY, 0)
    fixed("Eof8Target", "EOF-8", size - BODY)
    return out


def bump(offset):
    """The same offset one byte further on: EP+0 -> EP+1, EP-8 -> EP-7, EOF-8 -> EOF-7, 5 -> 6."""
    m = re.match(r"^(.*?)([+-]?)(\d+)$", offset)
    head, sign, n = m.group(1), m.group(2), int(m.group(3))
    if sign == "-":
        return "%s-%d" % (head, n - 1) if n > 1 else "%s+0" % head
    return "%s%s%d" % (head, sign, n + 1)


def write_sigs(work, sigs):
    paths = []
    for ext in ("ndb", "ldb"):
        lines = [line for e, line in sigs if e == ext]
        if not lines:
            continue
        p = os.path.join(work, "offsets." + ext)
        with open(p, "w") as f:
            f.write("\n".join(lines) + "\n")
        paths.append(p)
    return paths


def names(stdout):
    found = set()
    for line in stdout.decode("utf-8", "replace").splitlines():
        m = FOUND.match(line)
        if m:
            name = m.group(2)
            if name.endswith(".UNOFFICIAL"):
                name = name[: -len(".UNOFFICIAL")]
            found.add(name)
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clamscan", default=os.environ.get("CLAMSCAN", "clamscan"))
    ap.add_argument("--certs", default=os.environ.get("CLAMAV_CERTS"))
    ap.add_argument("--zav-diff", default="zig-out/bin/zav-diff")
    ap.add_argument("--work", default=".zav-diff-work")
    ap.add_argument("--tmp", help="where zav-diff writes its databases (default: WORK/tmp)")
    ap.add_argument("--show", type=int, default=40)
    ap.add_argument("--limit", type=int, default=0, help="compare at most this many files")
    ap.add_argument("--min", type=int, default=1, help="fail unless at least this many PE and ELF files are compared")
    ap.add_argument("--timeout", type=int, default=120, help="seconds one clamscan or zav-diff run may take")
    ap.add_argument("paths", nargs="+")
    args = ap.parse_args()

    os.makedirs(args.work, exist_ok=True)
    work = os.path.abspath(args.work)
    clam = [args.clamscan, "--no-summary", "--allmatch", "--bytecode=no", "--detect-pua=yes",
            "--max-filesize=%dM" % LIMIT_MB, "--max-scansize=%dM" % LIMIT_MB]
    if args.certs:
        clam.append("--cvdcertsdir=" + args.certs)

    paths = list(files_under(args.paths))
    if args.limit:
        paths = paths[:args.limit]
    large = [p for p in paths if os.path.getsize(p) >= LIMIT_MB << 20]
    paths = [p for p in paths if os.path.getsize(p) < LIMIT_MB << 20]
    info = {}
    for i in range(0, len(paths), 200):
        batch = paths[i:i + 200]
        r = run([args.zav_diff, "info"] + batch, args.timeout * 10)
        if r.returncode != 0:
            raise RuntimeError("zav-diff info failed (%d): %s" % (r.returncode, r.stderr.decode("utf-8", "replace")))
        for line in r.stdout.decode("utf-8", "replace").splitlines():
            parts = line.split("\t")
            if len(parts) >= 5:
                info[parts[0]] = parts[1:5]
        missing = [p for p in batch if p not in info]
        if missing:
            raise RuntimeError("zav-diff info left out %d files, the first %s" % (len(missing), missing[0]))

    counts = {}
    shown = 0
    failures = 0
    compared = 0
    for path in paths:
        fmt, ep_text, secs_text, match_ep = info[path]
        c = counts.setdefault(fmt, {"files": 0, "agree": 0, "differ": 0, "sigs": 0, "hits": 0, "upx": 0, "broken": 0, "unresolved": 0})
        c["files"] += 1
        if fmt not in TARGET:
            continue
        if ep_text == "broken":
            c["broken"] += 1
            continue
        with open(path, "rb") as f:
            data = f.read()
        if upx_packed(data):
            c["upx"] += 1
            continue
        if match_ep == "unresolved":
            c["unresolved"] += 1
            ep = None if ep_text == "-" else int(ep_text)
        else:
            ep = None if match_ep == "-" else int(match_ep)
        sections = [tuple(int(x) for x in s.split("+")) for s in secs_text.split(",") if s]
        sigs = signatures(fmt, ep, sections, data)
        dbs = write_sigs(work, sigs)
        cmd = list(clam)
        for d in dbs:
            cmd += ["-d", d]
        try:
            r = run(cmd + [path], args.timeout)
            z = run([args.zav_diff, "scan", "--tmp", args.tmp or os.path.join(work, "tmp"), "--per-sig", "--sigs"] + dbs + ["--", path], args.timeout)
        except Timeout as e:
            failures += 1
            print("TIMEOUT %s: %s" % (path, e))
            continue
        if r.returncode not in (0, 1):
            raise RuntimeError("clamscan failed (%d) on %s: %s" % (r.returncode, path, r.stderr.decode("utf-8", "replace")))
        want = names(r.stdout)
        if z.returncode not in (0, 1):
            raise RuntimeError("zav-diff scan failed (%d) on %s: %s" % (z.returncode, path, z.stderr.decode("utf-8", "replace")))
        if b" ERROR" in z.stdout:
            failures += 1
            print("ERROR %s: zav-diff: %s" % (path, z.stdout.decode("utf-8", "replace").strip()))
            continue
        have = names(z.stdout)
        compared += 1
        c["sigs"] += len(sigs)
        c["hits"] += len(want)
        if want == have:
            c["agree"] += 1
            continue
        c["differ"] += 1
        failures += 1
        if shown < args.show:
            shown += 1
            print("DIFF %s (%s, EP %s, %d sections): libclamav only %s, zav only %s" % (
                path, fmt, match_ep, len(sections), " ".join(sorted(want - have)) or "-", " ".join(sorted(have - want)) or "-"))
    for fmt, c in sorted(counts.items()):
        if fmt in TARGET:
            print("offsets.py: %s: %d files (%d with unresolved headers), %d agree, %d differ, %d UPX-packed and %d unparsed skipped; %d signatures, %d libclamav detections" % (
                fmt, c["files"], c["unresolved"], c["agree"], c["differ"], c["upx"], c["broken"], c["sigs"], c["hits"]))
        else:
            print("offsets.py: %s: %d files skipped" % (fmt, c["files"]))
    if large:
        print("offsets.py: %d files of %d MiB or more skipped, the first %s" % (len(large), LIMIT_MB, large[0]))
    if compared < args.min:
        print("offsets.py: %d PE and ELF files compared, fewer than --min %d" % (compared, args.min))
        return 1
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
