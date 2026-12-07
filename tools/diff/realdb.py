#!/usr/bin/env python3
"""Differential cases generated from the real ClamAV databases (never committed).

  realdb.py pcre --db DIR... --out FILE [--limit N]
      One case per PCRE subsignature of the .ldb/.ldu files under DIR: the subsig with its
      pattern and flags, behind a fixed trigger (subsig 0 = "TRIG"), offset dropped, and samples
      generated from the pattern (strings it should match, near misses, filler).
  realdb.py bytecompare --db DIR... --out FILE
      One case per byte-compare subsignature, with values on both sides of each comparison.
  realdb.py gate --db DIR... --out DIR [--limit N]
      Raw-file samples built from the target-0 .ndb and .ldb bodies (the P4.21 gate corpus): scan
      them with the whole databases on both sides (gate.py).
  realdb.py corpus [--db DIR...] [--yara PATH...] --out FILE
      The E13 corpus (tools/diff/e13.zig): every PCRE subsig and every YARA regex string, each
      with generated subjects.

The output is an ordinary case file: fill in libclamav's verdicts with
`clamav.py --raw --record FILE`, then compare zav with `zav-diff check FILE`. Signatures from the
databases are compiled on the host and must not be redistributed, so these files stay in the
work directory.
"""
import argparse
import os
import random
import sys

try:
    import re._parser as sre_parse  # Python 3.11+
    import re._constants as sre_constants
except ImportError:  # Python 3.9, 3.10
    import sre_parse
    import sre_constants


def ldb_fields(line):
    """Split an .ldb line on ';', rejoining PCRE subsigs that contain ';' (as libclamav does)."""
    raw = line.split(";")
    out = []
    i = 0
    while i < len(raw):
        f = raw[i]
        i += 1
        if len(out) >= 3:
            while pcre_open(f) and i < len(raw):
                f += ";" + raw[i]
                i += 1
        out.append(f)
    return out


def is_byte_compare(f):
    o = f.find("(")
    return o > 0 and f.endswith(")") and f[:o].isdigit() and "#" in f


def pcre_open(f):
    if is_byte_compare(f) or f.startswith("${") or f.startswith("fuzzy_img#"):
        return False
    slashes, i = 0, 0
    while i < len(f):
        if f[i] == "\\":
            i += 1
        elif f[i] == "/":
            slashes += 1
        i += 1
    return slashes == 1


def is_pcre(f):
    return "/" in f and not is_byte_compare(f) and not f.startswith("${") and not f.startswith("fuzzy_img#")


def split_pcre(f):
    """[offset:]trigger/pattern/flags -> (offset, trigger, pattern, flags)."""
    first = f.index("/")
    last = f.rindex("/")
    head, pattern, flags = f[:first], f[first + 1:last], f[last + 1:]
    offset, trigger = "", head
    if ":" in head:
        offset, trigger = head.rsplit(":", 1)
    return offset, trigger, pattern, flags


def db_lines(dirs, exts):
    for d in dirs:
        for name in sorted(os.listdir(d)):
            if name.rsplit(".", 1)[-1] not in exts:
                continue
            with open(os.path.join(d, name), "rb") as fh:
                for n, raw in enumerate(fh.read().decode("latin-1").split("\n"), 1):
                    line = raw.rstrip("\r")
                    if line and not line.startswith("#"):
                        yield name, n, line


# Generating strings from a pattern ---------------------------------------------------------------

class Gen:
    """Walk an sre_parse tree and produce a string the pattern should match."""

    def __init__(self, rng, more):
        self.rng = rng
        self.more = more  # repeat beyond the minimum
        self.groups = {}
        self.steps = 0

    def run(self, tree):
        out = []
        for op, av in tree:
            self.steps += 1
            if self.steps > 20000:
                raise ValueError("too large")
            out.append(self.node(op, av))
        return "".join(out)

    def node(self, op, av):
        c = sre_constants
        if op == c.LITERAL:
            return chr(av)
        if op == c.NOT_LITERAL:
            return chr((av + 1) % 256) if av != ord("x") else "y"
        if op == c.ANY:
            return "x"
        if op == c.IN:
            return self.cls(av)
        if op in (c.MAX_REPEAT, c.MIN_REPEAT) or op == getattr(c, "POSSESSIVE_REPEAT", None):
            lo, hi, sub = av
            n = lo
            if self.more and (hi == c.MAXREPEAT or hi > lo):
                n = lo + 1 if lo < 64 else lo
            if n > 4096:
                raise ValueError("repeat too large")
            return "".join(self.run(sub) for _ in range(n))
        if op == c.BRANCH:
            _, alts = av
            pick = alts[-1] if self.more else alts[0]
            return self.run(pick)
        if op == c.SUBPATTERN:
            group, sub = av[0], av[-1]
            s = self.run(sub)
            if group:
                self.groups[group] = s
            return s
        if op == getattr(c, "ATOMIC_GROUP", None):
            return self.run(av)
        if op == c.GROUPREF:
            return self.groups.get(av, "")
        if op == c.AT:
            return ""
        if op in (c.ASSERT, c.ASSERT_NOT):
            return ""
        if op == c.CATEGORY:
            return self.category(av)
        if op == c.GROUPREF_EXISTS:
            return ""
        raise ValueError("unsupported op %s" % op)

    def category(self, av):
        c = sre_constants
        table = {c.CATEGORY_DIGIT: "7", c.CATEGORY_NOT_DIGIT: "x", c.CATEGORY_SPACE: " ",
                 c.CATEGORY_NOT_SPACE: "x", c.CATEGORY_WORD: "w", c.CATEGORY_NOT_WORD: "-"}
        return table.get(av, "x")

    def cls(self, items):
        c = sre_constants
        negate = any(op == c.NEGATE for op, _ in items)
        allowed = set()
        for op, av in items:
            if op == c.LITERAL:
                allowed.add(av)
            elif op == c.RANGE:
                allowed.update(range(av[0], av[1] + 1))
            elif op == c.CATEGORY:
                allowed.add(ord(self.category(av)))
        if negate:
            for b in (ord("x"), ord("Q"), ord("5"), ord(" "), 0x80):
                if b not in allowed:
                    return chr(b)
            return chr(next(b for b in range(256) if b not in allowed))
        if not allowed:
            return "x"
        printable = sorted(b for b in allowed if 0x20 < b < 0x7f)
        pool = printable or sorted(allowed)
        return chr(pool[-1] if self.more else pool[0])


def generate(pattern, flags, rng):
    """Strings for a PCRE pattern: matches (minimal and longer) and near misses."""
    pyflags = 0
    if "i" in flags:
        pyflags |= sre_constants.SRE_FLAG_IGNORECASE
    if "s" in flags:
        pyflags |= sre_constants.SRE_FLAG_DOTALL
    if "m" in flags:
        pyflags |= sre_constants.SRE_FLAG_MULTILINE
    if "x" in flags:
        pyflags |= sre_constants.SRE_FLAG_VERBOSE
    tree = sre_parse.parse(pattern, pyflags)
    out = []
    for more in (False, True):
        s = Gen(rng, more).run(tree)
        if s not in out:
            out.append(s)
    base = out[0]
    if base:
        # A near miss: one byte changed in the middle.
        k = len(base) // 2
        miss = base[:k] + chr((ord(base[k]) ^ 0x01)) + base[k + 1:]
        out.append(miss)
        out.append(base[:-1])
    return out


def hexstr(s):
    return " ".join("%02x" % (ord(ch) & 0xff) for ch in s)


def gen_pcre(args):
    cases, skipped = [], {}
    n = 0
    for name, line_no, line in db_lines(args.db, ("ldb", "ldu")):
        fields = ldb_fields(line)
        if len(fields) < 4:
            continue
        for k, sub in enumerate(fields[3:]):
            if not is_pcre(sub):
                continue
            n += 1
            # Named after the signature and seeded by it, so a case keeps its name and samples
            # when other signatures come and go (known-realdb.txt names cases).
            key = "%s.%d" % (fields[0], k)
            rng = random.Random(key)
            if args.limit and len(cases) >= args.limit:
                break
            try:
                offset, trigger, pattern, flags = split_pcre(sub)
            except ValueError:
                skipped["split"] = skipped.get("split", 0) + 1
                continue
            try:
                samples = generate(pattern, flags, rng)
            except Exception:
                skipped["generate"] = skipped.get("generate", 0) + 1
                samples = []
            case = ["case realpcre-%s" % key,
                    "# %s:%d %s" % (name, line_no, fields[0]),
                    "ldb Diff.RealPcre.%s;Engine:81-255,Target:0;0&1;54524947;0/%s/%s" % (key, pattern, flags)]
            for s in samples:
                if len(s) > 60000:
                    continue
                case.append('sample bin "TRIG " x"%s" " " bin => ?' % hexstr(s))
                case.append('sample bin "TRIG\\n" x"%s" "\\n" bin => ?' % hexstr(s))
            case.append('sample bin "TRIG filler" bin => ?')
            cases.append("\n".join(case))
    with open(args.out, "w") as f:
        f.write("# PCRE subsignatures of the ClamAV databases, isolated (tools/diff/realdb.py).\n\n")
        f.write("\n\n".join(cases) + "\n")
    print("realdb.py: %d PCRE subsigs, %d cases, skipped %s" % (n, len(cases), skipped))


def gen_bytecompare(args):
    cases = []
    n = 0
    for name, line_no, line in db_lines(args.db, ("ldb", "ldu")):
        fields = ldb_fields(line)
        for sub in fields[3:]:
            if not is_byte_compare(sub):
                continue
            n += 1
            inner = sub[sub.index("(") + 1:-1]
            off, opts, cmps = inner.split("#")
            case = ["case realbc-%d" % n, "# %s:%d %s" % (name, line_no, fields[0]),
                    "ldb Diff.RealBc.%d;Engine:81-255,Target:0;0&1;54524947;0(%s)" % (n, inner)]
            width = int("".join(ch for ch in opts if ch.isdigit()) or "1")
            dist = int(off[2:], 0)
            values = set()
            for c in cmps.split(","):
                v = int(c[1:], 0)
                values.update((max(v - 1, 0), v, v + 1))
            kind = opts[0]
            for v in sorted(values):
                if kind == "i":
                    big = "b" in opts[1:2]
                    data = v.to_bytes(width, "big" if big else "little", signed=False) if v < 256 ** width else b"\xff" * width
                elif kind == "d" or (kind == "a" and v < 10 ** width):
                    data = str(v).rjust(width, "0").encode()[:width]
                else:
                    data = ("%x" % v).rjust(width, "0").encode()[:width]
                if off.startswith(">>"):
                    body = 'x"54 52 49 47" %d*"." x"%s"' % (max(dist - 4, 0), hexstr(data.decode("latin-1")))
                else:
                    body = 'x"%s" %d*"." x"54 52 49 47"' % (hexstr(data.decode("latin-1")), max(dist - width, 0))
                case.append("sample bin %s bin => ?" % body)
            cases.append("\n".join(case))
    with open(args.out, "w") as f:
        f.write("# Byte-compare subsignatures of the ClamAV databases (tools/diff/realdb.py).\n\n")
        f.write("\n\n".join(cases) + "\n")
    print("realdb.py: %d byte-compare subsigs" % n)


def yara_regexes(paths):
    """(pattern, flags, origin) for every regex string in the YARA files under `paths`."""
    import re as _re
    rx = _re.compile(r'^\s*\$\w*\s*=\s*/((?:\\.|[^/\\])+)/([is]*)(.*)$')
    for root in paths:
        files = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
        for path in sorted(files):
            if not path.endswith((".yar", ".yara")):
                continue
            with open(path, "rb") as fh:
                for n, line in enumerate(fh.read().decode("latin-1").splitlines(), 1):
                    m = rx.match(line)
                    if not m:
                        continue
                    flags = m.group(2)
                    if "nocase" in m.group(3) and "i" not in flags:
                        flags += "i"
                    yield m.group(1), flags, "%s:%d" % (os.path.relpath(path, root) if os.path.isdir(root) else path, n)


def subjects(pattern, flags, rng):
    try:
        gen = generate(pattern, flags, rng)
    except Exception:
        gen = []
    out = []
    for g in gen:
        out += [g, "ab " + g + " cd", g + "\n", "\n" + g, g + g]
    out += ["", "filler text 0123456789", "\x00\xff" * 8]
    return out


def gen_corpus(args):
    rng = random.Random(1)
    lines = []
    n = 0
    if args.db:
        for name, line_no, line in db_lines(args.db, ("ldb", "ldu")):
            fields = ldb_fields(line)
            for sub in fields[3:]:
                if not is_pcre(sub):
                    continue
                try:
                    _, _, pattern, flags = split_pcre(sub)
                except ValueError:
                    continue
                n += 1
                lines.append("P %s %s clamav" % (flags or "-", pattern.encode("latin-1").hex()))
                for subj in subjects(pattern, flags, rng):
                    lines.append("S " + subj.encode("latin-1", "replace").hex())
    if args.yara:
        for pattern, flags, origin in yara_regexes(args.yara):
            n += 1
            lines.append("P %s %s yara" % (flags or "-", pattern.encode("latin-1").hex()))
            for subj in subjects(pattern, flags, rng):
                lines.append("S " + subj.encode("latin-1", "replace").hex())
    with open(args.out, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("realdb.py: %d patterns in the E13 corpus" % n)


# Samples from hex bodies (the P4.21 gate corpus) ------------------------------------------------

WORD_BEFORE = b" "
LINE = b"\n"


def body_bytes(body):
    """Bytes a ClamAV hex body matches (minimal choices), or None when it cannot be built."""
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c in "0123456789abcdefABCDEF?" and i + 1 < n:
            hi, lo = body[i], body[i + 1]
            v = (int(hi, 16) if hi != "?" else 4) << 4 | (int(lo, 16) if lo != "?" else 1)
            out.append(v)
            i += 2
        elif c == "*":
            i += 1
        elif c == "{":
            j = body.index("}", i)
            spec = body[i + 1:j]
            lo = spec.split("-")[0]
            out += b"x" * (int(lo) if lo else 0)
            i = j + 1
        elif c == "[":
            j = body.index("]", i)
            out += b"x" * int(body[i + 1:j].split("-")[0])
            i = j + 1
        elif body.startswith("!(", i):
            j = body.index(")", i)
            alts = [bytes.fromhex(a) for a in body[i + 2:j].split("|")]
            width = len(alts[0])
            pick = next(bytes([b] * width) for b in range(256) if bytes([b] * width) not in alts)
            out += pick
            i = j + 1
        elif body.startswith("(B)", i) or body.startswith("(W)", i):
            out += b" "
            i += 3
        elif body.startswith("(L)", i):
            out += b"\n"
            i += 3
        elif c == "(":
            j = body.index(")", i)
            first = body[i + 1:j].split("|")[0]
            sub = body_bytes(first)
            if sub is None:
                return None
            out += sub
            i = j + 1
        elif c == "~":
            v = int(body[i + 1:i + 3].replace("?", "0"), 16)
            out.append((v + 1) & 0xFF)
            i += 3
        else:
            return None
    return bytes(out)


BIN = b"\xde\xad\xbe\xef\x00\x00\x00\x00"

# Prefix and trailer per ClamAV target type so `realdb.py gate --targets` can build typed
# samples for non-zero targets (P6.29, #116).
TARGET_WRAPPERS = {
    0: (BIN, BIN),
    2: (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 504, BIN),
    3: (b"<html><body>", b"</body></html>"),
    5: (b"GIF89a\x00\x00", BIN),
    7: (b"text ", b" end\n"),
    9: (b"\xcf\xfa\xed\xfe\x07\x00\x00\x01", BIN),
    10: (b"%PDF-1.4\n", b"\n%%EOF\n"),
    11: (b"FWS\x09\x00\x00\x00\x00", BIN),
    12: (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", BIN),
}


def _parse_ldb_expr(expr):
    """Parse a ClamAV logical expression into an AST of ('or', [...]), ('and', [...]),
    or ('leaf', idx, want_present)."""
    tokens = []
    i = 0
    n = len(expr)
    while i < n:
        c = expr[i]
        if c in " \t":
            i += 1
        elif c in "()|&":
            tokens.append(c)
            i += 1
        elif c.isdigit():
            j = i
            while j < n and expr[j] not in "()|& \t":
                j += 1
            tokens.append(expr[i:j])
            i = j
        else:
            i += 1
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def parse_or():
        node = parse_and()
        items = [node]
        while peek() == "|":
            pos[0] += 1
            items.append(parse_and())
        return ("or", items) if len(items) > 1 else node

    def parse_and():
        node = parse_atom()
        items = [node]
        while peek() == "&":
            pos[0] += 1
            items.append(parse_atom())
        return ("and", items) if len(items) > 1 else node

    def parse_atom():
        tok = peek()
        if tok == "(":
            pos[0] += 1
            node = parse_or()
            if peek() == ")":
                pos[0] += 1
            # Consume optional group modifier like >2 or =1,2
            while peek() and peek()[0] in "=<>":
                pos[0] += 1
            return node
        if tok is None or tok in ")|&":
            return ("and", [])
        pos[0] += 1
        # Leaf: DIGITS with optional =0 / <1 / ==0 negation or >N / =N count.
        num = ""
        k = 0
        while k < len(tok) and tok[k].isdigit():
            num += tok[k]
            k += 1
        rest = tok[k:]
        if not num:
            return ("and", [])
        want = not (rest.startswith(("=0", "==0", "<1")))
        return ("leaf", int(num), want)

    return parse_or()


def _pick_ldb_indices(expr, sub_map):
    """Choose one satisfying set of subsig indices from `expr`, picking a single alternative
    for each OR group so alternatives anchored at the same offset do not collide (P6.29, #116)."""
    def collect(node):
        kind = node[0]
        if kind == "leaf":
            _, idx, want = node
            if not want or idx not in sub_map:
                return [[]]
            return [[idx]]
        if kind == "or":
            out = []
            for child in node[1]:
                out.extend(collect(child))
                if len(out) >= 16:
                    break
            return out or [[]]
        if kind == "and":
            acc = [[]]
            for child in node[1]:
                rhs = collect(child)
                nxt = []
                for a in acc:
                    for b in rhs:
                        merged = list(a)
                        for x in b:
                            if x not in merged:
                                merged.append(x)
                        nxt.append(merged)
                        if len(nxt) >= 16:
                            break
                    if len(nxt) >= 16:
                        break
                acc = nxt or acc
            return acc
        return [[]]

    candidates = collect(_parse_ldb_expr(expr))
    # Prefer the first candidate whose anchored offsets do not collide.
    for cand in candidates:
        seen_at = set()
        clash = False
        for idx in cand:
            off, _ = sub_map[idx]
            if off.isdigit():
                at = int(off)
                if at in seen_at:
                    clash = True
                    break
                seen_at.add(at)
        if not clash and cand:
            return cand
    return candidates[0] if candidates and candidates[0] else list(sub_map.keys())


def _ldb_target(tdb):
    for part in tdb.split(","):
        part = part.strip()
        if part.startswith("Target:"):
            val = part[7:].strip()
            if val.isdigit():
                return int(val)
    return None


def gen_gate(args):
    os.makedirs(args.out, exist_ok=True)
    if args.targets == "all":
        want_targets = set(TARGET_WRAPPERS.keys())
    else:
        want_targets = {int(t.strip()) for t in args.targets.split(",") if t.strip().isdigit()}
    made = skipped = other = 0
    rng = random.Random(1)
    lines = list(db_lines(args.db, ("ndb", "ndu", "ldb", "ldu")))
    if args.limit and len(lines) > args.limit:
        lines = rng.sample(lines, args.limit)
    for name, line_no, line in lines:
        if name.endswith(("ndb", "ndu")):
            f = line.split(":")
            if len(f) < 4 or not f[1].isdigit():
                other += 1
                continue
            target = int(f[1])
            if target not in want_targets:
                other += 1
                continue
            subs = [(f[2], f[3])]
        else:
            f = ldb_fields(line)
            if len(f) < 4:
                other += 1
                continue
            target = _ldb_target(f[1])
            if target is None or target not in want_targets:
                other += 1
                continue
            sub_map = {}
            for idx, sub in enumerate(f[3:]):
                if is_pcre(sub) or is_byte_compare(sub) or sub.startswith(("${", "fuzzy_img#")):
                    continue
                body = sub.split("::")[0]
                off = "*"
                if ":" in body:
                    off, body = body.rsplit(":", 1)
                sub_map[idx] = (off, body)
            chosen = _pick_ldb_indices(f[2], sub_map)
            subs = [sub_map[i] for i in chosen if i in sub_map]
        # Absolute bodies first, by offset, then the others in their order: a body listed after
        # one at a larger offset, or after a `*` one, still gets its place.
        subs = sorted(subs, key=lambda s: (0, int(s[0])) if s[0].isdigit() else (1, 0))
        prefix, suffix = TARGET_WRAPPERS.get(target, (BIN, BIN))
        # The prefix keeps a sample typed, but a body at an absolute offset under its length
        # (mostly file magics at 0) starts the sample instead for target 0.
        low = target == 0 and any(off.isdigit() and int(off) < len(prefix) for off, _ in subs)
        data = bytearray() if low else bytearray(prefix)
        trailer = bytearray(suffix)
        ok = True
        for off, body in subs:
            b = body_bytes(body)
            if b is None:
                ok = False
                break
            if off == "*":
                data += b + b" "
            elif off.isdigit():
                at = int(off)
                if at < len(data):
                    ok = False
                    break
                data += b"\x00" * (at - len(data)) + b
            elif off.startswith("EOF-") and off[4:].isdigit():
                k = int(off[4:])
                if k < len(b):
                    ok = False
                    break
                trailer = bytearray(b + b"\x00" * (k - len(b)))
            else:
                ok = False
                break
        if not ok or not subs:
            skipped += 1
            continue
        made += 1
        with open(os.path.join(args.out, "g%06d" % made), "wb") as fh:
            fh.write(bytes(data) + bytes(trailer))
    print("realdb.py: %d gate samples (targets %s), %d signatures skipped (offsets or bodies the generator does not build), %d signatures of other targets not in the gate" % (made, sorted(want_targets), skipped, other))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pcre")
    p.add_argument("--db", action="append", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--limit", type=int, default=0)
    b = sub.add_parser("bytecompare")
    b.add_argument("--db", action="append", required=True)
    b.add_argument("--out", required=True)
    g = sub.add_parser("gate")
    g.add_argument("--db", action="append", required=True)
    g.add_argument("--out", required=True)
    g.add_argument("--limit", type=int, default=0)
    g.add_argument("--targets", default="0", help="comma-separated target numbers or 'all' (0,2,3,5,7,9,10,11,12)")
    c = sub.add_parser("corpus")
    c.add_argument("--db", action="append", default=[])
    c.add_argument("--yara", action="append", default=[])
    c.add_argument("--out", required=True)
    args = ap.parse_args()
    return {"pcre": gen_pcre, "bytecompare": gen_bytecompare, "corpus": gen_corpus, "gate": gen_gate}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
