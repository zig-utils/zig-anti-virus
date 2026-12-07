#!/usr/bin/env bash
# Reproduce the x86_64 SMT on/off and hardware cache-miss prefilter measurements for
# docs/experiments/E2-prefilter.md (P4.16 carry-over in P6.15, #73).
#
# Requires an x86_64 Linux host with root (or CAP_SYS_ADMIN) to toggle
# /sys/devices/system/cpu/smt/control and read perf_event_open hardware counters.
#
# Usage:
#   sudo bash bench/e2/smt_perf.sh /path/to/full.zavdb /path/to/B1 /path/to/B2
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <db.zavdb> <corpus_dir> [corpus_dir...]" >&2
  exit 2
fi

DB="$1"
shift
CORPORA=("$@")

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "smt_perf.sh requires Linux x86_64 (current: $(uname -s) $(uname -m))." >&2
  exit 1
fi

BIN="./zig-out/bin/prefilter"
if [ ! -x "$BIN" ]; then
  echo "Build prefilter first: zig build prefilter -Doptimize=ReleaseFast" >&2
  exit 1
fi

SMT_CTRL="/sys/devices/system/cpu/smt/control"
ORIG_SMT=""
if [ -r "$SMT_CTRL" ]; then
  ORIG_SMT="$(cat "$SMT_CTRL")"
fi

restore_smt() {
  if [ -n "$ORIG_SMT" ] && [ -w "$SMT_CTRL" ]; then
    echo "$ORIG_SMT" > "$SMT_CTRL" || true
  fi
}
trap restore_smt EXIT

echo "=== Hardware ==="
lscpu | grep -E "Model name|Architecture|CPU\(s\)|Thread\(s\) per core|L1d|L2|L3" || true
echo "Kernel: $(uname -r)"
echo ""

for mode in on off; do
  if [ -w "$SMT_CTRL" ]; then
    echo "$mode" > "$SMT_CTRL"
    echo "=== SMT: $(cat "$SMT_CTRL") ==="
  else
    echo "=== SMT control unavailable (running current host setting) ==="
  fi
  for dir in "${CORPORA[@]}"; do
    echo "--- Corpus: $dir (PE partition, target 1) ---"
    perf stat -e cycles,instructions,cache-references,cache-misses,L1-dcache-load-misses,LLC-load-misses \
      "$BIN" --partition 1 --rounds 5 "$DB" "$dir"
  done
  [ -w "$SMT_CTRL" ] || break
done
