# Dedicated Benchmark Runner Setup

Per-PR kernel benchmarks (`.github/workflows/bench-pr.yml`) and nightly macro benchmarks
(`.github/workflows/bench-nightly.yml`) default to `ubuntu-latest` when `vars.BENCH_RUNNER` is
unset, and run on a dedicated fixed-frequency Linux runner when the repository variable
`BENCH_RUNNER` is configured (for example, `bench-linux`).

## Host tuning for reproducible numbers

1. **Fixed CPU frequency (no turbo boost, `performance` governor):**
   - Set every core's scaling governor to `performance`:
     ```sh
     for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > "$g"; done
     ```
   - Disable Intel Turbo Boost (`/sys/devices/system/cpu/intel_pstate/no_turbo = 1`) or AMD CPB
     (`/sys/devices/system/cpu/cpufreq/boost = 0`).
2. **Core isolation:**
   - Reserve benchmark cores via `isolcpus` / `nohz_full` kernel boot parameters and pin the runner
     service with `AllowedCPUs=` in its systemd unit.
   - Disable hyperthreading (SMT) or bind single-core benchmarks to one physical sibling with
     `taskset -c <core>`.
3. **Memory and swap:**
   - Keep transparent huge pages set to `madvise` (`/sys/kernel/mm/transparent_hugepage/enabled`)
     so `vm.adviseHugePages` controls file-backed THP explicitly while scratch arenas stay on 4 KiB
     pages.
   - Disable swap during macro memory runs so `Private_Dirty` in `/proc/<pid>/smaps_rollup` is
     never under-counted by swapped-out pages.
4. **GitHub Actions runner registration:**
   - Register a single-job runner labeled with the value set in the repository variable
     `BENCH_RUNNER`.
   - Ensure no other workloads share the host while a benchmark job is active.
