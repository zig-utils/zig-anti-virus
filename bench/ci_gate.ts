#!/usr/bin/env bun
/**
 * CI performance and memory regression gates (P6.22, #80).
 *
 * Subcommands:
 *   pr      --baseline <base.json> --candidate <pr.json> [--threshold 10] [--summary FILE]
 *           Compares zig-bench micro-kernel JSON outputs; fails when any kernel regresses
 *           beyond `--threshold` percent (default 10%).
 *
 *   nightly --e5 <e5.json> --e9 <e9.json>
 *           [--harness-base <a.json> --harness-cur <b.json> --zav <path>]
 *           [--max-idle-mb 24] [--max-nominal-mb 64] [--max-reload-mb 2]
 *           [--min-parity-pct 99.5] [--throughput-threshold 5] [--summary FILE]
 *           Enforces all nightly macro memory, reload, parity, false-positive, deferral-diff,
 *           and throughput (Mann-Whitney p < 0.05) gates.
 */
import { readFileSync, appendFileSync, writeFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";

export interface KernelMetric {
  name: string;
  ns: number;
}

export interface PrGateResult {
  pass: boolean;
  thresholdPct: number;
  compared: number;
  regressions: { name: string; baseNs: number; candNs: number; deltaPct: number }[];
  rows: { name: string; baseNs: number; candNs: number; deltaPct: number; status: "PASS" | "REGRESSION" | "IMPROVED" }[];
}

export interface NightlyGateResult {
  pass: boolean;
  checks: { name: string; measured: string; limit: string; pass: boolean }[];
}

/** Extract (name -> mean/median nanoseconds per op, lower is better) from zig-bench JSON. */
export function extractKernelMetrics(raw: unknown): Map<string, number> {
  const out = new Map<string, number>();
  const list: any[] = Array.isArray(raw)
    ? raw
    : Array.isArray((raw as any)?.benchmarks)
      ? (raw as any).benchmarks
      : Array.isArray((raw as any)?.results)
        ? (raw as any).results
        : [];
  for (const item of list) {
    if (!item || typeof item.name !== "string") continue;
    const ns =
      typeof item.median_ns === "number"
        ? item.median_ns
        : typeof item.mean_ns === "number"
          ? item.mean_ns
          : typeof item.avg_ns === "number"
            ? item.avg_ns
            : typeof item.stats?.median === "number"
              ? item.stats.median
              : typeof item.stats?.mean === "number"
                ? item.stats.mean
                : typeof item.ops_per_sec === "number" && item.ops_per_sec > 0
                  ? 1e9 / item.ops_per_sec
                  : null;
    if (ns !== null && Number.isFinite(ns) && ns > 0) {
      out.set(item.name, ns);
    }
  }
  return out;
}

export function evaluatePrGate(baseRaw: unknown, candRaw: unknown, thresholdPct = 10): PrGateResult {
  const base = extractKernelMetrics(baseRaw);
  const cand = extractKernelMetrics(candRaw);
  const rows: PrGateResult["rows"] = [];
  const regressions: PrGateResult["regressions"] = [];

  for (const [name, baseNs] of base.entries()) {
    const candNs = cand.get(name);
    if (candNs === undefined) continue;
    // Positive deltaPct means candidate took MORE nanoseconds (slower = regression).
    const deltaPct = ((candNs - baseNs) / baseNs) * 100;
    const status = deltaPct > thresholdPct ? "REGRESSION" : deltaPct < -thresholdPct ? "IMPROVED" : "PASS";
    rows.push({ name, baseNs, candNs, deltaPct, status });
    if (status === "REGRESSION") {
      regressions.push({ name, baseNs, candNs, deltaPct });
    }
  }

  return {
    pass: rows.length > 0 && regressions.length === 0,
    thresholdPct,
    compared: rows.length,
    regressions,
    rows,
  };
}

export interface NightlyOptions {
  maxIdleBytes?: number;
  maxNominalBytes?: number;
  maxReloadDeltaBytes?: number;
  minParityPct?: number;
  throughputRegression?: { pass: boolean; detail: string };
}

export function evaluateNightlyGate(e5: any, e9: any, opts: NightlyOptions = {}): NightlyGateResult {
  const maxIdle = opts.maxIdleBytes ?? 24 * 1024 * 1024;
  const maxNominal = opts.maxNominalBytes ?? 64 * 1024 * 1024;
  const maxReload = opts.maxReloadDeltaBytes ?? 2 * 1024 * 1024;
  const minParity = opts.minParityPct ?? 99.5;

  const toMib = (b: number) => `${(b / (1024 * 1024)).toFixed(2)} MiB`;

  const idleBytes = Number(e5?.idle?.private_dirty_bytes ?? Infinity);
  const nominalBytes = Number(e5?.nominal?.private_dirty_bytes ?? Infinity);
  const reloadDelta = Number(e5?.reload_under_load?.post_delta_bytes ?? Infinity);
  const reloadsOk = Number(e5?.reloads_ok ?? 0);
  const reloadsTotal = Number(e5?.reloads ?? 0);
  const fpCount = Number(e9?.benign_false_positives?.false_positives ?? Infinity);
  const parityPct = Number(e9?.differential_parity_vs_clamav_1_5_4_no_bytecode?.parity_pct ?? 0);
  const deferralPass = Boolean(e9?.deferral_diff?.pass);

  const checks: NightlyGateResult["checks"] = [
    {
      name: "Idle private-dirty memory",
      measured: toMib(idleBytes),
      limit: `<= ${toMib(maxIdle)}`,
      pass: idleBytes <= maxIdle,
    },
    {
      name: "Nominal private-dirty memory",
      measured: toMib(nominalBytes),
      limit: `<= ${toMib(maxNominal)}`,
      pass: nominalBytes <= maxNominal,
    },
    {
      name: "Live reload memory delta",
      measured: `${toMib(reloadDelta)} (${reloadsOk}/${reloadsTotal} ok)`,
      limit: `<= ${toMib(maxReload)}`,
      pass: reloadDelta <= maxReload && reloadsTotal > 0 && reloadsOk === reloadsTotal,
    },
    {
      name: "Benign false positives",
      measured: `${fpCount}`,
      limit: "0",
      pass: fpCount === 0,
    },
    {
      name: "Detection parity vs clamscan (--bytecode=no)",
      measured: `${parityPct.toFixed(2)}%`,
      limit: `>= ${minParity.toFixed(1)}%`,
      pass: parityPct >= minParity,
    },
    {
      name: "Prefilter deferral-diff",
      measured: deferralPass ? "0 mismatches" : "mismatch",
      limit: "0 mismatches",
      pass: deferralPass,
    },
  ];

  if (opts.throughputRegression) {
    checks.push({
      name: "Throughput regression (Mann-Whitney p < 0.05)",
      measured: opts.throughputRegression.detail,
      limit: "<= 5.0% regression",
      pass: opts.throughputRegression.pass,
    });
  }

  return {
    pass: checks.every((c) => c.pass),
    checks,
  };
}

function formatPrMarkdown(res: PrGateResult): string {
  const lines = [
    `## Per-PR Kernel Benchmark Gate (${res.pass ? "PASS" : "FAIL"}, threshold ${res.thresholdPct}%)`,
    "",
    "| Benchmark | Base (ns) | PR (ns) | Delta | Status |",
    "|---|---:|---:|---:|---|",
  ];
  for (const r of res.rows) {
    const sign = r.deltaPct >= 0 ? "+" : "";
    lines.push(`| ${r.name} | ${r.baseNs.toFixed(1)} | ${r.candNs.toFixed(1)} | ${sign}${r.deltaPct.toFixed(2)}% | ${r.status} |`);
  }
  return lines.join("\n") + "\n";
}

function formatNightlyMarkdown(res: NightlyGateResult): string {
  const lines = [
    `## Nightly Macro Benchmark Gate (${res.pass ? "PASS" : "FAIL"})`,
    "",
    "| Gate | Measured | Limit | Verdict |",
    "|---|---:|---:|---|",
  ];
  for (const c of res.checks) {
    lines.push(`| ${c.name} | ${c.measured} | ${c.limit} | ${c.pass ? "PASS" : "FAIL"} |`);
  }
  return lines.join("\n") + "\n";
}

function writeSummary(summaryPath: string | undefined, md: string) {
  const target = summaryPath ?? process.env.GITHUB_STEP_SUMMARY;
  if (!target) return;
  if (existsSync(target)) appendFileSync(target, "\n" + md);
  else writeFileSync(target, md);
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const mode = args[0];
  const opt = (flag: string): string | undefined => {
    const i = args.indexOf(flag);
    return i >= 0 && i + 1 < args.length ? args[i + 1] : undefined;
  };

  if (mode === "pr") {
    const basePath = opt("--baseline");
    const candPath = opt("--candidate");
    const threshold = Number(opt("--threshold") ?? "10");
    if (!basePath || !candPath) {
      console.error("usage: bun bench/ci_gate.ts pr --baseline a.json --candidate b.json [--threshold 10]");
      process.exit(2);
    }
    const baseJson = JSON.parse(readFileSync(resolve(basePath), "utf8"));
    const candJson = JSON.parse(readFileSync(resolve(candPath), "utf8"));
    const res = evaluatePrGate(baseJson, candJson, threshold);
    const md = formatPrMarkdown(res);
    console.log(md);
    writeSummary(opt("--summary"), md);
    if (!res.pass) {
      console.error(`PR gate FAILED: ${res.regressions.length} kernel regression(s) > ${threshold}%`);
      process.exit(1);
    }
  } else if (mode === "nightly") {
    const e5Path = opt("--e5");
    const e9Path = opt("--e9");
    if (!e5Path || !e9Path) {
      console.error("usage: bun bench/ci_gate.ts nightly --e5 e5.json --e9 e9.json [--harness-base a.json --harness-cur b.json]");
      process.exit(2);
    }
    const e5 = JSON.parse(readFileSync(resolve(e5Path), "utf8"));
    const e9 = JSON.parse(readFileSync(resolve(e9Path), "utf8"));

    let throughputRegression: { pass: boolean; detail: string } | undefined;
    const hBase = opt("--harness-base");
    const hCur = opt("--harness-cur");
    if (hBase && hCur) {
      const zavBin = opt("--zav") ?? resolve(import.meta.dir, "../zig-out/bin/zav");
      const thr = opt("--throughput-threshold") ?? "5";
      const proc = Bun.spawnSync([zavBin, "bench", "--compare", resolve(hBase), resolve(hCur), "--threshold", thr, "--json"]);
      throughputRegression = {
        pass: proc.exitCode === 0,
        detail: proc.exitCode === 0 ? "within threshold" : `regressed > ${thr}% (exit ${proc.exitCode})`,
      };
    }

    const res = evaluateNightlyGate(e5, e9, {
      maxIdleBytes: Number(opt("--max-idle-mb") ?? "24") * 1024 * 1024,
      maxNominalBytes: Number(opt("--max-nominal-mb") ?? "64") * 1024 * 1024,
      maxReloadDeltaBytes: Number(opt("--max-reload-mb") ?? "2") * 1024 * 1024,
      minParityPct: Number(opt("--min-parity-pct") ?? "99.5"),
      throughputRegression,
    });
    const md = formatNightlyMarkdown(res);
    console.log(md);
    writeSummary(opt("--summary"), md);
    if (!res.pass) {
      const failed = res.checks.filter((c) => !c.pass).map((c) => c.name).join(", ");
      console.error(`Nightly gate FAILED: ${failed}`);
      process.exit(1);
    }
  } else {
    console.error("usage: bun bench/ci_gate.ts pr|nightly ...");
    process.exit(2);
  }
}
