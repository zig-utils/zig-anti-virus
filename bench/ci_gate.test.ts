import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { evaluatePrGate, evaluateNightlyGate } from "./ci_gate";

const ROOT = resolve(import.meta.dir, "..");

describe("P6.22 CI benchmark gates", () => {
  test("per-PR kernel gate passes within 10% and fails on a deliberately slowed kernel", () => {
    const baseline = {
      benchmarks: [
        { name: "stage 1 s3 11B 1 MiB", median_ns: 900_000 },
        { name: "verify VM simple literal", median_ns: 1_200 },
        { name: "sha256 1 MiB", median_ns: 450_000 },
      ],
    };
    const withinBudget = {
      benchmarks: [
        { name: "stage 1 s3 11B 1 MiB", median_ns: 940_000 }, // +4.4%
        { name: "verify VM simple literal", median_ns: 1_250 }, // +4.2%
        { name: "sha256 1 MiB", median_ns: 440_000 }, // -2.2%
      ],
    };
    const slowed = {
      benchmarks: [
        { name: "stage 1 s3 11B 1 MiB", median_ns: 900_000 },
        { name: "verify VM simple literal", median_ns: 1_440 }, // +20% deliberate slowdown
        { name: "sha256 1 MiB", median_ns: 450_000 },
      ],
    };

    const ok = evaluatePrGate(baseline, withinBudget, 10);
    expect(ok.pass).toBe(true);
    expect(ok.regressions.length).toBe(0);

    const fail = evaluatePrGate(baseline, slowed, 10);
    expect(fail.pass).toBe(false);
    expect(fail.regressions.length).toBe(1);
    expect(fail.regressions[0].name).toBe("verify VM simple literal");
    expect(fail.regressions[0].deltaPct).toBeCloseTo(20.0, 1);
  });

  test("nightly macro gate passes on committed E5 and E9 results", () => {
    const e5 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e5-memory-apple-arm64.json"), "utf8"));
    const e9 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e9-parity-apple-arm64.json"), "utf8"));
    const res = evaluateNightlyGate(e5, e9);
    expect(res.pass).toBe(true);
    expect(res.checks.every((c) => c.pass)).toBe(true);
  });

  test("nightly memory gate fails on a deliberate 100 MB leak", () => {
    const e5 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e5-memory-apple-arm64.json"), "utf8"));
    const e9 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e9-parity-apple-arm64.json"), "utf8"));
    const leaked = structuredClone(e5);
    const leak100M = 100 * 1024 * 1024;
    leaked.nominal.private_dirty_bytes += leak100M;
    leaked.reload_under_load.post_delta_bytes += leak100M;

    const res = evaluateNightlyGate(leaked, e9);
    expect(res.pass).toBe(false);
    const failedNames = res.checks.filter((c) => !c.pass).map((c) => c.name);
    expect(failedNames).toContain("Nominal private-dirty memory");
    expect(failedNames).toContain("Live reload memory delta");
  });

  test("nightly parity gate fails on any false positive or parity drop below 99.5%", () => {
    const e5 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e5-memory-apple-arm64.json"), "utf8"));
    const e9 = JSON.parse(readFileSync(resolve(ROOT, "bench/results/e9-parity-apple-arm64.json"), "utf8"));
    const badE9 = structuredClone(e9);
    badE9.benign_false_positives.false_positives = 1;
    badE9.differential_parity_vs_clamav_1_5_4_no_bytecode.parity_pct = 98.9;

    const res = evaluateNightlyGate(e5, badE9);
    expect(res.pass).toBe(false);
    const failedNames = res.checks.filter((c) => !c.pass).map((c) => c.name);
    expect(failedNames).toContain("Benign false positives");
    expect(failedNames).toContain("Detection parity vs clamscan (--bytecode=no)");
  });
});
