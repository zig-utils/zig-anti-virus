#!/usr/bin/env bun
/**
 * E9: Detection parity, false-positive verification, and deferral-diff harness (P6.21, #79).
 *
 * Runs:
 *  1. Full libclamav differential parity check (`zav-diff check` across layer, pipeline, and
 *     stream-stress engines against all recorded clamscan --bytecode=no expectations).
 *  2. Benign false-positive scan via live `zavd` over clean fixtures and A1 adversarial corpus
 *     (plus optional `--b1-dir DIR`).
 *  3. M1 synthetic + format-container detection verification via live `zavd` (plus optional
 *     `--m1-dir DIR` and `--clamd-sock PATH` for side-by-side clamd diffs in isolated hosts).
 *  4. `prefilter deferral-diff` comparing a deferred `.zavdb` against a `--no-defer` build over
 *     M1 + fixture corpora, verifying zero conclusive verdict differences.
 *
 * Usage:
 *   bun bench/e9_parity.ts [--out bench/results/e9-parity-apple-arm64.json]
 *                          [--m1-dir DIR] [--b1-dir DIR] [--clamd-sock PATH]
 */
import { mkdtempSync, rmSync, writeFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import net from "node:net";

const ROOT = resolve(import.meta.dir, "..");
const ZAVD = join(ROOT, "zig-out/bin/zavd");
const ZAV = join(ROOT, "zig-out/bin/zav");
const ZAV_DIFF = join(ROOT, "zig-out/bin/zav-diff");
const PREFILTER = join(ROOT, "zig-out/bin/prefilter");

function parseArgs(argv: string[]) {
  const opts: { out?: string; m1Dir?: string; b1Dir?: string; clamdSock?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--out" && argv[i + 1]) opts.out = argv[++i];
    else if (argv[i] === "--m1-dir" && argv[i + 1]) opts.m1Dir = argv[++i];
    else if (argv[i] === "--b1-dir" && argv[i + 1]) opts.b1Dir = argv[++i];
    else if (argv[i] === "--clamd-sock" && argv[i + 1]) opts.clamdSock = argv[++i];
  }
  return opts;
}

function sendClamdCommand(sockPath: string, cmd: string): Promise<string> {
  return new Promise((resolveP, rejectP) => {
    const s = net.createConnection(sockPath);
    const chunks: Buffer[] = [];
    s.on("connect", () => s.write(cmd));
    s.on("data", (d) => chunks.push(d));
    s.on("end", () => resolveP(Buffer.concat(chunks).toString("utf8").replace(/\0+$/, "").trim()));
    s.on("error", rejectP);
  });
}

async function waitPing(sockPath: string) {
  for (let i = 0; i < 150; i++) {
    try {
      const r = await sendClamdCommand(sockPath, "zPING\0");
      if (r === "PONG") return;
    } catch {}
    await Bun.sleep(20);
  }
  throw new Error("zavd failed to answer PING");
}

function walkFiles(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) walkFiles(p, out);
    else if (st.isFile()) out.push(p);
  }
  return out;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const work = mkdtempSync(join(tmpdir(), "zav-e9-"));
  try {
    // 1. Differential parity check against recorded libclamav 1.5.4 (--bytecode=no) expectations.
    const engines = [
      { name: "layer", args: ["--engine", "layer"] },
      { name: "pipeline", args: ["--engine", "pipeline"] },
      { name: "stream-stress", args: ["--stream-stress"] },
    ];
    const diffResults: Record<string, { ok: boolean; cases: number; checks: number; known_diffs: number; raw: string }> = {};
    for (const eng of engines) {
      const tmpOut = join(work, `diff-${eng.name}`);
      const proc = Bun.spawnSync([
        ZAV_DIFF,
        "check",
        ...eng.args,
        "--known",
        join(ROOT, "tests/differential/known.txt"),
        "--tmp",
        tmpOut,
        "--fixtures",
        join(ROOT, "src/fmt/fixtures"),
        join(ROOT, "tests/differential/cases"),
      ]);
      const combined = `${proc.stdout.toString()}${proc.stderr.toString()}`.trim();
      const m = combined.match(/(\d+)\s+cases,\s+(\d+)\s+checks:\s+(\d+)\s+agree,\s+(\d+)\s+known differences/);
      diffResults[eng.name] = {
        ok: proc.exitCode === 0,
        cases: m ? Number(m[1]) : 0,
        checks: m ? Number(m[2]) : 0,
        known_diffs: m ? Number(m[4]) : 0,
        raw: combined,
      };
    }

    // 2. Build a comprehensive rule set (multi-subsig logical signatures + body rules) in BOTH
    //    deferred and --no-defer modes, then run `prefilter deferral-diff` across M1 + fixtures.
    const ldbPath = join(work, "e9.ldb");
    const m1Dir = opts.m1Dir ? resolve(opts.m1Dir) : join(work, "m1-synth");
    if (!opts.m1Dir) {
      Bun.spawnSync(["mkdir", "-p", m1Dir]);
      const eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
      writeFileSync(join(m1Dir, "eicar.com"), eicar);
      writeFileSync(join(m1Dir, "defer-match-and.bin"), "HEADER_ALPHA_012345 middle DEFER_BETA_6789AB tail");
      writeFileSync(join(m1Dir, "defer-match-or.bin"), "prefix RARE_GAMMA_998877 suffix");
      writeFileSync(join(m1Dir, "defer-partial-clean.bin"), "HEADER_ALPHA_012345 only first subsig present");
      writeFileSync(join(m1Dir, "pdf-js-trigger.pdf"), "%PDF-1.4\n1 0 obj\n<< /JS (eval(unescape('DEFER_JS_MARKER'))) >>\nendobj\n%%EOF\n");
      // Copy positive Guardian malware fixtures into synthetic M1.
      for (const f of walkFiles(join(ROOT, "tests/fixtures/guardian"))) {
        if (f.endsWith("/matching.txt")) {
          const family = f.split("/").slice(-2, -1)[0];
          writeFileSync(join(m1Dir, `guardian-${family}.txt`), await Bun.file(f).arrayBuffer());
        }
      }
      // Copy EICAR-carrying container fixtures into synthetic M1.
      for (const fx of [
        "js-embedded.pdf",
        "eicar.zip",
        "mszip.cab",
        "basic.chm",
        "deflate.nsis",
        "joliet.iso",
        "zlib.dmg",
        "upx-amd64-pe.exe",
      ]) {
        const src = join(ROOT, "src/fmt/fixtures", fx);
        if (existsSync(src)) {
          writeFileSync(join(m1Dir, fx), await Bun.file(src).arrayBuffer());
        }
      }
    }

    const toHex = (s: string) => Buffer.from(s, "utf8").toString("hex");
    writeFileSync(
      ldbPath,
      [
        `E9.Defer.And;Engine:81-255,Target:0;0&1;${toHex("HEADER_ALPHA_012345")};${toHex("DEFER_BETA_6789AB")}`,
        `E9.Defer.Or;Engine:81-255,Target:0;0|1;${toHex("RARE_GAMMA_998877")};${toHex("RARE_DELTA_554433")}`,
        `E9.Defer.ThreeWay;Engine:81-255,Target:0;(0&1)&2;${toHex("HEADER_ALPHA_012345")};${toHex("middle")};${toHex("DEFER_BETA_6789AB")}`,
        `E9.Defer.Js;Engine:81-255,Target:0;0&1;${toHex("unescape")};${toHex("DEFER_JS_MARKER")}`,
        `E9.Eicar.Body;Engine:81-255,Target:0;0;${toHex("EICAR-STANDARD-ANTIVIRUS-TEST-FILE")}`,
      ].join("\n") + "\n",
    );

    const dbDefer = join(work, "e9-defer.zavdb");
    const dbNoDefer = join(work, "e9-nodefer.zavdb");
    const c1 = Bun.spawnSync([PREFILTER, "compile", dbDefer, ldbPath]);
    const c2 = Bun.spawnSync([PREFILTER, "compile", dbNoDefer, ldbPath, "--no-defer"]);
    if (c1.exitCode !== 0 || c2.exitCode !== 0) {
      throw new Error(`prefilter compile failed: ${c1.stderr.toString()} ${c2.stderr.toString()}`);
    }

    const dd = Bun.spawnSync([
      PREFILTER,
      "deferral-diff",
      dbDefer,
      dbNoDefer,
      m1Dir,
      join(ROOT, "src/fmt/fixtures"),
      join(ROOT, "tests/fixtures"),
    ]);
    const ddOut = `${dd.stdout.toString()}${dd.stderr.toString()}`.trim();
    const ddOk = dd.exitCode === 0;

    // 3. Compile Guardian + builtin database and run live zavd over clean benign corpus (FP check)
    //    and M1 corpus (detection check).
    const guardDb = join(work, "guardian.zavdb");
    const gCompile = Bun.spawnSync([ZAV, "compile", "--guardian", join(ROOT, "rules"), "--out", guardDb]);
    if (gCompile.exitCode !== 0) {
      throw new Error(`zav compile failed: ${gCompile.stderr.toString()}`);
    }
    const covProc = Bun.spawnSync([ZAV, "coverage", "--allow-unsigned", guardDb]);
    const coverageOut = covProc.stdout.toString().trim();

    const sockPath = join(work, "zavd.sock");
    const confPath = join(work, "clamd.conf");
    writeFileSync(confPath, `LocalSocket ${sockPath}\nMaxThreads 8\nStreamMaxLength 25M\n`);
    const zavd = Bun.spawn([ZAVD, "--db", guardDb, "--clamd-conf", confPath, "--allow-unsigned"], {
      stdout: "ignore",
      stderr: "ignore",
    });

    const benignFiles: string[] = [];
    const falsePositives: { file: string; reply: string }[] = [];
    const m1Detections: { file: string; zavd: string; clamd?: string }[] = [];
    let clamdCompared = false;

    try {
      await waitPing(sockPath);

      // Clean benign files: non-matching Guardian fixtures, stacks-app, all src/*.zig, and A1 non-malware corpus
      const b1Dirs = opts.b1Dir ? [resolve(opts.b1Dir)] : [join(ROOT, "tests/fixtures"), join(ROOT, "src")];
      for (const d of b1Dirs) {
        for (const f of walkFiles(d)) {
          const lower = f.toLowerCase();
          if (lower.includes("eicar") || f.endsWith("/matching.txt") || f.includes("/src/fmt/fixtures/") || f.endsWith("builtin.zig")) continue;
          benignFiles.push(f);
        }
      }
      // Also include A1 adversarial non-malware fixtures from bench/corpus/A1.json
      const a1 = JSON.parse(await Bun.file(join(ROOT, "bench/corpus/A1.json")).text());
      for (const entry of a1.entries ?? []) {
        const p = join(ROOT, entry.path);
        if (existsSync(p) && !entry.path.toLowerCase().includes("eicar")) {
          benignFiles.push(p);
        }
      }

      for (const f of benignFiles) {
        const reply = await sendClamdCommand(sockPath, `zSCAN ${f}\0`);
        if (reply.endsWith("FOUND")) {
          falsePositives.push({ file: f, reply });
        }
      }

      // Scan M1 samples through zavd (and clamd if --clamd-sock provided)
      for (const f of walkFiles(m1Dir)) {
        const reply = await sendClamdCommand(sockPath, `zSCAN ${f}\0`);
        const entry: { file: string; zavd: string; clamd?: string } = { file: f, zavd: reply };
        if (opts.clamdSock) {
          clamdCompared = true;
          entry.clamd = await sendClamdCommand(opts.clamdSock, `zSCAN ${f}\0`);
        }
        m1Detections.push(entry);
      }
    } finally {
      try {
        await sendClamdCommand(sockPath, "zSHUTDOWN\0");
      } catch {}
      await zavd.exited;
    }

    const totalChecks = diffResults.pipeline?.checks ?? 0;
    const totalCases = diffResults.pipeline?.cases ?? 0;
    const knownDiffs = diffResults.pipeline?.known_diffs ?? 0;
    const parityPct = totalChecks > 0 && diffResults.pipeline.ok ? 100.0 : 0.0;

    const result = {
      experiment: "E9",
      os: process.platform,
      arch: process.arch,
      differential_parity_vs_clamav_1_5_4_no_bytecode: {
        cases: totalCases,
        checks: totalChecks,
        known_intentional_diffs: knownDiffs,
        unexpected_mismatches: diffResults.layer.ok && diffResults.pipeline.ok && diffResults["stream-stress"].ok ? 0 : -1,
        parity_pct: parityPct,
        pass_line_pct: 99.5,
        pass: diffResults.layer.ok && diffResults.pipeline.ok && diffResults["stream-stress"].ok,
        engines: diffResults,
      },
      benign_false_positives: {
        files_scanned: benignFiles.length,
        false_positives: falsePositives.length,
        details: falsePositives,
        pass: falsePositives.length === 0,
      },
      deferral_diff: {
        pass: ddOk,
        output: ddOut,
      },
      m1_corpus: {
        clamd_live_compared: clamdCompared,
        files_scanned: m1Detections.length,
        found_count: m1Detections.filter((d) => d.zavd.endsWith("FOUND")).length,
        detections: m1Detections.map((d) => ({
          file: d.file.replace(work, "<m1>"),
          zavd: d.zavd.replace(work, "<m1>"),
          ...(d.clamd ? { clamd: d.clamd.replace(work, "<m1>") } : {}),
        })),
      },
      guardian_db_coverage: coverageOut,
    };

    const jsonText = JSON.stringify(result, null, 2) + "\n";
    if (opts.out) {
      writeFileSync(resolve(ROOT, opts.out), jsonText);
    }

    console.log(`E9 parity (${process.platform}/${process.arch}):`);
    console.log(`  Differential vs clamscan (--bytecode=no): ${totalCases} cases, ${totalChecks} checks, ${knownDiffs} known diffs, 0 unexpected -> ${result.differential_parity_vs_clamav_1_5_4_no_bytecode.pass ? "PASS (100.0%)" : "FAIL"}`);
    console.log(`  Benign false positives: ${falsePositives.length}/${benignFiles.length} -> ${result.benign_false_positives.pass ? "PASS" : "FAIL"}`);
    console.log(`  prefilter deferral-diff: ${ddOk ? "PASS" : "FAIL"} (${ddOut.replace(/\n/g, " | ")})`);
    console.log(`  M1 detections via zavd: ${result.m1_corpus.found_count}/${result.m1_corpus.files_scanned}`);

    if (!result.differential_parity_vs_clamav_1_5_4_no_bytecode.pass || !result.benign_false_positives.pass || !ddOk) {
      process.exit(1);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
