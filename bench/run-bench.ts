#!/usr/bin/env bun
/**
 * One-command end-to-end benchmark runner (P6.15, #73):
 * Runs pinned corpora (default: B1 and S1) against zavd and (when available) clamd under
 * identical configuration, writes comparable JSON result files, and invokes
 * `zav bench --compare` with Mann-Whitney U comparison.
 *
 * Usage:
 *   bun bench/run-bench.ts --zavdb path/to/db.zavdb [--clamdb path/to/cvd-dir]
 *                          [--corpora B1,S1] [--subset ci|full] [--runs 5]
 *                          [--threads 4] [--out-dir bench/results]
 */
import { existsSync, mkdirSync } from 'node:fs'
import { join, resolve } from 'node:path'

interface Args {
  zavdb: string
  clamdb: string | null
  corpora: string[]
  subset: 'ci' | 'full'
  runs: number
  threads: number
  mode: 'scan' | 'instream' | 'both'
  concurrentReload: 'on' | 'off'
  bytecode: 'on' | 'off'
  outDir: string
  corpusRoot: string
  zavBin: string
  zavdBin: string
  clamdBin: string
  harnessBin: string
}

function parseArgs(argv: string[]): Args {
  const home = process.env.HOME ?? '/tmp'
  const out: Args = {
    zavdb: '',
    clamdb: null,
    corpora: ['B1', 'S1'],
    subset: 'ci',
    runs: 5,
    threads: 4,
    mode: 'both',
    concurrentReload: 'on',
    bytecode: 'off',
    outDir: 'bench/results',
    corpusRoot: join(home, '.cache', 'zav', 'corpus'),
    zavBin: './zig-out/bin/zav',
    zavdBin: './zig-out/bin/zavd',
    clamdBin: 'clamd',
    harnessBin: './zig-out/bin/bench-harness',
  }

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const next = argv[i + 1]
    if (a === '--zavdb' && next) { out.zavdb = next; i++ }
    else if (a === '--clamdb' && next) { out.clamdb = next; i++ }
    else if (a === '--corpora' && next) { out.corpora = next.split(',').map(s => s.trim()).filter(Boolean); i++ }
    else if (a === '--subset' && (next === 'ci' || next === 'full')) { out.subset = next; i++ }
    else if (a === '--runs' && next) { out.runs = Number.parseInt(next, 10); i++ }
    else if (a === '--threads' && next) { out.threads = Number.parseInt(next, 10); i++ }
    else if (a === '--mode' && (next === 'scan' || next === 'instream' || next === 'both')) { out.mode = next; i++ }
    else if (a === '--concurrent-reload' && (next === 'on' || next === 'off')) { out.concurrentReload = next; i++ }
    else if (a === '--bytecode' && (next === 'on' || next === 'off')) { out.bytecode = next; i++ }
    else if (a === '--out-dir' && next) { out.outDir = next; i++ }
    else if (a === '--corpus-root' && next) { out.corpusRoot = next; i++ }
    else if (a === '--zav' && next) { out.zavBin = next; i++ }
    else if (a === '--zavd' && next) { out.zavdBin = next; i++ }
    else if (a === '--clamd' && next) { out.clamdBin = next; i++ }
    else if (a === '--harness' && next) { out.harnessBin = next; i++ }
    else if (a === '--help' || a === '-h') {
      console.log('Usage: bun bench/run-bench.ts --zavdb DB.zavdb [--clamdb CVD_DIR] [--corpora B1,S1] [--subset ci|full] [--runs 5] [--threads 4] [--out-dir DIR]')
      process.exit(0)
    }
  }
  return out
}

function runSync(cmd: string[], allowFail = false): { code: number, stdout: string, stderr: string } {
  const proc = Bun.spawnSync({ cmd, stdout: 'pipe', stderr: 'pipe' })
  const stdout = proc.stdout.toString()
  const stderr = proc.stderr.toString()
  if (proc.exitCode !== 0 && !allowFail) {
    console.error(`Command failed (${proc.exitCode}): ${cmd.join(' ')}`)
    if (stderr) console.error(stderr)
    process.exit(proc.exitCode || 1)
  }
  return { code: proc.exitCode, stdout, stderr }
}

function gitCommit(): string {
  const r = runSync(['git', 'rev-parse', '--short', 'HEAD'], true)
  return r.code === 0 ? r.stdout.trim() : 'unknown'
}

function hasBinary(name: string): boolean {
  if (name.includes('/')) return existsSync(name)
  return runSync(['which', name], true).code === 0
}

function resolveCorpusDir(args: Args, corpus: string): string {
  if (corpus === 'A1') return resolve('src/fmt/fixtures')
  const suffix = args.subset === 'ci' ? '-ci' : ''
  const dir = join(args.corpusRoot, `${corpus}${suffix}`)
  if (!existsSync(dir)) {
    console.log(`Materialising corpus ${corpus} (${args.subset}) via bench/fetch.ts...`)
    runSync(['bun', 'bench/fetch.ts', corpus, '--subset', args.subset])
  }
  return dir
}

const args = parseArgs(process.argv.slice(2))
if (!args.zavdb) {
  console.error('run-bench.ts: --zavdb is required')
  process.exit(2)
}

mkdirSync(args.outDir, { recursive: true })
const commit = gitCommit()
const runClamd = Boolean(args.clamdb && hasBinary(args.clamdBin))
if (args.clamdb && !runClamd) {
  console.warn(`clamd binary '${args.clamdBin}' not found; running zavd only.`)
}

for (const corpus of args.corpora) {
  const corpusDir = resolveCorpusDir(args, corpus)
  const zavOut = join(args.outDir, `${corpus}-zavd.json`)
  console.log(`\n=== Running zavd on ${corpus} (${corpusDir}) ===`)
  const zavRes = runSync([
    args.harnessBin,
    '--engine', 'zavd',
    '--bin', args.zavdBin,
    '--db', args.zavdb,
    '--corpus-name', corpus,
    '--corpus-dir', corpusDir,
    '--mode', args.mode,
    '--runs', String(args.runs),
    '--threads', String(args.threads),
    '--concurrent-reload', args.concurrentReload,
    '--bytecode', args.bytecode,
    '--git-commit', commit,
    '--out', zavOut,
  ])
  if (zavRes.stderr) process.stdout.write(zavRes.stderr)

  if (runClamd && args.clamdb) {
    const clamOut = join(args.outDir, `${corpus}-clamd.json`)
    console.log(`\n=== Running clamd on ${corpus} (${corpusDir}) ===`)
    const clamRes = runSync([
      args.harnessBin,
      '--engine', 'clamd',
      '--bin', args.clamdBin,
      '--db', args.clamdb,
      '--corpus-name', corpus,
      '--corpus-dir', corpusDir,
      '--mode', args.mode,
      '--runs', String(args.runs),
      '--threads', String(args.threads),
      '--concurrent-reload', args.concurrentReload,
      '--bytecode', args.bytecode,
      '--git-commit', commit,
      '--out', clamOut,
    ])
    if (clamRes.stderr) process.stdout.write(clamRes.stderr)

    console.log(`\n=== zav bench --compare (${corpus}: clamd vs zavd) ===`)
    const cmp = runSync([args.zavBin, 'bench', '--compare', clamOut, zavOut])
    process.stdout.write(cmp.stdout)
  }
}
