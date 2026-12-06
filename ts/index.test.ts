import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { closeSync, mkdtempSync, openSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  abiVersion,
  candidatePaths,
  encodeZavpFrame,
  encodeZavpReply,
  isAvailable,
  openEngine,
  Status,
  version,
  ZavError,
  ZavpClient,
  ZavpFrameType,
  ZAVP_HEADER_SIZE,
  ZAVP_MAGIC,
} from './index.ts'

const EICAR = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
const EICAR_BYTES = new TextEncoder().encode(EICAR)
const CLEAN_BYTES = new TextEncoder().encode('completely benign content with no signatures')
const PUA_BYTES = new TextEncoder().encode('PUA hash sample!')
const MULTI_BYTES = new TextEncoder().encode('prefix alphabetabetagamma suffix')

let workDir = ''
let db1Path = ''
let db2Path = ''
let eicarPath = ''
let cleanPath = ''

beforeAll(() => {
  workDir = mkdtempSync(join(tmpdir(), 'zav-ts-test-'))
  const zavBin = join(import.meta.dir, '..', 'zig-out', 'bin', process.platform === 'win32' ? 'zav.exe' : 'zav')
  const ndbPath = join(workDir, 'rules.ndb')
  const hduPath = join(workDir, 'pua.hdu')
  const reloadNdbPath = join(workDir, 'reload.ndb')
  db1Path = join(workDir, 'db1.zavdb')
  db2Path = join(workDir, 'db2.zavdb')
  eicarPath = join(workDir, 'eicar.bin')
  cleanPath = join(workDir, 'clean.bin')

  writeFileSync(ndbPath, 'Test.Alpha:0:*:616c70686162657461\nTest.Beta:0:*:6265746167616d6d61\n')
  writeFileSync(hduPath, '9fae63efadf315eb302e089c73387a8b:16:Test.Pua.Hash-4-0\n')
  writeFileSync(reloadNdbPath, 'Test.Reloaded:0:*:72656c6f6164656421\n')
  writeFileSync(eicarPath, EICAR_BYTES)
  writeFileSync(cleanPath, CLEAN_BYTES)

  const r1 = Bun.spawnSync([zavBin, 'compile', '-o', db1Path, ndbPath, hduPath])
  if (r1.exitCode !== 0) throw new Error(`zav compile db1 failed: ${r1.stderr.toString()}`)

  const r2 = Bun.spawnSync([zavBin, 'compile', '-o', db2Path, reloadNdbPath])
  if (r2.exitCode !== 0) throw new Error(`zav compile db2 failed: ${r2.stderr.toString()}`)
})

afterAll(() => {
  if (workDir) rmSync(workDir, { recursive: true, force: true })
})

describe('@zig-utils/anti-virus bun:ffi binding', () => {
  test('locates native library and reports ABI version', () => {
    expect(isAvailable()).toBe(true)
    expect(candidatePaths().length).toBeGreaterThanOrEqual(2)
    expect(abiVersion()).toBe(1)
    expect(version()).toBeGreaterThanOrEqual(0)
  })

  test('rejects unsigned database unless allowUnsigned is true', () => {
    expect(() => openEngine(db1Path)).toThrow(ZavError)
    try {
      openEngine(db1Path)
    } catch (err) {
      expect((err as ZavError).status).toBe(Status.dbUnsigned)
    }
  })

  test('scans buffers, paths, file descriptors, streams, scanAll, PUA, and reload', () => {
    const engine = openEngine(db1Path, { allowUnsigned: true })
    try {
      const hit = engine.scan(EICAR_BYTES)
      expect(hit.verdict).toBe('infected')
      expect(hit.signature).toBe('Eicar-Test-Signature')
      expect(hit.bytesScanned).toBe(EICAR_BYTES.byteLength)

      const clean = engine.scan(CLEAN_BYTES)
      expect(clean.verdict).toBe('clean')
      expect(clean.signature).toBeNull()

      // PUA is off by default and enabled via option or per-scan flag.
      expect(engine.scan(PUA_BYTES).verdict).toBe('clean')
      const puaHit = engine.scan(PUA_BYTES, { detectPua: true })
      expect(puaHit.verdict).toBe('infected')
      expect(puaHit.signature).toBe('Test.Pua.Hash-4-0')

      // Path scan.
      const pathHit = engine.scan(eicarPath)
      expect(pathHit.verdict).toBe('infected')
      expect(pathHit.signature).toBe('Eicar-Test-Signature')
      expect(engine.scan(cleanPath).verdict).toBe('clean')

      // File descriptor scan (POSIX).
      if (process.platform !== 'win32') {
        const fd = openSync(eicarPath, 'r')
        try {
          const fdHit = engine.scan(fd)
          expect(fdHit.verdict).toBe('infected')
          expect(fdHit.signature).toBe('Eicar-Test-Signature')
        } finally {
          closeSync(fd)
        }
      }

      // Incremental streaming scan.
      const stream = engine.stream()
      stream.write(EICAR_BYTES.subarray(0, 24))
      stream.write(EICAR_BYTES.subarray(24))
      const streamHit = stream.end()
      expect(streamHit.verdict).toBe('infected')
      expect(streamHit.signature).toBe('Eicar-Test-Signature')

      // scanAll collects multiple matching signatures.
      const matches = engine.scanAll(MULTI_BYTES)
      expect(matches.length).toBe(2)
      const names = matches.map((m) => m.signature).sort()
      expect(names).toEqual(['Test.Alpha', 'Test.Beta'])

      // Atomic reload swaps in db2.
      const reloadedPayload = new TextEncoder().encode('this buffer is reloaded! now')
      expect(engine.scan(reloadedPayload).verdict).toBe('clean')
      engine.reload(db2Path)
      const afterReload = engine.scan(reloadedPayload)
      expect(afterReload.verdict).toBe('infected')
      expect(afterReload.signature).toBe('Test.Reloaded')
    } finally {
      engine.close()
    }
  })

  test('1,000 concurrent async queue submissions resolve with under 5 ms event-loop lag', async () => {
    const engine = openEngine(db1Path, { allowUnsigned: true })
    const queue = engine.queue(2)
    try {
      // Measure event-loop lag with a 1ms timer probe while 1,000 scans run concurrently.
      let maxLagMs = 0
      let lastTick = performance.now()
      const interval = setInterval(() => {
        const now = performance.now()
        const lag = now - lastTick - 1
        if (lag > maxLagMs) maxLagMs = lag
        lastTick = now
      }, 1)

      const jobs: Promise<Awaited<ReturnType<typeof queue.scan>>>[] = []
      for (let i = 0; i < 1000; i++) {
        if (i % 10 === 0) {
          jobs.push(queue.scan(EICAR_BYTES))
        } else {
          jobs.push(queue.scan(CLEAN_BYTES))
        }
      }
      const results = await Promise.all(jobs)
      clearInterval(interval)

      expect(results.length).toBe(1000)
      let infected = 0
      let clean = 0
      for (const r of results) {
        if (r.verdict === 'infected') {
          expect(r.signature).toBe('Eicar-Test-Signature')
          infected++
        } else if (r.verdict === 'clean') {
          clean++
        }
      }
      expect(infected).toBe(100)
      expect(clean).toBe(900)
      expect(maxLagMs).toBeLessThan(5)
    } finally {
      queue.close()
      engine.close()
    }
  })

  test('macOS FSEvents queue.watch detects newly written EICAR files', async () => {
    if (process.platform !== 'darwin') return
    const engine = openEngine(db1Path, { allowUnsigned: true })
    const queue = engine.queue(2)
    const watchDir = mkdtempSync(join(tmpdir(), 'zav-ts-watch-'))
    try {
      let resolved = false
      const detected = new Promise<{ signature: string | null; path: string | null }>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('FSEvents detection timeout (>2s)')), 2000)
        const watcher = queue.watch({
          paths: [watchDir],
          latencyMs: 20,
          debounceMs: 50,
          onResult(res) {
            if (!resolved && res.verdict === 'infected') {
              resolved = true
              clearTimeout(timer)
              watcher.stop()
              resolve({ signature: res.signature, path: res.path })
            }
          },
        })
      })
      await Bun.sleep(80)
      writeFileSync(join(watchDir, 'drop.bin'), EICAR_BYTES)
      const hit = await detected
      expect(hit.signature).toBe('Eicar-Test-Signature')
      expect(hit.path).toContain('drop.bin')
    } finally {
      queue.close()
      engine.close()
      rmSync(watchDir, { recursive: true, force: true })
    }
  })

  test('zavp/1 client handles multiplexed out-of-order replies over a Unix socket', async () => {
    if (process.platform === 'win32') return
    const sockPath = join(workDir, 'mock-zavd.sock')
    const server = createServer((socket) => {
      let buf = new Uint8Array(0)
      const pending: Array<{ type: number; reqId: number; payload: Uint8Array }> = []
      const streams = new Map<number, Uint8Array[]>()
      socket.on('data', (chunk) => {
        const next = new Uint8Array(buf.byteLength + chunk.byteLength)
        next.set(buf, 0)
        next.set(chunk, buf.byteLength)
        buf = next
        while (buf.byteLength >= ZAVP_HEADER_SIZE) {
          const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
          if (view.getUint32(0, true) !== ZAVP_MAGIC) return
          const type = view.getUint8(4)
          const reqId = view.getUint32(8, true)
          const len = view.getUint32(12, true)
          if (buf.byteLength < ZAVP_HEADER_SIZE + len) break
          const payload = buf.slice(ZAVP_HEADER_SIZE, ZAVP_HEADER_SIZE + len)
          buf = buf.slice(ZAVP_HEADER_SIZE + len)

          if (type === ZavpFrameType.hello) {
            const helloBody = new Uint8Array(16)
            const hv = new DataView(helloBody.buffer)
            hv.setUint32(0, 1, true)
            hv.setUint32(4, 100, true)
            hv.setUint32(8, 42, true)
            hv.setUint32(12, 0x3, true)
            socket.write(encodeZavpFrame(ZavpFrameType.helloReply, reqId, helloBody))
          } else if (type === ZavpFrameType.scanPath) {
            pending.push({ type, reqId, payload })
            // Reply out of order once two requests arrive.
            if (pending.length === 2) {
              for (const req of pending.reverse()) {
                const pathText = new TextDecoder().decode(req.payload)
                const infected = pathText.includes('eicar')
                const body = encodeZavpReply({
                  verdict: infected ? 'infected' : 'clean',
                  status: 0,
                  limitEvent: 0,
                  flags: 0,
                  offset: 0,
                  bytesScanned: infected ? 68 : 12,
                  signature: infected ? 'Eicar-Test-Signature' : null,
                  containerPath: null,
                })
                socket.write(encodeZavpFrame(ZavpFrameType.reply, req.reqId, body))
              }
              pending.length = 0
            }
          } else if (type === ZavpFrameType.streamBegin) {
            streams.set(reqId, [])
          } else if (type === ZavpFrameType.streamData) {
            streams.get(reqId)?.push(payload)
          } else if (type === ZavpFrameType.streamEnd) {
            const parts = streams.get(reqId) ?? []
            streams.delete(reqId)
            const total = parts.reduce((acc, p) => acc + p.byteLength, 0)
            const body = encodeZavpReply({
              verdict: 'infected',
              status: 0,
              limitEvent: 0,
              flags: 0,
              offset: 0,
              bytesScanned: total,
              signature: 'Eicar-Test-Signature',
              containerPath: null,
            })
            socket.write(encodeZavpFrame(ZavpFrameType.reply, reqId, body))
          }
        }
      })
    })
    await new Promise<void>((resolve) => server.listen(sockPath, resolve))

    const client = await ZavpClient.connect({ socketPath: sockPath })
    try {
      const hello = await client.hello()
      expect(hello.abiVersion).toBe(1)
      expect(hello.dbVersion).toBe(42)

      // Out-of-order concurrent scanPath requests matched accurately by reqId.
      const [r1, r2] = await Promise.all([client.scanPath('/tmp/eicar.bin'), client.scanPath('/tmp/clean.bin')])
      expect(r1.verdict).toBe('infected')
      expect(r1.signature).toBe('Eicar-Test-Signature')
      expect(r2.verdict).toBe('clean')
      expect(r2.signature).toBeNull()

      // Streaming scan over zavp/1.
      const streamRes = await client.scanStream([EICAR_BYTES.subarray(0, 30), EICAR_BYTES.subarray(30)])
      expect(streamRes.verdict).toBe('infected')
      expect(streamRes.bytesScanned).toBe(EICAR_BYTES.byteLength)
    } finally {
      client.close()
      server.close()
    }
  })
})
