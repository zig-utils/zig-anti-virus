/**
 * Bun binding for the zav C ABI (`@zig-utils/anti-virus`).
 *
 * Looks up the native library in the local Zig build first (`zig-out/lib` or `zig-out/bin`),
 * then in `prebuilt/<platform>-<arch>/`, so repository tests exercise current Zig source while
 * published releases work without a Zig toolchain.
 *
 * Zero JSCallbacks run on the scan hot path: asynchronous queue completions are polled when the
 * queue's POSIX notify fd (`eventfd` on Linux, non-blocking `pipe` on macOS/BSD) becomes readable.
 */
import { existsSync } from 'node:fs'
import { arch, platform } from 'node:os'
import { join } from 'node:path'
import { CString, dlopen, FFIType, ptr, suffix, type Pointer } from 'bun:ffi'

export {
  ZavpClient,
  ZavpFrameType,
  ZAVP_HEADER_SIZE,
  ZAVP_MAGIC,
  ZAVP_REPLY_HEADER_SIZE,
  decodeZavpReply,
  encodeZavpFrame,
  encodeZavpReply,
  type ZavpConnectOptions,
  type ZavpFrame,
  type ZavpFrameTypeValue,
  type ZavpHelloInfo,
  type ZavpReply,
} from './zavp.ts'

const NAME = 'zav'
const FILE = suffix === 'dll' ? `${NAME}.dll` : `lib${NAME}.${suffix}`

export const Status = {
  ok: 0,
  invalidArgument: 1,
  outOfMemory: 2,
  ioError: 3,
  dbInvalid: 4,
  dbUnsigned: 5,
  dbBadSignature: 6,
  queueFull: 7,
  unsupported: 8,
  internalError: 9,
} as const

export type StatusCode = (typeof Status)[keyof typeof Status]

export const OpenFlags = {
  default: 0,
  allowUnsigned: 1 << 0,
} as const

export const ScanFlags = {
  default: 0,
  detectPua: 1 << 0,
} as const

export const VerdictCode = {
  clean: 0,
  infected: 1,
  limited: 2,
  error: 3,
} as const

export type Verdict = 'clean' | 'infected' | 'limited' | 'error'

export interface ScanResult {
  verdict: Verdict
  signature: string | null
  offset: number
  bytesScanned: number
  containerPath: string | null
  limitEvent: number
}

export interface OpenEngineOptions {
  allowUnsigned?: boolean
  detectPua?: boolean
  maxScanSize?: number
  maxFileSize?: number
  maxRecursion?: number
  maxFiles?: number
  /** Ed25519 32-byte public keys trusted to sign `.zavdb` databases. */
  trustedKeys?: Uint8Array[]
}

export interface ScanOptions {
  detectPua?: boolean
}

export interface WatchOptions {
  paths: string[]
  excludes?: string[]
  detectPua?: boolean
  latencyMs?: number
  debounceMs?: number
  onResult: (result: ScanResult & { path: string | null }) => void
}

export class ZavError extends Error {
  constructor(
    public readonly status: number,
    message?: string,
  ) {
    super(message ?? `zav call failed with status ${status}`)
    this.name = 'ZavError'
  }
}

export function platformSlug(): string | null {
  const key = `${platform()}-${arch()}`
  const slugs: Record<string, string> = {
    'darwin-arm64': 'darwin-arm64',
    'darwin-x64': 'darwin-x64',
    'linux-arm64': 'linux-arm64',
    'linux-x64': 'linux-x64',
    'win32-x64': 'windows-x64',
    'freebsd-x64': 'freebsd-x64',
  }
  return slugs[key] ?? null
}

export function candidatePaths(root = join(import.meta.dir, '..')): string[] {
  const paths: string[] = []
  const envPath = process.env.ZAV_LIB_PATH
  if (envPath) paths.push(envPath)
  paths.push(join(root, 'zig-out', 'lib', FILE), join(root, 'zig-out', 'bin', FILE))
  const slug = platformSlug()
  if (slug) paths.push(join(root, 'prebuilt', slug, FILE))
  return paths
}

export function resolveLibraryPath(root = join(import.meta.dir, '..')): string | null {
  return candidatePaths(root).find((p) => existsSync(p)) ?? null
}

export function isAvailable(root = join(import.meta.dir, '..')): boolean {
  return resolveLibraryPath(root) !== null
}

const symbols = {
  zav_abi_version: { args: [], returns: FFIType.u32 },
  zav_version_v1: { args: [], returns: FFIType.u32 },
  zav_engine_open: { args: [FFIType.ptr, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_engine_retain: { args: [FFIType.ptr], returns: FFIType.void },
  zav_engine_release: { args: [FFIType.ptr], returns: FFIType.void },
  zav_engine_reload: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_scratch_new: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_scratch_free: { args: [FFIType.ptr], returns: FFIType.void },
  zav_scan_buffer: { args: [FFIType.ptr, FFIType.ptr, FFIType.u64, FFIType.u32, FFIType.ptr], returns: FFIType.i32 },
  zav_scan_fd: { args: [FFIType.ptr, FFIType.i32, FFIType.u32, FFIType.ptr], returns: FFIType.i32 },
  zav_scan_path: { args: [FFIType.ptr, FFIType.ptr, FFIType.u32, FFIType.ptr], returns: FFIType.i32 },
  zav_scan_all: {
    args: [FFIType.ptr, FFIType.ptr, FFIType.u64, FFIType.u32, FFIType.ptr, FFIType.u32, FFIType.ptr],
    returns: FFIType.i32,
  },
  zav_stream_begin: { args: [FFIType.ptr, FFIType.u32, FFIType.ptr], returns: FFIType.i32 },
  zav_stream_write: { args: [FFIType.ptr, FFIType.ptr, FFIType.u64], returns: FFIType.i32 },
  zav_stream_end: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_stream_abort: { args: [FFIType.ptr], returns: FFIType.void },
  zav_queue_new: { args: [FFIType.ptr, FFIType.u32, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_submit: { args: [FFIType.ptr, FFIType.ptr, FFIType.u32], returns: FFIType.i32 },
  zav_poll: { args: [FFIType.ptr, FFIType.ptr, FFIType.u32], returns: FFIType.u32 },
  zav_queue_free: { args: [FFIType.ptr], returns: FFIType.void },
  zav_watch_start: { args: [FFIType.ptr, FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
  zav_watch_stop: { args: [FFIType.ptr], returns: FFIType.void },
} as const

type ZavLib = ReturnType<typeof dlopen<typeof symbols>>

let loadedLib: ZavLib | null = null

function getLib(): ZavLib {
  if (loadedLib) return loadedLib
  const found = resolveLibraryPath()
  if (!found) {
    const paths = candidatePaths()
    throw new Error(
      `zav: no native library for ${platform()}-${arch()}. Looked in:\n${paths.map((p) => `  ${p}`).join('\n')}\nRun \`zig build lib\` or install a release that ships prebuilt/${platformSlug() ?? '<unsupported>'}.`,
    )
  }
  loadedLib = dlopen(found, symbols)
  return loadedLib
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

// Exact 64-bit C struct sizes matching include/zav.h.
const SIZEOF_OPEN_OPTS = 48
const SIZEOF_RESULT = 64
const SIZEOF_JOB = 48
const SIZEOF_COMPLETION = 560
const SIZEOF_WATCH_OPTS = 40
const COMPLETION_SIG_OFFSET = 48
const COMPLETION_PATH_OFFSET = 304

const JOB_BUFFER = 0
const JOB_FD = 1
const JOB_PATH = 2

function encodeCString(text: string): Uint8Array {
  const bytes = encoder.encode(text)
  const out = new Uint8Array(bytes.byteLength + 1)
  out.set(bytes, 0)
  out[bytes.byteLength] = 0
  return out
}

function verdictFromCode(code: number): Verdict {
  switch (code) {
    case VerdictCode.clean:
      return 'clean'
    case VerdictCode.infected:
      return 'infected'
    case VerdictCode.limited:
      return 'limited'
    default:
      return 'error'
  }
}

function readResultStruct(buf: Uint8Array, byteOffset = 0): ScanResult {
  const view = new DataView(buf.buffer, buf.byteOffset + byteOffset, SIZEOF_RESULT)
  const verdict = verdictFromCode(view.getUint32(4, true))
  const limitEvent = view.getUint32(8, true)
  const offset = Number(view.getBigUint64(16, true))
  const bytesScanned = Number(view.getBigUint64(24, true))
  const sigPtr = view.getBigUint64(32, true)
  const sigLen = Number(view.getBigUint64(40, true))
  const pathPtr = view.getBigUint64(48, true)
  const pathLen = Number(view.getBigUint64(56, true))
  const signature = sigPtr !== 0n && sigLen > 0 ? new CString(Number(sigPtr) as Pointer, 0, sigLen).toString() : null
  const containerPath = pathPtr !== 0n && pathLen > 0 ? new CString(Number(pathPtr) as Pointer, 0, pathLen).toString() : null
  return { verdict, signature, offset, bytesScanned, containerPath, limitEvent }
}

function readCompletionStruct(buf: Uint8Array, byteOffset: number): { userData: bigint; status: number; result: ScanResult } {
  const view = new DataView(buf.buffer, buf.byteOffset + byteOffset, SIZEOF_COMPLETION)
  const verdict = verdictFromCode(view.getUint32(4, true))
  const status = view.getInt32(8, true)
  const limitEvent = view.getUint32(12, true)
  const userData = view.getBigUint64(16, true)
  const offset = Number(view.getBigUint64(24, true))
  const bytesScanned = Number(view.getBigUint64(32, true))
  const sigLen = view.getUint32(40, true)
  const pathLen = view.getUint32(44, true)
  const sigStart = byteOffset + COMPLETION_SIG_OFFSET
  const pathStart = byteOffset + COMPLETION_PATH_OFFSET
  const signature = sigLen > 0 ? decoder.decode(buf.subarray(sigStart, sigStart + sigLen)) : null
  const containerPath = pathLen > 0 ? decoder.decode(buf.subarray(pathStart, pathStart + pathLen)) : null
  return {
    userData,
    status,
    result: { verdict, signature, offset, bytesScanned, containerPath, limitEvent },
  }
}

function checkStatus(status: number, context: string): void {
  if (status !== Status.ok) throw new ZavError(status, `zav: ${context} failed (status ${status})`)
}

/** C ABI generation number (currently 1). */
export function abiVersion(): number {
  return getLib().symbols.zav_abi_version()
}

/** Library version encoded as major * 10000 + minor * 100 + patch. */
export function version(): number {
  return getLib().symbols.zav_version_v1()
}

export class ScanStream {
  private readonly lib: ZavLib
  private handle: Pointer | null
  private readonly resultBuf: Uint8Array
  private readonly resultView: DataView

  /** @internal */
  constructor(lib: ZavLib, handle: Pointer, resultBuf: Uint8Array, resultView: DataView) {
    this.lib = lib
    this.handle = handle
    this.resultBuf = resultBuf
    this.resultView = resultView
  }

  write(chunk: Uint8Array | string): void {
    if (!this.handle) throw new ZavError(Status.invalidArgument, 'zav: stream already ended or aborted')
    const bytes = typeof chunk === 'string' ? encoder.encode(chunk) : chunk
    if (bytes.byteLength === 0) return
    const status = this.lib.symbols.zav_stream_write(this.handle, ptr(bytes), bytes.byteLength)
    checkStatus(status, 'zav_stream_write')
  }

  end(): ScanResult {
    if (!this.handle) throw new ZavError(Status.invalidArgument, 'zav: stream already ended or aborted')
    const h = this.handle
    this.handle = null
    this.resultBuf.fill(0)
    this.resultView.setUint32(0, SIZEOF_RESULT, true)
    const status = this.lib.symbols.zav_stream_end(h, ptr(this.resultBuf))
    checkStatus(status, 'zav_stream_end')
    return readResultStruct(this.resultBuf)
  }

  abort(): void {
    if (!this.handle) return
    const h = this.handle
    this.handle = null
    this.lib.symbols.zav_stream_abort(h)
  }

  [Symbol.dispose](): void {
    this.abort()
  }
}

export class FileWatcher {
  private readonly lib: ZavLib
  private handle: Pointer | null
  private readonly unregister: () => void

  /** @internal */
  constructor(lib: ZavLib, handle: Pointer, unregister: () => void) {
    this.lib = lib
    this.handle = handle
    this.unregister = unregister
  }

  stop(): void {
    if (!this.handle) return
    const h = this.handle
    this.handle = null
    this.lib.symbols.zav_watch_stop(h)
    this.unregister()
  }

  [Symbol.dispose](): void {
    this.stop()
  }
}

interface PendingJobEntry {
  resolve: (result: ScanResult) => void
  reject: (err: Error) => void
  /** Keeps caller's TypedArray or C string pinned against GC until Zig worker finishes. */
  pin: Uint8Array | null
}

interface QueuedSubmission {
  kind: number
  flags: number
  fd: number
  bytes: Uint8Array | null
  pathCstr: Uint8Array | null
  resolve: (result: ScanResult) => void
  reject: (err: Error) => void
}

const POLL_BATCH = 64
const SUBMIT_BATCH = 64

export class ScanQueue {
  private readonly lib: ZavLib
  private handle: Pointer | null
  private readonly notifyFd: number
  private notifyReader: ReadableStreamDefaultReader<Uint8Array> | null = null
  private pollTimer: ReturnType<typeof setTimeout> | null = null
  private flushScheduled = false
  private drainScheduled = false
  private readonly inFlight = new Map<bigint, PendingJobEntry>()
  private readonly backlog: QueuedSubmission[] = []
  private readonly watchListeners = new Set<(result: ScanResult & { path: string | null }) => void>()
  private readonly jobBuf = new Uint8Array(SIZEOF_JOB * SUBMIT_BATCH)
  private readonly jobView = new DataView(this.jobBuf.buffer)
  private readonly pollBuf = new Uint8Array(SIZEOF_COMPLETION * POLL_BATCH)
  private nextUserData = 1n

  /** @internal */
  constructor(lib: ZavLib, handle: Pointer, notifyFd: number) {
    this.lib = lib
    this.handle = handle
    this.notifyFd = notifyFd
    if (notifyFd >= 0) {
      this.startNotifyWatcher(notifyFd)
    }
  }

  private startNotifyWatcher(fd: number): void {
    const reader = Bun.file(fd).stream().getReader()
    this.notifyReader = reader
    void (async () => {
      try {
        while (this.handle !== null) {
          const { done } = await reader.read()
          if (done || this.handle === null) break
          this.drainStep()
        }
      } catch {
        // Closed during queue shutdown.
      }
    })()
  }

  private scheduleFallbackPoll(): void {
    if (this.notifyFd >= 0 || this.pollTimer !== null || !this.handle) return
    if (this.inFlight.size === 0 && this.watchListeners.size === 0) return
    this.pollTimer = setTimeout(() => {
      this.pollTimer = null
      this.drainStep()
      if (this.inFlight.size > 0 || this.watchListeners.size > 0) this.scheduleFallbackPoll()
    }, 1)
  }

  private scheduleFlush(): void {
    if (this.flushScheduled || !this.handle) return
    this.flushScheduled = true
    queueMicrotask(() => {
      this.flushScheduled = false
      this.flushBacklog()
    })
  }

  private scheduleDrainStep(): void {
    if (this.drainScheduled || !this.handle) return
    this.drainScheduled = true
    setImmediate(() => {
      this.drainScheduled = false
      this.drainStep()
    })
  }

  private flushBacklog(): void {
    if (!this.handle || this.backlog.length === 0) return
    const batchCount = Math.min(this.backlog.length, SUBMIT_BATCH)
    const userIds: bigint[] = new Array(batchCount)

    for (let i = 0; i < batchCount; i++) {
      const item = this.backlog[i]!
      const userData = this.nextUserData++
      userIds[i] = userData
      const off = i * SIZEOF_JOB
      this.jobBuf.fill(0, off, off + SIZEOF_JOB)
      this.jobView.setUint32(off, SIZEOF_JOB, true)
      this.jobView.setUint32(off + 4, item.kind, true)
      this.jobView.setUint32(off + 8, item.flags, true)
      this.jobView.setInt32(off + 12, item.fd, true)
      this.jobView.setBigUint64(off + 16, userData, true)
      if (item.kind === JOB_BUFFER && item.bytes) {
        this.jobView.setBigUint64(off + 24, item.bytes.byteLength > 0 ? BigInt(ptr(item.bytes)) : 0n, true)
        this.jobView.setBigUint64(off + 32, BigInt(item.bytes.byteLength), true)
      } else if (item.kind === JOB_PATH && item.pathCstr) {
        this.jobView.setBigUint64(off + 40, BigInt(ptr(item.pathCstr)), true)
      }
    }

    const status = this.lib.symbols.zav_submit(this.handle, ptr(this.jobBuf), batchCount)
    if (status === Status.queueFull) {
      return
    }
    const items = this.backlog.splice(0, batchCount)
    if (status !== Status.ok) {
      const err = new ZavError(status, `zav: zav_submit failed (status ${status})`)
      for (const item of items) item.reject(err)
      return
    }
    for (let i = 0; i < items.length; i++) {
      const item = items[i]!
      this.inFlight.set(userIds[i]!, {
        resolve: item.resolve,
        reject: item.reject,
        pin: item.bytes,
      })
    }
    this.scheduleFallbackPoll()
    if (this.backlog.length > 0) {
      setImmediate(() => this.flushBacklog())
    }
  }

  /** Poll one bounded batch of completions so timer/IO callbacks stay responsive. */
  private drainStep(): number {
    if (!this.handle) return 0
    this.pollBuf[0] = 0
    this.pollBuf[1] = 0
    this.pollBuf[2] = 0
    this.pollBuf[3] = 0
    const count = this.lib.symbols.zav_poll(this.handle, ptr(this.pollBuf), POLL_BATCH)
    for (let i = 0; i < count; i++) {
      const { userData, status, result } = readCompletionStruct(this.pollBuf, i * SIZEOF_COMPLETION)
      const entry = this.inFlight.get(userData)
      if (entry) {
        this.inFlight.delete(userData)
        if (status !== Status.ok) {
          entry.reject(new ZavError(status, `zav: async scan failed (status ${status})`))
        } else {
          entry.resolve(result)
        }
      } else if (this.watchListeners.size > 0) {
        const watchEvent = { ...result, path: result.containerPath }
        for (const listener of this.watchListeners) listener(watchEvent)
      }
    }
    if (this.backlog.length > 0) this.flushBacklog()
    if (count === POLL_BATCH) this.scheduleDrainStep()
    return count
  }

  /** Poll all ready completions from native memory without blocking. */
  drain(): number {
    if (!this.handle) return 0
    let total = 0
    while (true) {
      const n = this.drainStep()
      total += n
      if (n < POLL_BATCH) break
    }
    return total
  }

  /**
   * Submit a buffer (`Uint8Array`), file descriptor (`number`), or filesystem path (`string`)
   * to the background worker pool.
   */
  scan(input: Uint8Array | number | string, options?: ScanOptions): Promise<ScanResult> {
    if (!this.handle) return Promise.reject(new ZavError(Status.invalidArgument, 'zav: queue is closed'))
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    let kind: number
    let fd = -1
    let bytes: Uint8Array | null = null
    let pathCstr: Uint8Array | null = null

    if (input instanceof Uint8Array) {
      kind = JOB_BUFFER
      bytes = input
    } else if (typeof input === 'number') {
      kind = JOB_FD
      fd = input | 0
    } else if (typeof input === 'string') {
      kind = JOB_PATH
      pathCstr = encodeCString(input)
    } else {
      return Promise.reject(new ZavError(Status.invalidArgument, 'zav: unsupported scan input'))
    }

    return new Promise<ScanResult>((resolve, reject) => {
      this.backlog.push({ kind, flags, fd, bytes, pathCstr, resolve, reject })
      this.scheduleFlush()
    })
  }

  /**
   * Start a real-time macOS FSEvents watcher that queues changed files on this queue and invokes
   * `options.onResult` whenever completions arrive on the notify fd.
   */
  watch(options: WatchOptions): FileWatcher {
    if (!this.handle) throw new ZavError(Status.invalidArgument, 'zav: queue is closed')
    if (options.paths.length === 0) throw new ZavError(Status.invalidArgument, 'zav: watch requires at least one path')

    const pathCstrs = options.paths.map((p) => encodeCString(p))
    const pathPtrs = new BigUint64Array(pathCstrs.length)
    for (let i = 0; i < pathCstrs.length; i++) pathPtrs[i] = BigInt(ptr(pathCstrs[i]!))

    const excludes = options.excludes ?? []
    const exclCstrs = excludes.map((e) => encodeCString(e))
    const exclPtrs = exclCstrs.length > 0 ? new BigUint64Array(exclCstrs.length) : null
    if (exclPtrs) {
      for (let i = 0; i < exclCstrs.length; i++) exclPtrs[i] = BigInt(ptr(exclCstrs[i]!))
    }

    const optsBuf = new Uint8Array(SIZEOF_WATCH_OPTS)
    const optsView = new DataView(optsBuf.buffer)
    optsView.setUint32(0, SIZEOF_WATCH_OPTS, true)
    optsView.setUint32(4, options.detectPua ? ScanFlags.detectPua : ScanFlags.default, true)
    optsView.setUint32(8, options.latencyMs ?? 50, true)
    optsView.setUint32(12, options.debounceMs ?? 200, true)
    optsView.setBigUint64(16, BigInt(ptr(pathPtrs)), true)
    optsView.setUint32(24, pathPtrs.length, true)
    optsView.setUint32(28, exclPtrs ? exclPtrs.length : 0, true)
    optsView.setBigUint64(32, exclPtrs ? BigInt(ptr(exclPtrs)) : 0n, true)

    const outPtr = new BigUint64Array(1)
    const status = this.lib.symbols.zav_watch_start(this.handle, ptr(optsBuf), ptr(outPtr))
    checkStatus(status, 'zav_watch_start')

    const watcherHandle = Number(outPtr[0]!) as Pointer
    this.watchListeners.add(options.onResult)
    this.scheduleFallbackPoll()
    return new FileWatcher(this.lib, watcherHandle, () => {
      this.watchListeners.delete(options.onResult)
    })
  }

  close(): void {
    if (!this.handle) return
    const h = this.handle
    this.handle = null
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer)
      this.pollTimer = null
    }
    if (this.notifyReader) {
      const reader = this.notifyReader
      this.notifyReader = null
      void reader.cancel().catch(() => {})
    }
    this.lib.symbols.zav_queue_free(h)
    const closedErr = new ZavError(Status.invalidArgument, 'zav: queue closed before completion')
    for (const entry of this.inFlight.values()) entry.reject(closedErr)
    this.inFlight.clear()
    for (const item of this.backlog) item.reject(closedErr)
    this.backlog.length = 0
    this.watchListeners.clear()
  }

  [Symbol.dispose](): void {
    this.close()
  }
}

export class Engine {
  private readonly lib: ZavLib
  private handle: Pointer | null
  private scratch: Pointer | null = null
  private readonly resultBuf = new Uint8Array(SIZEOF_RESULT)
  private readonly resultView = new DataView(this.resultBuf.buffer)

  /** @internal */
  constructor(lib: ZavLib, handle: Pointer) {
    this.lib = lib
    this.handle = handle
  }

  private ensureHandle(): Pointer {
    if (!this.handle) throw new ZavError(Status.invalidArgument, 'zav: engine is closed')
    return this.handle
  }

  private ensureScratch(): Pointer {
    const eng = this.ensureHandle()
    if (this.scratch) return this.scratch
    const out = new BigUint64Array(1)
    const status = this.lib.symbols.zav_scratch_new(eng, ptr(out))
    checkStatus(status, 'zav_scratch_new')
    this.scratch = Number(out[0]!) as Pointer
    return this.scratch
  }

  /**
   * Synchronously scan a buffer (`Uint8Array`, zero-copy), open file descriptor (`number`),
   * or filesystem path (`string`).
   */
  scan(input: Uint8Array | number | string, options?: ScanOptions): ScanResult {
    if (input instanceof Uint8Array) return this.scanBuffer(input, options)
    if (typeof input === 'number') return this.scanFd(input, options)
    if (typeof input === 'string') return this.scanPath(input, options)
    throw new ZavError(Status.invalidArgument, 'zav: unsupported scan input')
  }

  /** Zero-copy synchronous scan of a TypedArray. */
  scanBuffer(bytes: Uint8Array, options?: ScanOptions): ScanResult {
    const sc = this.ensureScratch()
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    this.resultBuf.fill(0)
    this.resultView.setUint32(0, SIZEOF_RESULT, true)
    const dataPtr = bytes.byteLength > 0 ? ptr(bytes) : null
    const status = this.lib.symbols.zav_scan_buffer(sc, dataPtr, bytes.byteLength, flags, ptr(this.resultBuf))
    checkStatus(status, 'zav_scan_buffer')
    return readResultStruct(this.resultBuf)
  }

  /** Synchronous scan of an open file descriptor (never closes `fd`). */
  scanFd(fd: number, options?: ScanOptions): ScanResult {
    const sc = this.ensureScratch()
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    this.resultBuf.fill(0)
    this.resultView.setUint32(0, SIZEOF_RESULT, true)
    const status = this.lib.symbols.zav_scan_fd(sc, fd | 0, flags, ptr(this.resultBuf))
    checkStatus(status, 'zav_scan_fd')
    return readResultStruct(this.resultBuf)
  }

  /** Synchronous scan of a filesystem path. */
  scanPath(path: string, options?: ScanOptions): ScanResult {
    const sc = this.ensureScratch()
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    const cstr = encodeCString(path)
    this.resultBuf.fill(0)
    this.resultView.setUint32(0, SIZEOF_RESULT, true)
    const status = this.lib.symbols.zav_scan_path(sc, ptr(cstr), flags, ptr(this.resultBuf))
    checkStatus(status, 'zav_scan_path')
    return readResultStruct(this.resultBuf)
  }

  /** Collect all matching signatures in a buffer up to `cap`. */
  scanAll(bytes: Uint8Array, options?: ScanOptions, cap = 64): ScanResult[] {
    const sc = this.ensureScratch()
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    const count = Math.max(1, Math.min(cap | 0, 128))
    const outBuf = new Uint8Array(SIZEOF_RESULT * count)
    const outView = new DataView(outBuf.buffer)
    for (let i = 0; i < count; i++) outView.setUint32(i * SIZEOF_RESULT, SIZEOF_RESULT, true)
    const outCount = new Uint32Array(1)
    const dataPtr = bytes.byteLength > 0 ? ptr(bytes) : null
    const status = this.lib.symbols.zav_scan_all(sc, dataPtr, bytes.byteLength, flags, ptr(outBuf), count, ptr(outCount))
    checkStatus(status, 'zav_scan_all')
    const found = outCount[0]!
    const results: ScanResult[] = []
    for (let i = 0; i < found; i++) results.push(readResultStruct(outBuf, i * SIZEOF_RESULT))
    return results
  }

  /** Begin an incremental streaming scan on this engine's scratch. */
  stream(options?: ScanOptions): ScanStream {
    const sc = this.ensureScratch()
    const flags = options?.detectPua ? ScanFlags.detectPua : ScanFlags.default
    const out = new BigUint64Array(1)
    const status = this.lib.symbols.zav_stream_begin(sc, flags, ptr(out))
    checkStatus(status, 'zav_stream_begin')
    return new ScanStream(this.lib, Number(out[0]!) as Pointer, this.resultBuf, this.resultView)
  }

  /** Create an asynchronous completion queue backed by a worker pool and POSIX notify fd. */
  queue(threads = 0): ScanQueue {
    const eng = this.ensureHandle()
    const out = new BigUint64Array(1)
    const notifyFd = new Int32Array(1)
    notifyFd[0] = -1
    const status = this.lib.symbols.zav_queue_new(eng, threads >>> 0, ptr(out), ptr(notifyFd))
    checkStatus(status, 'zav_queue_new')
    return new ScanQueue(this.lib, Number(out[0]!) as Pointer, notifyFd[0]!)
  }

  /** Atomically swap the loaded `.zavdb` database; in-flight scans finish on the previous mapping. */
  reload(dbPath: string): void {
    const eng = this.ensureHandle()
    const cstr = encodeCString(dbPath)
    const status = this.lib.symbols.zav_engine_reload(eng, ptr(cstr))
    checkStatus(status, 'zav_engine_reload')
  }

  close(): void {
    if (this.scratch) {
      this.lib.symbols.zav_scratch_free(this.scratch)
      this.scratch = null
    }
    if (this.handle) {
      this.lib.symbols.zav_engine_release(this.handle)
      this.handle = null
    }
  }

  [Symbol.dispose](): void {
    this.close()
  }
}

/** Open a compiled `.zavdb` database and return a shared, thread-safe Engine. */
export function openEngine(dbPath: string, options?: OpenEngineOptions): Engine {
  const lib = getLib()
  const pathCstr = encodeCString(dbPath)
  let optsBuf: Uint8Array | null = null
  let keysFlat: Uint8Array | null = null

  if (options) {
    optsBuf = new Uint8Array(SIZEOF_OPEN_OPTS)
    const view = new DataView(optsBuf.buffer)
    view.setUint32(0, SIZEOF_OPEN_OPTS, true)
    view.setUint32(4, options.allowUnsigned ? OpenFlags.allowUnsigned : OpenFlags.default, true)
    view.setBigUint64(8, BigInt(options.maxScanSize ?? 0), true)
    view.setBigUint64(16, BigInt(options.maxFileSize ?? 0), true)
    view.setUint32(24, (options.maxRecursion ?? 0) >>> 0, true)
    view.setUint32(28, (options.maxFiles ?? 0) >>> 0, true)
    if (options.trustedKeys && options.trustedKeys.length > 0) {
      keysFlat = new Uint8Array(options.trustedKeys.length * 32)
      for (let i = 0; i < options.trustedKeys.length; i++) {
        const key = options.trustedKeys[i]!
        if (key.byteLength !== 32) {
          throw new ZavError(Status.invalidArgument, 'zav: each trustedKey must be exactly 32 bytes')
        }
        keysFlat.set(key, i * 32)
      }
      view.setBigUint64(32, BigInt(ptr(keysFlat)), true)
      view.setUint32(40, options.trustedKeys.length >>> 0, true)
    }
    view.setUint32(44, options.detectPua ? 1 : 0, true)
  }

  const out = new BigUint64Array(1)
  const status = lib.symbols.zav_engine_open(ptr(pathCstr), optsBuf ? ptr(optsBuf) : null, ptr(out))
  checkStatus(status, 'zav_engine_open')
  return new Engine(lib, Number(out[0]!) as Pointer)
}
