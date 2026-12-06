/**
 * Typed client for the zavp/1 native multiplexed binary socket protocol (docs/DESIGN.md 9.2).
 *
 * Frame header (16 bytes, little-endian):
 *   0..4   magic    'ZAV1' (0x3156415a LE)
 *   4      type     u8   (FrameType)
 *   5      flags    u8
 *   6..8   reserved u16
 *   8..12  req_id   u32
 *   12..16 len      u32  (payload length in bytes)
 *
 * Reply body (48 bytes fixed header + signature name + optional container path):
 *   0..4   verdict            u32 (0=clean, 1=infected, 2=limited, 3=error)
 *   4..8   status             i32
 *   8..12  limit_event        u32
 *   12..16 flags              u32
 *   16..24 offset             u64
 *   24..32 bytes_scanned      u64
 *   32..36 signature_len      u32
 *   36..40 container_path_len u32
 *   40..48 reserved           u64
 */
import { createConnection, type Socket } from 'node:net'

export const ZAVP_MAGIC = 0x3156415a // 'ZAV1' in little-endian
export const ZAVP_HEADER_SIZE = 16
export const ZAVP_REPLY_HEADER_SIZE = 48

export const ZavpFrameType = {
  hello: 1,
  scanFd: 2,
  scanPath: 3,
  streamBegin: 4,
  streamData: 5,
  streamEnd: 6,
  cancel: 7,
  stats: 8,
  reload: 9,
  reply: 0x80,
  helloReply: 0x81,
  statsReply: 0x82,
  errorReply: 0xff,
} as const

export type ZavpFrameTypeValue = (typeof ZavpFrameType)[keyof typeof ZavpFrameType]

export interface ZavpFrame {
  type: number
  flags: number
  reqId: number
  payload: Uint8Array
}

export interface ZavpReply {
  verdict: 'clean' | 'infected' | 'limited' | 'error'
  status: number
  limitEvent: number
  flags: number
  offset: number
  bytesScanned: number
  signature: string | null
  containerPath: string | null
}

export interface ZavpHelloInfo {
  abiVersion: number
  engineVersion: number
  dbVersion: number
  capabilities: number
}

export interface ZavpConnectOptions {
  /** Unix domain socket path (e.g. /run/zav/zavd.sock). */
  socketPath?: string
  /** TCP host when connecting over TCP instead of Unix socket. */
  host?: string
  /** TCP port when connecting over TCP instead of Unix socket. */
  port?: number
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()

function verdictName(code: number): ZavpReply['verdict'] {
  switch (code) {
    case 0:
      return 'clean'
    case 1:
      return 'infected'
    case 2:
      return 'limited'
    default:
      return 'error'
  }
}

export function encodeZavpFrame(type: number, reqId: number, payload: Uint8Array = new Uint8Array(0), flags = 0): Uint8Array {
  const out = new Uint8Array(ZAVP_HEADER_SIZE + payload.byteLength)
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength)
  view.setUint32(0, ZAVP_MAGIC, true)
  view.setUint8(4, type & 0xff)
  view.setUint8(5, flags & 0xff)
  view.setUint16(6, 0, true)
  view.setUint32(8, reqId >>> 0, true)
  view.setUint32(12, payload.byteLength >>> 0, true)
  if (payload.byteLength > 0) out.set(payload, ZAVP_HEADER_SIZE)
  return out
}

export function decodeZavpReply(payload: Uint8Array): ZavpReply {
  if (payload.byteLength < ZAVP_REPLY_HEADER_SIZE) {
    throw new Error(`zavp/1 reply too short: ${payload.byteLength} bytes`)
  }
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
  const verdict = verdictName(view.getUint32(0, true))
  const status = view.getInt32(4, true)
  const limitEvent = view.getUint32(8, true)
  const flags = view.getUint32(12, true)
  const offset = Number(view.getBigUint64(16, true))
  const bytesScanned = Number(view.getBigUint64(24, true))
  const sigLen = view.getUint32(32, true)
  const pathLen = view.getUint32(36, true)
  if (ZAVP_REPLY_HEADER_SIZE + sigLen + pathLen > payload.byteLength) {
    throw new Error('zavp/1 reply lengths exceed frame payload')
  }
  const sigStart = ZAVP_REPLY_HEADER_SIZE
  const pathStart = sigStart + sigLen
  return {
    verdict,
    status,
    limitEvent,
    flags,
    offset,
    bytesScanned,
    signature: sigLen > 0 ? decoder.decode(payload.subarray(sigStart, sigStart + sigLen)) : null,
    containerPath: pathLen > 0 ? decoder.decode(payload.subarray(pathStart, pathStart + pathLen)) : null,
  }
}

export function encodeZavpReply(reply: ZavpReply): Uint8Array {
  const sigBytes = reply.signature ? encoder.encode(reply.signature) : new Uint8Array(0)
  const pathBytes = reply.containerPath ? encoder.encode(reply.containerPath) : new Uint8Array(0)
  const out = new Uint8Array(ZAVP_REPLY_HEADER_SIZE + sigBytes.byteLength + pathBytes.byteLength)
  const view = new DataView(out.buffer)
  const verdictCode = reply.verdict === 'clean' ? 0 : reply.verdict === 'infected' ? 1 : reply.verdict === 'limited' ? 2 : 3
  view.setUint32(0, verdictCode, true)
  view.setInt32(4, reply.status, true)
  view.setUint32(8, reply.limitEvent, true)
  view.setUint32(12, reply.flags, true)
  view.setBigUint64(16, BigInt(reply.offset), true)
  view.setBigUint64(24, BigInt(reply.bytesScanned), true)
  view.setUint32(32, sigBytes.byteLength, true)
  view.setUint32(36, pathBytes.byteLength, true)
  if (sigBytes.byteLength > 0) out.set(sigBytes, ZAVP_REPLY_HEADER_SIZE)
  if (pathBytes.byteLength > 0) out.set(pathBytes, ZAVP_REPLY_HEADER_SIZE + sigBytes.byteLength)
  return out
}

interface PendingRequest {
  resolve: (frame: ZavpFrame) => void
  reject: (err: Error) => void
}

/** Multiplexed zavp/1 client supporting concurrent out-of-order requests on one socket. */
export class ZavpClient {
  private readonly socket: Socket
  private readonly pending = new Map<number, PendingRequest>()
  private nextReqId = 1
  private rx = new Uint8Array(0)
  private closed = false

  private constructor(socket: Socket) {
    this.socket = socket
    socket.on('data', (chunk: Buffer) => this.onData(chunk))
    socket.on('error', (err: Error) => this.failAll(err))
    socket.on('close', () => this.failAll(new Error('zavp/1 connection closed')))
  }

  static connect(options: ZavpConnectOptions): Promise<ZavpClient> {
    return new Promise((resolve, reject) => {
      const sock = options.socketPath
        ? createConnection({ path: options.socketPath })
        : createConnection({ host: options.host ?? '127.0.0.1', port: options.port ?? 3311 })
      const onError = (err: Error) => {
        sock.removeListener('connect', onConnect)
        reject(err)
      }
      const onConnect = () => {
        sock.removeListener('error', onError)
        resolve(new ZavpClient(sock))
      }
      sock.once('error', onError)
      sock.once('connect', onConnect)
    })
  }

  private onData(chunk: Buffer): void {
    const incoming = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
    const combined = new Uint8Array(this.rx.byteLength + incoming.byteLength)
    combined.set(this.rx, 0)
    combined.set(incoming, this.rx.byteLength)
    this.rx = combined

    while (this.rx.byteLength >= ZAVP_HEADER_SIZE) {
      const view = new DataView(this.rx.buffer, this.rx.byteOffset, this.rx.byteLength)
      const magic = view.getUint32(0, true)
      if (magic !== ZAVP_MAGIC) {
        this.failAll(new Error(`zavp/1 invalid magic 0x${magic.toString(16)}`))
        this.socket.destroy()
        return
      }
      const type = view.getUint8(4)
      const flags = view.getUint8(5)
      const reqId = view.getUint32(8, true)
      const len = view.getUint32(12, true)
      const total = ZAVP_HEADER_SIZE + len
      if (this.rx.byteLength < total) break

      const payload = this.rx.slice(ZAVP_HEADER_SIZE, total)
      this.rx = this.rx.slice(total)

      const waiter = this.pending.get(reqId)
      if (waiter) {
        this.pending.delete(reqId)
        if (type === ZavpFrameType.errorReply) {
          waiter.reject(new Error(decoder.decode(payload) || 'zavp/1 server error'))
        } else {
          waiter.resolve({ type, flags, reqId, payload })
        }
      }
    }
  }

  private failAll(err: Error): void {
    if (this.closed) return
    this.closed = true
    for (const waiter of this.pending.values()) waiter.reject(err)
    this.pending.clear()
  }

  private allocateReqId(): number {
    const id = this.nextReqId >>> 0
    this.nextReqId = (this.nextReqId + 1) >>> 0
    if (this.nextReqId === 0) this.nextReqId = 1
    return id
  }

  private request(type: number, payload: Uint8Array = new Uint8Array(0), flags = 0): Promise<ZavpFrame> {
    if (this.closed) return Promise.reject(new Error('zavp/1 client is closed'))
    const reqId = this.allocateReqId()
    const frame = encodeZavpFrame(type, reqId, payload, flags)
    return new Promise((resolve, reject) => {
      this.pending.set(reqId, { resolve, reject })
      this.socket.write(frame, (err) => {
        if (err && this.pending.delete(reqId)) reject(err)
      })
    })
  }

  async hello(): Promise<ZavpHelloInfo> {
    const res = await this.request(ZavpFrameType.hello)
    if (res.payload.byteLength < 16) {
      return { abiVersion: 1, engineVersion: 0, dbVersion: 0, capabilities: 0 }
    }
    const view = new DataView(res.payload.buffer, res.payload.byteOffset, res.payload.byteLength)
    return {
      abiVersion: view.getUint32(0, true),
      engineVersion: view.getUint32(4, true),
      dbVersion: view.getUint32(8, true),
      capabilities: view.getUint32(12, true),
    }
  }

  async scanPath(path: string, flags = 0): Promise<ZavpReply> {
    const res = await this.request(ZavpFrameType.scanPath, encoder.encode(path), flags)
    return decodeZavpReply(res.payload)
  }

  async scanStream(chunks: Iterable<Uint8Array> | AsyncIterable<Uint8Array>, flags = 0): Promise<ZavpReply> {
    if (this.closed) throw new Error('zavp/1 client is closed')
    const reqId = this.allocateReqId()
    const replyPromise = new Promise<ZavpFrame>((resolve, reject) => {
      this.pending.set(reqId, { resolve, reject })
    })
    this.socket.write(encodeZavpFrame(ZavpFrameType.streamBegin, reqId, new Uint8Array(0), flags))
    for await (const chunk of chunks) {
      if (chunk.byteLength > 0) {
        this.socket.write(encodeZavpFrame(ZavpFrameType.streamData, reqId, chunk, 0))
      }
    }
    this.socket.write(encodeZavpFrame(ZavpFrameType.streamEnd, reqId, new Uint8Array(0), 0))
    const res = await replyPromise
    return decodeZavpReply(res.payload)
  }

  async stats(): Promise<Record<string, unknown>> {
    const res = await this.request(ZavpFrameType.stats)
    const text = decoder.decode(res.payload)
    return text.length > 0 ? (JSON.parse(text) as Record<string, unknown>) : {}
  }

  async reload(dbPath?: string): Promise<void> {
    await this.request(ZavpFrameType.reload, dbPath ? encoder.encode(dbPath) : new Uint8Array(0))
  }

  cancel(reqId: number): void {
    if (this.closed) return
    this.socket.write(encodeZavpFrame(ZavpFrameType.cancel, reqId))
  }

  close(): void {
    this.closed = true
    this.socket.end()
    this.socket.destroy()
  }
}
