import type { DurableObjectNamespace, WebSocket as CfWebSocket } from '@cloudflare/workers-types'
import { fromBase64Url, toBase64Url, verifyMLDSA65 } from '../../../auth/crypto.ts'
import { KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES, xwing } from '../../../auth/pqc.ts'
import { relayChallenge } from '../../../auth/relay-auth.ts'
import { canonicalJSON } from '../../../schema/request-proof.ts'
import { signAgentMessage, type AgentIdentity } from './token.ts'

const SESSION_PROTOCOL = 7
const STATUS_PROTOCOL = 1

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

const toBuffer = (bytes: Uint8Array): ArrayBuffer =>
  bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
    ? bytes.buffer
    : (bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer)
const digest384 = async (value: unknown) => new Uint8Array(await crypto.subtle.digest('SHA-384', toBuffer(encoder.encode(canonicalJSON(value)))))
const unsigned = (value: Record<string, unknown>) => Object.fromEntries(Object.entries(value).filter(([k]) => k !== 'sig'))
const dataHeader = (message: Record<string, unknown>) => ({
  v: message.v,
  type: message.type,
  from: message.from,
  to: message.to,
  transport: message.transport,
  sid: message.sid,
  n: message.n,
})

function messageNonce(counter: number): Uint8Array {
  if (!Number.isInteger(counter) || counter < 1 || counter >= 1 << 20) throw new Error('Invalid message counter')
  const nonce = new Uint8Array(12)
  new DataView(nonce.buffer).setUint32(8, counter)
  return nonce
}

type Wire = Record<string, unknown> & { v: number; type: string; from: string; to: string; transport: string }

class StatusReceiver {
  private counter: number
  private constructor(
    private epoch: string,
    after: number,
    private until: number,
    private key: CryptoKey,
    private mac: CryptoKey,
  ) {
    this.counter = after
  }

  static async install(body: Record<string, unknown>, now: number) {
    const keyBytes = fromBase64Url(String(body.key))
    const macBytes = fromBase64Url(String(body.mac))
    const epoch = String(body.epoch)
    const after = Number(body.after)
    const expires = Number(body.expires)
    if (keyBytes.length !== 32 || macBytes.length !== 32 || !Number.isInteger(after) || !Number.isFinite(expires) || expires <= 0) {
      throw new Error('Invalid status key')
    }
    try {
      const key = await crypto.subtle.importKey('raw', toBuffer(keyBytes), 'AES-GCM', false, ['decrypt'])
      const mac = await crypto.subtle.importKey('raw', toBuffer(macBytes), { name: 'HMAC', hash: 'SHA-384' }, false, ['sign'])
      return new StatusReceiver(epoch, after, now + expires * 1000, key, mac)
    } finally {
      keyBytes.fill(0)
      macBytes.fill(0)
    }
  }

  async receive(message: Record<string, unknown>, now: number): Promise<string> {
    if (message.v !== STATUS_PROTOCOL || message.type !== 'status' || message.epoch !== this.epoch || !Number.isInteger(message.n) || Number(message.n) <= this.counter || now >= this.until) {
      throw new Error('Invalid or replayed status packet')
    }
    const { tag, ...packet } = message
    const expected = new Uint8Array(await crypto.subtle.sign('HMAC', this.mac, encoder.encode(`asius-status-v1\n${canonicalJSON(packet)}`))).subarray(0, 32)
    const received = fromBase64Url(String(tag))
    if (received.length !== 32) throw new Error('Invalid status tag')
    let diff = 0
    for (let i = 0; i < 32; i++) diff |= expected[i] ^ received[i]
    if (diff) throw new Error('Invalid status authentication')
    const header = { v: message.v, type: message.type, from: message.from, epoch: message.epoch, n: message.n }
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toBuffer(messageNonce(Number(message.n))), additionalData: toBuffer(encoder.encode(canonicalJSON(header))) },
      this.key,
      toBuffer(fromBase64Url(String(message.ciphertext))),
    )
    this.counter = Number(message.n)
    return decoder.decode(plain)
  }
}

class AgentSession {
  private pending?: { hello: Wire; secretKey: Uint8Array }
  private channel?: { sid: string; send: CryptoKey; receive: CryptoKey; tx: number; rx: number; status?: StatusReceiver }

  constructor(
    private readonly identity: AgentIdentity,
    private readonly peer: string,
  ) {}

  get ready() {
    return !!this.channel
  }

  async begin(): Promise<Wire> {
    const ephemeral = xwing.keygen()
    const base: Wire = {
      v: SESSION_PROTOCOL,
      type: 'hello',
      from: this.identity.publicKey,
      to: this.peer,
      transport: 'web',
      nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      kem: toBase64Url(ephemeral.publicKey),
      key: this.identity.signingPublicKey,
    }
    const sig = toBase64Url(signAgentMessage(this.identity, encoder.encode(`asius-session-xwing-v1\n${canonicalJSON(base)}`)))
    const hello: Wire = { ...base, sig }
    this.pending = { hello, secretKey: ephemeral.secretKey }
    return hello
  }

  async encrypt(text: string): Promise<Wire> {
    if (!this.channel) throw new Error('Session not ready')
    const n = ++this.channel.tx
    const header: Wire = { v: SESSION_PROTOCOL, type: 'data', from: this.identity.publicKey, to: this.peer, transport: 'web', sid: this.channel.sid, n }
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toBuffer(messageNonce(n)), additionalData: toBuffer(encoder.encode(canonicalJSON(dataHeader(header)))) },
      this.channel.send,
      toBuffer(encoder.encode(text)),
    )
    return { ...header, ciphertext: toBase64Url(new Uint8Array(ciphertext)) }
  }

  async receive(message: Record<string, unknown>): Promise<{ ready?: boolean; text?: string }> {
    if (message.type === 'status') {
      if (!this.channel?.status) throw new Error('Status session not ready')
      const text = await this.channel.status.receive(message, Date.now())
      return { ready: true, text }
    }
    if (message.v !== SESSION_PROTOCOL || message.to !== this.identity.publicKey || message.from !== this.peer || message.transport !== 'web') {
      throw new Error('Invalid session envelope')
    }
    if (message.type === 'welcome') {
      if (!this.pending) throw new Error('Unsolicited welcome')
      if (
        typeof message.sig !== 'string' ||
        typeof message.key !== 'string' ||
        typeof message.kem !== 'string' ||
        typeof message.nonce !== 'string' ||
        fromBase64Url(message.nonce).length !== 32 ||
        fromBase64Url(message.kem).length !== KEM_CIPHERTEXT_BYTES
      ) {
        throw new Error('Invalid handshake welcome')
      }
      const unsignedWelcome = unsigned(message)
      const valid = await verifyMLDSA65(
        fromBase64Url(message.sig),
        encoder.encode(`asius-session-xwing-v1\n${canonicalJSON(unsignedWelcome)}`),
        this.peer,
        message.key,
      )
      if (!valid) throw new Error('Invalid device handshake signature')
      const unsignedHello = unsigned(this.pending.hello)
      if (message.hello !== toBase64Url(await digest384(unsignedHello))) throw new Error('Handshake hello digest mismatch')
      const shared = xwing.decapsulate(fromBase64Url(message.kem), this.pending.secretKey)
      this.pending.secretKey.fill(0)
      let material: CryptoKey
      try {
        material = await crypto.subtle.importKey('raw', toBuffer(shared), 'HKDF', false, ['deriveKey'])
      } finally {
        shared.fill(0)
      }
      const salt = await digest384([unsignedHello, unsignedWelcome])
      const derive = (dir: string) =>
        crypto.subtle.deriveKey(
          { name: 'HKDF', hash: 'SHA-384', salt: toBuffer(salt), info: encoder.encode(`asius-session-xwing-v1:${dir}`) },
          material,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt'],
        )
      const [send, receive] = await Promise.all([derive('initiator'), derive('responder')])
      this.channel = { sid: toBase64Url(salt), send, receive, tx: 0, rx: 0 }
      this.pending = undefined
      return { ready: true }
    }
    if (message.type === 'data') {
      if (!this.channel || message.sid !== this.channel.sid || !Number.isInteger(message.n) || Number(message.n) <= this.channel.rx) {
        throw new Error('Invalid or replayed session frame')
      }
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toBuffer(messageNonce(Number(message.n))), additionalData: toBuffer(encoder.encode(canonicalJSON(dataHeader(message)))) },
        this.channel.receive,
        toBuffer(fromBase64Url(String(message.ciphertext))),
      )
      this.channel.rx = Number(message.n)
      const text = decoder.decode(plain)
      try {
        const body = JSON.parse(text) as Record<string, unknown>
        if (body.type === 'status-key') {
          this.channel.status = await StatusReceiver.install(body, Date.now())
          return { ready: true, ...(body.baseline ? { text: JSON.stringify({ type: 'event', name: 'liveState', payload: body.baseline }) } : {}) }
        }
      } catch {
        // Non-JSON text payload.
      }
      return { ready: true, text }
    }
    throw new Error(`Unsupported session message: ${String(message.type)}`)
  }

  clear() {
    this.pending?.secretKey.fill(0)
    this.pending = undefined
    this.channel = undefined
  }
}

export type RelaySocket = {
  send(data: string): void
  close(code?: number, reason?: string): void
  onMessage(handler: (data: string) => void): void
  onClose(handler: (reason?: string) => void): void
}

export type RelaySocketConnector = (device: string, identity: string) => Promise<RelaySocket>

export function durableObjectRelayConnector(peers: DurableObjectNamespace, clientIp: string): RelaySocketConnector {
  return async (device, identity) => {
    const response = (await peers.get(peers.idFromName(device)).fetch('https://room/connect', {
      headers: { Upgrade: 'websocket', 'X-Room': device, 'X-Identity': identity, 'X-Client-Ip': clientIp },
    })) as unknown as Response & { webSocket?: CfWebSocket }
    if (response.status !== 101 || !response.webSocket) {
      let message = 'Device is offline'
      try {
        const body = (await response.json()) as { error?: { message?: string } }
        if (body.error?.message) message = body.error.message
      } catch {
        // Keep default.
      }
      throw new Error(message)
    }
    const ws = response.webSocket
    ws.accept()
    return {
      send: (data) => ws.send(data),
      close: (code, reason) => {
        try {
          ws.close(code ?? 1000, reason)
        } catch {
          // Already closed.
        }
      },
      onMessage: (handler) => {
        ws.addEventListener('message', (event: { data: unknown }) => {
          if (typeof event.data === 'string') handler(event.data)
        })
      },
      onClose: (handler) => {
        ws.addEventListener('close', (event: { reason?: string }) => handler(event.reason))
        ws.addEventListener('error', () => handler('Relay socket error'))
      },
    }
  }
}

export function externalRelayConnector(apiOrigin: string): RelaySocketConnector {
  return async (device, identity) => {
    const wsOrigin = apiOrigin.replace(/^https:/, 'wss:').replace(/^http:/, 'ws:').replace(/\/$/, '')
    const ws = new WebSocket(`${wsOrigin}/v1/devices/${device}/relay/${identity}`)
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Device relay connection timed out')), 10_000)
      ws.addEventListener('open', () => {
        clearTimeout(timer)
        resolve()
      })
      ws.addEventListener('error', () => {
        clearTimeout(timer)
        reject(new Error('Could not reach device relay (device may be offline or key not authorized)'))
      })
    })
    return {
      send: (data) => ws.send(data),
      close: (code, reason) => {
        try {
          ws.close(code ?? 1000, reason)
        } catch {
          // Already closed.
        }
      },
      onMessage: (handler) => {
        ws.addEventListener('message', (event) => {
          if (typeof event.data === 'string') handler(event.data)
        })
      },
      onClose: (handler) => {
        ws.addEventListener('close', (event) => handler(event.reason))
        ws.addEventListener('error', () => handler('Relay socket closed'))
      },
    }
  }
}

function mergeDelta(target: Record<string, unknown>, changes: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...target }
  for (const [key, value] of Object.entries(changes)) {
    if (value === null) delete out[key]
    else if (value && typeof value === 'object' && !Array.isArray(value) && out[key] && typeof out[key] === 'object' && !Array.isArray(out[key])) {
      out[key] = mergeDelta(out[key] as Record<string, unknown>, value as Record<string, unknown>)
    } else {
      out[key] = value
    }
  }
  return out
}

export class DeviceRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message)
  }
}

/** Short-lived authenticated Wire v7 session to one device over the Asius relay. */
export class AgentDeviceClient {
  private session: AgentSession
  private ws?: RelaySocket
  private sequence = 0
  private nextRpcId = 1
  private pendingRpcs = new Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void }>()
  private liveState?: Record<string, unknown>
  private liveWaiters: { resolve: (state: Record<string, unknown>) => void; reject: (error: Error) => void }[] = []
  private closed = false

  constructor(
    private readonly device: string,
    private readonly identity: AgentIdentity,
    private readonly connector: RelaySocketConnector,
  ) {
    this.session = new AgentSession(identity, device)
  }

  async connect(timeoutMs = 10_000): Promise<void> {
    const ws = await this.connector(this.device, this.identity.publicKey)
    this.ws = ws
    let resolveReady!: () => void
    let rejectReady!: (err: Error) => void
    const readyPromise = new Promise<void>((resolve, reject) => {
      resolveReady = resolve
      rejectReady = reject
    })
    let roomReady = false
    const timer = setTimeout(() => {
      this.close()
      rejectReady(
        new Error(
          roomReady
            ? 'Device session handshake timed out'
            : 'Device did not respond on the relay (it may be offline or rebooting)',
        ),
      )
    }, timeoutMs)

    let delivery = Promise.resolve()

    ws.onClose((reason) => {
      clearTimeout(timer)
      const err = new Error(reason || 'Device connection closed')
      rejectReady(err)
      this.failAll(err)
    })

    ws.onMessage((raw) => {
      delivery = delivery
        .catch(() => {})
        .then(async () => {
          if (this.closed) return
          const msg = JSON.parse(raw) as Record<string, unknown>
          if (!roomReady) {
            if (msg.type === 'challenge' && typeof msg.challenge === 'string') {
              const proof = relayChallenge(this.device, this.identity.publicKey, msg.challenge, '')
              const signature = toBase64Url(signAgentMessage(this.identity, proof))
              ws.send(JSON.stringify({ type: 'authenticate', signature, key: this.identity.signingPublicKey }))
              return
            }
            if (msg.type === 'ready') {
              roomReady = true
              const hello = await this.session.begin()
              this.sendRoom({ type: 'peer', from: this.identity.publicKey, to: this.device, payload: JSON.stringify(hello) })
              return
            }
            throw new Error(typeof msg.error === 'string' ? msg.error : 'Relay room authentication failed')
          }

          if (msg.type === 'peer' && typeof msg.payload === 'string') {
            const received = await this.session.receive(JSON.parse(msg.payload) as Record<string, unknown>)
            if (Number.isSafeInteger(msg.delivery)) ws.send(JSON.stringify({ type: 'ack', delivery: msg.delivery }))
            if (received.ready && !received.text) {
              clearTimeout(timer)
              resolveReady()
            }
            if (received.text) this.handleDecrypted(received.text)
            return
          }

          if (msg.type === 'status' && msg.payload && typeof msg.payload === 'object') {
            const received = await this.session.receive(msg.payload as Record<string, unknown>)
            if (Number.isSafeInteger(msg.delivery)) ws.send(JSON.stringify({ type: 'ack', delivery: msg.delivery }))
            if (received.text) this.handleDecrypted(received.text)
            return
          }

          if (msg.type === 'error') throw new Error(String(msg.error ?? 'Relay error'))
        })
        .catch((error: unknown) => {
          clearTimeout(timer)
          const err = error instanceof Error ? error : new Error(String(error))
          rejectReady(err)
          this.failAll(err)
          this.close()
        })
    })

    await readyPromise
  }

  private sendRoom(body: Record<string, unknown>) {
    if (!this.ws || this.closed) throw new Error('Relay socket is closed')
    this.ws.send(JSON.stringify({ ...body, sequence: ++this.sequence }))
  }

  private handleDecrypted(text: string) {
    let body: Record<string, unknown>
    try {
      body = JSON.parse(text) as Record<string, unknown>
    } catch {
      return
    }
    if (body.jsonrpc === '2.0' && typeof body.id === 'number') {
      const pending = this.pendingRpcs.get(body.id)
      if (!pending) return
      this.pendingRpcs.delete(body.id)
      if (body.error && typeof body.error === 'object') {
        const err = body.error as { code?: number; message?: string; data?: unknown }
        pending.reject(new DeviceRpcError(typeof err.code === 'number' ? err.code : -32000, String(err.message ?? 'Device RPC failed'), err.data))
      } else {
        pending.resolve(body.result)
      }
      return
    }
    if (body.type === 'event' && body.name === 'liveState' && body.payload && typeof body.payload === 'object') {
      const payload = body.payload as Record<string, unknown>
      if (payload.full === true && payload.changes && typeof payload.changes === 'object') {
        this.liveState = payload.changes as Record<string, unknown>
      } else if (payload.full && typeof payload.full === 'object') {
        this.liveState = payload.full as Record<string, unknown>
      } else if (payload.changes && typeof payload.changes === 'object' && this.liveState) {
        this.liveState = mergeDelta(this.liveState, payload.changes as Record<string, unknown>)
      } else if (!('full' in payload) && !('changes' in payload)) {
        this.liveState = payload
      }
      if (this.liveState) {
        for (const waiter of this.liveWaiters.splice(0)) waiter.resolve(this.liveState)
      }
    }
  }

  async call<T = unknown>(method: string, params?: Record<string, unknown>, timeoutMs = 30_000): Promise<T> {
    if (this.closed || !this.session.ready) throw new Error('Device session is not connected')
    const id = this.nextRpcId++
    const body = params === undefined ? { jsonrpc: '2.0', id, method } : { jsonrpc: '2.0', id, method, params }
    const encrypted = await this.session.encrypt(JSON.stringify(body))
    return await new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRpcs.delete(id)
        reject(new Error(`Device call '${method}' timed out`))
      }, timeoutMs)
      this.pendingRpcs.set(id, {
        resolve: (value) => {
          clearTimeout(timer)
          resolve(value as T)
        },
        reject: (error) => {
          clearTimeout(timer)
          reject(error)
        },
      })
      try {
        this.sendRoom({ type: 'peer', from: this.identity.publicKey, to: this.device, payload: JSON.stringify(encrypted) })
      } catch (error) {
        clearTimeout(timer)
        this.pendingRpcs.delete(id)
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    })
  }

  async getLiveState(timeoutMs = 5_000): Promise<Record<string, unknown>> {
    if (this.liveState) return this.liveState
    if (this.closed) throw new Error('Device session is closed')
    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      const waiter = {
        resolve: (state: Record<string, unknown>) => {
          clearTimeout(timer)
          resolve(state)
        },
        reject: (error: Error) => {
          clearTimeout(timer)
          reject(error)
        },
      }
      const timer = setTimeout(() => {
        this.liveWaiters = this.liveWaiters.filter((entry) => entry !== waiter)
        reject(new Error('Timed out waiting for device live state'))
      }, timeoutMs)
      this.liveWaiters.push(waiter)
    })
  }

  private failAll(error: Error) {
    for (const pending of this.pendingRpcs.values()) pending.reject(error)
    this.pendingRpcs.clear()
    for (const waiter of this.liveWaiters.splice(0)) waiter.reject(error)
  }

  close() {
    if (this.closed) return
    this.closed = true
    this.session.clear()
    this.ws?.close(1000, 'done')
    this.failAll(new Error('Device session closed'))
  }
}

export { KEM_PUBLIC_BYTES }
