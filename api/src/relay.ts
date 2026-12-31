import type { DurableObjectNamespace, DurableObjectState, WebSocket as Socket } from '@cloudflare/workers-types'
import { errorResponse } from '../../auth/errors.ts'
import { verifyRelayChallenge } from '../../auth/relay-auth.ts'
import { isAddress } from '../../schema/address.ts'
import type { RateLimiter } from './ip-limit.ts'

const parseJSON = (text: string) => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

declare const WebSocketPair: { new (): { 0: Socket; 1: Socket } }
export type RelayEnv = { PEERS: DurableObjectNamespace; CONNECTION_LIMITER: RateLimiter; HANDOFF_LIMITER: RateLimiter }
type Allowlist = { peers: string[]; admissions: string[] }
type Session = {
  id: string
  room: string
  challenge: string
  owner?: string
  authenticated: boolean
  admitted: boolean
  expires: number
  sequence: number
  sent: number
  pending: [number, number][]
  window: number
  messages: number
  bytes: number
  lastSeen?: number
  joinedAt?: number
  handoffUntil?: number
  ipHash?: string
  allowlist?: Allowlist
}
const MAX_MESSAGE = 256 * 1024
const AUTH_TIMEOUT_MS = 5_000
const ADMIT_TIMEOUT_MS = 15_000
const MAX_ALLOWLIST = 64
const ADMISSION_HEX = /^[a-f0-9]{64}$/
const AUTH_TAG = /^[A-Za-z0-9_-]{43}$/

const DEVICE_RELAY_PATH = /^\/v1\/devices\/([^/]+)\/relay\/([^/]+)$/
const PAIRING_PATH = /^\/v1\/pairing\/([^/]+)\/([^/]+)$/

const encoder = new TextEncoder()

/** Exact UTF-8 byte length matching TextEncoder without allocating a Uint8Array per frame. */
export function utf8ByteLength(text: string): number {
  let bytes = text.length
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i)
    if (code < 0x80) continue
    if (code < 0x800) {
      bytes += 1
    } else {
      bytes += 2
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
        const next = text.charCodeAt(i + 1)
        if (next >= 0xdc00 && next <= 0xdfff) i++
      }
    }
  }
  return bytes
}

async function ephemeralIpHash(salt: string, ip: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(`${salt}:${ip}`)))
  return Array.from(digest.subarray(0, 8), (b) => b.toString(16).padStart(2, '0')).join('')
}

export async function relayRequest(request: Request, env: RelayEnv) {
  const url = new URL(request.url)
  const pairingMatch = PAIRING_PATH.exec(url.pathname)
  const handoff = Boolean(pairingMatch)
  const match = pairingMatch ?? DEVICE_RELAY_PATH.exec(url.pathname)
  if (!match) return errorResponse('not_found', 'Not found')
  if (!isAddress(match[1]) || !isAddress(match[2])) return errorResponse('bad_request', 'Invalid identity')
  if (request.method !== 'GET' || request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') return errorResponse('upgrade_required', 'Expected WebSocket upgrade')
  const ip = request.headers.get('CF-Connecting-IP')
  try {
    if (!ip || !(await env.CONNECTION_LIMITER.limit({ key: ip })).success) return errorResponse('rate_limited', 'Too many connections', { retryAfter: 60 })
    if (handoff && !(await env.HANDOFF_LIMITER.limit({ key: ip })).success) return errorResponse('rate_limited', 'Too many pairing attempts', { retryAfter: 60 })
  } catch {
    return errorResponse('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
  }
  return (await env.PEERS.get(env.PEERS.idFromName(handoff ? `handoff:${match[1]}` : match[1])).fetch('https://room/connect', {
    headers: { Upgrade: 'websocket', 'X-Room': match[1], 'X-Identity': match[2], 'X-Client-Ip': ip, ...(handoff ? { 'X-Handoff': '1' } : {}) },
  })) as unknown as Response
}

// One object per owner. Keep the deployed class name; no stored data needs migration.
// Attachments contain routing metadata only. Owners make every admission decision.
export class Peer {
  private authentication = new WeakSet<Socket>()
  private sessions = new WeakMap<Socket, Session>()
  private indexed = false
  private ownerSocket: Socket | undefined
  private byChallenge = new Map<string, Socket>()
  private alarmAt: number | null | undefined
  private readonly ipSalt = crypto.randomUUID()
  constructor(private ctx: DurableObjectState) {}
  private ensureIndex() {
    if (this.indexed) return
    this.indexed = true
    this.ownerSocket = undefined
    this.byChallenge.clear()
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== 1) continue
      const s = this.attachment(ws)
      if (!s) continue
      this.byChallenge.set(s.challenge, ws)
      if (s.authenticated && s.admitted && s.id === s.room) this.ownerSocket = ws
    }
  }
  private attachment(ws: Socket): Session {
    let s = this.sessions.get(ws)
    if (!s) {
      s = ws.deserializeAttachment() as Session
      if (s) this.sessions.set(ws, s)
    }
    return s
  }
  private saveAttachment(ws: Socket, s: Session) {
    this.sessions.set(ws, s)
    ws.serializeAttachment(s)
  }
  private async scheduleAlarm(target: number) {
    if (this.alarmAt === undefined) this.alarmAt = await this.ctx.storage.getAlarm()
    if (this.alarmAt === null || this.alarmAt > target) {
      await this.ctx.storage.setAlarm(target)
      this.alarmAt = target
    }
  }
  private owner(): Socket | undefined {
    this.ensureIndex()
    const ws = this.ownerSocket
    if (ws && ws.readyState === 1) {
      const s = this.attachment(ws)
      if (s?.authenticated && s.admitted && s.id === s.room) return ws
    }
    this.ownerSocket = undefined
    return undefined
  }
  private send(ws: Socket, message: object, data = false, source?: Socket) {
    if (ws.readyState !== 1) return
    const s = this.attachment(ws)
    const text = JSON.stringify(data ? { ...message, delivery: s.sent + 1 } : message)
    const bytes = utf8ByteLength(text)
    if (data) {
      let pendingBytes = 0
      for (const entry of s.pending) pendingBytes += entry[1]
      if (s.pending.length >= 32 || pendingBytes + bytes > 1024 * 1024) {
        // An app must not disconnect the device by filling its receive queue.
        this.remove(source ?? ws, 1013, 'Receiver is too slow')
        return
      }
      s.pending.push([++s.sent, bytes])
      this.saveAttachment(ws, s)
    }
    try {
      ws.send(text)
    } catch {
      this.remove(ws, 1011, 'Delivery failed')
    }
  }
  private remove(ws: Socket, code: number, reason: string) {
    const s = this.attachment(ws)
    if (!s) return
    const wasOwner = s.id === s.room && s.admitted
    const notify = s.authenticated && s.owner
    if (this.ownerSocket === ws) this.ownerSocket = undefined
    this.byChallenge.delete(s.challenge)
    s.admitted = false
    s.authenticated = false
    this.saveAttachment(ws, s)
    this.sessions.delete(ws)
    try {
      ws.close(code === 1005 || code === 1006 || code === 1015 ? 1000 : code, reason)
    } catch {
      /* Already closed. */
    }
    if (wasOwner) {
      // An old owner's close callback cannot close a replacement owner's clients.
      for (const client of this.ctx.getWebSockets()) {
        if (client.readyState === 1 && this.attachment(client).owner === s.challenge) this.remove(client, 1012, 'Owner disconnected')
      }
    } else if (notify) {
      const owner = this.owner()
      if (owner && this.attachment(owner).challenge === s.owner) this.send(owner, { type: 'leave', connection: s.challenge, from: s.id })
    }
  }
  async fetch(request: Request) {
    const room = request.headers.get('X-Room'),
      id = request.headers.get('X-Identity')
    if (new URL(request.url).pathname !== '/connect' || request.headers.get('Upgrade') !== 'websocket' || !room || !id) return errorResponse('not_found', 'Not found')
    const owner = this.owner()
    const handoff = request.headers.get('X-Handoff') === '1'
    if (owner && handoff !== !!this.attachment(owner).handoffUntil) return errorResponse('bad_request', 'Wrong room type')
    if (owner && this.attachment(owner).handoffUntil && this.attachment(owner).handoffUntil! <= Date.now()) {
      this.remove(owner, 1008, 'Pairing code expired')
      return errorResponse('expired', 'Pairing code expired')
    }
    if (id !== room && !owner) return errorResponse('device_offline', 'Device is offline')
    const isOwner = id === room
    if (!isOwner && !handoff) {
      const al = this.attachment(owner!).allowlist
      if (!al) return errorResponse('device_offline', 'Device is starting')
      // Reject unknown peers before upgrading when no pairing/SSH admission is active.
      if (!al.peers.includes(id) && al.admissions.length === 0) return errorResponse('forbidden', 'Access denied')
    }
    const clientIp = request.headers.get('X-Client-Ip')
    const ipHash = clientIp ? await ephemeralIpHash(this.ipSalt, clientIp) : undefined
    let openSockets = 0
    let unadmittedGuests = 0
    let unadmittedOwners = 0
    let sameIp = 0
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== 1) continue
      openSockets++
      const s = this.attachment(ws)
      if (s.admitted) continue
      if (s.id === s.room) {
        unadmittedOwners++
      } else {
        unadmittedGuests++
        if (ipHash && s.ipHash === ipHash) sameIp++
      }
    }
    // Reserve owner reconnect slots so guest floods cannot block the device from connecting.
    if (isOwner) {
      if (unadmittedOwners >= (handoff ? 1 : 2)) return errorResponse('rate_limited', 'Room is busy', { retryAfter: 5 })
    } else {
      // Only a pairing handoff limits unadmitted guests (one at a time). Allowlisted guests (app, SSH) may open
      // many sessions at once, for example parallel scp; the room cap and the per-IP connection limiter still apply.
      if (openSockets >= (handoff ? 2 : 64) || (handoff && (unadmittedGuests >= 1 || sameIp >= 1))) {
        return errorResponse('rate_limited', 'Room is busy', { retryAfter: 5 })
      }
    }
    const pair = new WebSocketPair(),
      challenge = crypto.randomUUID(),
      expires = Date.now() + AUTH_TIMEOUT_MS
    this.saveAttachment(pair[1], {
      id,
      room,
      challenge,
      owner: !isOwner && owner ? this.attachment(owner).challenge : undefined,
      authenticated: false,
      admitted: false,
      expires,
      sequence: 0,
      sent: 0,
      pending: [],
      window: Date.now(),
      messages: 0,
      bytes: 0,
      ...(ipHash ? { ipHash } : {}),
      ...(handoff ? { handoffUntil: owner ? this.attachment(owner).handoffUntil : Date.now() + 300000 } : {}),
    } satisfies Session)
    this.ctx.acceptWebSocket(pair[1])
    if (this.indexed) this.byChallenge.set(challenge, pair[1])
    this.send(pair[1], { type: 'challenge', challenge })
    await this.scheduleAlarm(expires)
    return new Response(null, { status: 101, webSocket: pair[0] } as ResponseInit)
  }
  async webSocketMessage(ws: Socket, data: string | ArrayBuffer) {
    if (ws.readyState !== 1) return
    if (typeof data !== 'string' || data.length > MAX_MESSAGE) return this.remove(ws, 1009, 'Message too large')
    const dataBytes = utf8ByteLength(data)
    if (dataBytes > MAX_MESSAGE) return this.remove(ws, 1009, 'Message too large')
    const json = parseJSON(data)
    if (!json) return this.remove(ws, 1008, 'Invalid message')
    const s = this.attachment(ws)
    if (s.handoffUntil) {
      if (Date.now() >= s.handoffUntil) return this.remove(ws, 1008, 'Pairing code expired')
      if (dataBytes > 16 * 1024) return this.remove(ws, 1009, 'Pairing message too large')
    }
    if (!s.authenticated) {
      if (this.authentication.has(ws)) return this.remove(ws, 1008, 'Authentication already pending')
      this.authentication.add(ws)
      try {
        if (
          Date.now() > s.expires ||
          json.type !== 'authenticate' ||
          typeof json.signature !== 'string' ||
          json.signature.length > 4500 ||
          typeof json.key !== 'string' ||
          json.key.length > 2700 ||
          (json.admission !== undefined && (typeof json.admission !== 'string' || !ADMISSION_HEX.test(json.admission))) ||
          !(await verifyRelayChallenge(s.room, s.id, s.challenge, json.admission ?? '', json.signature, json.key))
        )
          return this.remove(ws, 1008, 'Authentication failed')
        if (ws.readyState !== 1 || Date.now() > s.expires) return this.remove(ws, 1008, 'Authentication expired')
        if (s.id === s.room) {
          const previous = this.owner()
          if (previous) this.remove(previous, 1012, 'Owner replaced')
          s.authenticated = true
          s.admitted = true
          s.lastSeen = Date.now()
          delete s.ipHash
          this.saveAttachment(ws, s)
          this.ensureIndex()
          this.ownerSocket = ws
          this.byChallenge.set(s.challenge, ws)
          this.send(ws, { type: 'ready', session: s.challenge })
        } else {
          const owner = this.owner()
          if (!owner || this.attachment(owner).challenge !== s.owner) return this.remove(ws, 1012, 'Owner disconnected')
          const admission = json.admission ?? ''
          if (!s.handoffUntil) {
            const al = this.attachment(owner).allowlist
            if (!al || (!al.peers.includes(s.id) && !(admission && al.admissions.includes(admission)))) {
              return this.remove(ws, 1008, 'Access denied')
            }
          }
          const now = Date.now()
          s.authenticated = true
          s.joinedAt = now
          s.expires = now + ADMIT_TIMEOUT_MS
          this.saveAttachment(ws, s)
          await this.scheduleAlarm(s.expires)
          this.send(owner, { type: 'join', connection: s.challenge, from: s.id, admission })
        }
      } finally {
        this.authentication.delete(ws)
      }
      return
    }
    if (!s.admitted) return this.remove(ws, 1008, 'Admission required')
    const owner = this.owner()
    if (!owner || (s.id !== s.room && this.attachment(owner).challenge !== s.owner)) return this.remove(ws, 1012, 'Owner disconnected')
    const now = Date.now()
    if (now - s.window >= 1000) {
      s.window = now
      s.messages = 0
      s.bytes = 0
    }
    s.messages++
    s.bytes += dataBytes
    if (s.messages > (s.handoffUntil ? 16 : ws === owner ? 2048 : 256) || s.bytes > (s.handoffUntil ? 64 * 1024 : (ws === owner ? 8 : 2) * 1024 * 1024)) return this.remove(ws, 1013, 'Rate limit')
    if (json.type === 'ack') {
      if (!Number.isSafeInteger(json.delivery) || json.delivery < 1 || json.delivery > s.sent) return this.remove(ws, 1008, 'Invalid acknowledgement')
      s.pending = s.pending.filter(([n]) => n > json.delivery)
      if (ws === owner) s.lastSeen = now
      this.saveAttachment(ws, s)
      return
    }
    if (!Number.isSafeInteger(json.sequence) || json.sequence <= s.sequence) return this.remove(ws, 1008, 'Invalid sequence')
    s.sequence = json.sequence
    if (ws === owner) s.lastSeen = now
    if (ws === owner && !s.handoffUntil && json.type === 'allowlist') {
      if (
        !Array.isArray(json.peers) ||
        !Array.isArray(json.admissions) ||
        json.peers.length > MAX_ALLOWLIST ||
        json.admissions.length > MAX_ALLOWLIST ||
        json.peers.some((entry: unknown) => typeof entry !== 'string' || !isAddress(entry)) ||
        json.admissions.some((entry: unknown) => typeof entry !== 'string' || !ADMISSION_HEX.test(entry))
      )
        return this.remove(ws, 1008, 'Invalid allowlist')
      s.allowlist = { peers: [...new Set<string>(json.peers)], admissions: [...new Set<string>(json.admissions)] }
      this.saveAttachment(ws, s)
      return
    }
    this.saveAttachment(ws, s)
    if (ws === owner && (json.type === 'admit' || json.type === 'remove')) {
      this.ensureIndex()
      const candidate = typeof json.connection === 'string' ? this.byChallenge.get(json.connection) : undefined
      if (!candidate || candidate.readyState !== 1) return
      const member = this.attachment(candidate)
      if (!member || member.owner !== s.challenge) return
      if (json.type === 'remove') return this.remove(candidate, 1008, 'Access denied')
      if (!member.authenticated || member.admitted || now > member.expires) return
      member.admitted = true
      delete member.ipHash
      this.saveAttachment(candidate, member)
      this.send(candidate, { type: 'ready', session: member.challenge })
      return
    }
    if (json.type === 'status') {
      if (ws !== owner || s.handoffUntil || json.from !== s.id || !json.payload || typeof json.payload !== 'object' || Array.isArray(json.payload) || !json.auth || typeof json.auth !== 'object' || Array.isArray(json.auth))
        return this.remove(ws, 1008, 'Invalid status broadcast')
      let authCount = 0
      for (const key in json.auth) {
        if (!Object.hasOwn(json.auth, key)) continue
        const tag = json.auth[key]
        if (++authCount > 63 || typeof tag !== 'string' || !AUTH_TAG.test(tag)) return this.remove(ws, 1008, 'Invalid status broadcast')
      }
      let basePayload: string | undefined
      this.ensureIndex()
      for (const client of this.byChallenge.values()) {
        if (client.readyState !== 1 || client === owner) continue
        const member = this.attachment(client)
        const tag = Object.hasOwn(json.auth, member.challenge) ? json.auth[member.challenge] : undefined
        if (member.admitted && member.owner === s.challenge && tag) {
          if (basePayload === undefined) {
            if (Object.hasOwn(json.payload, 'tag')) {
              const { tag: _ignored, ...rest } = json.payload as Record<string, unknown>
              basePayload = JSON.stringify(rest)
            } else {
              basePayload = JSON.stringify(json.payload)
            }
          }
          const payload = basePayload === '{}' ? `{"tag":"${tag}"}` : `${basePayload.slice(0, -1)},"tag":"${tag}"}`
          this.send(client, { type: 'peer', from: s.id, to: member.id, payload }, true)
        }
      }
      return
    }
    if (json.type !== 'peer' || json.from !== s.id || typeof json.payload !== 'string') return this.remove(ws, 1008, 'Invalid private message')
    if (ws !== owner) {
      if (json.to !== s.room) return this.remove(ws, 1008, 'Only the owner can receive private messages')
      this.send(owner, { type: 'peer', from: s.id, to: s.room, connection: s.challenge, payload: json.payload }, true, ws)
      return
    }
    // A private response targets one connection, never every copy of an app key.
    this.ensureIndex()
    const target = typeof json.connection === 'string' ? this.byChallenge.get(json.connection) : undefined
    if (target && target.readyState === 1) {
      const member = this.attachment(target)
      if (member.admitted && member.owner === s.challenge && member.id === json.to) {
        this.send(target, { type: 'peer', from: s.id, to: json.to, payload: json.payload }, true)
      }
    }
  }
  webSocketClose(ws: Socket, code: number, reason: string) {
    this.remove(ws, code, reason)
  }
  webSocketError(ws: Socket) {
    this.remove(ws, 1011, 'Connection error')
  }
  async alarm() {
    this.alarmAt = null
    let next = Infinity
    const now = Date.now()
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== 1) continue
      const s = this.attachment(ws)
      const expires = s.admitted ? s.handoffUntil : Math.min(s.expires, s.handoffUntil ?? Infinity)
      if (!expires) continue
      if (expires <= now) {
        if (!s.admitted && s.authenticated && !s.handoffUntil && s.owner && s.joinedAt !== undefined) {
          const owner = this.owner()
          if (owner && this.attachment(owner).challenge === s.owner && (this.attachment(owner).lastSeen ?? 0) < s.joinedAt) {
            this.remove(owner, 1011, 'Owner unresponsive')
            continue
          }
        }
        this.remove(ws, 1008, s.admitted ? 'Pairing code expired' : 'Admission timed out')
      } else {
        next = Math.min(next, expires)
      }
    }
    if (Number.isFinite(next)) {
      await this.ctx.storage.setAlarm(next)
      this.alarmAt = next
    }
  }
}
