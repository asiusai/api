import type { DurableObjectNamespace, DurableObjectState, SecretsStoreSecret } from '@cloudflare/workers-types'
import { z } from 'zod'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { Address, decodeJWT, verifyJWT } from '../../auth/helpers.ts'
import { type DeviceRecord, REGISTRATION_REQUIRED, REGISTRATION_TERMS, REGISTRATION_TERMS_URL } from '../../auth/registration.ts'
import { readLimitedBody } from './body.ts'

export type RegistrationEnv = {
  REGISTRY: DurableObjectNamespace
  REGISTRATION_LIMITER: { limit(options: { key: string }): Promise<{ success: boolean }> }
  TURNSTILE_SITE_KEY?: string
  TURNSTILE_SECRET_KEY?: SecretsStoreSecret
  TURNSTILE_HOSTNAMES?: string
}
const HardwareSerial = z.string().regex(/^[A-Za-z0-9._-]{1,64}$/)
const Proof = z.object({
  type: z.literal('service-registration'),
  aud: z.literal('asius-services'),
  device: Address,
  challenge: z.string().regex(/^[a-f0-9]{64}$/),
  terms: z.literal(REGISTRATION_TERMS),
  openpilotTerms: z
    .string()
    .min(1)
    .max(64)
    .refine((value) => value !== '0'),
  serial: HardwareSerial.optional(),
  iat: z.number().int(),
  exp: z.number().int(),
})
const Submission = z.object({ proof: z.string().max(16384), token: z.string().min(1).max(2048) }).strict()
export const DAY_MS = 86_400_000
type Daily = { day: number; total: number; ips: Record<string, number> }
type RegisteredDevice = { registeredAt: number; terms: string; openpilotTerms: string; serial?: string; storage?: string; storageIssuedAt?: number }

/** A single, strongly consistent object commits both daily limits and the device together. */
export class DeviceRegistry {
  constructor(
    private ctx: DurableObjectState,
    private env: RegistrationEnv,
  ) {}

  async fetch(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname
    if (request.method === 'GET' && path.startsWith('/device/')) {
      const device = path.slice('/device/'.length)
      if (!Address.safeParse(device).success) return Response.json({ error: 'Invalid device key' }, { status: 400 })
      const saved = await this.ctx.storage.get<RegisteredDevice>(`device:${device}`)
      return Response.json({ registered: !!saved })
    }
    // The full record, for the storage operator API (deviceRecord). No public route forwards here: registrationRequest forwards only /device/ and /register.
    if (request.method === 'GET' && path.startsWith('/record/')) {
      const device = path.slice('/record/'.length)
      if (!Address.safeParse(device).success) return Response.json({ error: 'Invalid device key' }, { status: 400 })
      const saved = await this.ctx.storage.get<RegisteredDevice>(`device:${device}`)
      const record: DeviceRecord | null = saved
        ? {
            registeredAt: saved.registeredAt,
            terms: saved.terms,
            openpilotTerms: saved.openpilotTerms,
            serial: saved.serial ?? null,
            storage: saved.storage ?? null,
            storageUpdatedAt: saved.storageIssuedAt === undefined ? null : saved.storageIssuedAt * 1000,
          }
        : null
      return Response.json({ record })
    }
    if (path.startsWith('/storage/')) return this.storageHome(request, path.slice('/storage/'.length))
    if (path !== '/register' || request.method !== 'POST') return new Response('Not found', { status: 404 })
    const ip = request.headers.get('X-Registration-IP')
    if (!ip) return Response.json({ error: 'Client address unavailable' }, { status: 503 })
    let body: z.infer<typeof Submission>
    let proof: z.infer<typeof Proof>
    try {
      body = Submission.parse(await request.json())
      const decoded = Proof.parse(decodeJWT(body.proof))
      proof = Proof.parse(await verifyJWT(body.proof, decoded.device))
      const now = Math.floor(Date.now() / 1000)
      if (proof.iat > now + 30 || proof.iat < now - 300 || proof.exp <= now || proof.exp > proof.iat + 300) throw new Error('Expired proof')
    } catch {
      return Response.json({ error: 'Invalid or expired device proof. Please retry.' }, { status: 401 })
    }
    const key = `device:${proof.device}`
    if (await this.ctx.storage.get(key)) return Response.json({ registered: true, created: false })
    if (!this.env.TURNSTILE_SECRET_KEY || !this.env.TURNSTILE_HOSTNAMES) return Response.json({ error: 'Service activation is not configured' }, { status: 503 })
    // Check before Siteverify to avoid consuming a challenge when today's allowance is exhausted.
    const limit = this.limited(await this.ctx.storage.get<Daily>('daily'), ip, Date.now())
    if (limit) return limit
    try {
      const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        signal: AbortSignal.timeout(10_000),
        body: JSON.stringify({ secret: await this.env.TURNSTILE_SECRET_KEY.get(), response: body.token, remoteip: ip }),
      })
      if (!response.ok) throw new Error('Verification unavailable')
      const verified = (await response.json()) as { success?: boolean; hostname?: string; action?: string; cdata?: string }
      if (
        !verified.success ||
        verified.action !== 'register-device' ||
        verified.cdata !== proof.challenge ||
        !this.env.TURNSTILE_HOSTNAMES.split(',')
          .map((value) => value.trim())
          .includes(verified.hostname ?? '')
      ) {
        return Response.json({ error: 'Verification failed. Please retry.' }, { status: 403 })
      }
    } catch {
      return Response.json({ error: 'Verification is unavailable. Please retry.' }, { status: 503 })
    }
    // Store only a daily address hash, never the address itself. Old counters are replaced each UTC day.
    return this.ctx.storage.transaction(async (storage) => {
      const now = Date.now(),
        day = Math.floor(now / DAY_MS)
      const ipHash = addressHash(ip, day)
      if (await storage.get(key)) return Response.json({ registered: true, created: false })
      const stored = await storage.get<Daily>('daily')
      const daily = stored?.day === day ? stored : { day, total: 0, ips: {} }
      const limited = limitResponse(daily, ipHash, now)
      if (limited) return limited
      daily.total++
      daily.ips[ipHash] = (daily.ips[ipHash] ?? 0) + 1
      const device: RegisteredDevice = {
        registeredAt: now,
        terms: proof.terms,
        openpilotTerms: proof.openpilotTerms,
        ...(proof.serial ? { serial: proof.serial } : {}),
      }
      await storage.put({ daily, [key]: device })
      return Response.json({ registered: true, created: true }, { status: 201 })
    })
  }

  // Callers verify the device proof. Older proofs cannot replace a newer pointer.
  private async storageHome(request: Request, device: string) {
    if (!Address.safeParse(device).success) return Response.json({ error: 'Invalid device key' }, { status: 400 })
    const key = `device:${device}`
    if (request.method === 'GET') {
      const saved = await this.ctx.storage.get<RegisteredDevice>(key)
      return saved?.storage !== undefined ? Response.json({ storage: saved.storage, updatedAt: saved.storageIssuedAt! * 1000 }) : Response.json({ error: 'No public storage for this device' }, { status: 404 })
    }
    if (request.method !== 'PUT') return new Response('Not found', { status: 404 })
    const update = z.object({ storage: z.string().max(256), issuedAt: z.number().int() }).parse(await request.json())
    return this.ctx.storage.transaction(async (storage) => {
      const saved = await storage.get<RegisteredDevice>(key)
      if (!saved) return Response.json({ error: REGISTRATION_REQUIRED }, { status: 403 })
      if (saved.storageIssuedAt !== undefined && (update.issuedAt < saved.storageIssuedAt || (update.issuedAt === saved.storageIssuedAt && update.storage !== saved.storage)))
        return Response.json({ error: 'A newer storage selection exists' }, { status: 409 })
      await storage.put({ [key]: { ...saved, storage: update.storage, storageIssuedAt: update.issuedAt } satisfies RegisteredDevice })
      return Response.json({ storage: update.storage })
    })
  }

  private limited(daily: Daily | undefined, ip: string, now: number) {
    const day = Math.floor(now / DAY_MS)
    return daily?.day === day ? limitResponse(daily, addressHash(ip, day), now) : undefined
  }
}

const addressHash = (ip: string, day: number) => bytesToHex(sha256(new TextEncoder().encode(`${day}:${ip}`)))
const limitResponse = (daily: Daily, ipHash: string, now: number) => {
  if (daily.total < 100 && (daily.ips[ipHash] ?? 0) < 10) return undefined
  const retry = Math.max(1, Math.ceil(((Math.floor(now / DAY_MS) + 1) * DAY_MS - now) / 1000))
  return Response.json({ error: 'The daily device registration limit has been reached. Try again after midnight UTC.' }, { status: 429, headers: { 'retry-after': String(retry) } })
}

export async function registrationRequest(request: Request, env: RegistrationEnv): Promise<Response> {
  const url = new URL(request.url)
  const headers = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type', 'access-control-expose-headers': 'retry-after', 'cache-control': 'no-store' }
  const respond = async (response: Pick<Response, 'status' | 'text'> & { headers: Iterable<[string, string]> }) =>
    new Response(response.status === 204 ? null : await response.text(), { status: response.status, headers: { ...Object.fromEntries(response.headers), ...headers } })
  if (request.method === 'OPTIONS') return respond(new Response(null, { status: 204 }))
  if (url.pathname === '/v1/registration/verify' && request.method === 'GET') return verificationPage(url, env)
  if (url.pathname === '/v1/registration/config' && request.method === 'GET')
    return respond(Response.json({ configured: !!env.TURNSTILE_SITE_KEY && !!env.TURNSTILE_SECRET_KEY && !!env.TURNSTILE_HOSTNAMES, terms: REGISTRATION_TERMS, termsUrl: REGISTRATION_TERMS_URL }))
  const device = /^\/v1\/registration\/([1-9A-HJ-NP-Za-km-z]{32,44})$/.exec(url.pathname)?.[1]
  const registry = env.REGISTRY.get(env.REGISTRY.idFromName('devices'))
  if (device && request.method === 'GET') return respond(await registry.fetch(`https://registry/device/${device}`))
  if (url.pathname !== '/v1/registration' || request.method !== 'POST') return respond(new Response('Not found', { status: 404 }))
  const ip = request.headers.get('CF-Connecting-IP')
  if (!ip) return respond(Response.json({ error: 'Client address unavailable' }, { status: 503 }))
  if (!env.REGISTRATION_LIMITER) return respond(Response.json({ error: 'Registration is unavailable' }, { status: 503 }))
  if (!(await env.REGISTRATION_LIMITER.limit({ key: ip })).success) return respond(Response.json({ error: 'Too many registration attempts. Try again in one minute.' }, { status: 429, headers: { 'retry-after': '60' } }))
  if (!request.body) return respond(new Response('Missing body', { status: 400 }))
  const body = await readLimitedBody(request, 18432)
  if (!body) return respond(new Response('Request too large', { status: 413 }))
  return respond(await registry.fetch('https://registry/register', { method: 'POST', headers: { 'X-Registration-IP': ip, 'content-type': 'application/json' }, body }))
}

function verificationPage(url: URL, env: RegistrationEnv) {
  const challenge = url.searchParams.get('challenge') ?? ''
  if (!/^[a-f0-9]{64}$/.test(challenge) || !env.TURNSTILE_SITE_KEY) return new Response('Verification is unavailable', { status: 503 })
  const nonce = crypto.randomUUID()
  const siteKey = JSON.stringify(env.TURNSTILE_SITE_KEY).replaceAll('<', '\\u003c')
  return new Response(
    `<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><style nonce="${nonce}">body{margin:0;background:transparent;display:flex;justify-content:center}#verification{width:100%}</style><div id="verification"></div><script nonce="${nonce}">function ready(){const compact=innerWidth<300;parent.postMessage({type:'asius-verification-size',challenge:'${challenge}',height:compact?140:65},'*');turnstile.render('#verification',{sitekey:${siteKey},action:'register-device',cData:'${challenge}',size:compact?'compact':'flexible',theme:'auto',callback:token=>parent.postMessage({type:'asius-verification',challenge:'${challenge}',token},'*'),'expired-callback':()=>parent.postMessage({type:'asius-verification',challenge:'${challenge}',token:''},'*'),'error-callback':()=>parent.postMessage({type:'asius-verification',challenge:'${challenge}',token:'',error:true},'*')})}</script><script nonce="${nonce}" src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=ready&render=explicit" defer></script></html>`,
    {
      headers: {
        'content-type': 'text/html;charset=utf-8',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}' https://challenges.cloudflare.com; style-src 'nonce-${nonce}'; frame-src https://challenges.cloudflare.com; connect-src https://challenges.cloudflare.com`,
      },
    },
  )
}
