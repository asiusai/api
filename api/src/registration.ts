import type { DurableObjectNamespace, DurableObjectState, SecretsStoreSecret } from '@cloudflare/workers-types'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { Address } from '../../schema/address.ts'
import { DeviceRegistration, RegistrationConfig, RegistrationRequest, StorageHome, StorageHomeWrite } from '../../schema/api.ts'
import { errorResponse, fail } from '../../auth/errors.ts'
import { type DeviceRecord, REGISTRATION_REQUIRED, REGISTRATION_TERMS, REGISTRATION_TERMS_URL, registryFetch, registryShard } from '../../auth/registration.ts'
import { verifyRequest, type ReplayGuard } from '../../auth/request-auth.ts'
import { checkDeviceCertificate } from '../../auth/device-certificate.ts'
import { readLimitedBody } from './body.ts'
import type { RateLimiter } from './ip-limit.ts'

export type RegistrationEnv = {
  REGISTRY: DurableObjectNamespace
  REGISTRATION_LIMITER: RateLimiter
  STORAGE_HOME_LIMITER: RateLimiter
  TURNSTILE_SITE_KEY?: string
  TURNSTILE_SECRET_KEY?: SecretsStoreSecret
  TURNSTILE_HOSTNAMES?: string
  FACTORY_PUBLIC_KEYS?: string
}
export const DAY_MS = 86_400_000
const LEGACY_OBJECT = 'devices'
const DAILY_OBJECT = 'daily'
type Daily = { day: number; total: number; ips: Record<string, number> }
type RegisteredDevice = { registeredAt: number; terms: string; serial?: string; storage?: string; storageIssuedAt?: number }
const json = <T>(response: Response) => response.json() as Promise<T>

/**
 * One object per shard (`devices:<n>`) holds the records of its devices. The object `daily` holds the daily
 * registration limits. The retired single object `devices` is read once per shard to copy its records.
 */
export class DeviceRegistry {
  constructor(
    private ctx: DurableObjectState,
    private env: RegistrationEnv,
  ) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const path = url.pathname
    if (path === '/export') {
      // The retired single object: the records of one shard. Shards call it once.
      const shard = Number(url.searchParams.get('shard'))
      const records = await this.ctx.storage.list<RegisteredDevice>({ prefix: 'device:' })
      return Response.json(Object.fromEntries([...records].filter(([key]) => registryShard(key.slice('device:'.length)) === shard)))
    }
    if (path === '/daily') return this.daily(request)
    const shard = Number(url.searchParams.get('shard') ?? -1)
    const [, kind, device] = /^\/(device|record|storage|register)\/(.+)$/.exec(path) ?? []
    if (!kind || !Address.safeParse(device).success) return errorResponse('not_found', 'Not found')
    if (shard !== registryShard(device)) return errorResponse('bad_request', 'Wrong registry shard')
    await this.adopt(shard)
    const key = `device:${device}`
    const saved = await this.ctx.storage.get<RegisteredDevice>(key)
    if (kind === 'device') return Response.json({ registered: !!saved })
    if (kind === 'record') {
      const record: DeviceRecord | null = saved
        ? { registeredAt: saved.registeredAt, terms: saved.terms, serial: saved.serial ?? null, storage: saved.storage ?? null, storageUpdatedAt: saved.storageIssuedAt === undefined ? null : saved.storageIssuedAt * 1000 }
        : null
      return Response.json({ record })
    }
    if (kind === 'register') {
      if (saved) return Response.json({ created: false })
      const { terms, serial } = (await request.json()) as { terms: string; serial?: string }
      await this.ctx.storage.put(key, { registeredAt: Date.now(), terms, ...(serial ? { serial } : {}) } satisfies RegisteredDevice)
      return Response.json({ created: true })
    }
    if (request.method === 'GET') {
      return saved?.storage !== undefined ? Response.json({ storage: saved.storage, updatedAt: saved.storageIssuedAt! * 1000 }) : errorResponse('not_found', 'This device has no storage server')
    }
    // PUT storage. The caller verified the device signature. An older signature cannot replace a newer pointer.
    const update = (await request.json()) as { storage: string; issuedAt: number }
    if (!saved) return errorResponse('registration_required', REGISTRATION_REQUIRED)
    if (saved.storageIssuedAt !== undefined && (update.issuedAt < saved.storageIssuedAt || (update.issuedAt === saved.storageIssuedAt && update.storage !== saved.storage)))
      return errorResponse('conflict', 'A newer storage selection exists')
    await this.ctx.storage.put(key, { ...saved, storage: update.storage, storageIssuedAt: update.issuedAt } satisfies RegisteredDevice)
    return Response.json({ storage: update.storage })
  }

  /** Copies this shard's records from the retired single object once. */
  private async adopt(shard: number) {
    if (await this.ctx.storage.get('adopted')) return
    const legacy = this.env.REGISTRY.get(this.env.REGISTRY.idFromName(LEGACY_OBJECT))
    const response = (await legacy.fetch(`https://registry/export?shard=${shard}`)) as unknown as Response
    if (!response.ok) throw new Error('Registry adoption failed')
    const records = await json<Record<string, RegisteredDevice>>(response)
    // adopt() runs before any write of this shard, so no record here is newer than the copy.
    for (let entries = Object.entries(records); entries.length; entries = entries.slice(128)) await this.ctx.storage.put(Object.fromEntries(entries.slice(0, 128)))
    await this.ctx.storage.put('adopted', true)
  }

  // The daily limits and the Turnstile check, before any record is written.
  private async daily(request: Request) {
    const { ip, token } = (await request.json()) as { ip: string; token: string }
    if (!this.env.TURNSTILE_SECRET_KEY || !this.env.TURNSTILE_HOSTNAMES) return errorResponse('unavailable', 'Service activation is not configured')
    const now = Date.now()
    const limit = limitResponse(await this.ctx.storage.get<Daily>('daily'), ip, now)
    if (limit) return limit
    try {
      const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        signal: AbortSignal.timeout(10_000),
        body: JSON.stringify({ secret: await this.env.TURNSTILE_SECRET_KEY.get(), response: token, remoteip: ip }),
      })
      if (!response.ok) throw new Error('Verification unavailable')
      const verified = (await response.json()) as { success?: boolean; hostname?: string; action?: string }
      const hostnames = this.env.TURNSTILE_HOSTNAMES.split(',').map((value) => value.trim())
      if (!verified.success || verified.action !== 'register-device' || !hostnames.includes(verified.hostname ?? '')) return errorResponse('forbidden', 'Verification failed. Please retry.')
    } catch {
      return errorResponse('unavailable', 'Verification is unavailable. Please retry.')
    }
    // Store only a daily address hash, never the address. Old counters are replaced each UTC day.
    const day = Math.floor(Date.now() / DAY_MS)
    const stored = await this.ctx.storage.get<Daily>('daily')
    const daily = stored?.day === day ? stored : { day, total: 0, ips: {} }
    const limited = limitResponse(daily, ip, Date.now())
    if (limited) return limited
    daily.total++
    daily.ips[addressHash(ip, day)] = (daily.ips[addressHash(ip, day)] ?? 0) + 1
    await this.ctx.storage.put('daily', daily)
    return Response.json({ ok: true })
  }
}

const addressHash = (ip: string, day: number) => bytesToHex(sha256(new TextEncoder().encode(`${day}:${ip}`)))
const limitResponse = (daily: Daily | undefined, ip: string, now: number) => {
  const day = Math.floor(now / DAY_MS)
  if (daily?.day !== day || (daily.total < 100 && (daily.ips[addressHash(ip, day)] ?? 0) < 10)) return undefined
  const retryAfter = Math.max(1, Math.ceil(((day + 1) * DAY_MS - now) / 1000))
  return errorResponse('rate_limited', 'The daily device registration limit has been reached. Try again after midnight UTC.', { retryAfter })
}

const shardFetch = (env: RegistrationEnv, kind: string, device: string, init?: RequestInit) => registryFetch(env.REGISTRY, kind, device, init)

/** Forwards a registry reply. Registry failures become `unavailable`. */
const forward = async (response: Response, cache?: string) => {
  if (response.status >= 500) return errorResponse('unavailable', 'Device registration is unavailable. Please retry.', { retryAfter: 5 })
  const headers = new Headers(response.headers)
  headers.set('content-type', 'application/json')
  if (cache && response.ok) headers.set('cache-control', cache)
  return new Response(response.body, { status: response.status, headers })
}

const limited = async (limiter: RateLimiter, key: string) => {
  try {
    return !(await limiter.limit({ key })).success
  } catch {
    return fail('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
  }
}

/** Returns the canonical https origin, an empty string for disabled storage, or undefined. */
export function storageOrigin(value: unknown) {
  if (value === '') return ''
  if (typeof value !== 'string' || value.length > 256 || /[\s\\?#@]/.test(value)) return undefined
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.hostname && url.pathname === '/' && !url.search && !url.hash ? url.origin : undefined
  } catch {
    return undefined
  }
}

export const DEVICE_PATH = /^\/v1\/devices\/([^/]+)\/(registration|storage)$/
export const MAX_REGISTRATION_BODY = 16 * 1024

/**
 * Registration and storage pointer routes. `/v1/registration/config`, `/v1/registration/verify`,
 * and `/v1/devices/<address>/{registration,storage}`.
 */
export async function deviceRequest(request: Request, env: RegistrationEnv, replay: ReplayGuard, now = Date.now()): Promise<Response> {
  const url = new URL(request.url)
  if (url.pathname === '/v1/registration/verify' && request.method === 'GET') return verificationPage(url, env)
  if (url.pathname === '/v1/registration/config') {
    if (request.method !== 'GET') return errorResponse('method_not_allowed', 'Method not allowed')
    return Response.json(RegistrationConfig.parse({ configured: !!env.TURNSTILE_SITE_KEY && !!env.TURNSTILE_SECRET_KEY && !!env.TURNSTILE_HOSTNAMES, terms: REGISTRATION_TERMS, termsUrl: REGISTRATION_TERMS_URL }))
  }
  const [, device, resource] = DEVICE_PATH.exec(url.pathname) ?? []
  if (!device) return errorResponse('not_found', 'Not found')
  if (!Address.safeParse(device).success) return errorResponse('bad_request', 'Invalid device address')
  if (request.method === 'GET') {
    if (resource === 'registration') return forward(await shardFetch(env, 'device', device))
    const response = await shardFetch(env, 'storage', device)
    return response.ok ? Response.json(StorageHome.parse(await response.json()), { headers: { 'cache-control': 'public, max-age=60' } }) : forward(response)
  }
  if (request.method !== (resource === 'registration' ? 'POST' : 'PUT')) return errorResponse('method_not_allowed', 'Method not allowed')
  const ip = request.headers.get('cf-connecting-ip')
  if (!ip) return errorResponse('unavailable', 'Client address unavailable')
  if (await limited(resource === 'registration' ? env.REGISTRATION_LIMITER : env.STORAGE_HOME_LIMITER, ip)) return errorResponse('rate_limited', 'Too many requests. Try again in one minute.', { retryAfter: 60 })
  const body = await readLimitedBody(request, MAX_REGISTRATION_BODY)
  if (!body) return errorResponse('payload_too_large', 'Request too large')
  const claims = await verifyRequest(request, body, { audience: url.origin, replay, now })
  if (claims.identity !== device) return errorResponse('forbidden', 'Only the device can change its registration')
  let value: unknown
  try {
    value = JSON.parse(new TextDecoder().decode(body))
  } catch {
    return errorResponse('invalid_json', 'Invalid JSON')
  }
  if (resource === 'storage') {
    const write = StorageHomeWrite.safeParse(value)
    const storage = write.success ? storageOrigin(write.data.storage) : undefined
    if (storage === undefined) return errorResponse('bad_request', 'Invalid storage origin')
    return forward(await shardFetch(env, 'storage', device, { method: 'PUT', body: JSON.stringify({ storage, issuedAt: claims.iat }) }))
  }
  const registration = RegistrationRequest.safeParse(value)
  if (!registration.success) return errorResponse('bad_request', 'Invalid registration request')
  if (registration.data.terms !== REGISTRATION_TERMS) return errorResponse('bad_request', 'The Asius terms changed. Update the app and the device.')
  // The factory certificate binds the device key to its hardware serial.
  let serial: string | undefined
  if (registration.data.factoryCertificate !== undefined) {
    const certificate = checkDeviceCertificate(registration.data.factoryCertificate, device, env.FACTORY_PUBLIC_KEYS)
    if (!certificate.ok) return errorResponse(certificate.code, certificate.message)
    serial = certificate.serial
  }
  const status = await shardFetch(env, 'device', device)
  if (!status.ok) return forward(status)
  if ((await json<{ registered: boolean }>(status)).registered) return Response.json(DeviceRegistration.parse({ registered: true, created: false }))
  // Turnstile token: a header, because the device signs the body. To be replaced by the factory certificate.
  const token = request.headers.get('asius-turnstile-token') ?? ''
  if (!token || token.length > 2048) return errorResponse('forbidden', 'Verification required')
  const daily = (await env.REGISTRY.get(env.REGISTRY.idFromName(DAILY_OBJECT)).fetch('https://registry/daily', { method: 'POST', body: JSON.stringify({ ip, token }) })) as unknown as Response
  if (!daily.ok) return forward(daily)
  const created = await shardFetch(env, 'register', device, { method: 'POST', body: JSON.stringify({ terms: registration.data.terms, serial }) })
  if (!created.ok) return forward(created)
  const result = await json<{ created: boolean }>(created)
  return Response.json(DeviceRegistration.parse({ registered: true, created: result.created }), { status: result.created ? 201 : 200 })
}


function verificationPage(url: URL, env: RegistrationEnv) {
  const challenge = url.searchParams.get('challenge') ?? ''
  if (!/^[a-f0-9]{64}$/.test(challenge) || !env.TURNSTILE_SITE_KEY) return errorResponse('unavailable', 'Verification is unavailable')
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
