import type { DurableObjectNamespace, DurableObjectState } from '@cloudflare/workers-types'
import { Address } from '../../schema/address.ts'
import { DeviceRegistration, RegistrationConfig, RegistrationRequest, StorageHome, StorageHomeWrite } from '../../schema/api.ts'
import { errorResponse, fail } from '../../auth/errors.ts'
import { type DeviceRecord, REGISTRATION_REQUIRED, REGISTRATION_TERMS, REGISTRATION_TERMS_URL, registryFetch, registryShard } from '../../auth/registration.ts'
import { verifyRequest, type ReplayGuard } from '../../auth/request-auth.ts'
import { readLimitedBody } from './body.ts'
import type { RateLimiter } from './ip-limit.ts'
import { checkDailyQuota, checkRegistrationIpQuota } from './quota.ts'
import { TURNSTILE_HEADER, type TurnstileEnv, turnstileConfigured, validTokenShape, verificationPage, verifyRegistrationToken } from './turnstile.ts'

export type RegistrationEnv = TurnstileEnv & {
  REGISTRY: DurableObjectNamespace
  REGISTRATION_LIMITER: RateLimiter
  STORAGE_HOME_LIMITER: RateLimiter
  DEVICE_READ_LIMITER: RateLimiter
}
const LEGACY_OBJECT = 'devices'
type RegisteredDevice = { registeredAt: number; terms: string; serial?: string; storage?: string; storageIssuedAt?: number }
type QuotaEntry = { count: number; expiresAt: number }
const json = <T>(response: Response) => response.json() as Promise<T>

/**
 * One object per shard (`devices:<n>`) holds the records of its devices.
 * The retired single object `devices` is read once per shard to copy its records.
 */
export class DeviceRegistry {
  private adopted = false
  private alarmAt: number | null | undefined
  private quotaCache = new Map<string, QuotaEntry>()

  constructor(
    private ctx: DurableObjectState,
    private env: RegistrationEnv,
  ) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const path = url.pathname
    if (path === '/quota' && request.method === 'POST') {
      const { bucket, limit, windowSeconds, now: requestedNow, peek } = (await request.json()) as { bucket: string; limit: number; windowSeconds: number; now?: number; peek?: boolean }
      const now = typeof requestedNow === 'number' && Number.isFinite(requestedNow) ? requestedNow : Date.now()
      const windowMs = windowSeconds * 1000
      const windowId = Math.floor(now / windowMs)
      const expiresAt = (windowId + 1) * windowMs
      const key = `q:${windowSeconds}:${windowId}:${bucket}`
      let saved = this.quotaCache.get(key)
      if (!saved) {
        saved = await this.ctx.storage.get<QuotaEntry>(key)
        if (saved) this.quotaCache.set(key, saved)
      }
      const count = saved && saved.expiresAt > now ? saved.count : 0
      if (count >= limit) {
        return Response.json({ allowed: false, retryAfter: Math.max(1, Math.ceil((expiresAt - now) / 1000)) })
      }
      if (peek === true) return Response.json({ allowed: true })
      const nextEntry: QuotaEntry = { count: count + 1, expiresAt }
      this.quotaCache.set(key, nextEntry)
      await this.ctx.storage.put(key, nextEntry)
      const nextPrune = expiresAt + 60_000
      if (this.alarmAt === undefined) this.alarmAt = await this.ctx.storage.getAlarm()
      if (this.alarmAt === null || this.alarmAt > nextPrune) {
        await this.ctx.storage.setAlarm(nextPrune)
        this.alarmAt = nextPrune
      }
      return Response.json({ allowed: true })
    }
    if (path === '/export') {
      // The retired single object: the records of one shard. Shards call it once.
      const shard = Number(url.searchParams.get('shard'))
      const records = await this.ctx.storage.list<RegisteredDevice>({ prefix: 'device:' })
      return Response.json(Object.fromEntries([...records].filter(([key]) => registryShard(key.slice('device:'.length)) === shard)))
    }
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
    return Response.json({ storage: update.storage, updatedAt: update.issuedAt * 1000 })
  }

  async alarm() {
    this.alarmAt = null
    const now = Date.now()
    const entries = await this.ctx.storage.list<QuotaEntry>({ prefix: 'q:' })
    const expired: string[] = []
    let next = Infinity
    for (const [key, entry] of entries) {
      if (entry.expiresAt <= now) {
        expired.push(key)
        this.quotaCache.delete(key)
      } else next = Math.min(next, entry.expiresAt + 60_000)
    }
    for (let i = 0; i < expired.length; i += 128) await this.ctx.storage.delete(expired.slice(i, i + 128))
    if (Number.isFinite(next)) {
      await this.ctx.storage.setAlarm(next)
      this.alarmAt = next
    }
  }

  /** Copies this shard's records from the retired single object once. */
  private async adopt(shard: number) {
    if (this.adopted) return
    if (await this.ctx.storage.get('adopted')) {
      this.adopted = true
      return
    }
    const legacy = this.env.REGISTRY.get(this.env.REGISTRY.idFromName(LEGACY_OBJECT))
    const response = (await legacy.fetch(`https://registry/export?shard=${shard}`)) as unknown as Response
    if (!response.ok) throw new Error('Registry adoption failed')
    const records = await json<Record<string, RegisteredDevice>>(response)
    // adopt() runs before any write of this shard, so no record here is newer than the copy.
    for (let entries = Object.entries(records); entries.length; entries = entries.slice(128)) await this.ctx.storage.put(Object.fromEntries(entries.slice(0, 128)))
    await this.ctx.storage.put('adopted', true)
    this.adopted = true
  }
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
 * Registration and storage pointer routes: `/v1/registration/config`, `/v1/registration/verify` (Turnstile frame),
 * and `/v1/devices/<address>/{registration,storage}`.
 */
export async function deviceRequest(request: Request, env: RegistrationEnv, replay: ReplayGuard, now = Date.now()): Promise<Response> {
  const url = new URL(request.url)
  if (url.pathname === '/v1/registration/verify') {
    if (request.method !== 'GET') return errorResponse('method_not_allowed', 'Method not allowed')
    return verificationPage(url, env)
  }
  if (url.pathname === '/v1/registration/config') {
    if (request.method !== 'GET') return errorResponse('method_not_allowed', 'Method not allowed')
    return Response.json(RegistrationConfig.parse({ configured: turnstileConfigured(env), terms: REGISTRATION_TERMS, termsUrl: REGISTRATION_TERMS_URL }))
  }
  const [, device, resource] = DEVICE_PATH.exec(url.pathname) ?? []
  if (!device) return errorResponse('not_found', 'Not found')
  if (!Address.safeParse(device).success) return errorResponse('bad_request', 'Invalid device address')
  if (request.method === 'GET') {
    const ip = request.headers.get('cf-connecting-ip')
    if (!ip) return errorResponse('unavailable', 'Client address unavailable')
    if (await limited(env.DEVICE_READ_LIMITER, ip)) return errorResponse('rate_limited', 'Too many requests. Try again in one minute.', { retryAfter: 60 })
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
  const claims = await verifyRequest(request, body, {
    audience: url.origin,
    replay,
    now,
    authorize: (verified) => {
      if (verified.identity !== device) fail('forbidden', 'Only the device can change its registration')
    },
  })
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
  const status = await shardFetch(env, 'device', device)
  if (!status.ok) return forward(status)
  if ((await json<{ registered: boolean }>(status)).registered) return Response.json(DeviceRegistration.parse({ registered: true, created: false }))
  // Fail closed: a new registration always needs a Turnstile token that Cloudflare accepts for this device.
  if (!turnstileConfigured(env)) return errorResponse('unavailable', 'Device registration is not configured')
  const token = request.headers.get(TURNSTILE_HEADER)
  if (!validTokenShape(token)) return errorResponse('verification_required', 'Complete the verification in the app')
  // The limits come before siteverify. Only a verified registration counts toward the global daily cap,
  // so tokens that fail cannot use it up.
  const [ipQuota, dailyLeft] = await Promise.all([
    checkRegistrationIpQuota(env.REGISTRY, ip, now),
    checkDailyQuota(env.REGISTRY, 'registration', now, true),
  ])
  if (ipQuota) return ipQuota
  if (dailyLeft) return dailyLeft
  const verified = await verifyRegistrationToken(env, token, ip, device)
  if (verified === 'unavailable') return errorResponse('unavailable', 'Verification is unavailable. Please retry.', { retryAfter: 5 })
  if (verified === 'failed') return errorResponse('verification_failed', 'Verification failed. Please retry.')
  const dailyQuota = await checkDailyQuota(env.REGISTRY, 'registration', now)
  if (dailyQuota) return dailyQuota
  const created = await shardFetch(env, 'register', device, { method: 'POST', body: JSON.stringify({ terms: registration.data.terms }) })
  if (!created.ok) return forward(created)
  const result = await json<{ created: boolean }>(created)
  return Response.json(DeviceRegistration.parse({ registered: true, created: result.created }), { status: result.created ? 201 : 200 })
}
