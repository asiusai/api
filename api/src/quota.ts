import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { errorResponse } from '../../auth/errors.ts'

export const QUOTA_OBJECT = 'quotas'
export const HOUR_SECONDS = 3600
export const DAY_SECONDS = 86400

// Hourly per-IP cap for new device registrations, plus global daily spend guardrails for paid services.
export const REGISTRATION_IP_HOURLY_LIMIT = 5
export const DAILY_LIMITS = {
  registration: 500,
  turn: 5_000,
  'nav:search': 10_000,
  'nav:place': 5_000,
  'nav:directions': 5_000,
  'nav:tile': 100_000,
} as const

export type DailyQuotaKind = keyof typeof DAILY_LIMITS

async function sha256Hex(value: string): Promise<string> {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** Counts one use, or with `peek` only checks that one use is left. */
export async function consumeQuota(
  registry: DurableObjectNamespace,
  bucket: string,
  limit: number,
  windowSeconds: number,
  now = Date.now(),
  peek = false,
): Promise<Response | undefined> {
  try {
    const response = (await registry.get(registry.idFromName(QUOTA_OBJECT)).fetch('https://registry/quota', {
      method: 'POST',
      body: JSON.stringify({ bucket, limit, windowSeconds, now, peek }),
    })) as unknown as Response
    if (!response.ok) return errorResponse('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
    const result = (await response.json()) as { allowed: boolean; retryAfter?: number }
    if (!result.allowed) {
      return errorResponse('rate_limited', 'Service limit reached. Try again later.', { retryAfter: Math.max(60, result.retryAfter ?? windowSeconds) })
    }
    return undefined
  } catch {
    return errorResponse('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
  }
}

export async function checkRegistrationIpQuota(registry: DurableObjectNamespace, ip: string, now = Date.now()): Promise<Response | undefined> {
  const hourBucket = Math.floor(now / (HOUR_SECONDS * 1000))
  // Hash with the hour bucket so raw IPs are never stored in Durable Object storage.
  const hashedIp = await sha256Hex(`reg-ip:${hourBucket}:${ip}`)
  return consumeQuota(registry, `reg-ip:${hashedIp}`, REGISTRATION_IP_HOURLY_LIMIT, HOUR_SECONDS, now)
}

export async function checkDailyQuota(registry: DurableObjectNamespace, kind: DailyQuotaKind, now = Date.now(), peek = false): Promise<Response | undefined> {
  return consumeQuota(registry, `daily:${kind}`, DAILY_LIMITS[kind], DAY_SECONDS, now, peek)
}
