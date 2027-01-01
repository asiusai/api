import { errorResponse } from '../../../auth/errors.ts'
import { requireRegistered } from '../../../auth/registration.ts'
import { verifyRequest, type ReplayGuard } from '../../../auth/request-auth.ts'
import { IceServer, TurnCredentials } from '../../../schema/api.ts'
import { readLimitedBody } from '../body.ts'
import type { Env } from '../env.ts'
import { checkIpLimit, checkLimit } from '../ip-limit.ts'
import { checkDailyQuota } from '../quota.ts'

const CLOUDFLARE_TURN_ORIGIN = 'https://rtc.live.cloudflare.com'
const SECRET_CACHE_TTL_MS = 5 * 60_000
let cachedTurnKey: { keyId: string; value: string; expiresAt: number } | undefined
let cachedTurnCookie: { keyId: string; value: string } | undefined

function cookieHeader(setCookie: string | null): string | undefined {
  if (!setCookie) return undefined
  const pair = setCookie.split(';', 1)[0]?.trim()
  return pair || undefined
}

async function getTurnKey(keyId: string, secret: Env['CLOUDFLARE_TURN_KEY'], now: number): Promise<string> {
  if (cachedTurnKey && cachedTurnKey.keyId === keyId && cachedTurnKey.expiresAt > now) return cachedTurnKey.value
  const value = await secret.get()
  if (value) cachedTurnKey = { keyId, value, expiresAt: now + SECRET_CACHE_TTL_MS }
  return value
}

export type TurnDependencies = Pick<Env, 'REGISTRY' | 'TURN_RATE_LIMITER' | 'DEVICE_TURN_LIMITER' | 'CLOUDFLARE_TURN_KEY_ID' | 'CLOUDFLARE_TURN_KEY' | 'TURN_CREDENTIAL_TTL_SECONDS'> & {
  replay: ReplayGuard
  fetch?: (input: string | URL | Request, init?: RequestInit) => Promise<Response>
  now?: () => number
}

/** `POST /v1/turn/credentials`, signed by a registered device. Empty body. */
export async function turnRequest(request: Request, dependencies: TurnDependencies) {
  if (request.method !== 'POST') return errorResponse('method_not_allowed', 'Method not allowed')
  const limited = await checkIpLimit(request, dependencies.TURN_RATE_LIMITER, 'turn')
  if (limited) return limited
  const body = await readLimitedBody(request, 0)
  if (!body) return errorResponse('bad_request', 'The request body must be empty')
  const now = dependencies.now ?? (() => Date.now())
  const claims = await verifyRequest(request, body, {
    audience: new URL(request.url).origin,
    replay: dependencies.replay,
    now: now(),
    authorize: (verified) => requireRegistered(dependencies.REGISTRY, verified.identity),
  })
  const deviceLimited = await checkLimit(dependencies.DEVICE_TURN_LIMITER, claims.identity)
  if (deviceLimited) return deviceLimited
  const ttl = Number(dependencies.TURN_CREDENTIAL_TTL_SECONDS)
  if (!Number.isInteger(ttl) || ttl <= 0) return errorResponse('unavailable', 'TURN is not configured')
  const [dailyLimited, turnKey] = await Promise.all([
    checkDailyQuota(dependencies.REGISTRY, 'turn', now()),
    getTurnKey(dependencies.CLOUDFLARE_TURN_KEY_ID, dependencies.CLOUDFLARE_TURN_KEY, now()),
  ])
  if (dailyLimited) return dailyLimited
  const upstreamFetch = dependencies.fetch ?? fetch
  const upstreamUrl = `${CLOUDFLARE_TURN_ORIGIN}/v1/turn/keys/${encodeURIComponent(dependencies.CLOUDFLARE_TURN_KEY_ID)}/credentials/generate-ice-servers`
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const headers: Record<string, string> = { authorization: `Bearer ${turnKey}`, 'content-type': 'application/json' }
      if (cachedTurnCookie?.keyId === dependencies.CLOUDFLARE_TURN_KEY_ID) headers.cookie = cachedTurnCookie.value
      const upstream = await upstreamFetch(upstreamUrl, {
        method: 'POST',
        headers,
        body: JSON.stringify({ ttl }),
        redirect: 'manual',
        signal: AbortSignal.timeout(4500),
      })
      if (!upstream.ok) {
        if (attempt === 0 && (upstream.status >= 500 || upstream.status === 429)) continue
        return errorResponse('upstream_failed', 'TURN credentials unavailable')
      }
      const nextCookie = cookieHeader(upstream.headers.get('set-cookie'))
      if (nextCookie) cachedTurnCookie = { keyId: dependencies.CLOUDFLARE_TURN_KEY_ID, value: nextCookie }
      const iceServers = IceServer.array().min(1).safeParse(((await upstream.json()) as { iceServers?: unknown }).iceServers)
      if (!iceServers.success) return errorResponse('upstream_failed', 'Invalid TURN credentials response')
      return Response.json(TurnCredentials.parse({ iceServers: iceServers.data, expiresAt: now() + ttl * 1000 }), { headers: { 'cache-control': 'no-store' } })
    } catch {
      if (attempt === 0) continue
      return errorResponse('upstream_failed', 'TURN credentials unavailable')
    }
  }
  return errorResponse('upstream_failed', 'TURN credentials unavailable')
}
