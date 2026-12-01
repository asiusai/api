import { deviceRegistered } from '../../../auth/registration.ts'
import type { Env } from '../env.ts'
import { z } from 'zod'
import { checkIpLimit, type RateLimiter } from '../ip-limit.ts'
import { requestIdentity } from '../request-auth.ts'

const CLOUDFLARE_TURN_ORIGIN = 'https://rtc.live.cloudflare.com'

const IceServer = z.object({
  urls: z.union([z.string().min(1), z.array(z.string().min(1)).min(1)]),
  username: z.string().optional(),
  credential: z.string().optional(),
})
const Credentials = z.object({ iceServers: z.array(IceServer).min(1), expiresAt: z.number().int().positive() })

type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>

export type TurnDependencies = {
  keyId: string
  key: string
  credentialTtlSeconds: number
  rateLimiter: RateLimiter
  deviceRateLimiter: RateLimiter
  registry: Env['REGISTRY']
  fetch?: Fetch
  now?: () => number
}

export const issueTurnCredentials = async (request: Request, dependencies: TurnDependencies) => {
  const limited = await checkIpLimit(request, dependencies.rateLimiter, 'turn')
  if (limited) return { status: limited, body: { error: limited === 429 ? 'Too many TURN requests. Try again shortly.' : 'TURN credentials temporarily unavailable' } }
  const now = dependencies.now ?? (() => Date.now())
  const identity = await requestIdentity(request, 'turn', 'asius-turn', now())
  if (!identity) return { status: 401 as const, body: { error: 'Invalid authorization' } }

  try {
    if (!(await deviceRegistered(dependencies.registry, identity))) return { status: 403, body: { error: 'Device registration required' } }
    if (!(await dependencies.deviceRateLimiter.limit({ key: identity })).success) return { status: 429, body: { error: 'Device TURN limit reached. Try again shortly.' } }
  } catch {
    return { status: 503, body: { error: 'TURN credentials temporarily unavailable' } }
  }

  try {
    const upstream = await (dependencies.fetch ?? fetch)(`${CLOUDFLARE_TURN_ORIGIN}/v1/turn/keys/${encodeURIComponent(dependencies.keyId)}/credentials/generate-ice-servers`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${dependencies.key}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ ttl: dependencies.credentialTtlSeconds }),
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    })
    if (!upstream.ok) return { status: 502 as const, body: { error: 'TURN credentials unavailable' } }

    const payload = (await upstream.json()) as { iceServers?: unknown }
    const iceServers = IceServer.array().min(1).safeParse(payload.iceServers)
    if (!iceServers.success) return { status: 502 as const, body: { error: 'Invalid TURN credentials response' } }

    return {
      status: 200 as const,
      body: Credentials.parse({ iceServers: iceServers.data, expiresAt: now() + dependencies.credentialTtlSeconds * 1000 }),
    }
  } catch {
    return { status: 502 as const, body: { error: 'TURN credentials unavailable' } }
  }
}
