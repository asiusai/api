import type { Env } from '../env.ts'
import { issueTurnCredentials } from './turn-service.ts'

const positiveInteger = (value: string, name: string) => {
  const parsed = Number(value)
  if (!Number.isInteger(parsed) || parsed <= 0) throw new Error(`${name} must be a positive integer`)
  return parsed
}

export async function turnRequest(request: Request, env: Env) {
  if (request.method !== 'POST') return Response.json({ error: 'Method not allowed' }, { status: 405, headers: { allow: 'POST, OPTIONS' } })
  if (request.body && (await request.arrayBuffer()).byteLength) return Response.json({ error: 'Request body must be empty' }, { status: 400 })
  const result = await issueTurnCredentials(request, {
    keyId: env.CLOUDFLARE_TURN_KEY_ID,
    key: await env.CLOUDFLARE_TURN_KEY.get(),
    rateLimiter: env.TURN_RATE_LIMITER,
    deviceRateLimiter: env.DEVICE_TURN_LIMITER,
    registry: env.REGISTRY,
    credentialTtlSeconds: positiveInteger(env.TURN_CREDENTIAL_TTL_SECONDS, 'TURN_CREDENTIAL_TTL_SECONDS'),
  })
  return Response.json(result.body, { status: result.status, headers: { 'cache-control': 'no-store', ...(result.status === 429 ? { 'retry-after': '60' } : {}) } })
}
