import { z } from 'zod'
import { Address, decodeJWT, verifyJWT } from '../../auth/helpers.ts'
import type { RegistrationEnv } from './registration.ts'
import type { RelayEnv } from './relay.ts'

// A public route link names only the owner. This pointer tells viewers which storage server holds the route.
export const STORAGE_HOME_PATH = /^\/v1\/devices\/([^/]+)\/storage$/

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

const Proof = z.object({
  type: z.literal('storage-home'),
  aud: z.literal('asius-services'),
  device: Address,
  storage: z.string().max(256),
  iat: z.number().int(),
  exp: z.number().int(),
})

const headers = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, PUT, OPTIONS', 'access-control-allow-headers': 'authorization', 'cache-control': 'no-store' }

export async function storageHomeRequest(request: Request, env: RegistrationEnv & Pick<RelayEnv, 'CONNECTION_LIMITER'>, now = () => Date.now()): Promise<Response> {
  const owner = STORAGE_HOME_PATH.exec(new URL(request.url).pathname)?.[1] ?? ''
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers })
  if (!Address.safeParse(owner).success) return Response.json({ error: 'Invalid device key' }, { status: 400, headers })
  const registry = env.REGISTRY.get(env.REGISTRY.idFromName('devices'))
  if (request.method === 'GET') {
    const response = await registry.fetch(`https://registry/storage/${owner}`)
    return new Response(await response.text(), { status: response.status, headers: { ...headers, 'content-type': 'application/json', ...(response.ok ? { 'cache-control': 'public, max-age=60' } : {}) } })
  }
  if (request.method !== 'PUT') return Response.json({ error: 'Method not allowed' }, { status: 405, headers })
  const ip = request.headers.get('CF-Connecting-IP')
  if (!ip || !(await env.CONNECTION_LIMITER.limit({ key: ip })).success) return Response.json({ error: 'Too many requests' }, { status: 429, headers: { ...headers, 'retry-after': '60' } })
  const token = /^Bearer ([A-Za-z0-9_.-]{1,16384})$/.exec(request.headers.get('authorization') ?? '')?.[1]
  const claimed = Proof.safeParse(token ? decodeJWT(token) : undefined)
  const proof = claimed.success && claimed.data.device === owner ? Proof.safeParse(await verifyJWT(token!, owner)) : undefined
  const seconds = Math.floor(now() / 1000)
  const storage = proof?.success ? storageOrigin(proof.data.storage) : undefined
  if (!proof?.success || storage === undefined || proof.data.iat > seconds + 30 || proof.data.iat < seconds - 300 || proof.data.exp <= seconds || proof.data.exp > proof.data.iat + 300) {
    return Response.json({ error: 'Invalid or expired device proof' }, { status: 401, headers })
  }
  const response = await registry.fetch(`https://registry/storage/${owner}`, { method: 'PUT', body: JSON.stringify({ storage, issuedAt: proof.data.iat }) })
  return new Response(await response.text(), { status: response.status, headers: { ...headers, 'content-type': 'application/json' } })
}
