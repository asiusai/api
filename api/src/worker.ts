import { errorResponse, toErrorResponse, withRequestId } from '../../auth/errors.ts'
import { durableReplayGuard } from '../../auth/replay.ts'
import { GNSS_EPHEMERIS_PATH } from '../../schema/api.ts'
import type { Env } from './env.ts'
import { deviceRequest } from './registration.ts'
import { isRelayPath, relayRequest } from './relay.ts'
import { navigationRequest } from './routes/navigation.ts'
import { orbitsRequest } from './routes/orbits.ts'
import { turnRequest } from './routes/turn.ts'
export { Peer } from './relay.ts'
export { DeviceRegistry } from './registration.ts'
export { RequestNonces } from '../../auth/replay.ts'

// No cookies: any origin may call, without credentials. Each protected route checks a request signature.
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type, asius-turnstile-token',
  'access-control-expose-headers': 'retry-after, x-request-id',
  'access-control-max-age': '86400',
}

async function route(request: Request, env: Env) {
  const { pathname } = new URL(request.url)
  if (request.method === 'OPTIONS') return new Response(null, { status: 204 })
  if (pathname === '/health') return Response.json({ service: 'asius-api', version: env.CF_VERSION_METADATA?.id ?? 'dev', status: 'ok' })
  if (isRelayPath(pathname)) return relayRequest(request, env)
  const replay = durableReplayGuard(env.NONCES)
  if (pathname.startsWith('/v1/registration/') || pathname.startsWith('/v1/devices/')) return deviceRequest(request, env, replay)
  if (pathname.startsWith('/v1/nav/')) return navigationRequest(request, { ...env, replay })
  if (pathname === '/v1/turn/credentials') return turnRequest(request, { ...env, replay })
  if (pathname === GNSS_EPHEMERIS_PATH) return orbitsRequest(request, env)
  return errorResponse('not_found', 'Not found')
}

// The API Worker serves device rooms, registration, storage pointers, navigation, TURN, and GNSS data on api.asius.ai.
export default {
  async fetch(request: Request, env: Env) {
    const requestId = crypto.randomUUID()
    let response: Response
    try {
      response = await route(request, env)
    } catch (error) {
      response = toErrorResponse(error)
    }
    if (response.status === 101) return response
    const headers = new Headers(withRequestId(response, requestId).headers)
    for (const [name, value] of Object.entries(CORS)) headers.set(name, value)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  },
}
