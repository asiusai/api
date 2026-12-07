import { readLimitedBody } from './body.ts'
import type { Env } from './env.ts'
import { navigationRequest } from './routes/navigation.ts'
import { orbitsRequest } from './routes/orbits.ts'
import { turnRequest } from './routes/turn.ts'

class RequestTooLarge extends Error {}

const bodyLimit = 16 * 1024
const withLimitedBody = async (request: Request, limit: number) => {
  if (!request.body) return request
  const body = await readLimitedBody(request, limit)
  if (!body) throw new RequestTooLarge()
  return new Request(request, { body, duplex: 'half' } as RequestInit & { duplex: 'half' })
}

// Origins are unrestricted. Authentication is enforced by each protected route.
const corsHeaders = (origin: string, requestedHeaders = '') => ({
  'access-control-allow-origin': origin || '*',
  'access-control-allow-credentials': 'true',
  'access-control-allow-methods': 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS',
  'access-control-allow-headers': requestedHeaders || 'authorization, content-type',
  'access-control-expose-headers': 'content-range, retry-after',
  'access-control-max-age': '86400',
  vary: 'Origin, Access-Control-Request-Headers',
})

const jsonError = (error: string, status: number, requestId: string, origin?: string) =>
  Response.json({ error, requestId }, { status, headers: { 'cache-control': 'no-store', 'x-request-id': requestId, ...(origin ? corsHeaders(origin) : {}) } })

export const handleRequest = async (request: Request, env: Env) => {
  const requestId = crypto.randomUUID()
  const url = new URL(request.url)
  const routePathname = url.pathname
  const origin = request.headers.get('origin') ?? ''
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders(origin, request.headers.get('access-control-request-headers') ?? '') })
  }
  const route = routePathname.startsWith('/v1/nav/') ? navigationRequest : routePathname === '/v1/turn/credentials' ? turnRequest : routePathname === '/v1/gnss/orbits' ? orbitsRequest : undefined
  if (!route) return jsonError('Not found', 404, requestId, origin)

  try {
    const limitedRequest = await withLimitedBody(request, bodyLimit)
    const response = await route(limitedRequest, env)
    const headers = new Headers(response.headers)
    if (!headers.has('cache-control')) headers.set('cache-control', 'no-store')
    headers.set('x-content-type-options', 'nosniff')
    headers.set('x-request-id', requestId)
    if (origin) for (const [name, value] of Object.entries(corsHeaders(origin))) headers.set(name, value)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  } catch (error) {
    if (error instanceof RequestTooLarge) return jsonError('Request too large', 413, requestId, origin)
    if (error instanceof SyntaxError) return jsonError('Invalid JSON', 400, requestId, origin)
    console.error(error)
    return jsonError('Internal server error', 500, requestId, origin)
  }
}
