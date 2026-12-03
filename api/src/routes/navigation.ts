import { deviceRegistered } from '../../../auth/registration.ts'
import type { Env } from '../env.ts'
import { checkIpLimit } from '../ip-limit.ts'
import { requestIdentity } from '../request-auth.ts'
import { standardMapResource } from './map-resources.ts'

type Dependencies = Pick<Env, 'MAPBOX_API_TOKEN' | 'REGISTRY' | 'NAV_RATE_LIMITER' | 'MAP_RATE_LIMITER' | 'DEVICE_SEARCH_LIMITER' | 'DEVICE_DIRECTIONS_LIMITER' | 'DEVICE_MAP_LIMITER'> & {
  fetch?: (input: string | URL | Request, init?: RequestInit) => Promise<Response>
}
const failure = (error: string, status: number) => Response.json({ error }, { status, headers: { 'cache-control': 'no-store', ...(status === 429 ? { 'retry-after': '60' } : {}) } })
const coordinate = '-?\\d+(?:\\.\\d+)?'
const directions = new RegExp(`^/directions/v5/mapbox/driving-traffic/(${coordinate}),(${coordinate});(${coordinate}),(${coordinate})$`)

export function mapboxRequest(url: URL): { url: URL; tile: boolean; json: boolean } | undefined {
  const path = url.pathname.slice('/v1/nav'.length)
  let target: string
  let allowed: string[]
  let tile = false
  let json = true
  const route = path.match(directions)
  const raster = path.match(/^\/maps\/styles\/v1\/mapbox\/(dark-v11|streets-v12)\/tiles\/512\/(\d+)\/(\d+)\/(\d+)$/)
  const vector = path.match(/^\/maps\/v4\/mapbox\.mapbox-streets-v8\/(\d+)\/(\d+)\/(\d+)\.vector\.pbf$/)
  const resource = path.startsWith('/maps/') ? standardMapResource(path.slice('/maps'.length)) : undefined
  if (path === '/search/searchbox/v1/suggest' || /^\/search\/searchbox\/v1\/retrieve\/[a-zA-Z0-9._%=-]{1,512}$/.test(path)) {
    target = path
    allowed = ['q', 'session_token', 'proximity', 'limit', 'language']
    if (path.endsWith('/suggest') && (!url.searchParams.get('q') || url.searchParams.get('q')!.length > 256)) return
    if (!/^[\w-]{16,64}$/.test(url.searchParams.get('session_token') ?? '')) return
    const limit = url.searchParams.get('limit')
    if (limit && (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > 10)) return
  } else if (path === '/search/searchbox/v1/reverse') {
    target = path
    allowed = ['latitude', 'longitude', 'types', 'limit']
    for (const [name, maximum] of [
      ['latitude', 90],
      ['longitude', 180],
    ] as const) {
      const value = url.searchParams.get(name) ?? ''
      if (!new RegExp(`^${coordinate}$`).test(value) || Math.abs(Number(value)) > maximum) return
    }
    if (url.searchParams.get('types') !== 'place' || url.searchParams.get('limit') !== '1') return
  } else if (route) {
    if ([1, 3].some((index) => Math.abs(Number(route[index])) > 180 || Math.abs(Number(route[index + 1])) > 85)) return
    target = path
    allowed = ['geometries', 'overview', 'steps', 'banner_instructions', 'alternatives', 'language', 'bearings']
    if (url.searchParams.get('geometries') !== 'geojson') return
  } else if (raster || vector) {
    const indices = raster ? raster.slice(2) : vector!.slice(1)
    const [zoom, x, y] = indices.map(Number)
    if (zoom > (raster ? 19 : 16) || x >= 2 ** zoom || y >= 2 ** zoom) return
    target = path.slice('/maps'.length)
    allowed = []
    tile = true
    json = false
  } else if (resource) {
    target = path.slice('/maps'.length)
    allowed = resource.allowed
    tile = true
    json = resource.json
  } else return
  const upstream = new URL(`https://api.mapbox.com${target}`)
  for (const [key, value] of url.searchParams) {
    if (!allowed.includes(key) || value.length > 512 || upstream.searchParams.has(key)) return
    upstream.searchParams.set(key, value)
  }
  if (route) {
    upstream.searchParams.set('annotations', 'maxspeed')
    upstream.searchParams.set('overview', 'full')
  }
  return { url: upstream, tile, json }
}

// Coarse location of the caller's network from Cloudflare, about 1 km. The app uses it only
// to center an empty map before any device position exists. It never reaches a device.
async function networkLocation(request: Request, dependencies: Dependencies): Promise<Response> {
  const limited = await checkIpLimit(request, dependencies.NAV_RATE_LIMITER, 'locate')
  if (limited) return failure(limited === 429 ? 'Too many navigation requests. Try again shortly.' : 'Navigation temporarily unavailable', limited)
  const cf = (request as Request & { cf?: { latitude?: unknown; longitude?: unknown } }).cf
  const coordinate = (value: unknown) => typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN
  const latitude = coordinate(cf?.latitude)
  const longitude = coordinate(cf?.longitude)
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude) || Math.abs(latitude) > 90 || Math.abs(longitude) > 180 || (latitude === 0 && longitude === 0)) return failure('Location unavailable', 404)
  const round = (value: number) => Math.round(value * 100) / 100
  return Response.json({ latitude: round(latitude), longitude: round(longitude) }, { headers: { 'cache-control': 'private, no-store' } })
}

export async function navigationRequest(request: Request, dependencies: Dependencies): Promise<Response> {
  if (request.method !== 'GET') return failure('Method not allowed', 405)
  const url = new URL(request.url)
  if (url.pathname === '/v1/nav/locate') return networkLocation(request, dependencies)
  const target = mapboxRequest(url)
  if (!target) return failure('Invalid navigation request', 400)
  const range = request.headers.get('range')
  if (range && (!target.tile || target.json || !/^bytes=\d{1,12}-\d{0,12}$/.test(range))) return failure('Invalid map range', 400)
  if (!dependencies.MAPBOX_API_TOKEN) return failure('Navigation is not configured', 503)
  const limited = await checkIpLimit(request, target.tile ? dependencies.MAP_RATE_LIMITER : dependencies.NAV_RATE_LIMITER, target.tile ? 'tiles' : 'routing')
  if (limited) return failure(limited === 429 ? 'Too many navigation requests. Try again shortly.' : 'Navigation temporarily unavailable', limited)
  const identity = await requestIdentity(request, 'navigation', 'asius-navigation')
  if (!identity) return failure('Invalid authorization', 401)
  try {
    if (!(await deviceRegistered(dependencies.REGISTRY, identity))) return failure('Device registration required', 403)
    const limiter = target.tile ? dependencies.DEVICE_MAP_LIMITER : target.url.pathname.startsWith('/directions/') ? dependencies.DEVICE_DIRECTIONS_LIMITER : dependencies.DEVICE_SEARCH_LIMITER
    if (!limiter) return failure('Navigation temporarily unavailable', 503)
    if (!(await limiter.limit({ key: identity })).success) return failure('Device navigation limit reached. Try again shortly.', 429)
  } catch {
    return failure('Navigation temporarily unavailable', 503)
  }
  try {
    const providerToken = await dependencies.MAPBOX_API_TOKEN.get()
    if (!providerToken) return failure('Navigation is not configured', 503)
    target.url.searchParams.set('access_token', providerToken)
    const upstream = await (dependencies.fetch ?? fetch)(target.url, { redirect: 'manual', signal: AbortSignal.timeout(15000), ...(range ? { headers: { range } } : {}) })
    if (upstream.status === 204 && target.tile && !target.json) return new Response(null, { status: 204, headers: { 'cache-control': 'private, max-age=3600' } })
    // Sparse 3D/HD tiles use 404 for absent coverage. Let the renderer skip them.
    if (upstream.status === 404 && target.tile && !target.json) return new Response(null, { status: 404, headers: { 'cache-control': 'private, max-age=300' } })
    if (!upstream.ok) {
      console.warn('navigation.provider_failed', upstream.status)
      return failure(upstream.status === 429 ? 'Navigation is busy. Try again shortly.' : 'Navigation provider unavailable', upstream.status === 429 ? 429 : 502)
    }
    const type = upstream.headers.get('content-type') ?? ''
    if (target.json ? !type.includes('application/json') : !/^(image\/|application\/(x-protobuf|vnd\.mapbox-vector-tile|octet-stream)|model\/gltf-binary)/.test(type)) return failure('Invalid navigation response', 502)
    // Forward only data and content type. Never expose upstream error text, headers,
    // redirects, or token-bearing URLs. Search results are not cached.
    // TileJSON can contain token-bearing URLs. Never send the provider token back.
    const body = target.tile && target.json ? (await upstream.text()).replaceAll(providerToken, 'pk.asius-proxy') : upstream.body
    const headers = new Headers({ 'content-type': type, 'cache-control': target.tile ? 'private, max-age=3600' : 'no-store' })
    if (upstream.status === 206 && upstream.headers.has('content-range')) headers.set('content-range', upstream.headers.get('content-range')!)
    return new Response(body, { status: upstream.status, headers })
  } catch (error) {
    console.warn('navigation.request_failed', error instanceof Error ? error.name : 'unknown')
    return failure('Navigation provider unavailable', 502)
  }
}
