import { errorResponse } from '../../../auth/errors.ts'
import { requireRegistered } from '../../../auth/registration.ts'
import { verifyRequest, type ReplayGuard } from '../../../auth/request-auth.ts'
import { NAV_PLACE_ID_MAX, NAV_TILE_MAX_ZOOM, NavDirections, NavLocation, NavPlace, NavSearchResult, NavSuggestion, type NavRoute } from '../../../schema/api.ts'
import type { Env } from '../env.ts'
import { checkIpLimit, checkLimit, type RateLimiter } from '../ip-limit.ts'
import { checkDailyQuota } from '../quota.ts'

type Dependencies = Pick<Env, 'MAPBOX_API_TOKEN' | 'REGISTRY' | 'NAV_RATE_LIMITER' | 'MAP_RATE_LIMITER' | 'LOCATE_RATE_LIMITER' | 'DEVICE_SEARCH_LIMITER' | 'DEVICE_DIRECTIONS_LIMITER' | 'DEVICE_MAP_LIMITER'> & {
  replay: ReplayGuard
  fetch?: (input: string | URL | Request, init?: RequestInit) => Promise<Response>
  now?: number
}

const MAPBOX = 'https://api.mapbox.com'
const SECRET_CACHE_TTL_MS = 5 * 60_000
let cachedMapboxToken: { value: string; expiresAt: number } | undefined

async function getMapboxToken(secret: Env['MAPBOX_API_TOKEN'] | undefined, now: number): Promise<string> {
  if (!secret) return ''
  if (cachedMapboxToken && cachedMapboxToken.expiresAt > now) return cachedMapboxToken.value
  const value = await secret.get()
  if (value) cachedMapboxToken = { value, expiresAt: now + SECRET_CACHE_TTL_MS }
  return value
}
const number = '-?\\d{1,3}(?:\\.\\d{1,17})?'
const POINT = new RegExp(`^(${number}),(${number})$`)
const SESSION = /^[\w-]{16,64}$/
const LANGUAGE = /^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,4})?$/
const PLACE = new RegExp(`^/v1/nav/places/([A-Za-z0-9._=-]{1,${NAV_PLACE_ID_MAX}})$`)

type Target = { url: URL; kind: 'search' | 'place' | 'directions' | 'tile' }

/** A longitude,latitude pair, or undefined. */
const point = (value: string | null) => {
  const match = value === null ? null : POINT.exec(value)
  if (!match) return undefined
  const [longitude, latitude] = [Number(match[1]), Number(match[2])]
  return Math.abs(longitude) <= 180 && Math.abs(latitude) <= 85 ? `${longitude},${latitude}` : undefined
}

/** Maps an Asius navigation request to the provider request. Undefined for an invalid request. */
export function providerRequest(url: URL): Target | undefined {
  const query = url.searchParams
  const allowed = (names: string[]) => [...query.keys()].every((name) => names.includes(name)) && [...query.values()].every((value) => value.length <= 512)
  const path = url.pathname
  if (path === '/v1/nav/search') {
    const q = query.get('q') ?? ''
    const limit = query.get('limit') ?? '6'
    const language = query.get('language')
    const near = query.get('near')
    if (!allowed(['q', 'session', 'limit', 'language', 'near']) || !q.trim() || q.length > 256 || !SESSION.test(query.get('session') ?? '')) return
    if (!/^(?:[1-9]|10)$/.test(limit) || (language !== null && !LANGUAGE.test(language)) || (near !== null && !point(near))) return
    const target = new URL(`${MAPBOX}/search/searchbox/v1/suggest`)
    target.search = new URLSearchParams({ q, session_token: query.get('session')!, limit, ...(language ? { language } : {}), ...(near ? { proximity: point(near)! } : {}) }).toString()
    return { url: target, kind: 'search' }
  }
  const place = PLACE.exec(path)
  if (place) {
    if (!allowed(['session']) || !SESSION.test(query.get('session') ?? '')) return
    const target = new URL(`${MAPBOX}/search/searchbox/v1/retrieve/${place[1]}`)
    target.searchParams.set('session_token', query.get('session')!)
    return { url: target, kind: 'place' }
  }
  if (path === '/v1/nav/directions') {
    const from = point(query.get('from'))
    const to = point(query.get('to'))
    const bearing = query.get('bearing')
    const alternatives = query.get('alternatives') ?? 'false'
    const language = query.get('language')
    if (!allowed(['from', 'to', 'bearing', 'alternatives', 'language']) || !from || !to || !['true', 'false'].includes(alternatives)) return
    if ((bearing !== null && !(/^\d{1,3}$/.test(bearing) && Number(bearing) < 360)) || (language !== null && !LANGUAGE.test(language))) return
    const target = new URL(`${MAPBOX}/directions/v5/mapbox/driving-traffic/${from};${to}`)
    target.search = new URLSearchParams({
      geometries: 'geojson',
      overview: 'full',
      steps: 'true',
      banner_instructions: 'true',
      annotations: 'maxspeed',
      alternatives,
      ...(language ? { language } : {}),
      ...(bearing !== null ? { bearings: `${bearing},90;` } : {}),
    }).toString()
    return { url: target, kind: 'directions' }
  }
  const tile = /^\/v1\/nav\/tiles\/(\d{1,2})\/(\d{1,7})\/(\d{1,7})\.pbf$/.exec(path)
  if (tile) {
    const [z, x, y] = tile.slice(1).map(Number)
    if ([...query.keys()].length || z > NAV_TILE_MAX_ZOOM || x >= 2 ** z || y >= 2 ** z) return
    return { url: new URL(`${MAPBOX}/v4/mapbox.mapbox-streets-v8/${z}/${x}/${y}.vector.pbf`), kind: 'tile' }
  }
}

type MapboxText = { text?: unknown; type?: unknown; modifier?: unknown }
const text = (value: unknown) => (typeof value === 'string' ? value : '')
const optional = (value: unknown) => (typeof value === 'string' && value ? value : undefined)
const bannerText = (value: MapboxText | null | undefined) => (value ? { text: text(value.text), type: optional(value.type), modifier: optional(value.modifier) } : null)

/** The Asius response shape. Only these fields reach clients; a provider change maps here. */
export function mapResponse(kind: Target['kind'], body: any): unknown {
  if (kind === 'search') {
    // One provider item that does not fit the schema must not fail the whole search: skip it and log why.
    const suggestions = (Array.isArray(body?.suggestions) ? body.suggestions : []).slice(0, 10).flatMap((item: any) => {
      const parsed = NavSuggestion.safeParse({ id: text(item?.mapbox_id), name: text(item?.name), address: text(item?.full_address) || text(item?.place_formatted) })
      if (parsed.success) return [parsed.data]
      console.warn('navigation.suggestion_skipped', JSON.stringify({ type: text(item?.feature_type), idLength: text(item?.mapbox_id).length, issues: parsed.error.issues.map((issue) => `${issue.path.join('.')}:${issue.code}`) }))
      return []
    })
    return NavSearchResult.parse({ suggestions })
  }
  if (kind === 'place') {
    const feature = body?.features?.[0]
    const [longitude, latitude] = feature?.geometry?.coordinates ?? []
    const properties = feature?.properties ?? {}
    return NavPlace.parse({ id: text(properties.mapbox_id), name: text(properties.name), address: text(properties.full_address) || text(properties.place_formatted), latitude, longitude })
  }
  const routes = (Array.isArray(body?.routes) ? body.routes : []).slice(0, 3).map(
    (route: any): NavRoute => ({
      distance: route.distance,
      duration: route.duration,
      geometry: { coordinates: route.geometry?.coordinates ?? [] },
      legs: (route.legs ?? []).map((leg: any) => ({
        steps: (leg.steps ?? []).map((step: any) => ({
          distance: step.distance,
          duration: step.duration,
          name: text(step.name),
          geometry: { coordinates: step.geometry?.coordinates ?? [] },
          maneuver: { type: text(step.maneuver?.type), modifier: optional(step.maneuver?.modifier), instruction: text(step.maneuver?.instruction), location: step.maneuver?.location },
          bannerInstructions: (step.bannerInstructions ?? []).map((banner: any) => ({ distanceAlongGeometry: banner.distanceAlongGeometry, primary: bannerText(banner.primary)!, secondary: bannerText(banner.secondary) })),
        })),
        maxspeed: (leg.annotation?.maxspeed ?? []).map((entry: any) =>
          typeof entry?.speed === 'number' ? Math.round((entry.unit === 'mph' ? entry.speed * 1.609344 : entry.speed) * 10) / 10 : null,
        ),
      })),
    }),
  )
  return NavDirections.parse({ routes })
}

// Coarse location of the caller's network from Cloudflare, about 1 km. The app uses it only
// to center an empty map before any device position exists. It never reaches a device.
async function networkLocation(request: Request, dependencies: Dependencies): Promise<Response> {
  const limited = await checkIpLimit(request, dependencies.LOCATE_RATE_LIMITER, 'locate')
  if (limited) return limited
  const cf = (request as Request & { cf?: { latitude?: unknown; longitude?: unknown } }).cf
  const coordinate = (value: unknown) => (typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN)
  const latitude = coordinate(cf?.latitude)
  const longitude = coordinate(cf?.longitude)
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude) || Math.abs(latitude) > 90 || Math.abs(longitude) > 180 || (latitude === 0 && longitude === 0)) return errorResponse('not_found', 'Location unavailable')
  const round = (value: number) => Math.round(value * 100) / 100
  return Response.json(NavLocation.parse({ latitude: round(latitude), longitude: round(longitude) }), { headers: { 'cache-control': 'private, no-store' } })
}

export async function navigationRequest(request: Request, dependencies: Dependencies): Promise<Response> {
  if (request.method !== 'GET') return errorResponse('method_not_allowed', 'Method not allowed')
  const url = new URL(request.url)
  if (url.pathname === '/v1/nav/locate') return networkLocation(request, dependencies)
  const target = providerRequest(url)
  if (!target) return /^\/v1\/nav\/(search|places\/[^/]+|directions|tiles\/.+)$/.test(url.pathname) ? errorResponse('bad_request', 'Invalid navigation request') : errorResponse('not_found', 'Not found')
  const tile = target.kind === 'tile'
  const ipLimited = await checkIpLimit(request, tile ? dependencies.MAP_RATE_LIMITER : dependencies.NAV_RATE_LIMITER, tile ? 'tiles' : 'routing')
  if (ipLimited) return ipLimited
  const claims = await verifyRequest(request, new Uint8Array(), {
    audience: url.origin,
    replay: dependencies.replay,
    now: dependencies.now,
    authorize: (verified) => requireRegistered(dependencies.REGISTRY, verified.identity),
  })
  const limiter: RateLimiter = tile ? dependencies.DEVICE_MAP_LIMITER : target.kind === 'directions' ? dependencies.DEVICE_DIRECTIONS_LIMITER : dependencies.DEVICE_SEARCH_LIMITER
  const deviceLimited = await checkLimit(limiter, `${target.kind}:${claims.identity}`)
  if (deviceLimited) return deviceLimited
  const [dailyLimited, providerToken] = await Promise.all([
    checkDailyQuota(dependencies.REGISTRY, `nav:${target.kind}`, dependencies.now),
    getMapboxToken(dependencies.MAPBOX_API_TOKEN, dependencies.now ?? Date.now()),
  ])
  if (dailyLimited) return dailyLimited
  if (!providerToken) return errorResponse('unavailable', 'Navigation is not configured')
  target.url.searchParams.set('access_token', providerToken)
  let upstream: Response
  try {
    upstream = await (dependencies.fetch ?? fetch)(target.url, { redirect: 'manual', signal: AbortSignal.timeout(15000) })
  } catch {
    return errorResponse('upstream_failed', 'Navigation provider unavailable')
  }
  // Absent tiles are empty. Never forward provider error text, headers, or token-bearing URLs.
  if (tile && (upstream.status === 204 || upstream.status === 404)) return new Response(null, { status: 204, headers: { 'cache-control': 'private, max-age=3600' } })
  if (!upstream.ok) {
    console.warn('navigation.provider_failed', upstream.status)
    return upstream.status === 429 ? errorResponse('rate_limited', 'Navigation is busy. Try again shortly.', { retryAfter: 30 }) : errorResponse('upstream_failed', 'Navigation provider unavailable')
  }
  if (tile) return new Response(upstream.body, { headers: { 'content-type': 'application/vnd.mapbox-vector-tile', 'cache-control': 'private, max-age=3600' } })
  try {
    return Response.json(mapResponse(target.kind, await upstream.json()), { headers: { 'cache-control': 'no-store' } })
  } catch {
    return errorResponse('upstream_failed', 'Invalid navigation response')
  }
}
