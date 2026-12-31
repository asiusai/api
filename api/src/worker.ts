import { OpenAPIHono, createRoute, z } from '@hono/zod-openapi'
import { errorResponse, toErrorResponse, withRequestId } from '../../auth/errors.ts'
import { durableReplayGuard } from '../../auth/replay.ts'
import { Address } from '../../schema/address.ts'
import {
  DeviceRegistration,
  GNSS_EPHEMERIS_CONTENT_TYPE,
  GNSS_EPHEMERIS_PATH,
  Health,
  NavDirections,
  NavLocation,
  NavPlace,
  NavSearchResult,
  RegistrationConfig,
  RegistrationRequest,
  RegistrationStatus,
  StorageHome,
  StorageHomeWrite,
  TurnCredentials,
} from '../../schema/api.ts'
import { ASIUS_SIGNATURE_SECURITY, errorResponses, jsonContent, registerAsiusSecurity, registerRoute } from '../../schema/openapi.ts'
import type { Env } from './env.ts'
import { faviconIcoResponse, iconSvgResponse } from './mcp/icon.ts'
import { deviceRequest } from './registration.ts'
import { relayRequest } from './relay.ts'
import { navigationRequest } from './routes/navigation.ts'
import { orbitsRequest } from './routes/orbits.ts'
import { turnRequest } from './routes/turn.ts'
export { Peer } from './relay.ts'
export { DeviceRegistry } from './registration.ts'
export { RequestNonces } from '../../auth/replay.ts'
export { OAuthStore } from './mcp/oauth-store.ts'

// No cookies: any origin may call, without credentials. Each protected route checks a signature or Bearer token.
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'access-control-allow-headers': 'authorization, content-type, asius-turnstile-token, mcp-session-id, mcp-protocol-version',
  'access-control-expose-headers': 'retry-after, x-request-id, mcp-session-id, www-authenticate',
  'access-control-max-age': '86400',
}
const CORS_ENTRIES: ReadonlyArray<readonly [string, string]> = Object.entries(CORS)

export const API_OPENAPI_INFO = {
  openapi: '3.1.0',
  info: {
    title: 'Asius API',
    version: '1.0.0',
    description: 'Relay rooms, device registration, storage pointers, TURN credentials, navigation proxy, and GNSS broadcast orbits on api.asius.ai.',
  },
  servers: [{ url: 'https://api.asius.ai', description: 'Production' }],
}

const AddressParam = z.object({ address: Address.describe('Device identity address') })
const DeviceRelayParams = z.object({
  address: Address.describe('Device identity address'),
  identity: Address.describe('Caller identity address'),
})
const PairingParams = z.object({
  session: Address.describe('One-time pairing session address'),
  identity: Address.describe('Caller identity address'),
})

const healthRoute = createRoute({
  method: 'get',
  path: '/health',
  tags: ['System'],
  summary: 'Service health',
  description: 'Returns service name, deployed version identifier, and status.',
  responses: { 200: jsonContent(Health, 'Service is healthy') },
})

const registrationConfigRoute = createRoute({
  method: 'get',
  path: '/v1/registration/config',
  tags: ['Registration'],
  summary: 'Registration configuration',
  description: 'Returns whether registration is enabled (Turnstile is configured) and the current Asius terms version and URL.',
  responses: { 200: jsonContent(RegistrationConfig, 'Registration configuration') },
})

const registrationVerifyRoute = createRoute({
  method: 'get',
  path: '/v1/registration/verify',
  tags: ['Registration'],
  summary: 'Registration verification frame',
  description:
    'An HTML page for an iframe with the Cloudflare Turnstile widget for one device. It posts `{ type: "asius-verification", device, token }` to its parent window. An empty token means expired or failed.',
  request: { query: z.object({ device: z.string() }) },
  responses: { 200: { description: 'Verification page', content: { 'text/html': { schema: z.string() } } }, ...errorResponses(400, 503) },
})

const getRegistrationRoute = createRoute({
  method: 'get',
  path: '/v1/devices/{address}/registration',
  tags: ['Registration'],
  summary: 'Check device registration',
  description: 'Returns whether a device address is registered with Asius services.',
  request: { params: AddressParam },
  responses: { 200: jsonContent(RegistrationStatus, 'Registration state'), ...errorResponses(400, 429, 503) },
})

const postRegistrationRoute = createRoute({
  method: 'post',
  path: '/v1/devices/{address}/registration',
  tags: ['Registration'],
  summary: 'Register a device',
  description:
    'Registers a device using a device-signed request with the accepted terms version. A new registration needs a Cloudflare Turnstile token (action `register-device`, cData = device address) from `/v1/registration/verify` in the `asius-turnstile-token` header. Idempotent on retry: a registered device needs no token.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    params: AddressParam,
    headers: z.object({ 'asius-turnstile-token': z.string().max(2048).optional() }),
    body: { required: true, content: { 'application/json': { schema: RegistrationRequest } } },
  },
  responses: {
    200: jsonContent(DeviceRegistration, 'Device already registered'),
    201: jsonContent(DeviceRegistration, 'Device newly registered'),
    ...errorResponses(400, 401, 403, 413, 429, 503),
  },
})

const getStorageHomeRoute = createRoute({
  method: 'get',
  path: '/v1/devices/{address}/storage',
  tags: ['Storage pointer'],
  summary: 'Get device storage server',
  description: 'Returns the HTTPS origin of the storage server holding the device recordings, or an empty string if storage is disabled.',
  request: { params: AddressParam },
  responses: { 200: jsonContent(StorageHome, 'Storage server pointer'), ...errorResponses(400, 404, 429, 503) },
})

const putStorageHomeRoute = createRoute({
  method: 'put',
  path: '/v1/devices/{address}/storage',
  tags: ['Storage pointer'],
  summary: 'Set device storage server',
  description: 'Sets or clears the HTTPS storage origin for a device. Must be signed by the device itself; newer signature timestamps win.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    params: AddressParam,
    body: { required: true, content: { 'application/json': { schema: StorageHomeWrite } } },
  },
  responses: { 200: jsonContent(StorageHome, 'Updated storage server pointer'), ...errorResponses(400, 401, 403, 409, 413, 429, 503) },
})

const turnCredentialsRoute = createRoute({
  method: 'post',
  path: '/v1/turn/credentials',
  tags: ['Live video'],
  summary: 'Issue TURN credentials',
  description: 'Issues short-lived WebRTC ICE/TURN server credentials for live video. Must be signed by a registered device with an empty body.',
  security: ASIUS_SIGNATURE_SECURITY,
  responses: { 200: jsonContent(TurnCredentials, 'Short-lived ICE servers'), ...errorResponses(400, 401, 403, 429, 502, 503) },
})

const gnssOrbitsRoute = createRoute({
  method: 'get',
  path: GNSS_EPHEMERIS_PATH,
  tags: ['GNSS'],
  summary: 'GPS broadcast ephemerides',
  description: 'Returns current GPS broadcast ephemerides from public BKG IGS data as concatenated 76-byte UBX-MGA-GPS-EPH binary messages. No signature required.',
  responses: {
    200: {
      description: 'Concatenated 76-byte UBX-MGA-GPS-EPH messages',
      content: { [GNSS_EPHEMERIS_CONTENT_TYPE]: { schema: z.string().openapi({ format: 'binary' }) } },
    },
    ...errorResponses(429, 502, 503),
  },
})

const navLocateRoute = createRoute({
  method: 'get',
  path: '/v1/nav/locate',
  tags: ['Navigation'],
  summary: 'Coarse network location',
  description: 'Returns coarse caller coordinates (~1 km precision) from the edge network to center an empty map. No signature required.',
  responses: { 200: jsonContent(NavLocation, 'Approximate latitude and longitude'), ...errorResponses(404, 429) },
})

const navSearchRoute = createRoute({
  method: 'get',
  path: '/v1/nav/search',
  tags: ['Navigation'],
  summary: 'Search places',
  description: 'Searches places for navigation autocomplete. Signed by a registered device.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    query: z.object({
      q: z.string().min(1).describe('Search query'),
      session: z.string().min(16).max(64).describe('Session token grouping search and place retrieval'),
      limit: z.string().optional().describe('Maximum suggestions (1..10)'),
      language: z.string().optional().describe('BCP-47 language tag'),
      near: z.string().optional().describe('Proximity bias as `<lon>,<lat>`'),
    }),
  },
  responses: { 200: jsonContent(NavSearchResult, 'Place suggestions'), ...errorResponses(400, 401, 403, 429, 502, 503) },
})

const navPlaceRoute = createRoute({
  method: 'get',
  path: '/v1/nav/places/{id}',
  tags: ['Navigation'],
  summary: 'Retrieve place coordinates',
  description: 'Resolves a suggestion ID from `/v1/nav/search` into coordinates and address details. Signed by a registered device.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    params: z.object({ id: z.string().min(1).describe('Place suggestion ID') }),
    query: z.object({ session: z.string().min(16).max(64).describe('Same session token used in `/v1/nav/search`') }),
  },
  responses: { 200: jsonContent(NavPlace, 'Resolved place'), ...errorResponses(400, 401, 403, 429, 502, 503) },
})

const navDirectionsRoute = createRoute({
  method: 'get',
  path: '/v1/nav/directions',
  tags: ['Navigation'],
  summary: 'Get driving directions',
  description: 'Computes up to 3 routes with turn-by-turn steps, banner instructions, geometry, and per-segment speed limits. Signed by a registered device.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    query: z.object({
      from: z.string().describe('Origin as `<lon>,<lat>`'),
      to: z.string().describe('Destination as `<lon>,<lat>`'),
      bearing: z.string().optional().describe('Initial heading in degrees (0..360)'),
      alternatives: z.string().optional().describe('`true` to request alternative routes'),
      language: z.string().optional().describe('BCP-47 language tag'),
    }),
  },
  responses: { 200: jsonContent(NavDirections, 'Driving routes'), ...errorResponses(400, 401, 403, 429, 502, 503) },
})

const navTilesRoute = createRoute({
  method: 'get',
  path: '/v1/nav/tiles/{z}/{x}/{y}.pbf',
  tags: ['Navigation'],
  summary: 'Fetch street vector tile',
  description: 'Returns one Mapbox Vector Tile (zoom 0..16), or HTTP 204 when the tile has no coverage. Signed by a registered device.',
  security: ASIUS_SIGNATURE_SECURITY,
  request: {
    params: z.object({
      z: z.string().describe('Zoom level (0..16)'),
      x: z.string().describe('Tile X coordinate'),
      y: z.string().describe('Tile Y coordinate'),
    }),
  },
  responses: {
    200: {
      description: 'Vector tile payload',
      content: { 'application/vnd.mapbox-vector-tile': { schema: z.string().openapi({ format: 'binary' }) } },
    },
    204: { description: 'Empty tile (no coverage)' },
    ...errorResponses(400, 401, 403, 429, 502, 503),
  },
})

const relayRoomRoute = createRoute({
  method: 'get',
  path: '/v1/devices/{address}/relay/{identity}',
  tags: ['Relay'],
  summary: 'Join device relay (WebSocket)',
  description: 'Upgrades to a WebSocket relay between a device (`address`) and a peer (`identity`). Peers authenticate a challenge and encrypt messages end to end.',
  request: { params: DeviceRelayParams },
  responses: {
    101: { description: 'Switching Protocols (WebSocket established)' },
    ...errorResponses(400, 426, 429, 503),
  },
})

const relayHandoffRoute = createRoute({
  method: 'get',
  path: '/v1/pairing/{session}/{identity}',
  tags: ['Relay'],
  summary: 'Join pairing session (WebSocket)',
  description: 'Upgrades to a short-lived WebSocket room for QR pairing handoff between apps.',
  request: { params: PairingParams },
  responses: {
    101: { description: 'Switching Protocols (WebSocket established)' },
    ...errorResponses(400, 426, 429, 503),
  },
})

export function createApiApp() {
  const app = new OpenAPIHono<{ Bindings: Env }>()
  registerAsiusSecurity(app)

  app.options('*', () => new Response(null, { status: 204 }))

  registerRoute(app, healthRoute, (c) => Response.json({ service: 'asius-api', version: c.env?.CF_VERSION_METADATA?.id ?? 'dev', status: 'ok' }))
  app.doc31('/openapi.json', API_OPENAPI_INFO)

  const handleDevice = (c: { req: { raw: Request }; env: Env }) => deviceRequest(c.req.raw, c.env, durableReplayGuard(c.env.NONCES))
  const handleNav = (c: { req: { raw: Request }; env: Env }) => navigationRequest(c.req.raw, { ...c.env, replay: durableReplayGuard(c.env.NONCES) })
  const handleTurn = (c: { req: { raw: Request }; env: Env }) => turnRequest(c.req.raw, { ...c.env, replay: durableReplayGuard(c.env.NONCES) })
  const handleOrbits = (c: { req: { raw: Request }; env: Env }) => orbitsRequest(c.req.raw, c.env)
  const handleRelay = (c: { req: { raw: Request }; env: Env }) => relayRequest(c.req.raw, c.env)

  registerRoute(app, registrationConfigRoute, handleDevice)
  registerRoute(app, registrationVerifyRoute, handleDevice)
  registerRoute(app, getRegistrationRoute, handleDevice)
  registerRoute(app, postRegistrationRoute, handleDevice)
  registerRoute(app, getStorageHomeRoute, handleDevice)
  registerRoute(app, putStorageHomeRoute, handleDevice)
  registerRoute(app, turnCredentialsRoute, handleTurn)
  registerRoute(app, gnssOrbitsRoute, handleOrbits)
  registerRoute(app, navLocateRoute, handleNav)
  registerRoute(app, navSearchRoute, handleNav)
  registerRoute(app, navPlaceRoute, handleNav)
  registerRoute(app, navDirectionsRoute, handleNav)
  registerRoute(app, navTilesRoute, handleNav, '/v1/nav/tiles/:z/:x/:tile')
  registerRoute(app, relayRoomRoute, handleRelay)
  registerRoute(app, relayHandoffRoute, handleRelay)

  // MCP OAuth 2.1 discovery, authorization bridge, and Streamable HTTP endpoint (lazy-loaded so non-MCP cold starts skip MCP modules).
  app.get('/icon.svg', () => iconSvgResponse())
  app.get('/favicon.svg', () => iconSvgResponse())
  app.get('/favicon.ico', () => faviconIcoResponse())
  app.get('/.well-known/oauth-protected-resource', async (c) => (await import('./mcp/oauth.ts')).protectedResourceMetadata(c.req.raw))
  app.get('/.well-known/oauth-protected-resource/mcp', async (c) => (await import('./mcp/oauth.ts')).protectedResourceMetadata(c.req.raw))
  app.get('/.well-known/oauth-authorization-server', async (c) => (await import('./mcp/oauth.ts')).authorizationServerMetadata(c.req.raw))
  app.get('/.well-known/openid-configuration', async (c) => (await import('./mcp/oauth.ts')).authorizationServerMetadata(c.req.raw))
  app.all('/oauth/register', async (c) => (await import('./mcp/oauth.ts')).handleRegister(c.req.raw, c.env))
  app.all('/oauth/authorize', async (c) => (await import('./mcp/oauth.ts')).handleAuthorize(c.req.raw, c.env))
  app.all('/oauth/request', async (c) => (await import('./mcp/oauth.ts')).handleRequestInfo(c.req.raw, c.env))
  app.all('/oauth/complete', async (c) => (await import('./mcp/oauth.ts')).handleComplete(c.req.raw, c.env))
  app.all('/oauth/status', async (c) => (await import('./mcp/oauth.ts')).handleStatus(c.req.raw, c.env))
  app.all('/oauth/token', async (c) => (await import('./mcp/oauth.ts')).handleToken(c.req.raw, c.env))
  app.all('/mcp', async (c) => (await import('./mcp/server.ts')).mcpRequest(c.req.raw, c.env))

  // Preserve exact 405 / 400 error codes on wrong methods or malformed subpaths.
  // Register the more specific relay subpath before `/v1/devices/*`.
  app.all('/v1/registration/*', handleDevice)
  app.all('/v1/devices/:address/relay/*', handleRelay)
  app.all('/v1/devices/*', handleDevice)
  app.all('/v1/nav/*', handleNav)
  app.all('/v1/turn/credentials', handleTurn)
  app.all(GNSS_EPHEMERIS_PATH, handleOrbits)
  app.all('/v1/pairing/*', handleRelay)

  app.notFound(() => errorResponse('not_found', 'Not found'))
  app.onError((error) => toErrorResponse(error))

  return app
}

const app = createApiApp()

export function apiOpenApiDocument() {
  return app.getOpenAPI31Document(API_OPENAPI_INFO)
}

// The API Worker serves device rooms, registration, storage pointers, navigation, TURN, and GNSS data on api.asius.ai.
export default {
  async fetch(request: Request, env: Env) {
    const requestId = crypto.randomUUID()
    let response: Response
    try {
      response = await app.fetch(request, env)
    } catch (error) {
      response = toErrorResponse(error)
    }
    if (response.status === 101) return response
    return withRequestId(response, requestId, CORS_ENTRIES)
  },
}
