import type { Env } from '../env.ts'
import { expect, mock, test } from 'bun:test'
import { generateKeypair, signJWT } from '../../../auth/helpers.ts'
import { mapboxRequest, navigationRequest } from './navigation.ts'

const path = '/v1/nav/directions/v5/mapbox/driving-traffic/24.7,59.4;24.8,59.5?geometries=geojson&steps=true'
const registeredKeys = await generateKeypair()
const auth = async (claims: Record<string, unknown> = {}, keys = registeredKeys) => {
  return `Bearer ${await signJWT({ type: 'navigation', aud: 'asius-navigation', identity: keys.publicKey, method: 'GET', path, ...claims }, keys.privateKey, { expiresInSeconds: 60, issuedAtSeconds: typeof claims.iat === 'number' ? claims.iat : Math.floor(Date.now() / 1000) })}`
}
const setup = () => ({
  REGISTRY: { idFromName: () => 'devices', get: () => ({ fetch: async (url: string) => Response.json({ registered: url.endsWith('/' + registeredKeys.publicKey) }) }) } as unknown as Env['REGISTRY'],
  DEVICE_SEARCH_LIMITER: { limit: mock(async (_options: { key: string }) => ({ success: true })) },
  DEVICE_DIRECTIONS_LIMITER: { limit: mock(async (_options: { key: string }) => ({ success: true })) },
  DEVICE_MAP_LIMITER: { limit: mock(async (_options: { key: string }) => ({ success: true })) },
  MAPBOX_API_TOKEN: { get: async () => 'server-only-token' },
  MAP_RATE_LIMITER: { limit: mock(async () => ({ success: true })) },
  NAV_RATE_LIMITER: { limit: mock(async () => ({ success: true })) },
  fetch: mock(async (_url: string | URL | Request, _init?: RequestInit) => Response.json({ routes: [] })),
})

test('navigation stops provider access when the account secret is unavailable', async () => {
  const dependencies = setup()
  dependencies.MAPBOX_API_TOKEN.get = async () => {
    throw new Error('Secret unavailable')
  }
  const response = await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization: await auth() } }), dependencies)
  expect(response.status).toBe(502)
  expect(dependencies.fetch).not.toHaveBeenCalled()
  expect(await response.text()).not.toContain('Secret unavailable')
})

test('navigation forwards signed requests without exposing provider credentials or request proofs', async () => {
  const dependencies = setup()
  const response = await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization: await auth() } }), dependencies)
  expect(response.status).toBe(200)
  expect(await response.text()).toBe('{"routes":[]}')
  expect(response.headers.get('cache-control')).toBe('no-store')
  const [url, options] = dependencies.fetch.mock.calls[0]
  expect(String(url)).toBe('https://api.mapbox.com/directions/v5/mapbox/driving-traffic/24.7,59.4;24.8,59.5?geometries=geojson&steps=true&annotations=maxspeed&overview=full&access_token=server-only-token')
  expect(options?.headers).toBeUndefined()
  expect(options?.redirect).toBe('manual')
  expect(dependencies.NAV_RATE_LIMITER.limit).toHaveBeenCalledTimes(1)
})

test('rejects absent, expired, wrong audience and wrong-purpose proofs before billing requests', async () => {
  const dependencies = setup()
  for (const authorization of ['', await auth({ aud: 'asius-turn' }), await auth({ type: 'pair' }), await auth({ iat: Math.floor(Date.now() / 1000) - 200 })]) {
    expect((await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization } }), dependencies)).status).toBe(401)
  }
  expect(dependencies.fetch).not.toHaveBeenCalled()
})

test('rejects arbitrary hosts, endpoints, tokens, excessive coordinates and query options', () => {
  for (const candidate of [
    '/https://example.org/',
    '//example.org/',
    '/maps/styles/v1/evil/style/tiles/512/1/0/0',
    '/maps/v4/mapbox.mapbox-streets-v8/15/999999/0.vector.pbf',
    '/directions/v5/mapbox/driving-traffic/200,59;24,59?geometries=geojson',
    path.replace('/v1/nav', '') + '&access_token=evil',
    path.replace('/v1/nav', '') + '&url=https://evil.test',
    path.replace('/v1/nav', '') + '&steps=false',
  ]) {
    expect(mapboxRequest(new URL(`https://api.asius.ai/v1/nav${candidate}`))).toBeUndefined()
  }
  expect(mapboxRequest(new URL('https://api.asius.ai/v1/nav/search/searchbox/v1/suggest?q=airport&session_token=test-session-0001'))?.url.pathname).toBe('/search/searchbox/v1/suggest')
})

test('rate limits stop upstream requests and upstream errors do not reveal secrets', async () => {
  const authorization = await auth()
  const request = () => new Request(`https://api.asius.ai${path}`, { headers: { authorization } })
  const dependencies = setup()
  dependencies.NAV_RATE_LIMITER.limit.mockImplementation(async () => ({ success: false }))
  expect((await navigationRequest(request(), dependencies)).status).toBe(429)
  expect(dependencies.fetch).not.toHaveBeenCalled()
  dependencies.NAV_RATE_LIMITER.limit.mockImplementation(async () => ({ success: true }))
  dependencies.fetch.mockImplementation(async () => new Response('server-only-token', { status: 403, headers: { location: 'https://secret.example' } }))
  const response = await navigationRequest(request(), dependencies)
  expect(response.status).toBe(502)
  expect(await response.text()).not.toContain('server-only-token')
  expect(response.headers.get('location')).toBeNull()
})

test('Standard resources use fixed endpoints and retain SDK usage tokens', () => {
  const resources = [
    '/styles/v1/mapbox/dark-v11',
    '/styles/v1/mapbox/streets-v12?sdk=js-3.32.0',
    '/styles/v1/mapbox/dark-v11/sprite@2x.png',
    '/styles/v1/mapbox/streets-v12/sprite.json',
    '/v4/mapbox.mapbox-streets-v8,mapbox.mapbox-terrain-v2,mapbox.mapbox-bathymetry-v2.json?secure=true',
    '/v4/mapbox.mapbox-streets-v8,mapbox.mapbox-terrain-v2,mapbox.mapbox-bathymetry-v2/13/4659/2403.vector.pbf?sku=101test',
    '/styles/v1/mapbox/standard?sdk=js-3.32.0',
    '/styles/v1/mapbox/standard/abc123/iconset.pbf',
    '/fonts/v1/mapbox/DIN%20Pro%20Medium/0-255.pbf',
    '/models/v1/mapbox/maple1-v4-lod1.glb',
    '/v4/mapbox.mapbox-streets-v8-lite,mapbox.mapbox-terrain-v3/16/37636/19615.vector.pbf?sku=101test',
    '/3dtiles/v1/mapbox.mapbox-3dbuildings-v1-meshopt-v2-lod/14/9408/4903.glb?sku=101test',
    '/rasterarrays/v1/mapbox.mapbox-landmark-icons-v1/10/583/301.mrt?jobid=2026-08-25&sku=101test',
  ]
  for (const resource of resources) {
    const target = mapboxRequest(new URL(`https://api.asius.ai/v1/nav/maps${resource}`))
    expect(target?.tile).toBe(true)
    expect(target?.url.toString()).toBe(`https://api.mapbox.com${resource}`)
  }
  for (const resource of [
    '/styles/v1/mapbox/standard?access_token=secret',
    '/styles/v1/someone/style',
    '/styles/v1/mapbox/custom-style',
    '/styles/v1/mapbox/dark-v11?access_token=secret',
    '/v4/private.tiles/1/0/0.vector.pbf',
    '/3dtiles/v1/mapbox.mapbox-3d-events/14/999999/0.glb',
    '/fonts/v1/mapbox/DIN%2Fsecret/0-255.pbf',
  ]) {
    expect(mapboxRequest(new URL(`https://api.asius.ai/v1/nav/maps${resource}`))).toBeUndefined()
  }
})

test('Standard metadata does not expose the provider token', async () => {
  const dependencies = setup()
  dependencies.fetch.mockImplementation(async () => Response.json({ tiles: ['https://api.mapbox.com/v4/source?access_token=server-only-token&sku=101test'] }))
  const response = await navigationRequest(new Request('https://api.asius.ai/v1/nav/maps/styles/v1/mapbox/standard', { headers: { authorization: await auth({ path: '/v1/nav/maps/styles/v1/mapbox/standard' }) } }), dependencies)
  expect(response.status).toBe(200)
  expect(response.headers.get('cache-control')).toBe('private, max-age=3600')
  const body = await response.text()
  expect(body).not.toContain('server-only-token')
  expect(body).toContain('sku=101test')
})

test('absent model tiles stay empty and non-map failures stay errors', async () => {
  const dependencies = setup()
  dependencies.fetch.mockImplementation(async () => new Response('provider secret', { status: 404 }))
  const headers = { authorization: await auth({ path: '/v1/nav/maps/3dtiles/v1/mapbox.mapbox-3d-events/14/9408/4903.glb' }) }
  const response = await navigationRequest(new Request('https://api.asius.ai/v1/nav/maps/3dtiles/v1/mapbox.mapbox-3d-events/14/9408/4903.glb', { headers }), dependencies)
  expect(response.status).toBe(404)
  expect(await response.text()).toBe('')
  expect((await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization: await auth() } }), dependencies)).status).toBe(502)
  dependencies.fetch.mockImplementation(async () => new Response(null, { status: 204 }))
  const empty = await navigationRequest(new Request('https://api.asius.ai/v1/nav/maps/3dtiles/v1/mapbox.mapbox-3d-events/14/9408/4903.glb', { headers }), dependencies)
  expect(empty.status).toBe(204)
  expect(await empty.text()).toBe('')
})

test('map array tiles preserve byte range requests and partial responses', async () => {
  const dependencies = setup()
  dependencies.fetch.mockImplementation(async () => new Response(new Uint8Array([1, 2, 3]), { status: 206, headers: { 'content-type': 'application/octet-stream', 'content-range': 'bytes 0-2/100' } }))
  const response = await navigationRequest(
    new Request('https://api.asius.ai/v1/nav/maps/rasterarrays/v1/mapbox.mapbox-landmark-icons-v1/10/583/301.mrt', {
      headers: { authorization: await auth({ path: '/v1/nav/maps/rasterarrays/v1/mapbox.mapbox-landmark-icons-v1/10/583/301.mrt' }), range: 'bytes=0-2' },
    }),
    dependencies,
  )
  expect(response.status).toBe(206)
  expect(response.headers.get('content-range')).toBe('bytes 0-2/100')
  expect(dependencies.fetch.mock.calls[0][1]?.headers).toEqual({ range: 'bytes=0-2' })
})

test('Standard assets use their map rate limit without consuming the search limit', async () => {
  const dependencies = setup()
  dependencies.fetch.mockImplementation(async () => new Response(new Uint8Array([1]), { headers: { 'content-type': 'image/png' } }))
  const request = new Request('https://api.asius.ai/v1/nav/maps/styles/v1/mapbox/standard/sprite.png', { headers: { authorization: await auth({ path: '/v1/nav/maps/styles/v1/mapbox/standard/sprite.png' }) } })
  expect((await navigationRequest(request, dependencies)).status).toBe(200)
  expect(dependencies.MAP_RATE_LIMITER.limit).toHaveBeenCalledTimes(1)
  expect(dependencies.NAV_RATE_LIMITER.limit).not.toHaveBeenCalled()
  dependencies.MAP_RATE_LIMITER.limit.mockImplementation(async () => ({ success: false }))
  expect((await navigationRequest(request, dependencies)).status).toBe(429)
  expect(dependencies.fetch).toHaveBeenCalledTimes(1)
})

test('reverse town lookup accepts only bounded coordinates and the fixed place query', async () => {
  const base = '/v1/nav/search/searchbox/v1/reverse?latitude=58.38&longitude=26.73&types=place&limit=1'
  const dependencies = setup()
  const request = (query: string, authorization = '') => new Request(`https://api.asius.ai${query}`, { headers: { authorization } })
  expect((await navigationRequest(request(base), dependencies)).status).toBe(401)
  expect(dependencies.fetch).not.toHaveBeenCalled()
  expect((await navigationRequest(request(base, await auth({ path: base })), dependencies)).status).toBe(200)
  expect(dependencies.NAV_RATE_LIMITER.limit).toHaveBeenCalledTimes(2)
  expect(String(dependencies.fetch.mock.calls[0][0])).toContain('/search/searchbox/v1/reverse?latitude=58.38&longitude=26.73&types=place&limit=1&access_token=')
  for (const query of [
    base.replace('58.38', '91'),
    base.replace('26.73', '-181'),
    base.replace('58.38', 'NaN'),
    base.replace('58.38', ''),
    base.replace('types=place', 'types=poi'),
    base.replace('limit=1', 'limit=10'),
    `${base}&access_token=evil`,
    `${base}&latitude=0`,
    `${base}&url=https://evil.test`,
  ]) {
    expect(mapboxRequest(new URL(`https://api.asius.ai${query}`))).toBeUndefined()
  }
  dependencies.NAV_RATE_LIMITER.limit.mockImplementation(async () => ({ success: false }))
  expect((await navigationRequest(request(base, await auth({ path: base })), dependencies)).status).toBe(429)
  expect(dependencies.fetch).toHaveBeenCalledTimes(1)
})

test('requires registered devices and exact method, path and query proofs', async () => {
  const dependencies = setup()
  const request = (authorization: string) => new Request(`https://api.asius.ai${path}`, { headers: { authorization } })
  expect((await navigationRequest(request(await auth({}, await generateKeypair())), dependencies)).status).toBe(403)
  for (const claims of [{ method: 'POST' }, { method: undefined }, { path: undefined }, { path: path + '&alternatives=true' }]) {
    expect((await navigationRequest(request(await auth(claims)), dependencies)).status).toBe(401)
  }
  expect(dependencies.fetch).not.toHaveBeenCalled()
  expect(dependencies.DEVICE_DIRECTIONS_LIMITER.limit).not.toHaveBeenCalled()
})

test('direct and phone-forwarded requests share the registered device allowance', async () => {
  const dependencies = setup()
  const authorization = await auth()
  for (const ip of ['192.0.2.1', '192.0.2.2']) {
    expect((await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization, 'cf-connecting-ip': ip } }), dependencies)).status).toBe(200)
  }
  expect(dependencies.DEVICE_DIRECTIONS_LIMITER.limit.mock.calls).toEqual([[{ key: registeredKeys.publicKey }], [{ key: registeredKeys.publicKey }]])
  expect(dependencies.DEVICE_SEARCH_LIMITER.limit).not.toHaveBeenCalled()
  dependencies.DEVICE_DIRECTIONS_LIMITER.limit.mockImplementation(async () => ({ success: false }))
  const response = await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization } }), dependencies)
  expect(response.status).toBe(429)
  expect(response.headers.get('retry-after')).toBe('60')
  expect(dependencies.fetch).toHaveBeenCalledTimes(2)
})

test('registry and device limiter failures stop provider access', async () => {
  const authorization = await auth()
  for (const failing of ['registry', 'limiter']) {
    const dependencies = setup()
    if (failing === 'registry')
      dependencies.REGISTRY = {
        idFromName: () => {
          throw new Error('offline')
        },
      } as unknown as Env['REGISTRY']
    else
      dependencies.DEVICE_DIRECTIONS_LIMITER.limit.mockImplementation(async () => {
        throw new Error('offline')
      })
    expect((await navigationRequest(new Request(`https://api.asius.ai${path}`, { headers: { authorization } }), dependencies)).status).toBe(503)
    expect(dependencies.fetch).not.toHaveBeenCalled()
  }
})

test('network location returns the coarse Cloudflare location without authorization', async () => {
  const dependencies = setup()
  const request = new Request('https://api.asius.ai/v1/nav/locate', { headers: { 'cf-connecting-ip': '192.0.2.1' } })
  Object.defineProperty(request, 'cf', { value: { latitude: '59.43696', longitude: '24.75353' } })
  const response = await navigationRequest(request, dependencies)
  expect(response.status).toBe(200)
  expect(await response.json()).toEqual({ latitude: 59.44, longitude: 24.75 })
  expect(response.headers.get('cache-control')).toBe('private, no-store')
  expect(dependencies.NAV_RATE_LIMITER.limit).toHaveBeenCalledTimes(1)
  expect(dependencies.fetch).not.toHaveBeenCalled()
})

test('network location reports an unknown location and honors the IP limit', async () => {
  const dependencies = setup()
  expect((await navigationRequest(new Request('https://api.asius.ai/v1/nav/locate'), dependencies)).status).toBe(404)
  const partial = new Request('https://api.asius.ai/v1/nav/locate')
  Object.defineProperty(partial, 'cf', { value: { latitude: '', longitude: '24.7' } })
  expect((await navigationRequest(partial, dependencies)).status).toBe(404)
  dependencies.NAV_RATE_LIMITER.limit = mock(async () => ({ success: false }))
  const request = new Request('https://api.asius.ai/v1/nav/locate')
  Object.defineProperty(request, 'cf', { value: { latitude: '59.4', longitude: '24.7' } })
  expect((await navigationRequest(request, dependencies)).status).toBe(429)
})
