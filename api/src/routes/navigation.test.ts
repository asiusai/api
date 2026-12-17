import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import worker from '../worker.ts'
import { mapResponse, providerRequest } from './navigation.ts'
import { signedRequest, testIdentity } from '../../../test/identity.ts'
import { registerTestDevice, testEnv } from '../../test/env.ts'

afterEach(() => mock.restore())
const API = 'https://api.asius.ai'
const target = (path: string) => providerRequest(new URL(API + path))?.url.toString()

test('maps Asius navigation paths to fixed provider requests', () => {
  expect(target('/v1/nav/search?q=Tartu&session=0123456789abcdef&near=24.75,59.43&language=et')).toBe(
    'https://api.mapbox.com/search/searchbox/v1/suggest?q=Tartu&session_token=0123456789abcdef&limit=6&language=et&proximity=24.75%2C59.43',
  )
  expect(target('/v1/nav/places/dXJuOm1ieHBsYzpBUQ?session=0123456789abcdef')).toBe('https://api.mapbox.com/search/searchbox/v1/retrieve/dXJuOm1ieHBsYzpBUQ?session_token=0123456789abcdef')
  expect(target('/v1/nav/directions?from=24.75,59.43&to=26.72,58.38&bearing=90&alternatives=true&language=en')).toBe(
    'https://api.mapbox.com/directions/v5/mapbox/driving-traffic/24.75,59.43;26.72,58.38?geometries=geojson&overview=full&steps=true&banner_instructions=true&annotations=maxspeed&alternatives=true&language=en&bearings=90%2C90%3B',
  )
  const longId = 'dXJuOm1ieGFkcjo'.padEnd(2048, 'A')
  expect(target(`/v1/nav/places/${longId}?session=0123456789abcdef`)).toBe(`https://api.mapbox.com/search/searchbox/v1/retrieve/${longId}?session_token=0123456789abcdef`)
  expect(target('/v1/nav/tiles/14/9000/4000.pbf')).toBe('https://api.mapbox.com/v4/mapbox.mapbox-streets-v8/14/9000/4000.vector.pbf')
  for (const path of [
    '/v1/nav/search?q=a&session=short',
    `/v1/nav/places/${longId}A?session=0123456789abcdef`,
    '/v1/nav/search?q=a&session=0123456789abcdef&limit=11',
    '/v1/nav/search?q=a&session=0123456789abcdef&access_token=x',
    '/v1/nav/directions?from=24.75,59.43',
    '/v1/nav/directions?from=24.75,99&to=1,1',
    '/v1/nav/directions?from=1,1&to=2,2&bearing=360',
    '/v1/nav/tiles/17/0/0.pbf',
    '/v1/nav/tiles/2/4/0.pbf',
    '/v1/nav/tiles/2/0/0.pbf?x=1',
    '/v1/nav/maps/v4/mapbox.mapbox-streets-v8/1/0/0.vector.pbf',
  ])
    expect([path, target(path)]).toEqual([path, undefined])
})

test('maps provider responses to the Asius shape only', () => {
  expect(mapResponse('search', { suggestions: [{ mapbox_id: 'id1', name: 'Tartu', place_formatted: 'Estonia', extra: 'x' }] })).toEqual({ suggestions: [{ id: 'id1', name: 'Tartu', address: 'Estonia' }] })
  // Mapbox address IDs are longer than 512 characters. A provider item that does not fit is skipped; the other results remain.
  const valid = { mapbox_id: 'a'.repeat(900), name: 'Turu 34', full_address: 'Turu 34, Tartu' }
  expect(mapResponse('search', { suggestions: [{ name: 'Turu 34' }, { mapbox_id: 'x'.repeat(2049), name: 'Turu' }, valid, null] })).toEqual({ suggestions: [{ id: 'a'.repeat(900), name: 'Turu 34', address: 'Turu 34, Tartu' }] })
  expect(mapResponse('place', { features: [{ geometry: { coordinates: [26.7, 58.4] }, properties: { mapbox_id: 'id1', name: 'Tartu', full_address: 'Tartu, Estonia' } }] })).toEqual({ id: 'id1', name: 'Tartu', address: 'Tartu, Estonia', latitude: 58.4, longitude: 26.7 })
  const step = { distance: 10, duration: 2, name: 'Main', geometry: { coordinates: [[1, 2], [1, 3]] }, maneuver: { type: 'turn', modifier: 'left', instruction: 'Turn left', location: [1, 2], bearing_after: 4 }, bannerInstructions: [{ distanceAlongGeometry: 10, primary: { text: 'Main', type: 'turn', modifier: 'left', components: [] } }], intersections: [] }
  const directions = mapResponse('directions', { routes: [{ distance: 10, duration: 2, weight: 3, geometry: { coordinates: [[1, 2], [1, 3]] }, legs: [{ steps: [step], annotation: { maxspeed: [{ speed: 50, unit: 'km/h' }, { speed: 30, unit: 'mph' }, { unknown: true }] } }] }] })
  expect(directions).toEqual({
    routes: [
      {
        distance: 10,
        duration: 2,
        geometry: { coordinates: [[1, 2], [1, 3]] },
        legs: [{ steps: [{ distance: 10, duration: 2, name: 'Main', geometry: { coordinates: [[1, 2], [1, 3]] }, maneuver: { type: 'turn', modifier: 'left', instruction: 'Turn left', location: [1, 2] }, bannerInstructions: [{ distanceAlongGeometry: 10, primary: { text: 'Main', type: 'turn', modifier: 'left' }, secondary: null }] }], maxspeed: [50, 48.3, null] }],
      },
    ],
  })
})

test('a registered device gets search results; the provider token never leaves the server', async () => {
  const { env } = testEnv()
  const device = await testIdentity()
  const fetch = spyOn(globalThis, 'fetch').mockImplementation((async () =>
    Response.json({ suggestions: [{ mapbox_id: 'id1', name: 'Tartu', full_address: 'sk.test-token' }] })) as unknown as typeof globalThis.fetch)
  const call = async (url: string, method: 'GET' | 'POST' = 'GET', body?: unknown, headers?: Record<string, string>) => {
    const request = await signedRequest(device, url, method, body, { headers })
    request.headers.set('cf-connecting-ip', '192.0.2.1')
    return worker.fetch(request, env)
  }
  const search = `${API}/v1/nav/search?q=Tartu&session=0123456789abcdef`
  const unregistered = await call(search)
  expect([unregistered.status, (await unregistered.json()).error.code]).toEqual([403, 'registration_required'])
  await registerTestDevice(env, device.publicKey)
  const response = await call(search)
  expect(response.status).toBe(200)
  expect(await response.json()).toEqual({ suggestions: [{ id: 'id1', name: 'Tartu', address: 'sk.test-token' }] })
  expect(String(fetch.mock.calls.at(-1)?.[0])).toContain('access_token=sk.test-token')
  const bad = await call(`${API}/v1/nav/search?q=Tartu`)
  expect([bad.status, (await bad.json()).error.code]).toEqual([400, 'bad_request'])
})

test('tiles: absent coverage is empty, provider failures never pass through', async () => {
  const { env } = testEnv()
  const device = await testIdentity()
  let tile: Response = new Response(null, { status: 404 })
  spyOn(globalThis, 'fetch').mockImplementation((async () => tile) as unknown as typeof globalThis.fetch)
  const call = async (url: string, method: 'GET' | 'POST' = 'GET', body?: unknown, headers?: Record<string, string>) => worker.fetch(await signedRequest(device, url, method, body, { headers: { 'cf-connecting-ip': '192.0.2.1', ...headers } }), env)
  await registerTestDevice(env, device.publicKey)
  expect((await call(`${API}/v1/nav/tiles/1/0/0.pbf`)).status).toBe(204)
  tile = new Response('secret upstream text', { status: 500 })
  const failed = await call(`${API}/v1/nav/tiles/1/0/0.pbf`)
  expect(failed.status).toBe(502)
  expect(await failed.text()).not.toContain('secret')
  tile = new Response(new Uint8Array([1, 2, 3]), { headers: { 'content-type': 'application/x-protobuf' } })
  const ok = await call(`${API}/v1/nav/tiles/1/0/0.pbf`)
  expect([ok.status, ok.headers.get('content-type'), new Uint8Array(await ok.arrayBuffer()).length]).toEqual([200, 'application/vnd.mapbox-vector-tile', 3])
})
