import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import worker from '../src/worker.ts'
import { storageOrigin } from '../src/registration.ts'
import { deviceRecord, REGISTRATION_TERMS, registryShard } from '../../auth/registration.ts'
import { signedRequest, testIdentity, type TestIdentity } from '../../test/identity.ts'
import { testEnv, turnstileFetch } from './env.ts'
import type { Env } from '../src/env.ts'

const API = 'https://api.asius.ai'
afterEach(() => mock.restore())

function setup(overrides: Partial<Env> = {}) {
  const { env, registry } = testEnv(overrides)
  const siteverify = turnstileFetch()
  spyOn(globalThis, 'fetch').mockImplementation(siteverify.handler)
  const call = (request: Request, ip = '192.0.2.1') => {
    request.headers.set('cf-connecting-ip', ip)
    return worker.fetch(request, env)
  }
  /** `token`: the asius-turnstile-token header; by default a token that passes for this device. Null sends none. */
  const register = async (device: TestIdentity, ip = '192.0.2.1', body?: unknown, signer = device, token: string | null = `pass:${device.publicKey}`) =>
    call(await signedRequest(signer, `${API}/v1/devices/${device.publicKey}/registration`, 'POST', body ?? { terms: REGISTRATION_TERMS }, { headers: token === null ? {} : { 'asius-turnstile-token': token } }), ip)
  const status = async (device: TestIdentity) => (await call(new Request(`${API}/v1/devices/${device.publicKey}/registration`))).json()
  const dailyCount = () => {
    const quotas = registry.objects.get('quotas')
    const entry = quotas ? [...quotas.storage.values.entries()].find(([key]) => key.startsWith('q:86400:') && key.endsWith(':daily:registration')) : undefined
    return (entry?.[1] as { count: number } | undefined)?.count ?? 0
  }
  return { env, registry, call, register, status, siteverify, dailyCount }
}
const code = async (response: Response) => ((await response.json()) as { error: { code: string } }).error.code

test('a device registers itself with its signature; retries are idempotent', async () => {
  const s = setup()
  const device = await testIdentity()
  expect(await s.status(device)).toEqual({ registered: false })
  const created = await s.register(device)
  expect(created.status).toBe(201)
  expect(await created.json()).toEqual({ registered: true, created: true })
  expect(await s.status(device)).toEqual({ registered: true })
  const again = await s.register(device)
  expect([again.status, await again.json()]).toEqual([200, { registered: true, created: false }])
  // The record lives in the device's shard, not in the retired single object.
  expect(s.registry.objects.has(`devices:${registryShard(device.publicKey)}`)).toBe(true)
  expect(await deviceRecord(s.env.REGISTRY, device.publicKey)).toMatchObject({ terms: REGISTRATION_TERMS, storage: null })
})

test('registration refuses other signers, other terms, and unknown fields', async () => {
  const s = setup()
  const device = await testIdentity()
  const other = await testIdentity()
  expect(await code(await s.register(device, undefined, undefined, other))).toBe('forbidden')
  expect(await code(await s.register(device, undefined, { terms: '2020-01-01' }))).toBe('bad_request')
  expect(await code(await s.register(device, undefined, { terms: REGISTRATION_TERMS, serial: '1' }))).toBe('bad_request')
  const unsigned = await s.call(new Request(`${API}/v1/devices/${device.publicKey}/registration`, { method: 'POST', body: '{}' }))
  expect([unsigned.status, await code(unsigned)]).toEqual([401, 'unauthorized'])
  expect(unsigned.headers.get('x-request-id')).toBeTruthy()
  expect(await s.status(device)).toEqual({ registered: false })
})

test('shards copy the records of the retired single object once', async () => {
  const s = setup()
  const device = await testIdentity()
  const legacy = s.registry.get('devices')
  // Seed the retired object directly.
  await legacy.fetch('https://registry/export?shard=0')
  s.registry.objects.get('devices')!.storage.values.set(`device:${device.publicKey}`, { registeredAt: 1, terms: '2026-12-15', storage: 'https://storage.asius.ai', storageIssuedAt: 5 })
  expect(await s.status(device)).toEqual({ registered: true })
  expect(await (await s.call(new Request(`${API}/v1/devices/${device.publicKey}/storage`))).json()).toEqual({ storage: 'https://storage.asius.ai', updatedAt: 5000 })
})

test('the storage pointer: device-signed, newest signature wins, public read', async () => {
  const s = setup()
  const device = await testIdentity()
  const url = `${API}/v1/devices/${device.publicKey}/storage`
  expect(await code(await s.call(await signedRequest(device, url, 'PUT', { storage: 'https://storage.example' })))).toBe('registration_required')
  await s.register(device)
  expect(await code(await s.call(await signedRequest(device, url, 'PUT', { storage: 'http://storage.example' })))).toBe('bad_request')
  const now = Date.now()
  expect((await s.call(await signedRequest(device, url, 'PUT', { storage: 'https://storage.example/' }, { now }))).status).toBe(200)
  expect(await code(await s.call(await signedRequest(device, url, 'PUT', { storage: 'https://old.example' }, { now: now - 10_000 })))).toBe('conflict')
  const read = await s.call(new Request(url))
  expect([read.status, read.headers.get('cache-control')]).toEqual([200, 'public, max-age=60'])
  expect(await read.json()).toEqual({ storage: 'https://storage.example', updatedAt: Math.floor(now / 1000) * 1000 })
  expect(await code(await s.call(new Request(`${API}/v1/devices/${(await testIdentity()).publicKey}/storage`)))).toBe('not_found')
  expect(storageOrigin('')).toBe('')
  expect(storageOrigin('https://a.example/x')).toBeUndefined()
})

test('removed and unknown routes answer not_found in the one error shape, CORS without credentials', async () => {
  const s = setup()
  const device = await testIdentity()
  for (const path of ['/', '/v1/registration', `/v1/registration/${device.publicKey}`, '/v1/gnss/orbits', '/v1/nav/search/searchbox/v1/reverse', '/v1/nav/maps/styles/v1/mapbox/standard', '/v1/nav/maps/v4/mapbox.mapbox-streets-v8/1/0/0.vector.pbf']) {
    const response = await s.call(new Request(`${API}${path}`, { headers: { origin: 'https://app.asius.ai' } }))
    expect([path, response.status]).toEqual([path, 404])
    expect(await response.json()).toEqual({ error: { code: 'not_found', message: 'Not found' } })
    expect(response.headers.get('access-control-allow-origin')).toBe('*')
    expect(response.headers.get('access-control-allow-credentials')).toBeNull()
  }
  const preflight = await s.call(new Request(`${API}/v1/turn/credentials`, { method: 'OPTIONS' }))
  expect(preflight.status).toBe(204)
  expect(preflight.headers.get('access-control-allow-headers')).toContain('asius-turnstile-token')
  const health = await s.call(new Request(`${API}/health`))
  expect(await health.json()).toEqual({ service: 'asius-api', version: 'dev', status: 'ok' })
  expect(await (await s.call(new Request(`${API}/v1/registration/config`))).json()).toEqual({ configured: true, terms: REGISTRATION_TERMS, termsUrl: 'https://asius.ai/terms-of-service' })
})

test('the relay allows unregistered devices (rate-limited and key-authenticated without registration)', async () => {
  const s = setup()
  const device = await testIdentity()
  const guest = await testIdentity()
  // Guest upgrade on an offline unregistered device reaches Peer DO (503 device_offline), never 403 or 500.
  const guestUpgrade = await s.call(new Request(`${API}/v1/devices/${device.publicKey}/relay/${guest.publicKey}`, { headers: { upgrade: 'websocket' } }))
  expect([guestUpgrade.status, await code(guestUpgrade)]).toEqual([503, 'device_offline'])
  // Requests without WebSocket upgrade hit the relay handler (426 upgrade_required), not 403 or the device handler (404).
  const noUpgrade = await s.call(new Request(`${API}/v1/devices/${device.publicKey}/relay/${device.publicKey}`))
  expect([noUpgrade.status, await code(noUpgrade)]).toEqual([426, 'upgrade_required'])
  const badMethod = await s.call(new Request(`${API}/v1/devices/${device.publicKey}/relay/${device.publicKey}`, { method: 'POST' }))
  expect([badMethod.status, await code(badMethod)]).toEqual([426, 'upgrade_required'])
})

test('registration enforces 5/hour per IP without creating nonce objects for forbidden signers', async () => {
  const { env, nonces } = testEnv()
  const siteverify = turnstileFetch()
  spyOn(globalThis, 'fetch').mockImplementation(siteverify.handler)
  const token = (device: TestIdentity) => ({ 'cf-connecting-ip': '192.0.2.50', 'asius-turnstile-token': `pass:${device.publicKey}` })
  const target = await testIdentity()
  const other = await testIdentity()
  const forbidden = await worker.fetch(await signedRequest(other, `${API}/v1/devices/${target.publicKey}/registration`, 'POST', { terms: REGISTRATION_TERMS }, { headers: token(target) }), env)
  expect(forbidden.status).toBe(403)
  expect(nonces.objects.has(other.publicKey)).toBe(false)
  for (let i = 0; i < 5; i++) {
    const dev = await testIdentity()
    const res = await worker.fetch(await signedRequest(dev, `${API}/v1/devices/${dev.publicKey}/registration`, 'POST', { terms: REGISTRATION_TERMS }, { headers: token(dev) }), env)
    expect(res.status).toBe(201)
  }
  const sixth = await testIdentity()
  const limited = await worker.fetch(await signedRequest(sixth, `${API}/v1/devices/${sixth.publicKey}/registration`, 'POST', { terms: REGISTRATION_TERMS }, { headers: token(sixth) }), env)
  expect([limited.status, await code(limited)]).toEqual([429, 'rate_limited'])
  // The per-IP limit comes before siteverify.
  expect(siteverify.calls).toHaveLength(5)
})

test('a new registration needs a Turnstile token that passes for this device', async () => {
  const s = setup()
  const device = await testIdentity()
  const other = await testIdentity()
  expect(await code(await s.register(device, undefined, undefined, device, null))).toBe('verification_required')
  expect(await code(await s.register(device, undefined, undefined, device, 'x'.repeat(2049)))).toBe('verification_required')
  expect(s.siteverify.calls).toHaveLength(0)
  expect(await code(await s.register(device, undefined, undefined, device, 'fail'))).toBe('verification_failed')
  // A token for another device (cData) does not register this one.
  expect(await code(await s.register(device, undefined, undefined, device, `pass:${other.publicKey}`))).toBe('verification_failed')
  const down = await s.register(device, undefined, undefined, device, 'down')
  expect([down.status, await code(down)]).toEqual([503, 'unavailable'])
  expect(await s.status(device)).toEqual({ registered: false })
  // Failed tokens never count toward the global daily cap.
  expect(s.dailyCount()).toBe(0)
  expect((await s.register(device)).status).toBe(201)
  expect(s.dailyCount()).toBe(1)
  expect(s.siteverify.calls.at(-1)).toMatchObject({ secret: 'turnstile-secret', remoteip: '192.0.2.1', response: `pass:${device.publicKey}` })
  // A registered device needs no new token.
  const again = await s.register(device, undefined, undefined, device, null)
  expect([again.status, await again.json()]).toEqual([200, { registered: true, created: false }])
})

test('registration fails closed without the Turnstile secret', async () => {
  const s = setup({ TURNSTILE_SECRET_KEY: undefined })
  const device = await testIdentity()
  expect(await (await s.call(new Request(`${API}/v1/registration/config`))).json()).toMatchObject({ configured: false })
  const refused = await s.register(device)
  expect([refused.status, await code(refused)]).toEqual([503, 'unavailable'])
  expect((await s.call(new Request(`${API}/v1/registration/verify?device=${device.publicKey}`))).status).toBe(503)
  expect(s.siteverify.calls).toHaveLength(0)
  expect(await s.status(device)).toEqual({ registered: false })
})

test('the verification frame binds the widget to one device', async () => {
  const s = setup()
  const device = await testIdentity()
  const page = await s.call(new Request(`${API}/v1/registration/verify?device=${device.publicKey}`))
  expect(page.status).toBe(200)
  expect(page.headers.get('content-type')).toContain('text/html')
  expect(page.headers.get('content-security-policy')).toContain("frame-src https://challenges.cloudflare.com")
  const html = await page.text()
  expect(html).toContain(`cData:"${device.publicKey}"`)
  expect(html).toContain("action:'register-device'")
  expect(html).toContain("type:'asius-verification'")
  expect(html).toContain('sitekey:"1x00000000000000000000AA"')
  expect((await s.call(new Request(`${API}/v1/registration/verify?device=%3Cscript%3E`))).status).toBe(400)
  expect((await s.call(new Request(`${API}/v1/registration/verify?device=${device.publicKey}`, { method: 'POST' }))).status).toBe(405)
})
