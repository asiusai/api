import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import worker from '../src/worker.ts'
import { storageOrigin } from '../src/registration.ts'
import { deviceRecord, REGISTRATION_TERMS, registryShard } from '../../auth/registration.ts'
import { signedRequest, testIdentity, type TestIdentity } from '../../test/identity.ts'
import { testEnv } from './env.ts'

afterEach(() => mock.restore())

const API = 'https://api.asius.ai'
const turnstile = () =>
  spyOn(globalThis, 'fetch').mockImplementation((async (_url: string, init?: RequestInit) => {
    const body = JSON.parse(init?.body as string)
    return Response.json({ success: body.secret === 'test-secret' && body.response === 'token', action: 'register-device', hostname: 'api.asius.ai' })
  }) as unknown as typeof fetch)

function setup() {
  const { env, registry } = testEnv()
  const call = (request: Request, ip = '192.0.2.1') => {
    request.headers.set('cf-connecting-ip', ip)
    return worker.fetch(request, env)
  }
  const register = async (device: TestIdentity, ip = '192.0.2.1', body: unknown = { terms: REGISTRATION_TERMS }, signer = device) =>
    call(await signedRequest(signer, `${API}/v1/devices/${device.publicKey}/registration`, 'POST', body, { headers: { 'asius-turnstile-token': 'token' } }), ip)
  const status = async (device: TestIdentity) => (await call(new Request(`${API}/v1/devices/${device.publicKey}/registration`))).json()
  return { env, registry, call, register, status }
}
const code = async (response: Response) => ((await response.json()) as { error: { code: string } }).error.code

test('a device registers itself with its signature; retries are idempotent', async () => {
  const verify = turnstile()
  const s = setup()
  const device = await testIdentity()
  expect(await s.status(device)).toEqual({ registered: false })
  const created = await s.register(device)
  expect(created.status).toBe(201)
  expect(await created.json()).toEqual({ registered: true, created: true })
  expect(await s.status(device)).toEqual({ registered: true })
  const again = await s.register(device)
  expect([again.status, await again.json()]).toEqual([200, { registered: true, created: false }])
  expect(verify).toHaveBeenCalledTimes(1)
  // The record lives in the device's shard, not in the retired single object.
  expect(s.registry.objects.has(`devices:${registryShard(device.publicKey)}`)).toBe(true)
  expect(await deviceRecord(s.env.REGISTRY, device.publicKey)).toMatchObject({ terms: REGISTRATION_TERMS, serial: null, storage: null })
})

test('registration refuses other signers, other terms, unknown fields, and missing verification', async () => {
  turnstile()
  const s = setup()
  const device = await testIdentity()
  const other = await testIdentity()
  expect(await code(await s.register(device, undefined, undefined, other))).toBe('forbidden')
  expect(await code(await s.register(device, undefined, { terms: '2020-01-01' }))).toBe('bad_request')
  expect(await code(await s.register(device, undefined, { terms: REGISTRATION_TERMS, serial: '1' }))).toBe('bad_request')
  expect(await code(await s.call(await signedRequest(device, `${API}/v1/devices/${device.publicKey}/registration`, 'POST', { terms: REGISTRATION_TERMS })))).toBe('forbidden')
  const unsigned = await s.call(new Request(`${API}/v1/devices/${device.publicKey}/registration`, { method: 'POST', body: '{}' }))
  expect([unsigned.status, await code(unsigned)]).toEqual([401, 'unauthorized'])
  expect(unsigned.headers.get('x-request-id')).toBeTruthy()
  expect(await s.status(device)).toEqual({ registered: false })
})

test('one address registers at most 10 devices per day', async () => {
  turnstile()
  const s = setup()
  const devices = await Promise.all(Array.from({ length: 12 }, () => testIdentity()))
  const responses = []
  for (const device of devices) responses.push(await s.register(device))
  expect(responses.filter((response) => response.status === 201)).toHaveLength(10)
  const denied = responses.at(-1)!
  expect([denied.status, Number(denied.headers.get('retry-after')) > 0]).toEqual([429, true])
  expect(await code(denied)).toBe('rate_limited')
  expect((await s.register(await testIdentity(), '192.0.2.2')).status).toBe(201)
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
  turnstile()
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
  const health = await s.call(new Request(`${API}/health`))
  expect(await health.json()).toEqual({ service: 'asius-api', version: 'dev', status: 'ok' })
  expect(await (await s.call(new Request(`${API}/v1/registration/config`))).json()).toEqual({ configured: true, terms: REGISTRATION_TERMS, termsUrl: 'https://asius.ai/terms-of-service' })
})

test('the relay refuses unregistered devices with registration_required', async () => {
  const s = setup()
  const device = await testIdentity()
  const response = await s.call(new Request(`${API}/v1/room/${device.publicKey}/${device.publicKey}`, { headers: { upgrade: 'websocket' } }))
  expect([response.status, await code(response)]).toEqual([403, 'registration_required'])
})

test('a factory certificate stores the hardware serial; a certificate of another device is refused', async () => {
  turnstile()
  const { toBase64Url } = await import('../../auth/crypto.ts')
  const { deviceCertificateMessage, factoryKeyId } = await import('../../auth/device-certificate.ts')
  const { ml_dsa65 } = await import('../../auth/pqc.ts')
  const factory = ml_dsa65.keygen(new Uint8Array(32).fill(7))
  const issue = (device: string) => {
    const segment = toBase64Url(JSON.stringify({ type: 'asius-device-certificate', v: 1, kid: factoryKeyId(factory.publicKey), device, serial: '3615161049', iat: 1_800_000_000 }))
    return `${segment}.${toBase64Url(ml_dsa65.sign(deviceCertificateMessage(segment), factory.secretKey))}`
  }
  const s = setup()
  s.env.FACTORY_PUBLIC_KEYS = btoa(String.fromCharCode(...factory.publicKey))
  const [device, other] = [await testIdentity(), await testIdentity()]
  expect(await code(await s.register(device, undefined, { terms: REGISTRATION_TERMS, factoryCertificate: issue(other.publicKey) }))).toBe('factory_certificate_mismatch')
  expect(await code(await s.register(device, undefined, { terms: REGISTRATION_TERMS, factoryCertificate: 'x.y' }))).toBe('factory_certificate_invalid')
  expect((await s.register(device, undefined, { terms: REGISTRATION_TERMS, factoryCertificate: issue(device.publicKey) })).status).toBe(201)
  expect(await deviceRecord(s.env.REGISTRY, device.publicKey)).toMatchObject({ serial: '3615161049' })
})
