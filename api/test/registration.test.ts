import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import type { DurableObjectState, DurableObjectNamespace } from '@cloudflare/workers-types'
import { DeviceRegistry, DAY_MS, registrationRequest, type RegistrationEnv } from '../src/registration'
import { relayRequest } from '../src/relay'
import { storageHomeRequest, storageOrigin } from '../src/storage-home'
import { generateKeypair, signJWT } from '../../auth/helpers'
import { deviceRecord, REGISTRATION_TERMS } from '../../auth/registration'

afterEach(() => mock.restore())

function harness() {
  let values = new Map<string, unknown>()
  let queue = Promise.resolve()
  const storage = {
    get: async (key: string) => structuredClone(values.get(key)),
    transaction: (fn: (tx: unknown) => Promise<Response>) => {
      const run = queue.then(async () => {
        const snapshot = structuredClone(values)
        const result = await fn({
          get: async (key: string) => structuredClone(snapshot.get(key)),
          put: async (entries: Record<string, unknown>) => {
            for (const [key, value] of Object.entries(entries)) snapshot.set(key, structuredClone(value))
          },
        })
        values = snapshot
        return result
      })
      queue = run.then(
        () => {},
        () => {},
      )
      return run
    },
  }
  const env = {
    REGISTRY: {} as DurableObjectNamespace,
    TURNSTILE_SECRET_KEY: { get: async () => 'test-secret' },
    TURNSTILE_SITE_KEY: 'test-site',
    TURNSTILE_HOSTNAMES: 'api.asius.ai',
    REGISTRATION_LIMITER: { limit: async () => ({ success: true }) },
  } as RegistrationEnv
  const registry = new DeviceRegistry({ storage } as unknown as DurableObjectState, env)
  env.REGISTRY = { idFromName: () => 'devices', get: () => ({ fetch: (url: string, init?: RequestInit) => registry.fetch(new Request(url, init)) }) } as unknown as DurableObjectNamespace
  const verify = spyOn(globalThis as unknown as { fetch: (url: RequestInfo | URL, init?: RequestInit) => Promise<Response> }, 'fetch').mockImplementation(async (_url, init) => {
    const body = JSON.parse(init?.body as string)
    expect(body.secret).toBe('test-secret')
    return Response.json({ success: true, action: 'register-device', hostname: 'api.asius.ai', cdata: body.response })
  })
  const submit = async (identity: Awaited<ReturnType<typeof generateKeypair>>, ip = '192.0.2.1', changes: Record<string, unknown> = {}) => {
    const challenge = crypto.randomUUID().replaceAll('-', '').repeat(2)
    const proof = await signJWT({ type: 'service-registration', aud: 'asius-services', device: identity.publicKey, challenge, terms: REGISTRATION_TERMS, openpilotTerms: '2', ...changes }, identity.privateKey, {
      expiresInSeconds: typeof changes.lifetime === 'number' ? changes.lifetime : 300,
    })
    const request = new Request('https://registry/register', { method: 'POST', headers: { 'X-Registration-IP': ip }, body: JSON.stringify({ proof, token: challenge }) })
    return registry.fetch(request)
  }
  return { env, registry, verify, submit, values: () => values }
}

test('only verified device proofs register; retries do not consume another slot', async () => {
  const h = harness(),
    device = await generateKeypair()
  expect((await h.submit(device)).status).toBe(201)
  expect(await (await h.registry.fetch(new Request(`https://registry/device/${device.publicKey}`))).json()).toEqual({ registered: true })
  expect((await h.submit(device)).status).toBe(200)
  expect(h.verify).toHaveBeenCalledTimes(1)
  expect((h.values().get('daily') as { total: number }).total).toBe(1)
  expect(JSON.stringify([...h.values()])).not.toContain('192.0.2.1')
})

test('concurrent attempts enforce 10 devices per IP without leaking slots', async () => {
  const h = harness()
  const devices = await Promise.all(Array.from({ length: 15 }, () => generateKeypair()))
  const responses = await Promise.all(devices.map((device) => h.submit(device)))
  expect(responses.filter((response) => response.status === 201)).toHaveLength(10)
  const denied = responses.filter((response) => response.status === 429)
  expect(denied).toHaveLength(5)
  expect(Number(denied[0].headers.get('retry-after'))).toBeGreaterThan(0)
  expect((h.values().get('daily') as { total: number }).total).toBe(10)
  expect((await h.submit(await generateKeypair(), '192.0.2.2')).status).toBe(201)
})

test('simultaneous registration retries create only one device record and use one slot', async () => {
  const h = harness(),
    device = await generateKeypair()
  const responses = await Promise.all(Array.from({ length: 12 }, () => h.submit(device)))
  expect(responses.filter((response) => response.status === 201)).toHaveLength(1)
  expect(responses.filter((response) => response.status === 200)).toHaveLength(11)
  expect((h.values().get('daily') as { total: number }).total).toBe(1)
})

test('100 global registrations across IPs; UTC rollover preserves registered devices', async () => {
  const now = Date.UTC(2026, 9, 22, 23, 59, 30)
  const clock = spyOn(Date, 'now').mockReturnValue(now)
  const h = harness()
  const devices = await Promise.all(Array.from({ length: 105 }, () => generateKeypair()))
  const responses = await Promise.all(devices.map((device, index) => h.submit(device, `192.0.2.${index + 1}`)))
  expect(responses.filter((response) => response.status === 201)).toHaveLength(100)
  expect(responses.filter((response) => response.status === 429)).toHaveLength(5)
  const first = devices[responses.findIndex((response) => response.status === 201)]
  expect((await h.submit(first)).status).toBe(200)
  clock.mockReturnValue(now + DAY_MS)
  expect((await h.submit(await generateKeypair())).status).toBe(201)
  expect((h.values().get('daily') as { total: number }).total).toBe(1)
  expect((await h.submit(first)).status).toBe(200)
})

test('wrong signatures, scope, terms, and excessive proof lifetimes fail before Turnstile', async () => {
  const h = harness(),
    device = await generateKeypair(),
    stranger = await generateKeypair()
  for (const changes of [
    { openpilotTerms: undefined },
    { openpilotTerms: '0' },
    { serial: '' },
    { serial: 'bad serial' },
    { serial: 'x'.repeat(65) },
    { device: stranger.publicKey },
    { type: 'pair' },
    { aud: 'other-service' },
    { terms: 'old' },
    { lifetime: 3600 },
    { lifetime: -1 },
  ]) {
    expect((await h.submit(device, '192.0.2.1', changes)).status).toBe(401)
  }
  expect(h.verify).not.toHaveBeenCalled()
  expect(h.values().size).toBe(0)
})

test('failed, replayed, misbound and unavailable Turnstile checks never consume registrations', async () => {
  const h = harness(),
    device = await generateKeypair()
  for (const result of [
    { success: false },
    { success: true, hostname: 'evil.example' },
    { success: true, hostname: 'api.asius.ai', action: 'other' },
    { success: true, hostname: 'api.asius.ai', action: 'register-device', cdata: 'wrong' },
  ]) {
    h.verify.mockImplementationOnce(async () => Response.json(result))
    expect((await h.submit(device)).status).toBe(403)
  }
  h.verify.mockImplementationOnce(async () => {
    throw new Error('Offline')
  })
  expect((await h.submit(device)).status).toBe(503)
  expect(h.values().size).toBe(0)
  expect((await h.submit(device)).status).toBe(201)
})

test('account secret failure prevents verification and device registration', async () => {
  const h = harness()
  h.env.TURNSTILE_SECRET_KEY = {
    get: async () => {
      throw new Error('Secret unavailable')
    },
  }
  const response = await h.submit(await generateKeypair())
  expect(response.status).toBe(503)
  expect(h.verify).not.toHaveBeenCalled()
  expect(h.values().size).toBe(0)
})

test('public registration uses only the trusted edge IP and bounds request bodies', async () => {
  const h = harness()
  const missingIp = await registrationRequest(new Request('https://api/v1/registration', { method: 'POST', headers: { 'X-Forwarded-For': '192.0.2.1', 'X-Registration-IP': '192.0.2.1' }, body: '{}' }), h.env)
  expect(missingIp.status).toBe(503)
  const large = await registrationRequest(new Request('https://api/v1/registration', { method: 'POST', headers: { 'CF-Connecting-IP': '192.0.2.1' }, body: 'x'.repeat(18433) }), h.env)
  expect(large.status).toBe(413)
  h.env.REGISTRATION_LIMITER.limit = async () => ({ success: false })
  const limited = await registrationRequest(new Request('https://api/v1/registration', { method: 'POST', headers: { 'CF-Connecting-IP': '192.0.2.1' }, body: '{}' }), h.env)
  expect(limited.status).toBe(429)
  expect(limited.headers.get('retry-after')).toBe('60')
  expect((await limited.json()).error).toContain('one minute')
  expect(h.verify).not.toHaveBeenCalled()
  expect(h.values().size).toBe(0)
})

test('relay rejects unregistered rooms before allocating a peer; apps need no registration', async () => {
  const h = harness(),
    device = await generateKeypair(),
    app = await generateKeypair()
  const peer = mock(async () => new Response('admission handshake'))
  const env = {
    ...h.env,
    CONNECTION_LIMITER: { limit: async () => ({ success: true }) },
    HANDOFF_LIMITER: { limit: async () => ({ success: true }) },
    PEERS: { idFromName: () => 'room', get: () => ({ fetch: peer }) } as unknown as DurableObjectNamespace,
  }
  const connect = (identity: string) => relayRequest(new Request(`https://api/v1/room/${device.publicKey}/${identity}`, { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': '192.0.2.1' } }), env)
  expect((await connect(device.publicKey)).status).toBe(403)
  expect((await connect(app.publicKey)).status).toBe(403)
  expect(peer).not.toHaveBeenCalled()
  await h.submit(device)
  expect((await connect(device.publicKey)).status).toBe(200)
  expect((await connect(app.publicKey)).status).toBe(200)
  expect(h.values().has(`device:${app.publicKey}`)).toBe(false)
  env.REGISTRY.get = () => {
    throw new Error('Unavailable')
  }
  expect((await connect(device.publicKey)).status).toBe(503)
})

test('handoffs use a separate bounded namespace and cannot bypass device registration', async () => {
  const h = harness(),
    app = await generateKeypair()
  const names: string[] = []
  const peer = mock(async (_url: string, options: RequestInit) => {
    expect((options.headers as Record<string, string>)['X-Handoff']).toBe('1')
    return new Response('handoff')
  })
  const env = {
    ...h.env,
    CONNECTION_LIMITER: { limit: async () => ({ success: true }) },
    HANDOFF_LIMITER: { limit: async () => ({ success: true }) },
    PEERS: {
      idFromName: (name: string) => {
        names.push(name)
        return name
      },
      get: () => ({ fetch: peer }),
    } as unknown as DurableObjectNamespace,
  }
  const connect = (path: string) => relayRequest(new Request(`https://api/v1/${path}/${app.publicKey}/${app.publicKey}`, { headers: { Upgrade: 'websocket', 'CF-Connecting-IP': '192.0.2.1', 'X-Handoff': '1' } }), env)
  expect((await connect('handoff')).status).toBe(200)
  expect(names).toEqual([`handoff:${app.publicKey}`])
  expect((await connect('room')).status).toBe(403)
  expect(peer).toHaveBeenCalledTimes(1)
  expect(h.values().size).toBe(0)
  env.HANDOFF_LIMITER.limit = async () => ({ success: false })
  expect((await connect('handoff')).status).toBe(429)
  expect(peer).toHaveBeenCalledTimes(1)
})

test('registered devices publish their storage server for public route links', async () => {
  const h = harness(),
    device = await generateKeypair(),
    other = await generateKeypair()
  const env = { ...h.env, CONNECTION_LIMITER: { limit: async () => ({ success: true }) } }
  const url = `https://api.asius.ai/v1/devices/${device.publicKey}/storage`
  const put = async (storage: string, signer = device, issuedAtSeconds = Math.floor(Date.now() / 1000), claims: Record<string, unknown> = {}) => {
    const token = await signJWT({ type: 'storage-home', aud: 'asius-services', device: device.publicKey, storage, ...claims }, signer.privateKey, { expiresInSeconds: 300, issuedAtSeconds })
    return storageHomeRequest(new Request(url, { method: 'PUT', headers: { authorization: `Bearer ${token}`, 'CF-Connecting-IP': '192.0.2.1' } }), env)
  }
  const get = () => storageHomeRequest(new Request(url), env)

  expect((await put('https://storage.example')).status).toBe(403)
  expect((await h.submit(device)).status).toBe(201)
  expect((await get()).status).toBe(404)
  expect((await put('https://storage.example', other)).status).toBe(401)
  expect((await put('https://storage.example', device, Math.floor(Date.now() / 1000), { aud: 'asius-turn' })).status).toBe(401)
  expect((await put('http://storage.example')).status).toBe(401)
  const now = Math.floor(Date.now() / 1000)
  expect((await put('https://Storage.Example:443', device, now)).status).toBe(200)
  const response = await get()
  expect(response.headers.get('access-control-allow-origin')).toBe('*')
  expect(await response.json()).toEqual({ storage: 'https://storage.example', updatedAt: now * 1000 })
  expect((await put('https://old.example', device, now - 10)).status).toBe(409)
  expect((await put('https://old.example', device, now)).status).toBe(409)
  expect((await put('https://storage.example', device, now)).status).toBe(200)
  expect((await put('', device, now + 1)).status).toBe(200)
  expect(await (await get()).json()).toMatchObject({ storage: '' })
})

test('the full registration record reaches only Durable Object bindings, never a public route', async () => {
  const h = harness(),
    device = await generateKeypair()
  expect(await deviceRecord(h.env.REGISTRY, device.publicKey)).toBeNull()
  const before = Date.now()
  expect((await h.submit(device)).status).toBe(201)
  const record = await deviceRecord(h.env.REGISTRY, device.publicKey)
  expect(record).toEqual({ registeredAt: expect.any(Number), terms: REGISTRATION_TERMS, openpilotTerms: '2', serial: null, storage: null, storageUpdatedAt: null })
  expect(record!.registeredAt).toBeGreaterThanOrEqual(before)

  const withSerial = await generateKeypair()
  expect((await h.submit(withSerial, '192.0.2.2', { serial: '3615161049' })).status).toBe(201)
  expect(await deviceRecord(h.env.REGISTRY, withSerial.publicKey)).toEqual({
    registeredAt: expect.any(Number),
    terms: REGISTRATION_TERMS,
    openpilotTerms: '2',
    serial: '3615161049',
    storage: null,
    storageUpdatedAt: null,
  })
  expect((await h.registry.fetch(new Request('https://registry/record/not-an-address'))).status).toBe(400)

  // Public routes answer only whether the device is registered.
  const env = { ...h.env, CONNECTION_LIMITER: { limit: async () => ({ success: true }) } }
  expect(await (await registrationRequest(new Request(`https://api.asius.ai/v1/registration/${withSerial.publicKey}`), env)).json()).toEqual({ registered: true })
  for (const path of [`/v1/registration/record/${device.publicKey}`, `/v1/registration/${device.publicKey}/record`, `/v1/registration/device/${device.publicKey}`]) {
    const response = await registrationRequest(new Request(`https://api.asius.ai${path}`), env)
    expect(response.status).toBe(404)
    expect(await response.text()).not.toContain('registeredAt')
  }
  expect((await storageHomeRequest(new Request(`https://api.asius.ai/v1/devices/${device.publicKey}/record`), env)).status).toBeGreaterThanOrEqual(400)
})

test('storage pointers accept only https origins', () => {
  expect(storageOrigin('https://storage.example:8443')).toBe('https://storage.example:8443')
  expect(storageOrigin('')).toBe('')
  for (const value of ['http://storage.example', 'https://storage.example/path', 'https://user@storage.example', 'https://storage.example?x', 'storage.example', 7]) expect(storageOrigin(value)).toBeUndefined()
})
