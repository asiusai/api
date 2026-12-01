import { expect, mock, test } from 'bun:test'
import { generateKeypair, signJWT } from '../../../auth/helpers.ts'
import type { Env } from '../env.ts'
import { issueTurnCredentials } from './turn-service.ts'

const now = Math.floor(Date.now() / 1000) * 1000
const iceServers = [
  { urls: ['stun:stun.cloudflare.com:3478'] },
  {
    urls: ['turn:turn.cloudflare.com:3478?transport=udp', 'turns:turn.cloudflare.com:5349?transport=tcp'],
    username: 'temporary-user',
    credential: 'temporary-password',
  },
]

const registeredKeys = await generateKeypair()
const setup = () => {
  const registryFetch = mock(async (url: string) => Response.json({ registered: url.endsWith('/' + registeredKeys.publicKey) }))
  const fetchUpstream = mock(async (_input: string | URL | Request, _init?: RequestInit) => Response.json({ iceServers }))
  const dependencies = {
    registry: { idFromName: () => 'devices', get: () => ({ fetch: registryFetch }) } as unknown as Env['REGISTRY'],
    deviceRateLimiter: { limit: mock(async (_input: { key: string }) => ({ success: true })) },
    keyId: 'turn-key-id',
    key: 'turn-key-secret',
    credentialTtlSeconds: 3600,
    rateLimiter: { limit: mock(async (_input: { key: string }) => ({ success: true })) },
    fetch: fetchUpstream,
    now: () => now,
  }
  return { dependencies, fetchUpstream, registryFetch }
}

const authorization = async (overrides: Record<string, unknown> = {}, privateKey?: string) => {
  const keys = privateKey ? undefined : registeredKeys
  const signer = privateKey ?? keys!.privateKey
  const identity = keys?.publicKey
  const token = await signJWT({ type: 'turn', aud: 'asius-turn', identity, method: 'POST', path: '/v1/turn/credentials', ...overrides }, signer, {
    issuedAtSeconds: now / 1000,
    expiresInSeconds: 60,
  })
  return `Bearer ${token}`
}

test('verifies registered device key possession and returns temporary Cloudflare ICE servers', async () => {
  const { dependencies, fetchUpstream } = setup()
  const response = await issueTurnCredentials(new Request('https://api.asius.ai/v1/turn/credentials', { method: 'POST', headers: { authorization: await authorization() } }), dependencies)

  expect(response).toEqual({ status: 200, body: { iceServers, expiresAt: now + 3_600_000 } })
  expect(fetchUpstream).toHaveBeenCalledTimes(1)
  const [url, init] = fetchUpstream.mock.calls[0]
  expect(url).toBe('https://rtc.live.cloudflare.com/v1/turn/keys/turn-key-id/credentials/generate-ice-servers')
  expect(init).toMatchObject({
    method: 'POST',
    headers: { authorization: 'Bearer turn-key-secret', 'content-type': 'application/json' },
    body: JSON.stringify({ ttl: 3600 }),
  })
})

test('rejects missing, mismatched, stale, and wrong-purpose proofs', async () => {
  const { dependencies, fetchUpstream } = setup()
  const signer = await generateKeypair()
  const other = await generateKeypair()
  const stale = await signJWT({ type: 'turn', aud: 'asius-turn', identity: signer.publicKey }, signer.privateKey, {
    issuedAtSeconds: now / 1000 - 91,
    expiresInSeconds: 120,
  })
  const cases = [undefined, await authorization({ identity: other.publicKey }, signer.privateKey), `Bearer ${stale}`, await authorization({ type: 'pair' }), await authorization({ aud: 'something-else' }), await authorization({ method: 'GET' }), await authorization({ path: '/v1/turn/credentials?other' })]

  for (const auth of cases) {
    const request = new Request('https://api.asius.ai/v1/turn/credentials', {
      method: 'POST',
      headers: auth ? { authorization: auth } : undefined,
    })
    expect((await issueTurnCredentials(request, dependencies)).status).toBe(401)
  }
  expect(fetchUpstream).not.toHaveBeenCalled()
})

test('does not expose Cloudflare errors or accept malformed credential responses', async () => {
  const keypair = registeredKeys
  const auth = await authorization({ identity: keypair.publicKey }, keypair.privateKey)
  const request = () => new Request('https://api.asius.ai/v1/turn/credentials', { method: 'POST', headers: { authorization: auth } })
  const { dependencies: base } = setup()

  const failed = await issueTurnCredentials(request(), {
    ...base,
    fetch: mock(async () => new Response('sensitive upstream details', { status: 401 })),
  })
  const malformed = await issueTurnCredentials(request(), {
    ...base,
    fetch: mock(async () => Response.json({ iceServers: [{ nope: true }] })),
  })
  const unavailable = await issueTurnCredentials(request(), {
    ...base,
    fetch: mock(async () => {
      throw new Error('network details')
    }),
  })

  expect(failed).toEqual({ status: 502, body: { error: 'TURN credentials unavailable' } })
  expect(malformed).toEqual({ status: 502, body: { error: 'Invalid TURN credentials response' } })
  expect(unavailable).toEqual({ status: 502, body: { error: 'TURN credentials unavailable' } })
})

test('IP allowance cannot be bypassed by forwarded headers', async () => {
  const { dependencies, fetchUpstream } = setup()
  const counts = new Map<string, number>()
  dependencies.rateLimiter.limit.mockImplementation(async ({ key }: { key: string }) => {
    const count = (counts.get(key) ?? 0) + 1
    counts.set(key, count)
    return { success: count <= 10 }
  })
  for (let index = 0; index < 11; index++) {
    const response = await issueTurnCredentials(
      new Request('https://api.asius.ai/v1/turn/credentials', {
        method: 'POST',
        headers: { authorization: await authorization(), 'cf-connecting-ip': '192.0.2.1', 'x-forwarded-for': `192.0.2.${index + 10}` },
      }),
      dependencies,
    )
    expect(response.status).toBe(index < 10 ? 200 : 429)
  }
  expect(fetchUpstream).toHaveBeenCalledTimes(10)
  expect(counts.size).toBe(1)
})

test('limiter failure stops provider access and invalid proofs consume the IP allowance', async () => {
  const { dependencies, fetchUpstream } = setup()
  const request = new Request('https://api.asius.ai/v1/turn/credentials', { method: 'POST', headers: { 'cf-connecting-ip': '192.0.2.2' } })
  expect((await issueTurnCredentials(request, dependencies)).status).toBe(401)
  expect(dependencies.rateLimiter.limit).toHaveBeenCalledTimes(1)
  dependencies.rateLimiter.limit.mockImplementation(async () => {
    throw new Error('unavailable')
  })
  expect((await issueTurnCredentials(request, dependencies)).status).toBe(503)
  expect(fetchUpstream).not.toHaveBeenCalled()
})

test('rejects unregistered keys and legacy app proofs before provider access', async () => {
  const { dependencies, fetchUpstream } = setup()
  const app = await generateKeypair()
  for (const [proof, status] of [
    [await authorization({ identity: app.publicKey }, app.privateKey), 403],
    [await authorization({ method: undefined, path: undefined }), 401],
  ] as const) {
    const request = new Request('https://api.asius.ai/v1/turn/credentials', { method: 'POST', headers: { authorization: proof } })
    expect((await issueTurnCredentials(request, dependencies)).status).toBe(status)
  }
  expect(dependencies.deviceRateLimiter.limit).not.toHaveBeenCalled()
  expect(fetchUpstream).not.toHaveBeenCalled()
})

test('device allowance is shared across IP addresses and fails closed', async () => {
  const { dependencies, fetchUpstream, registryFetch } = setup()
  const proof = await authorization()
  const request = (ip: string) => new Request('https://api.asius.ai/v1/turn/credentials', {
    method: 'POST', headers: { authorization: proof, 'cf-connecting-ip': ip },
  })
  expect((await issueTurnCredentials(request('192.0.2.1'), dependencies)).status).toBe(200)
  dependencies.deviceRateLimiter.limit.mockImplementation(async () => ({ success: false }))
  expect((await issueTurnCredentials(request('192.0.2.2'), dependencies)).status).toBe(429)
  expect(dependencies.deviceRateLimiter.limit.mock.calls).toEqual([[{ key: registeredKeys.publicKey }], [{ key: registeredKeys.publicKey }]])
  dependencies.deviceRateLimiter.limit.mockImplementation(async () => { throw new Error('limiter unavailable') })
  expect((await issueTurnCredentials(request('192.0.2.3'), dependencies)).status).toBe(503)
  registryFetch.mockImplementation(async () => { throw new Error('registry unavailable') })
  expect((await issueTurnCredentials(request('192.0.2.4'), dependencies)).status).toBe(503)
  expect(fetchUpstream).toHaveBeenCalledTimes(1)
})
