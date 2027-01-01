import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import worker from '../worker.ts'
import { signedRequest, testIdentity } from '../../../test/identity.ts'
import { registerTestDevice, testEnv } from '../../test/env.ts'

afterEach(() => mock.restore())
const API = 'https://api.asius.ai'

test('TURN credentials for a registered device; one use per signature', async () => {
  const { env } = testEnv()
  const device = await testIdentity()
  let upstream: () => Response = () => Response.json({ iceServers: [{ urls: ['turn:turn.example:3478'], username: 'u', credential: 'c' }] })
  spyOn(globalThis, 'fetch').mockImplementation((async () => upstream()) as unknown as typeof globalThis.fetch)
  const signed = (method: 'POST' = 'POST', url = `${API}/v1/turn/credentials`, body?: unknown, headers: Record<string, string> = {}) =>
    signedRequest(device, url, method, body, { headers: { 'cf-connecting-ip': '192.0.2.1', ...headers } })
  expect((await worker.fetch(await signed(), env)).status).toBe(403)
  await registerTestDevice(env, device.publicKey)
  const request = await signed()
  const response = await worker.fetch(request.clone(), env)
  expect(response.status).toBe(200)
  expect(await response.json()).toMatchObject({ iceServers: [{ urls: ['turn:turn.example:3478'] }], expiresAt: expect.any(Number) })
  const replay = await worker.fetch(request, env)
  expect([replay.status, (await replay.json()).error.code]).toEqual([401, 'replayed_request'])
  upstream = () => new Response('internal detail', { status: 500 })
  const failed = await worker.fetch(await signed(), env)
  expect([failed.status, (await failed.json()).error.code]).toEqual([502, 'upstream_failed'])
  let attempts = 0
  const seenCookies: (string | undefined)[] = []
  spyOn(globalThis, 'fetch').mockImplementation((async (_input: unknown, init?: RequestInit) => {
    seenCookies.push((init?.headers as Record<string, string> | undefined)?.cookie)
    return upstream()
  }) as unknown as typeof globalThis.fetch)
  upstream = () => {
    attempts++
    return attempts === 1
      ? new Response('transient', { status: 502 })
      : Response.json({ iceServers: [{ urls: ['turn:turn.example:3478'], username: 'u', credential: 'c' }] }, { headers: { 'set-cookie': 'cf_turn_hint=abc123; Path=/; HttpOnly' } })
  }
  const recovered = await worker.fetch(await signed(), env)
  expect(recovered.status).toBe(200)
  expect(attempts).toBe(2)
  const cached = await worker.fetch(await signed(), env)
  expect(cached.status).toBe(200)
  expect(seenCookies.at(-1)).toBe('cf_turn_hint=abc123')
  const withBody = await worker.fetch(await signedRequest(device, `${API}/v1/turn/credentials`, 'POST', { a: 1 }, { headers: { 'cf-connecting-ip': '192.0.2.1' } }), env)
  expect(withBody.status).toBe(400)
})
