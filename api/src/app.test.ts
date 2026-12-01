import { expect, mock, test } from 'bun:test'
import { handleRequest as handleApiRequest } from './app.ts'
import type { Env } from './env.ts'

const rateLimiter = { limit: mock(async () => ({ success: true })) }
const env = {
  CLOUDFLARE_TURN_KEY_ID: 'test-key-id',
  CLOUDFLARE_TURN_KEY: { get: async () => 'test-key' },
  TURN_CREDENTIAL_TTL_SECONDS: '3600',
  TURN_RATE_LIMITER: rateLimiter,
} as unknown as Env
const handleRequest = (request: Request) => handleApiRequest(request, env)

for (const origin of ['https://external.example', 'capacitor://localhost', 'null', undefined]) {
  test(`API accepts preflight from ${origin ?? 'no origin'}`, async () => {
    const headers = new Headers({ 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type, authorization, x-client-version' })
    if (origin) headers.set('origin', origin)
    const response = await handleRequest(new Request('https://api.asius.ai/v1/turn/credentials', { method: 'OPTIONS', headers }))
    expect(response.status).toBe(204)
    expect(response.headers.get('access-control-allow-origin')).toBe(origin ?? '*')
    expect(response.headers.get('access-control-allow-headers')).toContain('x-client-version')
    expect(response.headers.get('access-control-allow-credentials')).toBe('true')
  })

  test(`retired API routes stay inaccessible from ${origin ?? 'no origin'}`, async () => {
    const headers = new Headers({ 'content-type': 'application/json' })
    if (origin) headers.set('origin', origin)
    const response = await handleRequest(new Request('https://api.asius.ai/v1/ops/tasks', { method: 'POST', headers, body: JSON.stringify({ text: 'Test' }) }))
    expect(response.status).toBe(404)
    if (origin) expect(response.headers.get('access-control-allow-origin')).toBe(origin)
    expect((await response.json()).error).toBe('Not found')
  })
}

test('support and legacy commerce, media, authentication and customer routes are retired', async () => {
  for (const path of [
    '/v1/store/newsletter/subscribe',
    '/v1/store/newsletter/unsubscribe',
    '/v1/support/messages',
    '/v1/auth/login',
    '/v1/ops/products',
    '/v1/ops/users',
    '/v1/ops/invoices',
    '/v1/store/products',
    '/v1/store/checkout',
    '/v1/store/checkout/shipping',
    '/v1/store/checkout/complete',
    '/v1/store/orders',
    '/v1/store/portal/login',
    '/v1/store/webhook',
    '/v1/store/media/test.glb',
  ]) {
    for (const method of ['GET', 'POST']) {
      const response = await handleRequest(new Request(`https://api.asius.ai${path}`, { method }))
      expect(response.status).toBe(404)
      expect(response.headers.get('cache-control')).toBe('no-store')
    }
  }
})

test('TURN dispatch enforces method, body, authorization, and rate-limit response headers', async () => {
  const request = (method = 'POST', body?: string) => new Request('https://api.asius.ai/v1/turn/credentials', { method, body, headers: { origin: 'https://app.asius.ai' } })
  const get = await handleRequest(request('GET'))
  expect(get.status).toBe(405)
  expect(get.headers.get('allow')).toBe('POST, OPTIONS')
  expect((await handleRequest(request('POST', '{}'))).status).toBe(400)
  expect((await handleRequest(request('POST', 'x'.repeat(17_000)))).status).toBe(413)
  const missingProof = await handleRequest(request())
  expect(missingProof.status).toBe(401)
  expect(await missingProof.json()).toEqual({ error: 'Invalid authorization' })
  expect(missingProof.headers.get('cache-control')).toBe('no-store')
  expect(missingProof.headers.get('x-content-type-options')).toBe('nosniff')
  expect(missingProof.headers.get('x-request-id')).toBeTruthy()
  rateLimiter.limit.mockImplementationOnce(async () => ({ success: false }))
  const limited = await handleRequest(request())
  expect(limited.status).toBe(429)
  expect(limited.headers.get('retry-after')).toBe('60')
  expect(limited.headers.get('access-control-allow-origin')).toBe('https://app.asius.ai')
})
