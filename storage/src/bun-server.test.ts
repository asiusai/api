import { afterEach, expect, mock, spyOn, test } from 'bun:test'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { canonicalJSON, sha256Base64Url } from './crypto.ts'
import { summaryPath } from './route-path.ts'
import { deviceCheckFromEnv, fetchOptionsFromEnv, startStorageServer } from './bun-server.ts'
import { createLocalStorage } from './local-storage.ts'

afterEach(() => mock.restore())

test('self-hosted storage admits only listed device keys', async () => {
  const [allowed, other] = await Promise.all([generateKeypair(), generateKeypair()])
  const check = deviceCheckFromEnv({ STORAGE_DEVICES: ` ${allowed.publicKey},\n` })
  expect(await check(allowed.publicKey)).toBe(true)
  expect(await check(other.publicKey)).toBe(false)
  expect(() => deviceCheckFromEnv({})).toThrow('STORAGE_DEVICES is required')
  expect(() => deviceCheckFromEnv({ STORAGE_DEVICES: 'not-a-key' })).toThrow('invalid device key')
})

test('the registered keyword checks the Asius device registry', async () => {
  const fetch = spyOn(globalThis, 'fetch').mockImplementation((async () => Response.json({ registered: true })) as unknown as typeof globalThis.fetch)
  expect(await deviceCheckFromEnv({ STORAGE_DEVICES: 'registered', REGISTRATION_ORIGIN: 'https://api.example' })('device')).toBe(true)
  expect(String(fetch.mock.calls[0]?.[0])).toBe('https://api.example/v1/registration/device')
})

test('quota, retention and public URL come from the environment', () => {
  const options = fetchOptionsFromEnv({ STORAGE_QUOTA_GB: '500', STORAGE_RETENTION_DAYS: '365', STORAGE_PUBLIC_URL: 'https://storage.example/' })
  expect(options).toMatchObject({ storageLimitBytes: 500_000_000_000, retentionDays: 365, publicBaseUrl: 'https://storage.example' })
  expect(() => fetchOptionsFromEnv({ STORAGE_QUOTA_GB: '-1' })).toThrow('positive')
  expect(() => fetchOptionsFromEnv({ STORAGE_PUBLIC_URL: 'http://storage.example' })).toThrow('https origin')
  expect(() => fetchOptionsFromEnv({ STORAGE_PUBLIC_URL: 'https://storage.example/path' })).toThrow('https origin')
})

test('the Bun server serves the shared storage handler', async () => {
  const root = await mkdtemp(join(tmpdir(), 'asius-storage-'))
  const server = startStorageServer({ storage: createLocalStorage(root), port: 0, maintenance: false, isRegistered: async () => true, storageLimitBytes: 1_000, retentionDays: 7 })
  try {
    const response = await fetch(`http://127.0.0.1:${server.port}/v1/config`)
    expect(response.ok).toBe(true)
  } finally {
    server.stop(true)
    await rm(root, { recursive: true, force: true })
  }
})

test('environment-only entrypoint writes to a custom folder and enforces its device list', async () => {
  const root = await mkdtemp(join(tmpdir(), 'storage-env-'))
  const owner = await generateKeypair()
  const child = Bun.spawn([process.execPath, new URL('./index.ts', import.meta.url).pathname], {
    env: { PATH: process.env.PATH, STORAGE_DIR: root, STORAGE_HOST: '127.0.0.1', STORAGE_PORT: '0', STORAGE_DEVICES: owner.publicKey, STORAGE_QUOTA_GB: '1', STORAGE_RETENTION_DAYS: '7' },
    stdout: 'pipe',
    stderr: 'pipe',
  })
  try {
    const reader = child.stdout.getReader()
    let line = ''
    while (!line.includes('\n')) {
      const chunk = await reader.read()
      if (chunk.done) throw new Error(await new Response(child.stderr).text())
      line += new TextDecoder().decode(chunk.value)
    }
    reader.releaseLock()
    const origin = /http:\/\/127\.0\.0\.1:\d+/.exec(line)![0]
    expect((await fetch(`${origin}/v1/${owner.publicKey}/routes`)).status).toBe(401)
    const routeId = '00000001--0123456789'
    const summary = { version: 1, routeId, status: 'complete', startTime: 1000, durationSeconds: 1, distanceMeters: 0, engagedSeconds: 0, startLocation: null, endLocation: null }
    const body = JSON.stringify({ summary })
    const path = `/v1/${owner.publicKey}/routes/${routeId}`
    const proof = {
      v: 2,
      scope: 'asius-storage-request-pq-v1',
      identity: owner.publicKey,
      signingKey: signingPublicKeyFromPrivateKey(owner.privateKey),
      method: 'PUT',
      path,
      bodyHash: await sha256Base64Url(body),
      timestamp: Math.floor(Date.now() / 1000),
    }
    const signature = toBase64Url(await signMLDSA65(new TextEncoder().encode(canonicalJSON(proof)), owner.privateKey))
    const response = await fetch(origin + path, { method: 'PUT', body, headers: { authorization: `Data ${toBase64Url(canonicalJSON({ ...proof, signature }))}` } })
    expect(response.status).toBe(200)
    expect(JSON.parse(await readFile(join(root, owner.publicKey, summaryPath(routeId)), 'utf8'))).toEqual(summary)
  } finally {
    child.kill()
    await child.exited
    await rm(root, { recursive: true, force: true })
  }
}, 15_000)
