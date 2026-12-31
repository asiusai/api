import { expect, test } from 'bun:test'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { toBase64Url } from '../../auth/crypto.ts'
import { memoryReplayGuard } from '../../auth/request-auth.ts'
import { signRequest } from '../../schema/request-proof.ts'
import { summaryPath } from '../../schema/storage.ts'
import { signedRequest, testIdentity, testSummary } from '../../test/identity.ts'
import { sha256Base64Url } from './crypto.ts'
import { createLocalStorage } from './local-storage.ts'
import { createStorageFetch, memoryLimiter } from './server.ts'

const ORIGIN = 'https://storage.test'

async function setup(options: Parameters<typeof createStorageFetch>[1] = {}) {
  const root = await mkdtemp(join(tmpdir(), 'recordings-'))
  const owner = await testIdentity()
  const storage = createLocalStorage(root)
  const handle = createStorageFetch(storage, { isRegistered: async (id) => id === owner.publicKey, ...options })
  const call = async (method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, value?: unknown, identity = owner) => handle(await signedRequest(identity, ORIGIN + path, method, value))
  const base = `/v1/${owner.publicKey}`
  const upload = async (path: string, bytes: Uint8Array, extra: Record<string, unknown> = { encryption: 'none' }) => {
    const checksumSha256 = await sha256Base64Url(bytes)
    const reserved = await call('POST', `${base}/uploads/presign`, { path, contentLength: bytes.length, plaintextLength: bytes.length, checksumSha256, ...extra })
    if (!reserved.ok) return reserved
    const signed = await reserved.json()
    const put = await handle(new Request(signed.url, { method: 'PUT', headers: { ...signed.headers, 'content-length': String(bytes.length) }, body: bytes as BodyInit }))
    if (!put.ok) return put
    return call('POST', `${base}/uploads/complete`, { path, checksumSha256 })
  }
  return { root, storage, owner, handle, call, base, upload, cleanup: () => rm(root, { recursive: true, force: true }) }
}

const code = async (response: Response) => ((await response.json()) as { error: { code: string } }).error.code

test('plain recordings: program IDs and file paths, readable summaries, publication without keys', async () => {
  const s = await setup()
  try {
    const id = 'drive-2026-12-16_a'
    const recording = `${s.base}/recordings/${id}`
    expect(await code(await s.call('PUT', recording, { summary: { ...testSummary(id), recordingId: 'other' } }))).toBe('bad_request')
    expect(await code(await s.call('PUT', recording, { summary: testSummary(id, 'deleted') }))).toBe('bad_request')
    expect(await code(await s.call('PUT', recording, { summary: { ...testSummary(id), data: { blob: 'x'.repeat(3 * 1024 * 1024) } } }))).toBe('bad_request')
    expect(await code(await s.call('PUT', `${s.base}/recordings/..bad`, { summary: testSummary(id) }))).toBe('bad_request')
    const created = await s.call('PUT', recording, { summary: testSummary(id) })
    expect(created.status).toBe(200)
    expect(created.headers.get('x-request-id')).toMatch(/^[0-9a-f-]{36}$/)
    const stored = await readFile(join(s.root, s.owner.publicKey, summaryPath(id)), 'utf8')
    expect(JSON.parse(stored)).toEqual(testSummary(id))
    expect(await (await s.call('GET', recording)).json()).toMatchObject({ recordingId: id, summary: testSummary(id), encryption: 'none', deleted: false, expired: false })
    expect(await code(await s.call('PUT', recording, { encrypted: toBase64Url('encrypted'), etag: (await created.json()).etag }))).toBe('bad_request')

    const path = `recordings/${id}/files/0/log.bin`
    const bytes = new TextEncoder().encode('plain log')
    expect(await code(await s.call('POST', `${s.base}/uploads/presign`, { path: `recordings/${id}/files/a/b/c/d/e`, contentLength: 1, plaintextLength: 1, checksumSha256: 'A'.repeat(43), encryption: 'none' }))).toBe('bad_request')
    expect(await code(await s.call('POST', `${s.base}/uploads/presign`, { path: `recordings/${id}/files/.hidden`, contentLength: 1, plaintextLength: 1, checksumSha256: 'A'.repeat(43), encryption: 'none' }))).toBe('bad_request')
    expect(await code(await s.call('POST', `${s.base}/uploads/presign`, { path: `recordings/unclaimed/files/x`, contentLength: 1, plaintextLength: 1, checksumSha256: 'A'.repeat(43), encryption: 'none' }))).toBe('conflict')
    expect(await code(await s.call('POST', `${s.base}/uploads/presign`, { path, contentLength: bytes.length + 1, plaintextLength: bytes.length, checksumSha256: 'A'.repeat(43), encryption: 'none' }))).toBe('bad_request')
    expect(await code(await s.call('POST', `${s.base}/uploads/presign`, { path, contentLength: 64, plaintextLength: bytes.length, checksumSha256: 'A'.repeat(43) }))).toBe('encryption_mismatch')
    expect((await s.upload(path, bytes)).status).toBe(200)
    const checksumSha256 = await sha256Base64Url(bytes)
    const files = (await (await s.call('GET', `${recording}/files?limit=10`)).json()) as { files: unknown[]; cursor: string | null }
    expect(files).toEqual({ files: [expect.objectContaining({ path, file: '0/log.bin', encryption: 'none', storedLength: bytes.length, plaintextLength: bytes.length, checksumSha256 })], cursor: null })

    const summaryKey = { path: summaryPath(id), checksumSha256: await sha256Base64Url(stored) }
    const publication = `${recording}/publication`
    expect(await code(await s.call('PUT', publication, { enabled: true, files: [summaryKey, { path, checksumSha256, key: toBase64Url(new Uint8Array(32)) }] }))).toBe('bad_request')
    expect(await (await s.call('PUT', publication, { enabled: true, files: [summaryKey, { path, checksumSha256 }] })).json()).toEqual({ enabled: true, fileCount: 1, canManage: true })
    const published = await (await s.handle(new Request(`${ORIGIN}${recording}`))).json()
    expect(published).toMatchObject({ recordingId: id, summary: testSummary(id), encryption: 'none', keys: [summaryKey, { path, checksumSha256 }] })
    const publishedFiles = await (await s.handle(new Request(`${ORIGIN}${recording}/files`))).json()
    expect(publishedFiles).toMatchObject({ files: [{ path, checksumSha256 }], cursor: null })
    const downloadBody = JSON.stringify({ paths: [path] })
    const downloadRes = await (await s.handle(new Request(`${ORIGIN}${s.base}/downloads/presign`, { method: 'POST', body: downloadBody, headers: { 'content-type': 'application/json', 'content-length': String(downloadBody.length) } }))).json()
    expect(await (await s.handle(new Request(downloadRes.urls[0].url))).text()).toBe('plain log')
    // A signed-in user from another account can also read and download published recordings.
    const outsider = await testIdentity()
    expect(await (await s.call('GET', recording, undefined, outsider)).json()).toMatchObject({ recordingId: id, keys: [summaryKey, { path, checksumSha256 }] })
    expect(await (await s.call('GET', `${recording}/files`, undefined, outsider)).json()).toMatchObject({ files: [{ path, checksumSha256 }], cursor: null })
    expect((await s.call('POST', `${s.base}/downloads/presign`, { paths: [path] }, outsider)).status).toBe(200)
  } finally {
    await s.cleanup()
  }
})

test('lists recordings newest first with cursors, and deletes keep a tombstone', async () => {
  let now = Date.now()
  const s = await setup({ now: () => now })
  try {
    for (const id of ['b', 'a', 'c']) {
      now += 1000
      expect((await s.call('PUT', `${s.base}/recordings/${id}`, { summary: testSummary(id) })).status).toBe(200)
    }
    const first = (await (await s.call('GET', `${s.base}/recordings?limit=2`)).json()) as { recordings: { recordingId: string; createdAt: number }[]; cursor: string }
    expect(first.recordings.map((entry) => entry.recordingId)).toEqual(['c', 'a'])
    expect(first.recordings[0]!.createdAt).toBe(now)
    const second = await (await s.call('GET', `${s.base}/recordings?limit=2&cursor=${encodeURIComponent(first.cursor)}`)).json()
    expect(second).toMatchObject({ recordings: [{ recordingId: 'b' }], cursor: null })

    const current = await (await s.call('GET', `${s.base}/recordings/a`)).json()
    expect(await code(await s.call('DELETE', `${s.base}/recordings/a`, { summary: testSummary('a', 'deleted'), etag: 'stale' }))).toBe('precondition_failed')
    expect((await s.call('DELETE', `${s.base}/recordings/a`, { summary: testSummary('a', 'deleted'), etag: current.etag })).status).toBe(200)
    expect(await code(await s.call('PUT', `${s.base}/recordings/a`, { summary: testSummary('a') }))).toBe('recording_deleted')
    const listed = (await (await s.call('GET', `${s.base}/recordings`)).json()) as { recordings: { recordingId: string; deleted: boolean; summary?: unknown }[] }
    expect(listed.recordings.map((entry) => [entry.recordingId, entry.deleted])).toEqual([
      ['c', false],
      ['a', true],
      ['b', false],
    ])
    expect(listed.recordings.every((entry) => entry.summary === undefined)).toBe(true)

    const withSummaries = (await (await s.call('GET', `${s.base}/recordings?includeSummary=1`)).json()) as {
      recordings: { recordingId: string; deleted: boolean; summary?: { recordingId: string } }[]
    }
    expect(withSummaries.recordings.map((entry) => [entry.recordingId, entry.summary?.recordingId ?? null])).toEqual([
      ['c', 'c'],
      ['a', null],
      ['b', 'b'],
    ])
  } finally {
    await s.cleanup()
  }
})

test('request signatures: audience, body, clock window, replay, identity, and registration', async () => {
  const s = await setup()
  try {
    const path = `${s.base}/storage`
    expect(await code(await s.handle(new Request(ORIGIN + path)))).toBe('unauthorized')
    expect(await code(await s.handle(await signedRequest(s.owner, ORIGIN + path, 'GET', undefined, { aud: 'https://other.test' })))).toBe('unauthorized')
    const stale = await s.handle(await signedRequest(s.owner, ORIGIN + path, 'GET', undefined, { now: Date.now() - 300_000 }))
    expect(stale.status).toBe(401)
    expect(((await stale.json()) as { error: { code: string; serverTime: number } }).error).toMatchObject({ code: 'clock_skew', serverTime: expect.any(Number) })
    const request = await signedRequest(s.owner, ORIGIN + path)
    expect((await s.handle(request.clone())).status).toBe(200)
    expect(await code(await s.handle(request))).toBe('replayed_request')
    const body = JSON.stringify({ summary: testSummary('x') })
    const authorization = await signRequest(s.owner.signer, { aud: ORIGIN, method: 'PUT', path: `${s.base}/recordings/x`, body: '{}' })
    expect(await code(await s.handle(new Request(`${ORIGIN}${s.base}/recordings/x`, { method: 'PUT', body, headers: { authorization, 'content-length': String(body.length) } })))).toBe('unauthorized')
    const outsider = await testIdentity()
    expect(await code(await s.call('PUT', `${s.base}/recordings/x`, { summary: testSummary('x') }, outsider))).toBe('forbidden')
    expect(await code(await s.call('GET', `${s.base}/recordings`, undefined, outsider))).toBe('forbidden')
    expect(await code(await s.handle(await signedRequest(outsider, `${ORIGIN}/v1/${outsider.publicKey}/storage`)))).toBe('registration_required')
    expect(await code(await s.handle(new Request(`${ORIGIN}/v1/${s.owner.publicKey}/storage`, { headers: { authorization: 'Data abc' } })))).toBe('unauthorized')
  } finally {
    await s.cleanup()
  }
})

test('rate limits answer rate_limited with retry-after, and internal errors never leak their text', async () => {
  const s = await setup({ publishedLimiter: memoryLimiter(1), replay: memoryReplayGuard() })
  try {
    const url = `${ORIGIN}/v1/${s.owner.publicKey}/recordings/none`
    expect(await code(await s.handle(new Request(url)))).toBe('not_found')
    const limited = await s.handle(new Request(url))
    expect(limited.status).toBe(429)
    expect(limited.headers.get('retry-after')).toBe('60')
    expect(await code(limited)).toBe('rate_limited')
  } finally {
    await s.cleanup()
  }
  const broken = createStorageFetch({ getText: async () => { throw new Error('S3 secret detail') } } as never, { isRegistered: async () => true })
  const owner = await testIdentity()
  const response = await broken(await signedRequest(owner, `${ORIGIN}/v1/${owner.publicKey}/access`))
  expect(response.status).toBe(500)
  expect(await response.text()).not.toContain('secret')
})

test('health has one shape', async () => {
  const s = await setup({ version: 'abc' })
  try {
    expect(await (await s.handle(new Request(`${ORIGIN}/health`))).json()).toEqual({ service: 'asius-storage', version: 'abc', status: 'ok' })
  } finally {
    await s.cleanup()
  }
})
