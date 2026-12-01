import { expect, test } from 'bun:test'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { canonicalJSON, sha256Base64Url } from './crypto.ts'
import { createLocalStorage } from './local-storage.ts'
import { summaryPath } from './route-path.ts'
import { createStorageFetch } from './server.ts'

const route = '00000001--0123456789'
const summary = { version: 1, routeId: route, status: 'complete', startTime: 1000, durationSeconds: 60, distanceMeters: 200, engagedSeconds: 30, startLocation: null, endLocation: null }

test('plain routes store readable summaries and files, keep claim checks, and publish without keys', async () => {
  const root = await mkdtemp(join(tmpdir(), 'plain-route-'))
  try {
    const owner = await generateKeypair()
    const storage = createLocalStorage(root)
    const handle = createStorageFetch(storage, { isRegistered: async (id) => id === owner.publicKey })
    const call = async (method: string, path: string, value?: unknown) => {
      const body = value === undefined ? '' : JSON.stringify(value)
      const proof = {
        v: 2,
        scope: 'asius-storage-request-pq-v1',
        identity: owner.publicKey,
        signingKey: signingPublicKeyFromPrivateKey(owner.privateKey),
        method,
        path,
        bodyHash: await sha256Base64Url(body),
        timestamp: Math.floor(Date.now() / 1000),
      }
      const signature = toBase64Url(await signMLDSA65(new TextEncoder().encode(canonicalJSON(proof)), owner.privateKey))
      return handle(
        new Request(`https://storage.test${path}`, {
          method,
          ...(value === undefined ? {} : { body }),
          headers: { 'content-length': String(new TextEncoder().encode(body).length), authorization: `Data ${toBase64Url(canonicalJSON({ ...proof, signature }))}` },
        }),
      )
    }
    const routePath = `/v1/${owner.publicKey}/routes/${route}`
    expect((await call('PUT', routePath, { summary: { ...summary, routeId: '00000001--aaaaaaaaaa' } })).status).toBe(400)
    expect((await call('PUT', routePath, { summary: { ...summary, status: 'deleted' } })).status).toBe(400)
    const created = await call('PUT', routePath, { summary })
    expect(created.status).toBe(200)
    const stored = await readFile(join(root, owner.publicKey, summaryPath(route)), 'utf8')
    expect(JSON.parse(stored)).toEqual(summary)
    expect(await (await call('GET', routePath)).json()).toMatchObject({ plainSummary: stored, encryption: 'none', deleted: false })
    expect((await (await call('GET', `/v1/${owner.publicKey}/routes?limit=20`)).json()).entries[0]).toMatchObject({ routeId: route, encryption: 'none' })
    expect((await call('PUT', routePath, { encrypted: toBase64Url('not a plain summary'), etag: (await created.json()).etag })).status).toBe(400)

    const path = `routes/${route}/0/qlog.zst`
    const bytes = new TextEncoder().encode('plain log')
    const checksumSha256 = await sha256Base64Url(bytes)
    const uploads = `/v1/${owner.publicKey}/uploads`
    expect((await call('POST', uploads, { path, contentLength: bytes.length + 1, plaintextLength: bytes.length, checksumSha256, encryption: 'none' })).status).toBe(400)
    expect((await call('POST', uploads, { path, contentLength: bytes.length + 64, plaintextLength: bytes.length, checksumSha256 })).status).toBe(400)
    const signed = await (await call('POST', uploads, { path, contentLength: bytes.length, plaintextLength: bytes.length, checksumSha256, encryption: 'none' })).json()
    const put = await handle(new Request(signed.url, { method: 'PUT', headers: { ...signed.headers, 'content-length': String(bytes.length) }, body: bytes }))
    expect(put.ok).toBe(true)
    expect((await call('POST', `${uploads}/complete`, { path, checksumSha256 })).status).toBe(200)
    expect(new Uint8Array(await readFile(join(root, owner.publicKey, path)))).toEqual(bytes)
    const files = (await (await call('GET', `${routePath}/files`)).json()).files
    expect(files).toEqual([expect.objectContaining({ path, encryption: 'none', encryptedLength: bytes.length, checksumSha256 })])

    const summaryKey = { path: summaryPath(route), checksumSha256: await sha256Base64Url(stored) }
    const publicPath = `${routePath}/public`
    expect((await call('PUT', publicPath, { enabled: true, files: [summaryKey, { path, checksumSha256, key: toBase64Url(new Uint8Array(32)) }] })).status).toBe(400)
    expect((await call('PUT', publicPath, { enabled: true, files: [summaryKey, { path, checksumSha256 }] })).status).toBe(200)
    const published = await (await handle(new Request(`https://storage.test/v1/published/${owner.publicKey}/${route}`))).json()
    expect(published).toMatchObject({ plainSummary: stored, encryption: 'none', keys: [summaryKey, { path, checksumSha256 }] })
    expect(published.encryptedSummary).toBeUndefined()
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
