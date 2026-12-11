import { expect, test } from 'bun:test'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { createStorageAdminFetch } from './admin.ts'
import { startStorageServer } from './bun-server.ts'
import { canonicalJSON, sha256Base64Url } from './crypto.ts'
import { createLocalStorage } from './local-storage.ts'
import { createStorageFetch } from './server.ts'
import { STORAGE_FULL_MESSAGE, UPLOAD_BLOCKED_MESSAGE } from './upload-policy.ts'

const DAY_MS = 86_400_000
const summary = (routeId: string, status = 'complete') => ({ version: 1, routeId, status, startTime: 1000, durationSeconds: 60, distanceMeters: 200, engagedSeconds: 30, startLocation: null, endLocation: null })

/** A temporary local store, a registered device, the public handler, and the operator handler. */
async function setup(defaultLimit: number) {
  const root = await mkdtemp(join(tmpdir(), 'storage-admin-'))
  const owner = await generateKeypair()
  const storage = createLocalStorage(root)
  const isRegistered = async (id: string) => id === owner.publicKey
  const handle = createStorageFetch(storage, { isRegistered, storageLimitBytes: defaultLimit })
  const admin = createStorageAdminFetch(storage, { isRegistered, storageLimitBytes: defaultLimit })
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
  const operator = (method: string, path: string, value?: unknown) =>
    admin(new Request(`https://storage-admin${path}`, { method, ...(value === undefined ? {} : { body: JSON.stringify(value), headers: { 'content-type': 'application/json' } }) }))
  const base = `/v1/${owner.publicKey}`
  /** Claim a plain route with its summary. */
  const claim = (routeId: string) => call('PUT', `${base}/routes/${routeId}`, { summary: summary(routeId) })
  /** Reserve, upload, and confirm a plain log. Returns the first failed response, or the final one. */
  const upload = async (routeId: string, segment: number, size: number) => {
    const bytes = new Uint8Array(size).fill(segment + 1)
    const path = `routes/${routeId}/${segment}/qlog.zst`
    const checksumSha256 = await sha256Base64Url(bytes)
    const reserved = await call('POST', `${base}/uploads`, { path, contentLength: size, plaintextLength: size, checksumSha256, encryption: 'none' })
    if (!reserved.ok) return reserved
    const signed = await reserved.json()
    const put = await handle(new Request(signed.url, { method: 'PUT', headers: { ...signed.headers, 'content-length': String(size) }, body: bytes }))
    if (!put.ok) return put
    return call('POST', `${base}/uploads/complete`, { path, checksumSha256 })
  }
  return { root, owner: owner.publicKey, base, call, operator, claim, upload, cleanup: () => rm(root, { recursive: true, force: true }) }
}

const routeA = '00000001--0123456789'
const routeB = '00000002--0123456789'
const routeC = '00000003--0123456789'

test('the operator list shows usage, routes, and the last write of each owner', async () => {
  const s = await setup(1_000_000)
  try {
    expect((await s.claim(routeA)).status).toBe(200)
    expect((await s.upload(routeA, 0, 2_000)).status).toBe(200)
    const list = await (await s.operator('GET', '/owners')).json()
    expect(list).toMatchObject({ defaultLimitBytes: 1_000_000, retentionDays: 30 })
    expect(list.owners).toEqual([
      expect.objectContaining({ owner: s.owner, indexed: true, reservedBytes: 0, limitBytes: 1_000_000, customLimitBytes: null, blocked: false, routeCount: 1, preservedCount: 0, registered: true }),
    ])
    expect(list.owners[0].usedBytes).toBeGreaterThan(2_000)
    expect(list.owners[0].lastWriteAt).toBeGreaterThan(Date.now() - 60_000)
    expect(list.owners[0].routes).toBeUndefined()

    const detail = await (await s.operator('GET', `/owners/${s.owner}`)).json()
    expect(detail.routes).toEqual([expect.objectContaining({ routeId: routeA, files: 1, preserved: false, deleted: false, reservedBytes: 0, usedBytes: list.owners[0].usedBytes })])
    expect(detail.routes[0].expiresAt).toBe(detail.routes[0].createdAt + 30 * DAY_MS)
  } finally {
    await s.cleanup()
  }
})

test('a block stops new uploads and summaries, and keeps reads and deletion', async () => {
  const s = await setup(1_000_000)
  try {
    await s.claim(routeA)
    expect((await s.upload(routeA, 0, 1_000)).status).toBe(200)
    const blocked = await (await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: true, limitBytes: null })).json()
    expect(blocked).toMatchObject({ owner: s.owner, blocked: true, customLimitBytes: null, limitBytes: 1_000_000 })
    expect(blocked.policyUpdatedAt).toBeGreaterThan(0)

    expect(await (await s.call('GET', `${s.base}/storage`)).json()).toMatchObject({ uploadAllowed: false, blocked: true })
    const refused = await s.upload(routeA, 1, 1_000)
    expect(refused.status).toBe(403)
    expect(await refused.json()).toEqual({ error: UPLOAD_BLOCKED_MESSAGE })
    expect((await s.claim(routeB)).status).toBe(403)

    // Stored recordings stay readable, and the owner can still delete.
    expect((await s.call('POST', `${s.base}/downloads`, { path: `routes/${routeA}/0/qlog.zst` })).status).toBe(200)
    const etag = (await (await s.call('GET', `${s.base}/routes/${routeA}`)).json()).etag
    expect((await s.call('DELETE', `${s.base}/routes/${routeA}`, { summary: summary(routeA, 'deleted'), etag })).status).toBe(200)

    const unblocked = await (await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false, limitBytes: null })).json()
    expect(unblocked.blocked).toBe(false)
    expect((await s.claim(routeB)).status).toBe(200)
    expect((await s.upload(routeB, 0, 1_000)).status).toBe(200)
    expect(await (await s.call('GET', `${s.base}/storage`)).json()).toMatchObject({ uploadAllowed: true })
  } finally {
    await s.cleanup()
  }
})

test('a custom limit replaces the default quota until it is reset', async () => {
  const s = await setup(10_000)
  try {
    await s.claim(routeA)
    expect((await s.upload(routeA, 0, 5_000)).status).toBe(200)
    const full = await s.upload(routeA, 1, 8_000)
    expect(full.status).toBe(507)
    expect(await full.json()).toEqual({ error: STORAGE_FULL_MESSAGE })

    // Above the default.
    const raised = await (await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false, limitBytes: 100_000 })).json()
    expect(raised).toMatchObject({ limitBytes: 100_000, customLimitBytes: 100_000, blocked: false })
    expect(await (await s.call('GET', `${s.base}/storage`)).json()).toMatchObject({ limitBytes: 100_000, uploadAllowed: true })
    expect((await s.upload(routeA, 1, 8_000)).status).toBe(200)

    // Below the current usage: stored data stays, new growth fails.
    await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false, limitBytes: 1_000 })
    expect((await s.upload(routeA, 2, 100)).status).toBe(507)
    expect((await s.call('POST', `${s.base}/downloads`, { path: `routes/${routeA}/1/qlog.zst` })).status).toBe(200)

    const reset = await (await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false, limitBytes: null })).json()
    expect(reset).toMatchObject({ limitBytes: 10_000, customLimitBytes: null })
    expect((await s.claim(routeC)).status).toBe(507)
  } finally {
    await s.cleanup()
  }
})

test('the operator API checks its input, and no public server serves it', async () => {
  const s = await setup(10_000)
  const server = startStorageServer({ storage: createLocalStorage(s.root), port: 0, maintenance: false, isRegistered: async () => true })
  try {
    expect((await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: 'yes', limitBytes: null })).status).toBe(400)
    expect((await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false, limitBytes: 0 })).status).toBe(400)
    expect((await s.operator('PUT', `/owners/${s.owner}/policy`, { blocked: false })).status).toBe(400)
    expect((await s.operator('GET', '/owners/not-an-address')).status).toBe(400)
    expect((await s.operator('DELETE', `/owners/${s.owner}`)).status).toBe(404)
    // An owner without an index reads as empty and gets no index from a read.
    expect(await (await s.operator('GET', `/owners/${s.owner}`)).json()).toMatchObject({ indexed: false, usedBytes: 0, routes: [], lastWriteAt: null })
    expect(await (await s.operator('GET', '/owners')).json()).toMatchObject({ owners: [] })

    for (const path of ['/owners', `/owners/${s.owner}`, '/admin/owners', `/v1/${s.owner}/policy`]) {
      expect((await s.call('GET', path)).status).toBe(404)
      expect((await fetch(`http://127.0.0.1:${server.port}${path}`)).status).toBeGreaterThanOrEqual(400)
    }
    const put = await fetch(`http://127.0.0.1:${server.port}/owners/${s.owner}/policy`, { method: 'PUT', body: JSON.stringify({ blocked: true, limitBytes: null }), headers: { 'content-type': 'application/json' } })
    expect(put.status).toBe(404)
    expect(await (await s.operator('GET', `/owners/${s.owner}`)).json()).toMatchObject({ blocked: false })
  } finally {
    server.stop(true)
    await s.cleanup()
  }
})
