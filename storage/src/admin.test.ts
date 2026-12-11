import { expect, test } from 'bun:test'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { createStorageAdminFetch, type StorageAdminOptions } from './admin.ts'
import { startStorageServer } from './bun-server.ts'
import { canonicalJSON, sha256Base64Url } from './crypto.ts'
import { createLocalStorage } from './local-storage.ts'
import { summaryPath } from './route-path.ts'
import { createStorageFetch } from './server.ts'
import { STORAGE_FULL_MESSAGE, UPLOAD_BLOCKED_MESSAGE } from './upload-policy.ts'

const DAY_MS = 86_400_000
const summary = (routeId: string, status = 'complete') => ({ version: 1, routeId, status, startTime: 1000, durationSeconds: 60, distanceMeters: 200, engagedSeconds: 30, startLocation: null, endLocation: null })

/** A temporary local store, a registered device, the public handler, and the operator handler. */
async function setup(defaultLimit: number, adminOptions: Partial<StorageAdminOptions> = {}) {
  const root = await mkdtemp(join(tmpdir(), 'storage-admin-'))
  const owner = await generateKeypair()
  const storage = createLocalStorage(root)
  const isRegistered = async (id: string) => id === owner.publicKey
  const handle = createStorageFetch(storage, { isRegistered, storageLimitBytes: defaultLimit })
  const admin = createStorageAdminFetch(storage, { isRegistered, storageLimitBytes: defaultLimit, ...adminOptions })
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
  return { root, storage, keys: owner, owner: owner.publicKey, base, call, handle, operator, claim, upload, cleanup: () => rm(root, { recursive: true, force: true }) }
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
    expect(list.owners).toEqual([expect.objectContaining({ owner: s.owner, indexed: true, reservedBytes: 0, limitBytes: 1_000_000, customLimitBytes: null, blocked: false, routeCount: 1, preservedCount: 0, registered: true })])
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

    for (const path of ['/owners', `/owners/${s.owner}`, `/owners/${s.owner}/shared-routes`, '/admin/owners', `/v1/${s.owner}/policy`, `/v1/${s.owner}/shared-routes`]) {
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

// A signed access document of the test owner. Grants only need the stored format; nothing here decrypts them.
async function accessDocument(owner: Awaited<ReturnType<typeof generateKeypair>>, readers: string[], options: { authorizedApps?: string[]; activeReaders?: string[]; version?: number } = {}) {
  const grant = (keyId: string, to: string) => ({ v: 2, alg: 'XWING-HKDF-SHA384-A256GCM', from: owner.publicKey, to, keyId, kem: 'A'.repeat(1494), iv: 'A'.repeat(16), ciphertext: 'A'.repeat(64) })
  const value = {
    v: 2,
    owner: owner.publicKey,
    signingKey: signingPublicKeyFromPrivateKey(owner.privateKey),
    version: options.version ?? 3,
    updatedAt: 1_765_000_000_000,
    activeKey: 'key-2',
    authorizedApps: options.authorizedApps ?? [],
    keys: [
      { id: 'key-1', createdAt: 1, grants: [owner.publicKey, ...readers].map((to) => grant('key-1', to)) },
      { id: 'key-2', createdAt: 2, grants: [owner.publicKey, ...(options.activeReaders ?? readers)].map((to) => grant('key-2', to)) },
    ],
  }
  return { ...value, signature: toBase64Url(await signMLDSA65(new TextEncoder().encode(canonicalJSON(value)), owner.privateKey)) }
}

/** An encrypted summary envelope for the route. The ciphertext is random: storage never decrypts it. */
function encryptedSummary(owner: string, routeId: string) {
  const header = new TextEncoder().encode(JSON.stringify({ v: 2, alg: 'HKDF-SHA256-A256GCM', owner, path: summaryPath(routeId), keyId: 'key-2', iv: 'A'.repeat(16), plaintextLength: 10 }))
  const length = new Uint8Array(4)
  new DataView(length.buffer).setUint32(0, header.length)
  return toBase64Url(new Uint8Array([...new TextEncoder().encode('ASIUSDATA2\n'), ...length, ...header, ...crypto.getRandomValues(new Uint8Array(26))]))
}

test('the owner detail shows the registration, access, public links, pending uploads, and file sizes', async () => {
  const asius = await generateKeypair()
  const app = await generateKeypair()
  const record = { registeredAt: 1_764_000_000_000, terms: '2026-10-22', openpilotTerms: '2', serial: '3615161049', storage: 'https://storage.asius.ai', storageUpdatedAt: 1_764_100_000_000 }
  const s = await setup(10_000_000, { deviceRecord: async () => record, sharingPublicKey: asius.publicKey, sharingStoragePublicKey: 'X'.repeat(1622) })
  try {
    // Before access.json exists.
    expect(await (await s.operator('GET', `/owners/${s.owner}`)).json()).toMatchObject({ access: null, publications: [], pending: [], indexBytes: null, registration: record, registered: true, serial: '3615161049' })

    await s.claim(routeA)
    expect((await s.upload(routeA, 0, 2_000)).status).toBe(200)
    expect((await s.upload(routeA, 1, 1_000)).status).toBe(200)
    const plainSummary = (await (await s.call('GET', `${s.base}/routes/${routeA}`)).json()).plainSummary
    const published = await s.call('PUT', `${s.base}/routes/${routeA}/public`, {
      enabled: true,
      files: [
        { path: summaryPath(routeA), checksumSha256: await sha256Base64Url(plainSummary) },
        { path: `routes/${routeA}/0/qlog.zst`, checksumSha256: await sha256Base64Url(new Uint8Array(2_000).fill(1)) },
      ],
    })
    expect(published.status).toBe(200)
    // A reservation that is still open.
    expect((await s.call('POST', `${s.base}/uploads`, { path: `routes/${routeA}/2/qlog.zst`, contentLength: 500, plaintextLength: 500, checksumSha256: await sha256Base64Url(new Uint8Array(500)), encryption: 'none' })).status).toBe(200)
    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(await accessDocument(s.keys, [asius.publicKey, app.publicKey], { authorizedApps: [app.publicKey] })))

    const detail = await (await s.operator('GET', `/owners/${s.owner}`)).json()
    expect(detail.registration).toEqual(record)
    expect(detail.serial).toBe('3615161049')
    expect((await (await s.operator('GET', '/owners')).json()).owners[0]).toMatchObject({ owner: s.owner, serial: '3615161049', registered: true })
    expect(detail.sharing).toEqual({ publicKey: asius.publicKey })
    expect(detail.access).toMatchObject({ valid: true, version: 3, updatedAt: 1_765_000_000_000, activeKey: 'key-2', authorizedApps: [app.publicKey], sharesWithAsius: true })
    expect(detail.access.readers.sort()).toEqual([asius.publicKey, app.publicKey].sort())
    expect(detail.access.keys).toEqual([
      { id: 'key-1', createdAt: 1, active: false, recipients: [s.owner, asius.publicKey, app.publicKey] },
      { id: 'key-2', createdAt: 2, active: true, recipients: [s.owner, asius.publicKey, app.publicKey] },
    ])
    expect(detail.access.bytes).toBeGreaterThan(10_000)
    expect(detail.publications).toEqual([{ routeId: routeA, files: 1, summary: true, bytes: expect.any(Number) }])
    expect(detail.pending).toEqual([{ path: `routes/${routeA}/2/qlog.zst`, bytes: 500, expiresAt: expect.any(Number) }])
    expect(detail.indexBytes).toBeGreaterThan(0)
    expect(detail.routes).toEqual([expect.objectContaining({ routeId: routeA, files: 3, segments: 3, fileBytes: { 'qlog.zst': 3_000 }, cleaned: false, deleted: false, reservedBytes: 500 })])
    expect(detail.routes[0].summaryBytes).toBeGreaterThan(0)
    expect(detail.routes[0].publicationBytes).toBeGreaterThan(0)
    // No wrapped keys, file keys, or summary snapshots leave the operator API.
    const text = JSON.stringify(detail)
    expect(text).not.toContain('kem')
    expect(text).not.toContain('ciphertext')
    expect(text).not.toContain('checksumSha256')

    // A tampered document is invalid and never counts as sharing.
    const tampered = await accessDocument(s.keys, [asius.publicKey])
    tampered.version = 4
    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(tampered))
    expect((await (await s.operator('GET', `/owners/${s.owner}`)).json()).access).toMatchObject({ valid: false, version: 4, readers: [], authorizedApps: [], sharesWithAsius: false })
  } finally {
    await s.cleanup()
  }
})

test('the route summaries are served only when a valid access document grants Asius', async () => {
  const asius = await generateKeypair()
  const app = await generateKeypair()
  const s = await setup(10_000_000, { sharingPublicKey: asius.publicKey, sharingStoragePublicKey: 'X'.repeat(1622) })
  const shared = (query = '') => s.operator('GET', `/owners/${s.owner}/shared-routes${query}`)
  try {
    await s.claim(routeA)
    const routeEncrypted = '00000002--abcdef0123'
    expect((await s.call('PUT', `${s.base}/routes/${routeEncrypted}`, { encrypted: encryptedSummary(s.owner, routeEncrypted) })).status).toBe(200)

    // No access document, an app-only document, Asius only on an old key, and a tampered document: refused.
    expect((await shared()).status).toBe(403)
    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(await accessDocument(s.keys, [app.publicKey])))
    expect((await shared()).status).toBe(403)
    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(await accessDocument(s.keys, [asius.publicKey, app.publicKey], { activeReaders: [app.publicKey] })))
    expect((await shared()).status).toBe(403)
    const tampered = await accessDocument(s.keys, [asius.publicKey])
    tampered.updatedAt++
    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(tampered))
    expect((await shared()).status).toBe(403)

    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(await accessDocument(s.keys, [asius.publicKey, app.publicKey])))
    const response = await shared()
    expect(response.status).toBe(200)
    expect(response.headers.get('cache-control')).toBe('no-store')
    const body = await response.json()
    expect(body.sharing).toEqual({ publicKey: asius.publicKey, storagePublicKey: 'X'.repeat(1622) })
    // Only the Asius grants, one per key.
    expect(body.grants.map((grant: { to: string; keyId: string }) => [grant.to, grant.keyId])).toEqual([
      [asius.publicKey, 'key-1'],
      [asius.publicKey, 'key-2'],
    ])
    // Newest first: the encrypted route, then the plain one.
    expect(body.summaries.map((entry: { routeId: string }) => entry.routeId)).toEqual([routeEncrypted, routeA])
    expect(body.summaries[0]).toMatchObject({ deleted: false, expired: false, encryptedSummary: expect.any(String) })
    expect(body.summaries[0].plainSummary).toBeUndefined()
    expect(JSON.parse(body.summaries[1].plainSummary)).toMatchObject({ routeId: routeA, distanceMeters: 200 })
    expect(body.summaries[1].encryption).toBe('none')
    expect(body.cursor).toBeNull()

    const first = await (await shared('?limit=1')).json()
    expect(first.summaries.map((entry: { routeId: string }) => entry.routeId)).toEqual([routeEncrypted])
    const second = await (await shared(`?limit=1&cursor=${encodeURIComponent(first.cursor)}`)).json()
    expect(second.summaries.map((entry: { routeId: string }) => entry.routeId)).toEqual([routeA])
    expect((await shared('?limit=11')).status).toBe(400)
    expect((await s.operator('PUT', `/owners/${s.owner}/shared-routes`)).status).toBe(404)

    // The public handler never serves it, also not to the owner.
    expect((await s.call('GET', `${s.base}/shared-routes`)).status).toBe(404)
  } finally {
    await s.cleanup()
  }
})

test('without the Asius sharing keys the operator API serves no route summaries', async () => {
  const s = await setup(10_000_000)
  try {
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes`)).status).toBe(503)
    expect((await (await s.operator('GET', `/owners/${s.owner}`)).json()).sharing).toEqual({ publicKey: null })
  } finally {
    await s.cleanup()
  }
})

test('shared route detail, file URLs, and grants require an active Asius grant and stay off public routes', async () => {
  const asius = await generateKeypair()
  const app = await generateKeypair()
  const s = await setup(10_000_000, { sharingPublicKey: asius.publicKey, sharingStoragePublicKey: 'X'.repeat(1622), publicBaseUrl: 'https://storage.example' })
  try {
    await s.claim(routeA)
    expect((await s.upload(routeA, 0, 2_000)).status).toBe(200)
    const filePath = `routes/${routeA}/0/qlog.zst`

    // Without an active Asius grant: refused.
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}`)).status).toBe(403)
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent(filePath)}`)).status).toBe(403)
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/grant?keyId=key-2`)).status).toBe(403)

    await s.storage.putText(`${s.owner}/access.json`, JSON.stringify(await accessDocument(s.keys, [asius.publicKey, app.publicKey])))

    const detail = await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}`)
    expect(detail.status).toBe(200)
    expect(detail.headers.get('cache-control')).toBe('no-store')
    const detailBody = await detail.json()
    expect(detailBody.routeId).toBe(routeA)
    expect(detailBody.files).toEqual([expect.objectContaining({ path: filePath, segment: 0, name: 'qlog.zst' })])
    expect(detailBody.grants.map((grant: { keyId: string; to: string }) => [grant.keyId, grant.to])).toEqual([
      ['key-1', asius.publicKey],
      ['key-2', asius.publicKey],
    ])

    const urlResponse = await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent(filePath)}`)
    expect(urlResponse.status).toBe(200)
    expect(urlResponse.headers.get('cache-control')).toBe('no-store')
    const signed = await urlResponse.json()
    expect(signed.url).toContain('https://storage.example/')
    expect(signed.object.path).toBe(filePath)

    // Path traversal or another route is rejected.
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent(`routes/${routeB}/0/qlog.zst`)}`)).status).toBe(400)
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent('access.json')}`)).status).toBe(400)
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent(`routes/${routeA}/9/qlog.zst`)}`)).status).toBe(404)

    const grantResponse = await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/grant?keyId=key-2`)
    expect(grantResponse.status).toBe(200)
    expect(grantResponse.headers.get('cache-control')).toBe('no-store')
    expect((await grantResponse.json()).grant).toMatchObject({ keyId: 'key-2', to: asius.publicKey })
    expect((await s.operator('GET', `/owners/${s.owner}/shared-routes/${routeA}/grant?keyId=missing`)).status).toBe(404)

    // Public storage handler never serves these paths.
    for (const path of [`/owners/${s.owner}/shared-routes/${routeA}`, `/owners/${s.owner}/shared-routes/${routeA}/file-url?path=${encodeURIComponent(filePath)}`, `/owners/${s.owner}/shared-routes/${routeA}/grant?keyId=key-2`]) {
      expect((await s.call('GET', path)).status).toBe(404)
    }
  } finally {
    await s.cleanup()
  }
})
