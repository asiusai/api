import { expect, test } from 'bun:test'
import { signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES, xwing } from '../../auth/pqc.ts'
import { signedRequest, testIdentity } from '../../test/identity.ts'
import { canonicalJSON } from './crypto.ts'
import { accessObjectKey, createStorageFetch } from './server.ts'
import type { StorageDriver } from './storage.ts'

test('owner replaces obsolete grants while enforcing current signatures, revisions, and conditional writes', async () => {
  const owner = await testIdentity()
  const other = await testIdentity()
  const signingKey = signingPublicKeyFromPrivateKey(owner.privateKey)
  const sign = async (value: unknown, privateKey = owner.privateKey) =>
    toBase64Url(await signMLDSA65(new TextEncoder().encode(canonicalJSON(value)), privateKey))
  const document = async (version: number) => {
    const value = {
      v: 2, owner: owner.publicKey, signingKey, version, updatedAt: Date.now(), activeKey: 'retained-key',
      keys: [{ id: 'retained-key', createdAt: 1, grants: [{
        v: 2, alg: 'XWING-HKDF-SHA384-A256GCM', from: owner.publicKey, to: owner.publicKey,
        keyId: 'retained-key', kem: 'A'.repeat(1494), iv: 'A'.repeat(16), ciphertext: 'A'.repeat(64),
      }] }],
    }
    return { ...value, signature: await sign(value) }
  }
  const obsolete = await document(7)
  obsolete.keys[0]!.grants[0]!.alg = 'retired-format'
  obsolete.keys[0]!.grants[0]!.kem = 'retired-encapsulation'
  let stored = { text: JSON.stringify(obsolete), etag: 'revision-7' }
  let conflict = false
  let writes = 0
  const storage = {
    async getTextVersion(key: string) { expect(key).toBe(accessObjectKey(owner.publicKey)); return stored },
    async putTextIfMatch(key: string, text: string, etag: string | undefined) {
      expect(key).toBe(accessObjectKey(owner.publicKey))
      expect(etag).toBe(stored.etag)
      if (conflict) return { ok: false as const }
      writes++
      stored = { text, etag: `written-${writes}` }
      return { ok: true as const, etag: stored.etag }
    },
  } as StorageDriver
  const handle = createStorageFetch(storage, { isRegistered: async () => true })
  const request = async (value: unknown, identity = owner) => handle(await signedRequest(identity, `https://storage.test/v1/${owner.publicKey}/access`, 'PUT', value))
  expect((await request(obsolete)).status).toBe(400)
  expect((await request(await document(7))).status).toBe(409)
  expect((await request(await document(8), other)).status).toBe(403)
  const tampered = await document(8)
  tampered.keys[0]!.createdAt++
  expect((await request(tampered)).status).toBe(400)
  conflict = true
  expect((await request(await document(8))).status).toBe(409)
  expect(writes).toBe(0)
  conflict = false
  const replacement = await document(8)
  expect((await request(replacement)).status).toBe(200)
  expect(JSON.parse(stored.text)).toEqual(replacement)
  expect(writes).toBe(1)
  expect((await request(replacement)).status).toBe(409)
})

test('KEM byte-length literals match xwing lengths and listFiles uses HEAD without fetching summary body', async () => {
  expect(xwing.lengths.publicKey).toBe(KEM_PUBLIC_BYTES)
  expect(xwing.lengths.cipherText).toBe(KEM_CIPHERTEXT_BYTES)

  const owner = await testIdentity()
  let headCalls = 0
  let getTextVersionCalls = 0
  const recId = '00000001--abcdef0123'
  const storage = {
    async head(key: string) {
      headCalls++
      if (key === `${owner.publicKey}/recordings/${recId}/summary.json`) {
        return { size: 128, updatedAt: Date.now(), etag: 'e1', metadata: { recording: recId } }
      }
      return undefined
    },
    async getTextVersion() {
      getTextVersionCalls++
      throw new Error('listFiles must not download summary.json body')
    },
    async listPage() {
      return { objects: [], cursor: undefined }
    },
  } as unknown as StorageDriver
  const handle = createStorageFetch(storage, { isRegistered: async () => true })
  const res = await handle(await signedRequest(owner, `https://storage.test/v1/${owner.publicKey}/recordings/${recId}/files`, 'GET'))
  expect(res.status).toBe(200)
  expect(await res.json()).toEqual({ files: [], cursor: null })
  expect(headCalls).toBe(1)
  expect(getTextVersionCalls).toBe(0)
})
