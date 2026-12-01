import { expect, test } from 'bun:test'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey, toBase64Url } from '../../auth/crypto.ts'
import { canonicalJSON, sha256Base64Url } from './crypto.ts'
import { createLocalStorage } from './local-storage.ts'
import { summaryPath } from './route-path.ts'
import { createStorageFetch } from './server.ts'

test('publishes AES-256 video keys while enforcing file selection, checksums, and authorization', async () => {
  const root = await mkdtemp(join(tmpdir(), 'public-video-'))
  try {
    const owner = await generateKeypair()
    const outsider = await generateKeypair()
    const storage = createLocalStorage(root)
    const handle = createStorageFetch(storage, { isRegistered: async (id) => id === owner.publicKey })
    const route = '00000001--0123456789'
    const summary = { path: summaryPath(route), key: toBase64Url(crypto.getRandomValues(new Uint8Array(32))), checksumSha256: await sha256Base64Url('encrypted summary') }
    await storage.putTextIfMatch(`${owner.publicKey}/${summary.path}`, toBase64Url('encrypted summary'), undefined, { route, deleted: 'false' })
    const video = { path: `routes/${route}/0/qcamera.mp4`, key: toBase64Url(crypto.getRandomValues(new Uint8Array(32))), checksumSha256: await sha256Base64Url('encrypted video') }
    const privatePath = `routes/${route}/0/dcamera.mp4`
    for (const path of [video.path, privatePath]) {
      await storage.putTextIfMatch(`${owner.publicKey}/${path}`, 'encrypted video', undefined, { 'asius-sha256': video.checksumSha256, type: 'video/mp4' })
    }
    const files = [summary, video]
    const endpoint = `/v1/${owner.publicKey}/routes/${route}/public`
    const publish = async (value: unknown, identity = owner) => {
      const body = JSON.stringify(value)
      const proof = {
        v: 2, scope: 'asius-storage-request-pq-v1', identity: identity.publicKey,
        signingKey: signingPublicKeyFromPrivateKey(identity.privateKey), method: 'PUT', path: endpoint,
        bodyHash: await sha256Base64Url(body), timestamp: Math.floor(Date.now() / 1000),
      }
      const signature = toBase64Url(await signMLDSA65(new TextEncoder().encode(canonicalJSON(proof)), identity.privateKey))
      return handle(new Request(`https://storage.test${endpoint}`, {
        method: 'PUT', body,
        headers: { 'content-length': String(new TextEncoder().encode(body).length), authorization: `Data ${toBase64Url(canonicalJSON({ ...proof, signature }))}` },
      }))
    }
    const publicUrl = `https://storage.test/v1/published/${owner.publicKey}/${route}`
    expect((await handle(new Request(publicUrl))).status).toBe(404)
    expect((await publish({ enabled: true, files }, outsider)).status).toBe(403)
    for (const index of [0, 1]) {
      const shortKey = files.map((file, i) => i === index ? { ...file, key: toBase64Url(new Uint8Array(16)) } : file)
      expect((await publish({ enabled: true, files: shortKey })).status).toBe(400)
      const wrongChecksum = files.map((file, i) => i === index ? { ...file, checksumSha256: 'A'.repeat(43) } : file)
      expect((await publish({ enabled: true, files: wrongChecksum })).status).toBe(400)
    }
    expect((await publish({ enabled: true, files: [summary, { ...video, path: `routes/${route}/1/qcamera.mp4` }] })).status).toBe(400)
    expect((await publish({ enabled: true, files: [video] })).status).toBe(400)
    expect((await publish({ enabled: true, files })).status).toBe(200)
    const published = await (await handle(new Request(publicUrl))).json()
    expect(published.keys).toEqual(files)
    expect(published.files.map((file: { path: string }) => file.path)).toEqual([video.path])
    expect((await handle(new Request(`${publicUrl}/file-url?path=${encodeURIComponent(privatePath)}`))).status).toBe(403)
    const signed = await (await handle(new Request(`${publicUrl}/file-url?path=${encodeURIComponent(video.path)}`))).json()
    const range = await handle(new Request(signed.url, { headers: { range: 'bytes=0-8' } }))
    expect(range.status).toBe(206)
    expect(await range.text()).toBe('encrypted')
    expect((await publish({ enabled: false, files: [] })).status).toBe(200)
    expect((await handle(new Request(publicUrl))).status).toBe(404)
    expect((await handle(new Request(`${publicUrl}/file-url?path=${encodeURIComponent(video.path)}`))).status).toBe(404)
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
