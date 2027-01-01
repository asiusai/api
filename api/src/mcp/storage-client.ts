import { fromBase64Url, toBase64Url } from '../../../auth/crypto.ts'
import { xwing } from '../../../auth/pqc.ts'
import { registryFetch } from '../../../auth/registration.ts'
import { signRequest } from '../../../schema/request-proof.ts'
import {
  AccessDocument,
  DATA_ENCRYPTION_MAGIC,
  DownloadUrls,
  NO_ENCRYPTION,
  type PresignedUrl,
  Recording,
  RecordingFileList,
  RecordingList,
  RecordingSummary,
  STORAGE_PROTOCOL,
  type WrappedAccessKey,
} from '../../../schema/storage.ts'
import { canonicalJSON, decodeEncryptedObject, sha256Base64Url, verifyParsedAccessDocument } from '../../../storage/src/crypto.ts'
import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { isPublicHttpsOrigin, isPublicHttpsUrl } from './origin.ts'
import { signAgentMessage, type AgentIdentity } from './token.ts'

const DEFAULT_STORAGE_ORIGIN = 'https://storage.asius.ai'
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf-8', { fatal: true })
const DATA_ENCRYPTION_MAGIC_BYTES = textEncoder.encode(DATA_ENCRYPTION_MAGIC)

const arrayBuffer = (bytes: Uint8Array): ArrayBuffer =>
  bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
    ? bytes.buffer
    : (bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer)

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>

async function unwrapGrant(grant: WrappedAccessKey, owner: string, identity: AgentIdentity): Promise<Uint8Array> {
  if (grant.v !== STORAGE_PROTOCOL || grant.to !== identity.publicKey || grant.from !== owner || grant.alg !== 'XWING-HKDF-SHA384-A256GCM') {
    throw new Error('Invalid storage grant')
  }
  const { ciphertext, ...header } = grant
  const iv = fromBase64Url(grant.iv)
  const encrypted = fromBase64Url(ciphertext)
  if (iv.length !== 12 || encrypted.length !== 48) throw new Error('Invalid storage grant')
  const shared = xwing.decapsulate(fromBase64Url(grant.kem), identity.storageKey)
  try {
    const hkdfKey = await crypto.subtle.importKey('raw', arrayBuffer(shared), 'HKDF', false, ['deriveKey'])
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-384',
        salt: textEncoder.encode(`asius-data-access-xwing-v1:${owner}:${grant.keyId}`),
        info: textEncoder.encode(`${grant.from}:${grant.to}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    )
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: arrayBuffer(iv), additionalData: textEncoder.encode(canonicalJSON({ ...header, owner })) },
      wrapKey,
      arrayBuffer(encrypted),
    )
    if (plain.byteLength !== 32) throw new Error('Invalid folder key length')
    return new Uint8Array(plain)
  } finally {
    shared.fill(0)
  }
}

async function decryptObject(bytes: Uint8Array, expectedOwner: string, expectedPath: string, folderHkdfKeyFor: (keyId: string) => Promise<CryptoKey>): Promise<Uint8Array> {
  const { header: parsed, ciphertext } = decodeEncryptedObject(bytes)
  if (parsed.owner !== expectedOwner || parsed.path !== expectedPath) throw new Error('Encrypted object path or owner mismatch')
  const hkdfKey = await folderHkdfKeyFor(parsed.keyId)
  const objectKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: textEncoder.encode(`asius-data-object-v1:${parsed.owner}:${parsed.keyId}`),
      info: textEncoder.encode(parsed.path),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  )
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: arrayBuffer(fromBase64Url(parsed.iv)), additionalData: textEncoder.encode(canonicalJSON(parsed)) },
    objectKey,
    ciphertext as unknown as BufferSource,
  )
  if (plain.byteLength !== parsed.plaintextLength) throw new Error('Decrypted object length mismatch')
  return new Uint8Array(plain)
}

export async function resolveStorageOrigin(device: string, registry: DurableObjectNamespace | undefined, override?: string): Promise<string> {
  if (override !== undefined && !isPublicHttpsOrigin(override)) {
    throw new Error('Invalid storageHost: must be a public https origin')
  }
  const overrideOrigin = override !== undefined ? new URL(override).origin : undefined
  if (registry) {
    let response: Response
    try {
      response = (await registryFetch(registry, 'storage', device)) as unknown as Response
    } catch {
      throw new Error('Device storage registry unavailable')
    }
    if (response.ok) {
      const body = (await response.json()) as { storage?: string }
      if (body.storage === '') throw new Error('Storage is disabled for this device')
      if (body.storage) {
        if (!isPublicHttpsOrigin(body.storage)) {
          throw new Error('Device storage server must be a public https origin')
        }
        const registered = new URL(body.storage).origin
        if (overrideOrigin && overrideOrigin !== registered) {
          throw new Error('Token storageHost does not match the device storage server')
        }
        return registered
      }
    } else if (response.status !== 404) {
      throw new Error('Device storage registry unavailable')
    }
  }
  if (overrideOrigin && overrideOrigin !== DEFAULT_STORAGE_ORIGIN) {
    throw new Error('Untrusted storageHost: publish the storage origin from the device first')
  }
  return DEFAULT_STORAGE_ORIGIN
}

export class AgentStorageClient {
  private accessPromise?: Promise<AccessDocument>
  private folderHkdfKeyPromises = new Map<string, Promise<CryptoKey>>()

  constructor(
    readonly baseUrl: string,
    readonly owner: string,
    private readonly identity: AgentIdentity,
    private readonly fetchImpl: FetchLike = (input, init) => fetch(input, init),
  ) {
    if (!isPublicHttpsOrigin(baseUrl)) throw new Error('Invalid storage server origin')
  }

  private async request(method: 'GET' | 'POST', path: string, body?: unknown): Promise<Response> {
    const encoded = body === undefined ? '' : JSON.stringify(body)
    const authorization = await signRequest(
      {
        identity: this.identity.publicKey,
        signingKey: this.identity.signingPublicKey,
        sign: async (msg) => signAgentMessage(this.identity, msg),
      },
      { aud: this.baseUrl, method, path, body: encoded },
    )
    const doFetch = this.fetchImpl
    const response = await doFetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        authorization,
        ...(encoded ? { 'content-type': 'application/json' } : {}),
      },
      redirect: 'error',
      ...(encoded ? { body: encoded } : {}),
    })
    if (!response.ok) {
      let detail = `Storage request failed (${response.status})`
      try {
        const err = (await response.json()) as { error?: { code?: string; message?: string } }
        if (err.error?.message) detail = `${err.error.code ?? 'error'}: ${err.error.message}`
      } catch {
        // Keep status message.
      }
      throw new Error(detail)
    }
    return response
  }

  async getAccess(): Promise<AccessDocument> {
    if (!this.accessPromise) {
      this.accessPromise = (async () => {
        const response = await this.request('GET', `/v1/${this.owner}/access`)
        const doc = AccessDocument.parse(await response.json())
        if (doc.owner !== this.owner || !(await verifyParsedAccessDocument(doc))) throw new Error('Invalid signed access document')
        return doc
      })()
    }
    return this.accessPromise
  }

  async hasStorageAccess(): Promise<boolean> {
    try {
      const doc = await this.getAccess()
      return doc.owner === this.identity.publicKey || doc.keys.some((k) => k.grants.some((g) => g.to === this.identity.publicKey))
    } catch {
      return false
    }
  }

  private folderHkdfKey(keyId: string): Promise<CryptoKey> {
    const cached = this.folderHkdfKeyPromises.get(keyId)
    if (cached) return cached
    const promise = (async () => {
      const doc = await this.getAccess()
      const keyEntry = doc.keys.find((k) => k.id === keyId)
      const grant = keyEntry?.grants.find((g) => g.to === this.identity.publicKey)
      if (!grant) throw new Error(`This agent does not have storage decryption access for key ${keyId}`)
      const raw = await unwrapGrant(grant, this.owner, this.identity)
      try {
        return await crypto.subtle.importKey('raw', arrayBuffer(raw), 'HKDF', false, ['deriveKey'])
      } finally {
        raw.fill(0)
      }
    })().catch((error) => {
      this.folderHkdfKeyPromises.delete(keyId)
      throw error
    })
    this.folderHkdfKeyPromises.set(keyId, promise)
    return promise
  }

  private async openSummary(entry: { recordingId: string; encryption?: string; summary?: RecordingSummary; encryptedSummary?: string }): Promise<RecordingSummary | null> {
    if (entry.summary) return RecordingSummary.parse(entry.summary)
    if (!entry.encryptedSummary) return null
    const bytes = fromBase64Url(entry.encryptedSummary)
    const plain = await decryptObject(bytes, this.owner, `recordings/${entry.recordingId}/summary.json`, (id) => this.folderHkdfKey(id))
    return RecordingSummary.parse(JSON.parse(textDecoder.decode(plain)))
  }

  async listRoutes(limit = 20, cursor?: string) {
    const clamped = Math.max(1, Math.min(50, Math.floor(limit)))
    const query = new URLSearchParams({ limit: String(clamped), includeSummary: '1', ...(cursor ? { cursor } : {}) })
    const list = RecordingList.parse(await (await this.request('GET', `/v1/${this.owner}/recordings?${query}`)).json())
    const active = list.recordings.filter((entry) => !entry.deleted && !entry.expired)
    const routes = new Array(active.length)
    let next = 0
    const worker = async () => {
      while (next < active.length) {
        const i = next++
        const entry = active[i]
        try {
          const summary =
            entry.summary !== undefined || entry.encryptedSummary !== undefined
              ? await this.openSummary(entry)
              : (await this.getRouteSummary(entry.recordingId)).summary
          routes[i] = {
            recordingId: entry.recordingId,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            encrypted: entry.encryption !== NO_ENCRYPTION,
            summary,
          }
        } catch (error) {
          routes[i] = {
            recordingId: entry.recordingId,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            encrypted: entry.encryption !== NO_ENCRYPTION,
            error: error instanceof Error ? error.message : String(error),
          }
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(8, active.length) }, worker))
    return { routes, cursor: list.cursor }
  }

  async getRouteSummary(recordingId: string) {
    const rec = Recording.parse(await (await this.request('GET', `/v1/${this.owner}/recordings/${encodeURIComponent(recordingId)}`)).json())
    const summary = rec.deleted || rec.expired ? null : await this.openSummary(rec)
    return {
      recordingId: rec.recordingId,
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
      deleted: rec.deleted,
      expired: rec.expired,
      encrypted: rec.encryption !== NO_ENCRYPTION,
      summary,
    }
  }

  async listRouteFiles(recordingId: string) {
    const files = []
    let cursor: string | null = null
    for (let page = 0; page < 20; page++) {
      const qs = cursor ? `?limit=100&cursor=${encodeURIComponent(cursor)}` : '?limit=100'
      const batch = RecordingFileList.parse(await (await this.request('GET', `/v1/${this.owner}/recordings/${encodeURIComponent(recordingId)}/files${qs}`)).json())
      files.push(...batch.files)
      cursor = batch.cursor
      if (!cursor) break
    }
    return files
  }

  async presignFiles(recordingId: string, files: string[]): Promise<Map<string, PresignedUrl>> {
    if (!files.length) return new Map()
    const paths = files.map((file) => `recordings/${recordingId}/files/${file}`)
    const urls = DownloadUrls.parse(await (await this.request('POST', `/v1/${this.owner}/downloads/presign`, { paths })).json())
    return new Map(urls.urls.map((entry) => [entry.path, entry]))
  }

  async downloadFile(recordingId: string, file: string, expected?: { encryption?: string; checksumSha256?: string }, presigned?: PresignedUrl): Promise<Uint8Array> {
    const objectPath = `recordings/${recordingId}/files/${file}`
    const entry = presigned ?? (await this.presignFiles(recordingId, [file])).get(objectPath)
    if (!entry) throw new Error(`File not found: ${file}`)
    if (entry.method !== 'GET' || !isPublicHttpsUrl(entry.url)) throw new Error(`Invalid presigned download URL for ${file}`)
    const doFetch = this.fetchImpl
    const response = await doFetch(entry.url, { method: entry.method, headers: entry.headers, redirect: 'error' })
    if (!response.ok) throw new Error(`Failed to download ${file} (${response.status})`)
    const bytes = new Uint8Array(await response.arrayBuffer())
    if (expected?.checksumSha256 && (await sha256Base64Url(bytes)) !== expected.checksumSha256) {
      throw new Error(`Checksum mismatch for ${file}`)
    }
    const hasMagic = bytes.length >= DATA_ENCRYPTION_MAGIC_BYTES.length && DATA_ENCRYPTION_MAGIC_BYTES.every((b, idx) => bytes[idx] === b)
    if (expected) {
      if (expected.encryption === NO_ENCRYPTION) return bytes
      if (!hasMagic) throw new Error(`Expected encrypted object for ${file}`)
      return decryptObject(bytes, this.owner, objectPath, (id) => this.folderHkdfKey(id))
    }
    if (!hasMagic) return bytes
    return decryptObject(bytes, this.owner, objectPath, (id) => this.folderHkdfKey(id))
  }

  close() {
    this.folderHkdfKeyPromises.clear()
  }
}

export { toBase64Url }
