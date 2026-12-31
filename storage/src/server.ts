import { OpenAPIHono } from '@hono/zod-openapi'
import { fail, toErrorResponse } from '../../auth/errors.ts'
import { memoryReplayGuard, verifyRequest, type ReplayGuard } from '../../auth/request-auth.ts'
import { isAddress } from '../../schema/address.ts'
import { registerAsiusSecurity, registerRoute } from '../../schema/openapi.ts'
import { STORAGE_OPENAPI_INFO, storageRoutes } from './routes.ts'
import {
  AccessDocument,
  CompleteUploadRequest,
  DEFAULT_PRESIGN_EXPIRES_SECONDS,
  DownloadRequest,
  MAX_FILE_BYTES,
  MAX_PRESIGN_EXPIRES_SECONDS,
  MAX_RECORDING_FILES,
  MAX_REQUEST_BODY_BYTES,
  NO_ENCRYPTION,
  parseFilePath,
  PresignUploadRequest,
  PreservationWrite,
  PublicationWrite,
  PublishedFileKey,
  RecordingId,
  StorageConfig,
  summaryPath,
  EncryptedSummaryWrite,
  RecordingSummary,
} from '../../schema/storage.ts'
import { fromBase64Url } from '../../auth/crypto.ts'
import { accessAllowsPublication, accessAllowsReader, sha256Base64Url, verifyParsedAccessDocument } from './crypto.ts'
import { claim, entryOf, filesKeyPrefix, indexPrefix, isPlain, mapLimit, recordingFromIndex, requireClaim, storedFile, storedRecording, summaryFields, summaryKey, writeSummary } from './recording-store.ts'
import type { StorageDriver } from './storage.ts'
import { publicationPath, UsageStore, type UsageOptions } from './usage-store.ts'
import { z } from 'zod'

/** Returns false when the key is over its limit. */
export type Limiter = (key: string) => Promise<boolean>

export type StorageFetchOptions = UsageOptions & {
  isRegistered?: (device: string) => Promise<boolean>
  corsOrigin?: string
  /** The public origin. It is the audience of request signatures and the base of upload and download URLs. */
  publicBaseUrl?: string
  sharingPublicKey?: string
  sharingStoragePublicKey?: string
  replay?: ReplayGuard
  /** Per client address, every request. */
  ipLimiter?: Limiter
  /** Per signing identity, every signed request. */
  identityLimiter?: Limiter
  /** Per client address, unsigned reads of published recordings. */
  publishedLimiter?: Limiter
  version?: string
}

/** A fixed one-minute window per key, for one process. */
export function memoryLimiter(limit: number, now = () => Date.now()): Limiter {
  const windows = new Map<string, { start: number; count: number }>()
  return async (key) => {
    const time = now()
    if (windows.size > 50_000) for (const [name, window] of windows) if (time - window.start >= 60_000) windows.delete(name)
    const window = windows.get(key)
    if (!window || time - window.start >= 60_000) {
      windows.set(key, { start: time, count: 1 })
      return true
    }
    return ++window.count <= limit
  }
}

type Auth = { identity: string; json: unknown }
const PUBLISHED_FILE_URL_SECONDS = 60
const MIN_ENCRYPTED_BYTES = 36
const MAX_STORED_OVERHEAD = 8 * 1024 * 1024
// Every stored MP4 starts with the signed 64 KiB index, also without CENC.
const MEDIA_INDEX_BYTES = 65536

const json = (body: unknown, cache = 'no-store') => Response.json(body, { headers: { 'cache-control': cache } })
export const accessObjectKey = (owner: string) => `${owner}/access.json`
const parsed = <T>(schema: z.ZodType<T>, value: unknown, message: string): T => {
  const result = schema.safeParse(value)
  return result.success ? result.data : fail('bad_request', message)
}
const recordingId = (value: string) => parsed(RecordingId, value, 'Invalid recording ID')

// Plain logs are the device file bytes. Plain MP4 files add only the signed index and can omit an incomplete tail.
const validSize = (request: PresignUploadRequest, file: string) => {
  if (request.plaintextLength > MAX_FILE_BYTES) return false
  if (request.encryption !== NO_ENCRYPTION) return request.contentLength >= MIN_ENCRYPTED_BYTES && request.contentLength <= request.plaintextLength + MAX_STORED_OVERHEAD
  if (!file.endsWith('.mp4')) return request.contentLength === request.plaintextLength
  return request.contentLength > MEDIA_INDEX_BYTES && request.contentLength <= request.plaintextLength + MEDIA_INDEX_BYTES
}

const ACCESS_CACHE_MAX = 256
const accessCacheByStorage = new WeakMap<StorageDriver, Map<string, { etag: string; access: AccessDocument }>>()
const loadAccess = async (storage: StorageDriver, owner: string) => {
  const found = await storage.getTextVersion(accessObjectKey(owner))
  if (!found) return undefined
  let cache = accessCacheByStorage.get(storage)
  if (found.etag && cache) {
    const cached = cache.get(owner)
    if (cached && cached.etag === found.etag) return cached.access
  }
  try {
    const access = AccessDocument.safeParse(JSON.parse(found.text))
    if (!access.success || !(await verifyParsedAccessDocument(access.data))) return undefined
    if (found.etag) {
      if (!cache) {
        cache = new Map()
        accessCacheByStorage.set(storage, cache)
      } else if (cache.size >= ACCESS_CACHE_MAX) {
        const oldest = cache.keys().next().value
        if (oldest !== undefined) cache.delete(oldest)
      }
      cache.set(owner, { etag: found.etag, access: access.data })
    }
    return access.data
  } catch {
    return undefined
  }
}
const readAccess = async (storage: StorageDriver, owner: string, identity: string) => {
  if (owner === identity) return { allowed: true as const, canManage: true as const, access: undefined as AccessDocument | undefined }
  const access = await loadAccess(storage, owner)
  const allowed = access ? accessAllowsReader(access, identity) : false
  return { allowed, canManage: access ? accessAllowsPublication(access, identity) : false, access }
}
const canRead = async (storage: StorageDriver, owner: string, identity: string) => (await readAccess(storage, owner, identity)).allowed
const canManage = async (storage: StorageDriver, owner: string, identity: string) => {
  if (identity === owner) return true
  const access = await loadAccess(storage, owner)
  return access ? accessAllowsPublication(access, identity) : false
}
const requireRead = async (storage: StorageDriver, owner: string, auth: Auth) => {
  const result = await readAccess(storage, owner, auth.identity)
  if (!result.allowed) fail('forbidden', 'Not allowed to read these recordings')
  return result
}
const requireManage = async (storage: StorageDriver, owner: string, auth: Auth) => {
  if (!(await canManage(storage, owner, auth.identity))) fail('forbidden', 'Only the device and its authorized apps can change recordings')
}
const requireOwner = (auth: Auth, owner: string) => {
  if (auth.identity !== owner) fail('forbidden', 'Only the device can write')
}

const StoredPublication = PublicationWrite.extend({ encryptedSummary: EncryptedSummaryWrite.shape.encrypted.optional(), summary: RecordingSummary.optional() })
const loadPublication = async (storage: StorageDriver, owner: string, id: string) => {
  const text = await storage.getText(`${owner}/${publicationPath(id)}`)
  return text ? StoredPublication.parse(JSON.parse(text)) : { enabled: false, files: [] as PublishedFileKey[], encryptedSummary: undefined, summary: undefined }
}
const fileCount = (files: { path: string }[]) => files.filter((file) => parseFilePath(file.path)).length

const pageLimit = (url: URL, fallback: number) => {
  const limit = Number(url.searchParams.get('limit') ?? fallback)
  return Number.isInteger(limit) && limit >= 1 && limit <= 100 ? limit : fail('bad_request', 'Invalid page size')
}

async function readBody(request: Request) {
  const declared = request.headers.get('content-length')
  if (['POST', 'PUT', 'DELETE'].includes(request.method) && declared === null) return fail('length_required', 'Content-Length required')
  const length = Number(declared ?? 0)
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_REQUEST_BODY_BYTES) return fail('payload_too_large', 'Request body too large')
  const reader = request.body?.getReader()
  const body = new Uint8Array(length)
  let offset = 0
  while (reader) {
    const next = await reader.read()
    if (next.done) break
    if (offset + next.value.length > length) {
      await reader.cancel()
      return fail('payload_too_large', 'Request body too large')
    }
    body.set(next.value, offset)
    offset += next.value.length
  }
  return offset === length ? body : fail('bad_request', 'Request body length mismatch')
}

export const createStorageFetch = (storage: StorageDriver, options: StorageFetchOptions = {}) => {
  const replay = options.replay ?? memoryReplayGuard()
  const baseUrl = (url: URL) => options.publicBaseUrl ?? url.origin
  const limited = async (limiter: Limiter | undefined, key: string) => {
    if (!limiter) return
    let allowed: boolean
    try {
      allowed = await limiter(key)
    } catch {
      return fail('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
    }
    if (!allowed) fail('rate_limited', 'Too many requests. Try again shortly.', { retryAfter: 60 })
  }
  const registered = async (owner: string) => {
    if (!options.isRegistered) return true
    try {
      return await options.isRegistered(owner)
    } catch {
      return fail('unavailable', 'Device registration is unavailable. Please retry.', { retryAfter: 5 })
    }
  }
  const presignGet = (owner: string, path: string, url: URL, expiresIn = DEFAULT_PRESIGN_EXPIRES_SECONDS) =>
    storage.presignGet({ key: `${owner}/${path}`, expiresIn: Math.min(expiresIn, MAX_PRESIGN_EXPIRES_SECONDS), baseUrl: baseUrl(url), path })

  const loadPublishedSnapshot = async (owner: string, id: string) => {
    const publication = await loadPublication(storage, owner, id)
    const recording = publication.enabled ? await storedRecording(storage, owner, id) : undefined
    if (!recording) return undefined
    const publishedChecksums = new Map(publication.files.map((key) => [key.path, key.checksumSha256]))
    const files = recording.files.filter((entry) => publishedChecksums.get(entry.path) === entry.checksumSha256)
    const matchedPaths = new Set(files.map((entry) => entry.path))
    const summary = summaryPath(id)
    const keys = publication.files.filter((key) => key.path === summary || matchedPaths.has(key.path))
    return { publication, recording, files, keys }
  }

  const publishedRecordingResponse = async (owner: string, id: string) => {
    const snap = await loadPublishedSnapshot(owner, id)
    if (!snap) return undefined
    const updatedAt = snap.recording.stored.updatedAt ?? (await storage.head(summaryKey(owner, id)))!.updatedAt
    return json({
      ...entryOf(id, { updatedAt, etag: snap.recording.stored.etag, metadata: snap.recording.stored.metadata }),
      ...(snap.publication.summary ? { summary: snap.publication.summary, encryption: NO_ENCRYPTION } : { encryptedSummary: snap.publication.encryptedSummary }),
      keys: snap.keys,
    })
  }

  const publishedFilesResponse = async (owner: string, id: string) => {
    const snap = await loadPublishedSnapshot(owner, id)
    if (!snap) return undefined
    return json({ files: snap.files, cursor: null })
  }

  const publishedDownloadsResponse = async (owner: string, value: unknown, url: URL) => {
    const request = parsed(DownloadRequest, value, 'Invalid download request')
    const byRecording = new Map<string, string[]>()
    for (const path of request.paths) {
      const parsedPath = parseFilePath(path)
      if (!parsedPath) return undefined
      const list = byRecording.get(parsedPath.recordingId) ?? []
      list.push(path)
      byRecording.set(parsedPath.recordingId, list)
    }
    const snapshots = await Promise.all([...byRecording.entries()].map(async ([id, paths]) => ({ paths, snap: await loadPublishedSnapshot(owner, id) })))
    for (const { paths, snap } of snapshots) {
      if (!snap) return undefined
      const available = new Set(snap.files.map((entry) => entry.path))
      for (const path of paths) {
        if (!available.has(path)) return undefined
      }
    }
    const urls = await Promise.all(request.paths.map((path) => presignGet(owner, path, url, PUBLISHED_FILE_URL_SECONDS)))
    return json({ urls })
  }

  const putPublication = async (owner: string, id: string, auth: Auth, usage: UsageStore) => {
    await requireManage(storage, owner, auth)
    await requireClaim(storage, owner, id)
    const publication = parsed(PublicationWrite, auth.json, 'Invalid publication')
    const recording = await storedRecording(storage, owner, id)
    if (!recording) return fail('not_found', 'Recording not found')
    const summary = summaryPath(id)
    if (publication.enabled && !publication.files.some((file) => file.path === summary)) return fail('bad_request', 'Include the recording summary')
    const plain = isPlain(recording.stored.metadata)
    const summaryBytes = plain ? new TextEncoder().encode(recording.stored.text) : fromBase64Url(recording.stored.text)
    const summaryChecksum = await sha256Base64Url(summaryBytes)
    const filesByPath = new Map(recording.files.map((file) => [file.path, file]))
    for (const entry of publication.files) {
      const isSummary = entry.path === summary
      const file = isSummary ? undefined : filesByPath.get(entry.path)
      if (isSummary ? entry.checksumSha256 !== summaryChecksum : !file || file.checksumSha256 !== entry.checksumSha256) return fail('bad_request', 'The publication names a file that is not stored')
      // Plain files are published without keys. Encrypted files always need their file key.
      if ((isSummary ? plain : file?.encryption === NO_ENCRYPTION) !== (entry.key === undefined)) return fail('bad_request', 'Publication keys do not match file encryption')
    }
    const value = publication.enabled ? { ...publication, ...summaryFields(recording.stored) } : { enabled: false, files: [] }
    const path = publicationPath(id)
    const loaded = await usage.recover(path)
    const previous = await storage.head(`${owner}/${path}`)
    if (!(await usage.writeText(path, JSON.stringify(value), previous?.etag, {}, id, loaded)).ok) return fail('conflict', 'Publication changed. Please retry.')
    return json({ enabled: value.enabled, fileCount: fileCount(value.files), canManage: true })
  }

  const presignUpload = async (owner: string, auth: Auth, url: URL, usage: UsageStore) => {
    requireOwner(auth, owner)
    usage.requireAllowed()
    const request = parsed(PresignUploadRequest, auth.json, 'Invalid upload request')
    const { recordingId: id, file } = parseFilePath(request.path)!
    if (!validSize(request, file)) return fail('bad_request', 'Invalid file size')
    const key = `${owner}/${request.path}`
    const [recovered, summary] = await Promise.all([usage.recover(request.path), requireClaim(storage, owner, id)])
    if (recovered) {
      if (recovered.state.recordings[id]?.deleted) fail('recording_deleted', 'Recording is deleted')
    } else {
      await usage.assertActive(id)
    }
    // A recording uses one encryption mode, fixed by its first summary.
    if (isPlain(summary.metadata) !== (request.encryption === NO_ENCRYPTION)) return fail('encryption_mismatch', 'File encryption does not match the recording')
    const existing = await storage.head(key)
    if (!existing && (await storage.listPage(filesKeyPrefix(owner, id), MAX_RECORDING_FILES)).objects.length >= MAX_RECORDING_FILES) return fail('bad_request', `A recording has at most ${MAX_RECORDING_FILES} files`)
    if (existing && !existing.metadata?.reservation) {
      if (existing.checksumSha256 === request.checksumSha256 && existing.size === request.contentLength) {
        await usage.complete(request.path, request.checksumSha256, { actual: existing, initial: recovered })
        return json({ uploaded: true })
      }
      if (!request.replaceChecksumSha256) return fail('conflict', 'Stored files are immutable without a replacement checksum')
      if (existing.checksumSha256 !== request.replaceChecksumSha256 || !existing.etag) return fail('precondition_failed', 'The file changed. Reload before replacing.')
    } else if (request.replaceChecksumSha256 && !existing?.metadata?.reservation) {
      return fail('precondition_failed', 'The file to replace no longer exists')
    }
    const expiresIn = Math.min(request.expiresIn ?? DEFAULT_PRESIGN_EXPIRES_SECONDS, MAX_PRESIGN_EXPIRES_SECONDS)
    const reservation = await usage.reserveUpload(request.path, request.contentLength, request.checksumSha256, expiresIn, existing?.etag, recovered)
    return json(
      await storage.presignPut({
        key,
        contentType: request.contentType,
        contentLength: request.contentLength,
        checksumSha256: request.checksumSha256,
        ifMatch: reservation.etag,
        metadata: {
          plain: String(request.plaintextLength),
          type: request.contentType ?? 'application/octet-stream',
          ...(request.sourceSha256 ? { source: request.sourceSha256 } : {}),
          ...(request.encryption === NO_ENCRYPTION ? { encryption: NO_ENCRYPTION } : {}),
        },
        expiresIn,
        baseUrl: baseUrl(url),
        path: request.path,
      }),
    )
  }

  const completeUpload = async (owner: string, auth: Auth, usage: UsageStore) => {
    requireOwner(auth, owner)
    const body = parsed(CompleteUploadRequest, auth.json, 'Invalid upload completion')
    const { recordingId: id } = parseFilePath(body.path)!
    const [loaded, , object] = await Promise.all([usage.loadActive(id), requireClaim(storage, owner, id), storage.head(`${owner}/${body.path}`)])
    if (!object || object.checksumSha256 !== body.checksumSha256) return fail('conflict', 'The uploaded file does not match')
    await usage.complete(body.path, body.checksumSha256, { actual: object, initial: loaded })
    return json({ path: body.path })
  }

  const listRecordings = async (owner: string, url: URL) => {
    const includeSummary = url.searchParams.get('includeSummary') === '1'
    const page = await storage.listPage(indexPrefix(owner), pageLimit(url, 20), url.searchParams.get('cursor') || undefined)
    const recordings = await mapLimit(page.objects, 16, async (object) => {
      const id = recordingFromIndex(object.key)
      if (includeSummary) {
        const stored = await claim(storage, owner, id)
        if (!stored) return undefined
        const updatedAt = stored.updatedAt ?? (await storage.head(summaryKey(owner, id)))?.updatedAt ?? 0
        const entry = entryOf(id, { updatedAt, etag: stored.etag, metadata: stored.metadata })
        return entry.deleted || entry.expired ? entry : { ...entry, ...summaryFields(stored) }
      }
      const info = await storage.head(summaryKey(owner, id))
      return info && info.metadata?.recording === id ? entryOf(id, info) : undefined
    })
    return json({ recordings: recordings.filter((entry) => entry !== undefined), cursor: page.cursor ?? null })
  }

  const listFiles = async (owner: string, id: string, url: URL) => {
    const limit = pageLimit(url, 100)
    const [summary, page] = await Promise.all([
      storage.head(summaryKey(owner, id)),
      storage.listPage(filesKeyPrefix(owner, id), limit, url.searchParams.get('cursor') || undefined),
    ])
    if (!summary || summary.metadata?.recording !== id) return fail('not_found', 'Recording not found')
    const files = (await mapLimit(page.objects, 16, (object) => storedFile(storage, owner, object.key))).filter((file) => file !== undefined)
    return json({ files, cursor: page.cursor ?? null })
  }

  const downloads = async (owner: string, auth: Auth, url: URL) => {
    const body = parsed(DownloadRequest, auth.json, 'Invalid download request')
    const byRecording = new Map<string, string[]>()
    for (const path of body.paths) {
      const file = parseFilePath(path)
      const recId = file?.recordingId ?? (path.startsWith('recordings/') && path === summaryPath(path.split('/')[1] ?? '') ? path.split('/')[1]! : undefined)
      if (!recId) return fail('bad_request', 'Invalid file path')
      let list = byRecording.get(recId)
      if (!list) {
        list = []
        byRecording.set(recId, list)
      }
      list.push(path)
    }
    const existing = new Set<string>()
    await mapLimit([...byRecording.entries()], 16, async ([recId, paths]) => {
      if (paths.length === 1) {
        const key = `${owner}/${paths[0]!}`
        if (await storage.head(key)) existing.add(key)
        return
      }
      for (const object of await storage.list(`${owner}/recordings/${recId}/`)) existing.add(object.key)
    })
    const urls = await mapLimit(body.paths, 16, async (path) => {
      if (!existing.has(`${owner}/${path}`)) return fail('not_found', 'File not found')
      return presignGet(owner, path, url, body.expiresIn)
    })
    return json({ urls })
  }

  const putAccess = async (owner: string, auth: Auth, usage: UsageStore, size: number) => {
    requireOwner(auth, owner)
    if (size > 1024 * 1024) return fail('payload_too_large', 'Access document too large')
    const access = parsed(AccessDocument, auth.json, 'Invalid access document')
    if (access.owner !== owner || !(await verifyParsedAccessDocument(access))) return fail('bad_request', 'Invalid access document signature')
    const key = accessObjectKey(owner)
    const stored = await storage.getTextVersion(key)
    // A device can still revoke readers when uploads are disabled.
    if (!stored) usage.requireAllowed()
    // Replacement needs the stored revision, not the grants of an older key format.
    const current = stored ? AccessDocument.pick({ owner: true, version: true }).parse(JSON.parse(stored.text)) : undefined
    if (current && access.version <= current.version) return fail('conflict', 'The access document version must increase')
    if (!(await storage.putTextIfMatch(key, JSON.stringify(access), stored?.etag)).ok) return fail('conflict', 'The access document changed. Reload before retrying.')
    return json(access)
  }

  const ownerRequest = async (request: Request, url: URL, owner: string, route: string) => {
    const body = await readBody(request)
    const method = request.method
    const parseBody = () => {
      if (!body.length) return undefined
      try {
        return JSON.parse(new TextDecoder().decode(body))
      } catch {
        return fail('invalid_json', 'Invalid JSON')
      }
    }
    const recPublicMatch = /^\/recordings\/([^/]+)(\/files)?$/.exec(route)
    const isPublicCapable = (route === '/downloads/presign' && method === 'POST') || (Boolean(recPublicMatch) && method === 'GET')

    if (!request.headers.has('authorization') && isPublicCapable) {
      await limited(options.publishedLimiter, request.headers.get('cf-connecting-ip') ?? 'local')
      if (!(await registered(owner))) return fail('not_found', 'This recording is private or unavailable')
      if (route === '/downloads/presign') {
        const res = await publishedDownloadsResponse(owner, parseBody(), url)
        return res ?? fail('not_found', 'This file is not published')
      }
      const id = recordingId(recPublicMatch![1])
      const res = recPublicMatch![2] ? await publishedFilesResponse(owner, id) : await publishedRecordingResponse(owner, id)
      return res ?? fail('not_found', 'This recording is private or unavailable')
    }

    const claims = await verifyRequest(request, body, { audience: baseUrl(url), replay, now: (options.now ?? Date.now)() })
    const [, isRegistered] = await Promise.all([limited(options.identityLimiter, claims.identity), registered(owner)])
    const value = parseBody()
    const auth: Auth = { identity: claims.identity, json: value }
    if (!isRegistered) return fail('registration_required', 'Connect over Bluetooth and enable Asius services in the app.')
    const usage = new UsageStore(storage, owner, { ...options, registered: true })
    if (route === '/access') {
      if (method === 'GET') {
        const { access } = await requireRead(storage, owner, auth)
        return json(access ?? (await loadAccess(storage, owner)) ?? fail('not_found', 'No access document'))
      }
      if (method === 'PUT') return putAccess(owner, auth, usage, body.length)
    }
    if (route === '/storage' && method === 'GET') {
      const { canManage: manageable } = await requireRead(storage, owner, auth)
      return json(await usage.status(manageable))
    }
    if (route === '/uploads/presign' && method === 'POST') return presignUpload(owner, auth, url, usage)
    if (route === '/uploads/complete' && method === 'POST') return completeUpload(owner, auth, usage)
    if (route === '/downloads/presign' && method === 'POST') {
      if (await canRead(storage, owner, auth.identity)) return downloads(owner, auth, url)
      await limited(options.publishedLimiter, request.headers.get('cf-connecting-ip') ?? 'local')
      const res = await publishedDownloadsResponse(owner, auth.json, url)
      return res ?? fail('forbidden', 'Not allowed to read these recordings')
    }
    if (route === '/recordings' && method === 'GET') {
      await requireRead(storage, owner, auth)
      return listRecordings(owner, url)
    }
    const [, rawId, sub] = /^\/recordings\/([^/]+)(\/files|\/preservation|\/publication)?$/.exec(route) ?? []
    if (!rawId) return fail('not_found', 'Not found')
    const id = recordingId(rawId)
    if (!sub && method === 'GET') {
      if (await canRead(storage, owner, auth.identity)) {
        const stored = await claim(storage, owner, id)
        if (!stored) return fail('not_found', 'Recording not found')
        const updatedAt = stored.updatedAt ?? (await storage.head(summaryKey(owner, id)))!.updatedAt
        return json({ ...entryOf(id, { updatedAt, etag: stored.etag, metadata: stored.metadata }), ...summaryFields(stored) })
      }
      await limited(options.publishedLimiter, request.headers.get('cf-connecting-ip') ?? 'local')
      const res = await publishedRecordingResponse(owner, id)
      return res ?? fail('forbidden', 'Not allowed to read these recordings')
    }
    if (!sub && method === 'PUT') {
      requireOwner(auth, owner)
      usage.requireAllowed()
      return writeSummary(storage, owner, id, auth.json, false, usage)
    }
    if (!sub && method === 'DELETE') {
      await requireManage(storage, owner, auth)
      return writeSummary(storage, owner, id, auth.json, true, usage)
    }
    if (sub === '/files' && method === 'GET') {
      if (await canRead(storage, owner, auth.identity)) return listFiles(owner, id, url)
      await limited(options.publishedLimiter, request.headers.get('cf-connecting-ip') ?? 'local')
      const res = await publishedFilesResponse(owner, id)
      return res ?? fail('forbidden', 'Not allowed to read these recordings')
    }
    if (sub === '/preservation' && method === 'PUT') {
      await requireManage(storage, owner, auth)
      const { preserved } = parsed(PreservationWrite, auth.json, 'Invalid preservation')
      await requireClaim(storage, owner, id)
      const { status } = await usage.setPreserved(id, preserved)
      return json(status)
    }
    if (sub === '/publication') {
      if (method === 'PUT') return putPublication(owner, id, auth, usage)
      if (method === 'GET') {
        const { canManage: manageable } = await requireRead(storage, owner, auth)
        const publication = await loadPublication(storage, owner, id)
        return json({ enabled: publication.enabled, fileCount: fileCount(publication.files), canManage: manageable })
      }
    }
    return fail('method_not_allowed', 'Method not allowed')
  }

  const runtime: StorageRuntime = {
    storage,
    options,
    limited,
    ownerRequest,
  }

  const cors = {
    'access-control-allow-origin': options.corsOrigin ?? '*',
    'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'access-control-allow-headers': 'authorization, content-type, range',
    'access-control-expose-headers': 'content-length, content-range, accept-ranges, retry-after, x-request-id',
    'access-control-max-age': '86400',
  }
  return async (request: Request) => {
    const requestId = crypto.randomUUID()
    let response: Response
    try {
      response = await storageApp.fetch(request, runtime)
    } catch (error) {
      response = toErrorResponse(error)
    }
    const headers = new Headers(response.headers)
    headers.set('x-request-id', requestId)
    for (const [name, value] of Object.entries(cors)) headers.set(name, value)
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
  }
}

type StorageRuntime = {
  storage: StorageDriver
  options: StorageFetchOptions
  limited: (limiter: Limiter | undefined, key: string) => Promise<void>
  ownerRequest: (request: Request, url: URL, owner: string, route: string) => Promise<Response>
}

const storageApp = (() => {
  const app = new OpenAPIHono<{ Bindings: StorageRuntime }>()
  registerAsiusSecurity(app)
  app.options('*', () => new Response(null, { status: 204 }))

  const healthHandler = (c: { env: StorageRuntime }) => json({ service: 'asius-storage', version: c.env.options.version ?? 'dev', status: 'ok' })
  app.get('/', healthHandler)
  registerRoute(app, storageRoutes.health, healthHandler)
  app.doc31('/openapi.json', STORAGE_OPENAPI_INFO)

  registerRoute(app, storageRoutes.config, async (c) => {
    await c.env.limited(c.env.options.ipLimiter, c.req.raw.headers.get('cf-connecting-ip') ?? 'local')
    return json(StorageConfig.parse({ sharingPublicKey: c.env.options.sharingPublicKey?.trim() || undefined, sharingStoragePublicKey: c.env.options.sharingStoragePublicKey?.trim() || undefined }))
  })

  app.all('/v1/blob/*', async (c) => {
    await c.env.limited(c.env.options.ipLimiter, c.req.raw.headers.get('cf-connecting-ip') ?? 'local')
    if (!c.env.storage.handleLocalBlobRequest) return fail('not_found', 'Not found')
    const url = new URL(c.req.raw.url)
    return c.env.storage.handleLocalBlobRequest(c.req.raw, url.pathname.slice('/v1/blob/'.length))
  })

  const handleOwner = async (c: { req: { raw: Request }; env: StorageRuntime }) => {
    const request = c.req.raw
    const url = new URL(request.url)
    await c.env.limited(c.env.options.ipLimiter, request.headers.get('cf-connecting-ip') ?? 'local')
    const ownerMatch = /^\/v1\/([^/]+)(\/.*)$/.exec(url.pathname)
    if (!ownerMatch) return fail('not_found', 'Not found')
    if (!isAddress(ownerMatch[1])) return fail('bad_request', 'Invalid owner')
    return c.env.ownerRequest(request, url, ownerMatch[1], ownerMatch[2])
  }

  registerRoute(app, storageRoutes.getAccess, handleOwner)
  registerRoute(app, storageRoutes.putAccess, handleOwner)
  registerRoute(app, storageRoutes.getStorageStatus, handleOwner)
  registerRoute(app, storageRoutes.presignUpload, handleOwner)
  registerRoute(app, storageRoutes.completeUpload, handleOwner)
  registerRoute(app, storageRoutes.downloads, handleOwner)
  registerRoute(app, storageRoutes.listRecordings, handleOwner)
  registerRoute(app, storageRoutes.getRecording, handleOwner)
  registerRoute(app, storageRoutes.putRecording, handleOwner)
  registerRoute(app, storageRoutes.deleteRecording, handleOwner)
  registerRoute(app, storageRoutes.listRecordingFiles, handleOwner)
  registerRoute(app, storageRoutes.putPreservation, handleOwner)
  registerRoute(app, storageRoutes.getPublication, handleOwner)
  registerRoute(app, storageRoutes.putPublication, handleOwner)
  app.all('/v1/:owner/*', handleOwner)

  app.notFound(() => fail('not_found', 'Not found'))
  app.onError((error) => toErrorResponse(error))
  return app
})()
