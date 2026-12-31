import { z } from 'zod'
import type { DeviceRecord } from '../../auth/registration.ts'
import { errorResponse, toErrorResponse } from '../../auth/errors.ts'
import { isAddress } from '../../schema/address.ts'
import { AccessDocument, parseFilePath, RecordingId, type WrappedAccessKey } from '../../schema/storage.ts'
import { verifyParsedAccessDocument } from './crypto.ts'
import { claim, entryOf, indexPrefix, recordingFromIndex, storedRecording, summaryFields, summaryKey } from './recording-store.ts'
import { accessObjectKey } from './server.ts'
import type { StorageDriver } from './storage.ts'
import { DAY_MS, DEVICE_STORAGE_BYTES, RETENTION_MS } from './upload-policy.ts'
import { publicationPath, UsageStore, type UsageOptions, type UsageReport } from './usage-store.ts'

// Operator API: usage of every owner, everything storage knows about one owner, the block and custom limit,
// and the recording summaries of an owner that shares with Asius.
// Only the StorageAdmin entrypoint of the Worker serves it, and only a service binding reaches that entrypoint.
// The public handler and the self-hosted Bun server never route to it.

export type StorageAdminOptions = UsageOptions & {
  isRegistered?: (owner: string) => Promise<boolean>
  deviceRecord?: (owner: string) => Promise<DeviceRecord | null>
  /** The Asius sharing recipient: its address and X-Wing public key (the values of `/v1/config`). */
  sharingPublicKey?: string
  sharingStoragePublicKey?: string
  publicBaseUrl?: string
}

/** What `access.json` says. Never holds wrapped keys. */
export type AccessReport = {
  bytes: number
  /** The schema and the device signature verify. */
  valid: boolean
  version: number | null
  updatedAt: number | null
  activeKey: string | null
  authorizedApps: string[]
  /** Every grant recipient except the device itself. */
  readers: string[]
  keys: { id: string; createdAt: number; active: boolean; recipients: string[] }[]
  /** Valid, and the active key has a grant for the Asius sharing recipient ("Share with Asius"). */
  sharesWithAsius: boolean
}

/** A recording with an enabled public link. Never holds file keys or the summary snapshot. */
export type PublicationReport = { recordingId: string; files: number; summary: boolean; bytes: number }

const PolicyWrite = z.object({ blocked: z.boolean(), limitBytes: z.number().int().positive().max(1e15).nullable() }).strict()
const LooseAccess = z.object({ version: z.number().int(), updatedAt: z.number().int() }).partial()
const StoredPublication = z.object({ enabled: z.boolean(), files: z.object({ path: z.string() }).array() })

// Each owner costs one index read and one registry check. Bound the parallel subrequests.
const CONCURRENCY = 8
// Summaries hold up to 4 MiB of clear text. Ten per page stays far below the Worker memory limit.
const SUMMARY_PAGE = 10

async function mapLimit<T, R>(items: T[], run: (item: T) => Promise<R>) {
  const results: R[] = new Array(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const index = next++
      results[index] = await run(items[index])
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, worker))
  return results
}

const json = (body: unknown) => Response.json(body, { headers: { 'Cache-Control': 'no-store' } })
const sizeOf = (text: string) => new TextEncoder().encode(text).length
const parse = (text: string) => {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return undefined
  }
}

const sharesWith = (document: AccessDocument, reader: string | undefined) => !!reader && !!document.keys.find((key) => key.id === document.activeKey)?.grants.some((grant) => grant.to === reader)

const ADMIN_ACCESS_CACHE_MAX = 256
const adminAccessCache = new WeakMap<StorageDriver, Map<string, { etag: string; text: string; document: AccessDocument | undefined }>>()

/** `access.json` of an owner: parsed, checked, and its signature verified. Undefined when missing. */
async function loadAccess(storage: StorageDriver, owner: string) {
  const found = await storage.getTextVersion(accessObjectKey(owner))
  if (!found) return undefined
  let cache = adminAccessCache.get(storage)
  if (found.etag && cache) {
    const cached = cache.get(owner)
    if (cached && cached.etag === found.etag) return { text: cached.text, document: cached.document }
  }
  const parsed = AccessDocument.safeParse(parse(found.text))
  const document = parsed.success && parsed.data.owner === owner && (await verifyParsedAccessDocument(parsed.data)) ? parsed.data : undefined
  if (found.etag) {
    if (!cache) {
      cache = new Map()
      adminAccessCache.set(storage, cache)
    } else if (cache.size >= ADMIN_ACCESS_CACHE_MAX) {
      const oldest = cache.keys().next().value
      if (oldest !== undefined) cache.delete(oldest)
    }
    cache.set(owner, { etag: found.etag, text: found.text, document })
  }
  return { text: found.text, document }
}

function accessReport(owner: string, text: string, document: AccessDocument | undefined, sharingPublicKey: string | undefined): AccessReport {
  if (!document) {
    const loose = LooseAccess.safeParse(parse(text))
    const fields = loose.success ? loose.data : {}
    return { bytes: sizeOf(text), valid: false, version: fields.version ?? null, updatedAt: fields.updatedAt ?? null, activeKey: null, authorizedApps: [], readers: [], keys: [], sharesWithAsius: false }
  }
  const keys = document.keys.map((key) => ({ id: key.id, createdAt: key.createdAt, active: key.id === document.activeKey, recipients: key.grants.map((grant) => grant.to) }))
  return {
    bytes: sizeOf(text),
    valid: true,
    version: document.version,
    updatedAt: document.updatedAt,
    activeKey: document.activeKey,
    authorizedApps: document.authorizedApps ?? [],
    readers: [...new Set(keys.flatMap((key) => key.recipients))].filter((reader) => reader !== owner),
    keys,
    sharesWithAsius: sharesWith(document, sharingPublicKey),
  }
}

/** Recordings with an enabled public link. Reads only the `publication.json` files that the usage index lists. */
async function publications(storage: StorageDriver, owner: string, recordingIds: string[]) {
  const found = await mapLimit(recordingIds, async (recordingId): Promise<PublicationReport | null> => {
    const text = await storage.getText(`${owner}/${publicationPath(recordingId)}`)
    const publication = text === undefined ? undefined : StoredPublication.safeParse(parse(text))
    if (!text || !publication?.success || !publication.data.enabled) return null
    const files = publication.data.files
    return { recordingId, files: files.filter((file) => parseFilePath(file.path)).length, summary: files.some((file) => file.path.endsWith('/summary.json')), bytes: sizeOf(text) }
  })
  return found.filter((entry) => entry !== null)
}

export const createStorageAdminFetch = (storage: StorageDriver, options: StorageAdminOptions = {}) => {
  const defaultLimitBytes = options.storageLimitBytes ?? DEVICE_STORAGE_BYTES
  const retentionDays = options.retentionDays ?? RETENTION_MS / DAY_MS
  const sharingPublicKey = options.sharingPublicKey?.trim() || undefined
  const sharingStoragePublicKey = options.sharingStoragePublicKey?.trim() || undefined
  const publicBaseUrl = options.publicBaseUrl?.trim() || undefined
  const usage = (owner: string) => new UsageStore(storage, owner, options)
  // Unknown (null) when the registry fails. The list still loads.
  const registered = async (owner: string) => {
    try {
      return options.isRegistered ? await options.isRegistered(owner) : null
    } catch {
      return null
    }
  }
  const registrationOf = async (owner: string) => {
    if (!options.deviceRecord) return { record: null, registered: await registered(owner) }
    try {
      const record = await options.deviceRecord(owner)
      return { record, registered: record !== null }
    } catch {
      // An older registry has no record route. Fall back to the plain check.
      return { record: null, registered: await registered(owner) }
    }
  }
  const withRegistration = async <T extends UsageReport>(report: T) => {
    const registration = await registrationOf(report.owner)
    return { ...report, registered: registration.registered, serial: registration.record?.serial ?? null }
  }

  /** Everything storage and the registry know about one owner. Reads only; never creates an index. */
  const detail = async (owner: string, preloaded?: Awaited<ReturnType<UsageStore['inspect']>>) => {
    const [{ publicationRecordings, ...report }, access, registration] = await Promise.all([
      (preloaded ? Promise.resolve(preloaded) : usage(owner).inspect())
        .then((inspected) => ({ ...inspected, publicationRecordings: inspected.recordings.filter((recording) => recording.publicationBytes > 0).map((recording) => recording.recordingId) })),
      loadAccess(storage, owner),
      registrationOf(owner),
    ])
    return {
      defaultLimitBytes,
      retentionDays,
      ...report,
      registered: registration.registered,
      serial: registration.record?.serial ?? null,
      registration: registration.record,
      access: access ? accessReport(owner, access.text, access.document, sharingPublicKey) : null,
      publications: await publications(storage, owner, publicationRecordings),
      sharing: { publicKey: sharingPublicKey ?? null },
    }
  }

  const requireSharingAccess = async (owner: string) => {
    if (!sharingPublicKey || !sharingStoragePublicKey) throw errorResponse('unavailable', 'Asius sharing is not configured')
    const access = await loadAccess(storage, owner)
    if (!access?.document || !sharesWith(access.document, sharingPublicKey)) throw errorResponse('forbidden', 'The device does not share recordings with Asius')
    return { document: access.document, sharing: { publicKey: sharingPublicKey, storagePublicKey: sharingStoragePublicKey } }
  }

  /**
   * The stored summaries of an owner whose valid `access.json` grants Asius ("Share with Asius"), newest first,
   * with the Asius grants that unwrap their keys. Encrypted summaries stay encrypted; Ops decrypts them.
   * Without the grant this refuses, also for plain recordings.
   */
  const sharedRecordings = async (owner: string, url: URL) => {
    const limit = Number(url.searchParams.get('limit') ?? SUMMARY_PAGE)
    if (!Number.isInteger(limit) || limit < 1 || limit > SUMMARY_PAGE) return errorResponse('bad_request', 'Invalid page size')
    const { document, sharing } = await requireSharingAccess(owner)
    const page = await storage.listPage(indexPrefix(owner), limit, url.searchParams.get('cursor') || undefined)
    const summaries = await mapLimit(page.objects, async (object) => {
      const recordingId = recordingFromIndex(object.key)
      const found = await claim(storage, owner, recordingId)
      if (!found) return null
      const updatedAt = found.updatedAt ?? (await storage.head(summaryKey(owner, recordingId)))?.updatedAt
      return updatedAt !== undefined ? { ...entryOf(recordingId, { etag: found.etag, updatedAt, metadata: found.metadata }), ...summaryFields(found) } : null
    })
    const grants: WrappedAccessKey[] = document.keys.flatMap((key) => key.grants.filter((grant) => grant.to === sharing.publicKey))
    return json({ owner, sharing, grants, summaries: summaries.filter((entry) => entry !== null), cursor: page.cursor ?? null })
  }

  const activeRecording = async (owner: string, recordingId: string) => {
    const info = await storage.head(summaryKey(owner, recordingId))
    if (!info || info.metadata?.recording !== recordingId || info.metadata.deleted === 'true') throw errorResponse('not_found', 'Recording not found')
    return info
  }

  /** One shared recording's stored summary, Asius grants, and files. Encrypted bytes stay encrypted; Ops decrypts them. */
  const sharedRecordingDetail = async (owner: string, recordingId: string) => {
    const { document, sharing } = await requireSharingAccess(owner)
    const recording = await storedRecording(storage, owner, recordingId)
    if (!recording) return errorResponse('not_found', 'Recording not found')
    const updatedAt = recording.stored.updatedAt ?? (await storage.head(summaryKey(owner, recordingId)))?.updatedAt
    if (updatedAt === undefined) return errorResponse('not_found', 'Recording not found')
    const grants: WrappedAccessKey[] = document.keys.flatMap((key) => key.grants.filter((grant) => grant.to === sharing.publicKey))
    const summary = { ...entryOf(recordingId, { etag: recording.stored.etag, updatedAt, metadata: recording.stored.metadata }), ...summaryFields(recording.stored) }
    return json({ owner, recordingId, sharing, grants, summary, files: recording.files })
  }

  /** A 60-second presigned download URL for one file of a shared recording. Never logged or cached. */
  const sharedRecordingFileUrl = async (owner: string, recordingId: string, url: URL) => {
    const path = url.searchParams.get('path') ?? ''
    if (parseFilePath(path)?.recordingId !== recordingId) return errorResponse('bad_request', 'Invalid file path')
    await requireSharingAccess(owner)
    const [, info] = await Promise.all([activeRecording(owner, recordingId), storage.head(`${owner}/${path}`)])
    if (!info?.checksumSha256) return errorResponse('not_found', 'File not found')
    return json(await storage.presignGet({ key: `${owner}/${path}`, expiresIn: 60, baseUrl: publicBaseUrl ?? url.origin, path }))
  }

  /** The Asius grant for one key ID of a shared recording, so Ops can derive one per-file key on the server. */
  const sharedRecordingGrant = async (owner: string, recordingId: string, url: URL) => {
    const keyId = url.searchParams.get('keyId') ?? ''
    if (!keyId || keyId.length > 96) return errorResponse('bad_request', 'Invalid key ID')
    const { document, sharing } = await requireSharingAccess(owner)
    await activeRecording(owner, recordingId)
    const grant = document.keys.find((key) => key.id === keyId)?.grants.find((entry) => entry.to === sharing.publicKey)
    if (!grant) return errorResponse('not_found', 'No Asius grant for this key')
    return json({ owner, recordingId, sharing, grant })
  }

  return async (request: Request) => {
    const url = new URL(request.url)
    try {
      if (url.pathname === '/owners' && request.method === 'GET') {
        const owners = (await storage.listNamespaces()).filter(isAddress)
        const reports = await mapLimit(owners, async (owner) => {
          const { recordings: _recordings, pending: _pending, indexBytes: _indexBytes, ...report } = await usage(owner).inspect()
          return withRegistration(report)
        })
        reports.sort((a, b) => b.usedBytes + b.reservedBytes - (a.usedBytes + a.reservedBytes) || a.owner.localeCompare(b.owner))
        return json({ defaultLimitBytes, retentionDays, owners: reports })
      }
      const recordingMatch = /^\/owners\/([^/]+)\/shared-recordings\/([^/]+)(\/file-url|\/grant)?$/.exec(url.pathname)
      if (recordingMatch && request.method === 'GET') {
        const owner = decodeURIComponent(recordingMatch[1])
        const recordingId = decodeURIComponent(recordingMatch[2])
        if (!isAddress(owner)) return errorResponse('bad_request', 'Invalid owner')
        if (!RecordingId.safeParse(recordingId).success) return errorResponse('bad_request', 'Invalid recording ID')
        if (!recordingMatch[3]) return await sharedRecordingDetail(owner, recordingId)
        if (recordingMatch[3] === '/file-url') return await sharedRecordingFileUrl(owner, recordingId, url)
        if (recordingMatch[3] === '/grant') return await sharedRecordingGrant(owner, recordingId, url)
      }
      const match = /^\/owners\/([^/]+)(\/policy|\/shared-recordings)?$/.exec(url.pathname)
      if (match) {
        const owner = decodeURIComponent(match[1])
        if (!isAddress(owner)) return errorResponse('bad_request', 'Invalid owner')
        if (!match[2] && request.method === 'GET') return json(await detail(owner))
        if (match[2] === '/shared-recordings' && request.method === 'GET') return await sharedRecordings(owner, url)
        if (match[2] === '/policy' && request.method === 'PUT') {
          const policy = PolicyWrite.safeParse(await request.json().catch(() => null))
          if (!policy.success) return errorResponse('bad_request', 'Invalid storage policy')
          const inspected = await usage(owner).setPolicy(policy.data)
          return json(await detail(owner, inspected))
        }
      }
      return errorResponse('not_found', 'Not found')
    } catch (error) {
      return toErrorResponse(error)
    }
  }
}
