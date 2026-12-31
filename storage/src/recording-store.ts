import { fromBase64Url } from '../../auth/crypto.ts'
import { fail } from '../../auth/errors.ts'
import { EncryptedSummaryWrite, MAX_SUMMARY_BYTES, NO_ENCRYPTION, parseFilePath, PlainSummaryWrite, RecordingFile, RecordingSummary, summaryPath, type RecordingEntry } from '../../schema/storage.ts'
import { decodeEncryptedObject } from './crypto.ts'
import type { StorageDriver } from './storage.ts'
import type { UsageStore } from './usage-store.ts'

// Object layout of one owner:
//   recordings/<id>/summary.json       metadata: recording, created (ms), deleted, expired, encryption
//   recordings/<id>/publication.json
//   recordings/<id>/files/<file path>
//   index/<13-digit reverse creation time>-<id>   empty; lists recordings newest first
const INDEX_BASE = 9_999_999_999_999
export const indexPrefix = (owner: string) => `${owner}/index/`
export const indexKey = (owner: string, created: number, recordingId: string) => `${indexPrefix(owner)}${String(INDEX_BASE - created).padStart(13, '0')}-${recordingId}`
export const recordingFromIndex = (key: string) => key.slice(key.lastIndexOf('/') + 15)
export const summaryKey = (owner: string, recordingId: string) => `${owner}/${summaryPath(recordingId)}`
export const filesKeyPrefix = (owner: string, recordingId: string) => `${owner}/recordings/${recordingId}/files/`

type Stored = { text: string; etag: string; updatedAt?: number; metadata?: Record<string, string> }

export async function mapLimit<T, R>(items: T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const index = next++
      results[index] = await run(items[index])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

// Plain recordings keep readable `encryption: none` metadata on the summary. Missing metadata means encrypted.
export const isPlain = (metadata?: Record<string, string>) => metadata?.encryption === NO_ENCRYPTION

export const claim = async (storage: StorageDriver, owner: string, recordingId: string): Promise<Stored | undefined> => {
  const found = await storage.getTextVersion(summaryKey(owner, recordingId))
  return found?.metadata?.recording === recordingId ? found : undefined
}

/** The summary claim of an active recording. Files need it first. */
export const requireClaim = async (storage: StorageDriver, owner: string, recordingId: string) => {
  const found = await storage.head(summaryKey(owner, recordingId))
  if (!found || found.metadata?.recording !== recordingId) return fail('conflict', 'Upload the recording summary first')
  if (found.metadata.deleted === 'true') return fail('recording_deleted', 'Recording is deleted')
  return found
}

const textEncoder = new TextEncoder()
const parseSummaryWrite = (owner: string, recordingId: string, value: unknown, deleted: boolean) => {
  if (value && typeof value === 'object' && 'summary' in value) {
    const body = PlainSummaryWrite.safeParse(value)
    if (!body.success) return fail('bad_request', 'Invalid recording summary')
    // The summary must name the same recording. Only manual deletion writes a deleted summary.
    if (body.data.summary.recordingId !== recordingId || (body.data.summary.status === 'deleted') !== deleted) return fail('bad_request', 'Invalid recording summary')
    const text = JSON.stringify(body.data.summary)
    if (textEncoder.encode(text).length > MAX_SUMMARY_BYTES) return fail('payload_too_large', 'Summary is too large')
    return { plain: true, text, etag: body.data.etag }
  }
  const body = EncryptedSummaryWrite.safeParse(value)
  if (!body.success) return fail('bad_request', 'Invalid recording summary')
  let header: ReturnType<typeof decodeEncryptedObject>['header']
  try {
    header = decodeEncryptedObject(fromBase64Url(body.data.encrypted)).header
  } catch {
    return fail('bad_request', 'Invalid summary encryption')
  }
  if (header.owner !== owner || header.path !== summaryPath(recordingId) || header.plaintextLength > MAX_SUMMARY_BYTES) return fail('bad_request', 'Invalid summary encryption header')
  return { plain: false, text: body.data.encrypted, etag: body.data.etag }
}

const ensureIndexed = async (storage: StorageDriver, owner: string, recordingId: string, metadata?: Record<string, string>) => {
  const created = Number(metadata?.created)
  if (!Number.isSafeInteger(created)) return
  const key = indexKey(owner, created, recordingId)
  if (!(await storage.head(key))) await storage.putTextIfMatch(key, '', undefined)
}

/** Writes (or with `deleted`, replaces with a tombstone) the summary. The first write creates the recording. */
export const writeSummary = async (storage: StorageDriver, owner: string, recordingId: string, value: unknown, deleted: boolean, usage: UsageStore) => {
  const body = parseSummaryWrite(owner, recordingId, value, deleted)
  const path = summaryPath(recordingId)
  const key = `${owner}/${path}`
  const loaded = await usage.recover(path)
  if (loaded) {
    if (loaded.state.recordings[recordingId]?.deleted) fail('recording_deleted', 'Recording is deleted')
  } else {
    await usage.assertActive(recordingId)
  }
  const current = await storage.getTextVersion(key)
  if (current?.metadata?.deleted === 'true') return fail('recording_deleted', 'Recording is deleted')
  if (deleted && !current) return fail('not_found', 'Recording not found')
  // The first summary fixes the encryption mode. Later writes cannot mix modes.
  if (current && isPlain(current.metadata) !== body.plain) return fail('encryption_mismatch', current.metadata?.encryption === NO_ENCRYPTION ? 'The recording is stored without encryption' : 'The recording is stored encrypted')
  if (current?.etag !== body.etag) return fail('precondition_failed', 'Summary changed', current?.etag ? { etag: current.etag } : {})
  if (deleted) {
    const result = await usage.deleteRecording(recordingId, { text: body.text, etag: current!.etag, plain: body.plain }, false, { loaded, current: current! })
    if (!result.ok) return fail('conflict', 'Recording changed. Please retry.')
    return Response.json({ etag: result.etag ?? (await storage.head(key))!.etag })
  }
  const created = current?.metadata?.created ?? String(usage.now())
  const metadata = { recording: recordingId, created, deleted: 'false', ...(body.plain ? { encryption: NO_ENCRYPTION } : {}) }
  const written = await usage.writeText(path, body.text, current?.etag, metadata, recordingId, loaded)
  if (!written.ok) {
    const latest = await storage.head(key)
    return fail('precondition_failed', 'Summary changed', latest?.etag ? { etag: latest.etag } : {})
  }
  if (written.etag) {
    await ensureIndexed(storage, owner, recordingId, metadata)
    return Response.json({ etag: written.etag })
  }
  const [, updated] = await Promise.all([ensureIndexed(storage, owner, recordingId, metadata), storage.head(key)])
  return Response.json({ etag: updated!.etag })
}

export const entryOf = (recordingId: string, info: { etag?: string; updatedAt: number; metadata?: Record<string, string> }): RecordingEntry => ({
  recordingId,
  createdAt: Number(info.metadata?.created) || info.updatedAt,
  updatedAt: info.updatedAt,
  etag: info.etag ?? '',
  deleted: info.metadata?.deleted === 'true',
  expired: info.metadata?.expired === 'true',
  ...(isPlain(info.metadata) ? { encryption: NO_ENCRYPTION } : {}),
})

/** The stored summary in its own form: `summary` (plain) or `encryptedSummary`. Empty claims have neither. */
export const summaryFields = (stored: { text: string; metadata?: Record<string, string> }) => {
  if (!stored.text) return {}
  if (!isPlain(stored.metadata)) return { encryptedSummary: stored.text }
  const summary = RecordingSummary.safeParse(JSON.parse(stored.text))
  return summary.success ? { summary: summary.data } : {}
}

export const storedFile = async (storage: StorageDriver, owner: string, key: string): Promise<RecordingFile | undefined> => {
  const path = key.slice(owner.length + 1)
  const parsed = parseFilePath(path)
  if (!parsed) return undefined
  const info = await storage.head(key)
  if (!info?.checksumSha256 || info.metadata?.reservation) return undefined
  return RecordingFile.parse({
    path,
    file: parsed.file,
    contentType: info.metadata?.type ?? 'application/octet-stream',
    plaintextLength: Number(info.metadata?.plain ?? info.size),
    storedLength: info.size,
    checksumSha256: info.checksumSha256,
    sourceSha256: info.metadata?.source,
    uploadedAt: info.updatedAt,
    ...(info.metadata?.encryption === NO_ENCRYPTION ? { encryption: NO_ENCRYPTION } : {}),
  })
}

/** An active recording with its summary and every uploaded file. */
export const storedRecording = async (storage: StorageDriver, owner: string, recordingId: string) => {
  const [stored, objects] = await Promise.all([claim(storage, owner, recordingId), storage.list(filesKeyPrefix(owner, recordingId))])
  if (!stored || stored.metadata?.deleted === 'true') return undefined
  const files = (await mapLimit(objects, 16, (object) => storedFile(storage, owner, object.key))).filter((file) => file !== undefined)
  return { stored, files }
}
