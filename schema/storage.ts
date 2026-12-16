import { z } from 'zod'
import { Address } from './address.ts'

/**
 * Storage protocol 2: recordings of any program. A recording has an ID chosen by the program, a summary,
 * and files under `recordings/<id>/files/<file path>`. Paths in requests and signed objects are object paths.
 */
export const STORAGE_PROTOCOL = 2
export const DATA_ENCRYPTION_MAGIC = 'ASIUSDATA2\n'
export const DEFAULT_PRESIGN_EXPIRES_SECONDS = 300
export const MAX_PRESIGN_EXPIRES_SECONDS = 3600
export const MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024
export const MAX_SUMMARY_BYTES = 4 * 1024 * 1024
/** Program data in a plain summary, as JSON. */
export const MAX_SUMMARY_DATA_BYTES = 3 * 1024 * 1024
/** Clear bytes of one file. */
export const MAX_FILE_BYTES = 256 * 1024 * 1024
export const MAX_RECORDING_FILES = 4096
export const MAX_FILE_PATH_DEPTH = 4
export const MAX_FILE_PATH_LENGTH = 200
export const MAX_OBJECT_BYTES = MAX_FILE_BYTES + 16 * 1024 * 1024
/** Readable request value and object metadata of files uploaded without client-side encryption. */
export const NO_ENCRYPTION = 'none' as const
export const Encryption = z.literal(NO_ENCRYPTION)

const Base64UrlSha256 = z.string().regex(/^[A-Za-z0-9_-]{43}$/)
const Base64UrlMLDSASignature = z.string().regex(/^[A-Za-z0-9_-]{4412}$/)
const SigningPublicKey = z.string().regex(/^[A-Za-z0-9_-]{2603}$/)
const Base64UrlAesGcmIv = z.string().regex(/^[A-Za-z0-9_-]{16}$/)

/** 1 to 64 of `[A-Za-z0-9_-]`, starting with a letter or digit. Unique per device. */
export const RecordingId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/)
export type RecordingId = z.infer<typeof RecordingId>
/** 1 to 4 parts of 1 to 64 of `[A-Za-z0-9._-]`, each starting with a letter or digit, at most 200 characters. */
export const FILE_PATH = /^(?=.{1,200}$)[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:\/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,3}$/
export const FilePath = z.string().regex(FILE_PATH)
export const recordingPrefix = (recordingId: string) => `recordings/${recordingId}/`
export const summaryPath = (recordingId: string) => `recordings/${recordingId}/summary.json`
export const filePath = (recordingId: string, file: string) => `recordings/${recordingId}/files/${file}`
const OBJECT_FILE = /^recordings\/([A-Za-z0-9][A-Za-z0-9_-]{0,63})\/files\/(.+)$/
/** The recording and file of an object path, or undefined. */
export function parseFilePath(path: string): { recordingId: string; file: string } | undefined {
  const match = OBJECT_FILE.exec(path)
  return match && FILE_PATH.test(match[2]) ? { recordingId: match[1], file: match[2] } : undefined
}
export const ObjectFilePath = z.string().refine((path) => !!parseFilePath(path), 'Invalid recording file path')

export const WrappedAccessKey = z.object({
  v: z.literal(STORAGE_PROTOCOL),
  alg: z.literal('XWING-HKDF-SHA384-A256GCM'),
  from: Address,
  to: Address,
  keyId: z.string().min(1).max(96),
  kem: z.string().regex(/^[A-Za-z0-9_-]{1494}$/),
  iv: Base64UrlAesGcmIv,
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]{64}$/),
})
export type WrappedAccessKey = z.infer<typeof WrappedAccessKey>

export const AccessKey = z.object({ id: z.string().min(1).max(96), createdAt: z.number().int().nonnegative(), grants: WrappedAccessKey.array().min(1).max(32) })
export type AccessKey = z.infer<typeof AccessKey>

export const AccessDocumentUnsigned = z.object({
  signingKey: SigningPublicKey,
  v: z.literal(STORAGE_PROTOCOL),
  owner: Address,
  version: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
  activeKey: z.string().min(1).max(96),
  authorizedApps: Address.array().max(32).optional(),
  keys: AccessKey.array().min(1).max(64),
})
export type AccessDocumentUnsigned = z.infer<typeof AccessDocumentUnsigned>
export const AccessDocument = AccessDocumentUnsigned.extend({ signature: Base64UrlMLDSASignature })
export type AccessDocument = z.infer<typeof AccessDocument>

export const EncryptedObjectHeader = z.object({
  v: z.literal(STORAGE_PROTOCOL),
  alg: z.literal('HKDF-SHA256-A256GCM'),
  owner: Address,
  path: z.string().min(1),
  keyId: z.string().min(1).max(96),
  iv: Base64UrlAesGcmIv,
  plaintextLength: z.number().int().nonnegative(),
})
export type EncryptedObjectHeader = z.infer<typeof EncryptedObjectHeader>

const MediaFragmentBase = { offset: z.number().int().nonnegative().max(MAX_OBJECT_BYTES), sha256: Base64UrlSha256 }
export const MediaFragment = z.discriminatedUnion('kind', [
  z.object({ ...MediaFragmentBase, kind: z.literal('init'), length: z.number().int().positive().max(4 * 1024 * 1024) }),
  z.object({
    ...MediaFragmentBase,
    kind: z.literal('media'),
    length: z.number().int().positive().max(24 * 1024 * 1024),
    timeMs: z.number().int().nonnegative().max(90_000),
    durationMs: z.number().int().positive().max(60_000),
  }),
])
export type MediaFragment = z.infer<typeof MediaFragment>

/** The signed 64 KiB index at the start of every stored MP4. */
const MediaManifestFields = {
  signingKey: SigningPublicKey,
  v: z.literal(STORAGE_PROTOCOL),
  owner: Address,
  path: z.string().min(1).max(1024),
  codec: z.string().min(1).max(128).regex(/^[A-Za-z0-9._-]+$/),
  contentType: z.string().startsWith('video/mp4; codecs="').max(255),
  startOffsetMs: z.number().int().nonnegative().max(90_000).optional(),
  plaintextLength: z.number().int().positive().max(MAX_OBJECT_BYTES),
  discardedBytes: z.number().int().nonnegative().max(MAX_OBJECT_BYTES).optional(),
  /** The stored object length, including the index. */
  storedLength: z.number().int().positive().max(MAX_OBJECT_BYTES),
  checksumSha256: Base64UrlSha256,
  fragments: MediaFragment.array().min(2).max(256),
}
const EncryptedMediaManifestUnsigned = z.object({ ...MediaManifestFields, alg: z.literal('CENC-A256CTR'), keyId: z.string().min(1).max(96), kid: z.string().regex(/^[A-Za-z0-9_-]{22}$/) })
// A plain recording keeps the signed index and fragment hashes, but has no CENC key.
const PlainMediaManifestUnsigned = z.object({ ...MediaManifestFields, alg: z.literal(NO_ENCRYPTION) })
export const MediaManifestUnsigned = z.discriminatedUnion('alg', [EncryptedMediaManifestUnsigned, PlainMediaManifestUnsigned])
export type MediaManifestUnsigned = z.infer<typeof MediaManifestUnsigned>
export const MediaManifest = z.discriminatedUnion('alg', [EncryptedMediaManifestUnsigned.extend({ signature: Base64UrlMLDSASignature }), PlainMediaManifestUnsigned.extend({ signature: Base64UrlMLDSASignature })])
export type MediaManifest = z.infer<typeof MediaManifest>

/** `POST /v1/<owner>/uploads`. `path` is `recordings/<id>/files/<file>`. */
export const PresignUploadRequest = z
  .object({
    path: ObjectFilePath,
    contentType: z.string().min(1).max(255).optional(),
    contentLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
    plaintextLength: z.number().int().positive().max(MAX_FILE_BYTES),
    sourceSha256: Base64UrlSha256.optional(),
    checksumSha256: Base64UrlSha256,
    replaceChecksumSha256: Base64UrlSha256.optional(),
    encryption: Encryption.optional(),
    expiresIn: z.number().int().positive().optional(),
  })
  .strict()
export type PresignUploadRequest = z.infer<typeof PresignUploadRequest>
export const UploadReady = z.object({ uploaded: z.literal(true) })

/** `POST /v1/<owner>/uploads/complete` */
export const CompleteUploadRequest = z.object({ path: ObjectFilePath, checksumSha256: Base64UrlSha256 }).strict()
export type CompleteUploadRequest = z.infer<typeof CompleteUploadRequest>
export const UploadCompletion = z.object({ path: z.string() })
export type UploadCompletion = z.infer<typeof UploadCompletion>

/** One stored file. `storedLength` includes encryption and the MP4 index; `plaintextLength` is the clear file. */
export const RecordingFile = z.object({
  path: z.string().min(1).max(1024),
  file: z.string().min(1).max(MAX_FILE_PATH_LENGTH),
  contentType: z.string().min(1).max(255),
  plaintextLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  storedLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  checksumSha256: Base64UrlSha256,
  sourceSha256: Base64UrlSha256.optional(),
  uploadedAt: z.number().int().nonnegative(),
  encryption: Encryption.optional(),
})
export type RecordingFile = z.infer<typeof RecordingFile>

/** Geographic bounds in degrees. */
export const Bounds = z.object({ west: z.number().min(-180).max(180), south: z.number().min(-90).max(90), east: z.number().min(-180).max(180), north: z.number().min(-90).max(90) })

/**
 * The summary of one recording. Plain recordings store it as readable JSON; the server validates it.
 * Encrypted recordings store it in an envelope that only readers can open; readers validate it.
 * Times are Unix milliseconds. `data` belongs to the program (for example openpilot drive statistics).
 */
export const RecordingSummary = z
  .object({
    v: z.literal(1),
    recordingId: RecordingId,
    program: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/),
    status: z.enum(['recording', 'complete', 'deleted']),
    startTime: z.number().int().nonnegative().nullable(),
    /** The start time comes from a clock that was not synchronized. */
    timeEstimated: z.boolean().optional(),
    endTime: z.number().int().nonnegative().nullable().optional(),
    durationSeconds: z.number().nonnegative().nullable().optional(),
    /** Clear bytes of all recorded files on the device. */
    sizeBytes: z.number().int().nonnegative().optional(),
    /** Files recorded on the device (not only the uploaded ones): file path and clear size. */
    files: z.object({ file: FilePath, size: z.number().int().nonnegative() }).array().max(MAX_RECORDING_FILES).optional(),
    bounds: Bounds.nullable().optional(),
    data: z
      .record(z.string(), z.unknown())
      .refine((value) => new TextEncoder().encode(JSON.stringify(value)).length <= MAX_SUMMARY_DATA_BYTES, 'Program data is too large')
      .optional(),
  })
  .strict()
export type RecordingSummary = z.infer<typeof RecordingSummary>

/** `PUT` and `DELETE /v1/<owner>/recordings/<id>`: an encrypted envelope (base64url) or a plain summary. */
export const EncryptedSummaryWrite = z.object({ encrypted: z.string().min(1).max(Math.ceil(((MAX_SUMMARY_BYTES + 4096) * 4) / 3)), etag: z.string().optional() }).strict()
export const PlainSummaryWrite = z.object({ summary: RecordingSummary, etag: z.string().optional() }).strict()
export const SummaryWrite = z.union([EncryptedSummaryWrite, PlainSummaryWrite])
export type SummaryWrite = z.infer<typeof SummaryWrite>
export const SummaryWriteResult = z.object({ etag: z.string() })

/** One recording in a list or a recording read. `createdAt` is the first accepted summary (server time). */
export const RecordingEntry = z.object({
  recordingId: RecordingId,
  createdAt: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
  etag: z.string(),
  deleted: z.boolean(),
  /** Retention removed the recording. The entry has no summary. */
  expired: z.boolean(),
  encryption: Encryption.optional(),
})
export type RecordingEntry = z.infer<typeof RecordingEntry>
/** `GET /v1/<owner>/recordings?limit=1..100&cursor=`: newest first by `createdAt`. */
export const RecordingList = z.object({ recordings: RecordingEntry.array(), cursor: z.string().nullable() })
export type RecordingList = z.infer<typeof RecordingList>
/** `GET /v1/<owner>/recordings/<id>`: the entry and its stored summary (`encryptedSummary` or `summary`). */
export const Recording = RecordingEntry.extend({ encryptedSummary: z.string().optional(), summary: RecordingSummary.optional() })
export type Recording = z.infer<typeof Recording>
/** `GET /v1/<owner>/recordings/<id>/files?limit=1..100&cursor=` */
export const RecordingFileList = z.object({ files: RecordingFile.array(), cursor: z.string().nullable() })
export type RecordingFileList = z.infer<typeof RecordingFileList>

export const PreservationWrite = z.object({ preserved: z.boolean() }).strict()

/** `GET /v1/<owner>/storage` and `PUT …/preservation`. */
export const StorageStatus = z.object({
  uploadAllowed: z.boolean(),
  /** An operator blocked new uploads. */
  blocked: z.boolean(),
  usedBytes: z.number().int().nonnegative(),
  reservedBytes: z.number().int().nonnegative(),
  limitBytes: z.number().int().positive(),
  retentionDays: z.number().int().positive(),
  preserved: RecordingId.array(),
  canManage: z.boolean(),
})
export type StorageStatus = z.infer<typeof StorageStatus>

// Plain files are published without a key. Encrypted files require their 256-bit file key.
export const PublishedFileKey = z.object({ path: z.string().min(1).max(1024), checksumSha256: Base64UrlSha256, key: z.string().regex(/^[A-Za-z0-9_-]{43}$/).optional() }).strict()
export type PublishedFileKey = z.infer<typeof PublishedFileKey>
/** `PUT /v1/<owner>/recordings/<id>/publication`. `files` includes the summary entry (`summaryPath`). */
export const PublicationWrite = z.object({ enabled: z.boolean(), files: PublishedFileKey.array().max(MAX_RECORDING_FILES + 1) }).strict()
export type PublicationWrite = z.infer<typeof PublicationWrite>
/** `GET` and `PUT /v1/<owner>/recordings/<id>/publication` */
export const PublicationStatus = z.object({ enabled: z.boolean(), fileCount: z.number().int().nonnegative(), canManage: z.boolean() })
export type PublicationStatus = z.infer<typeof PublicationStatus>
/** `GET /v1/published/<owner>/<id>`: the published snapshot. No signature. */
export const PublishedRecording = z.object({
  owner: Address,
  recordingId: RecordingId,
  encryptedSummary: z.string().optional(),
  summary: RecordingSummary.optional(),
  encryption: Encryption.optional(),
  files: RecordingFile.array(),
  keys: PublishedFileKey.array(),
})
export type PublishedRecording = z.infer<typeof PublishedRecording>

/** `GET /v1/config` */
export const StorageConfig = z.object({ sharingPublicKey: Address.optional(), sharingStoragePublicKey: z.string().regex(/^[A-Za-z0-9_-]{1622}$/).optional() })
export type StorageConfig = z.infer<typeof StorageConfig>

/** `POST /v1/<owner>/downloads`: download URLs for up to 100 files. */
export const DownloadRequest = z.object({ paths: z.string().min(1).max(1024).array().min(1).max(100), expiresIn: z.number().int().positive().optional() }).strict()
export type DownloadRequest = z.infer<typeof DownloadRequest>

export const PresignedUrl = z.object({
  method: z.enum(['GET', 'PUT']),
  url: z.string(),
  headers: z.record(z.string(), z.string()),
  expiresAt: z.number().int().nonnegative(),
  path: z.string(),
})
export type PresignedUrl = z.infer<typeof PresignedUrl>
export const DownloadUrls = z.object({ urls: PresignedUrl.array() })
export type DownloadUrls = z.infer<typeof DownloadUrls>

export const StoredObject = z.object({
  key: z.string(),
  checksumSha256: Base64UrlSha256.optional(),
  size: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
  etag: z.string().optional(),
  metadata: z.record(z.string(), z.string()).optional(),
})
export type StoredObject = z.infer<typeof StoredObject>
