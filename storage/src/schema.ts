import z from 'zod'
import { base58ToBytes } from '../../auth/helpers.ts'

export const DATA_AUTH_SCHEME = 'Data'
export const DATA_PROTOCOL_VERSION = 2
export const DATA_ENCRYPTION_MAGIC = 'ASIUSDATA2\n'
export const DEFAULT_PRESIGN_EXPIRES_SECONDS = 300
export const MAX_PRESIGN_EXPIRES_SECONDS = 3600
export const MAX_OBJECT_BYTES = 5 * 1024 * 1024 * 1024
export const MAX_REQUEST_BODY_BYTES = 8 * 1024 * 1024
export const MAX_SUMMARY_BYTES = 4 * 1024 * 1024
// Readable object metadata and request value for recordings uploaded without client-side encryption.
export const NO_ENCRYPTION = 'none'
export const Encryption = z.literal(NO_ENCRYPTION)

const Base64UrlSha256 = z.string().regex(/^[A-Za-z0-9_-]{43}$/)
const Base64UrlMLDSASignature = z.string().regex(/^[A-Za-z0-9_-]{4412}$/)
const SigningPublicKey = z.string().regex(/^[A-Za-z0-9_-]{2603}$/)
const Base64UrlAesGcmIv = z.string().regex(/^[A-Za-z0-9_-]{16}$/)

export const Address = z.string().refine(
  (value) => {
    try {
      base58ToBytes(value)
      return true
    } catch {
      return false
    }
  },
  { message: 'Invalid identity fingerprint' },
)

export const DataRequestProof = z.object({
  scope: z.literal('asius-storage-request-pq-v1'),
  timestamp: z.number().int(),
  v: z.literal(DATA_PROTOCOL_VERSION),
  identity: Address,
  signingKey: SigningPublicKey,
  method: z.enum(['GET', 'POST', 'PUT', 'DELETE']),
  path: z.string().min(1).max(2048),
  bodyHash: Base64UrlSha256,
})
export type DataRequestProof = z.infer<typeof DataRequestProof>

export const WrappedAccessKey = z.object({
  v: z.literal(DATA_PROTOCOL_VERSION),
  alg: z.literal('XWING-HKDF-SHA384-A256GCM'),
  from: Address,
  to: Address,
  keyId: z.string().min(1).max(96),
  kem: z.string().regex(/^[A-Za-z0-9_-]{1494}$/),
  iv: Base64UrlAesGcmIv,
  ciphertext: z.string().regex(/^[A-Za-z0-9_-]{64}$/),
})
export type WrappedAccessKey = z.infer<typeof WrappedAccessKey>

export const AccessKey = z.object({
  id: z.string().min(1).max(96),
  createdAt: z.number().int().nonnegative(),
  grants: WrappedAccessKey.array().min(1).max(32),
})
export type AccessKey = z.infer<typeof AccessKey>

export const AccessDocumentUnsigned = z.object({
  signingKey: SigningPublicKey,
  v: z.literal(DATA_PROTOCOL_VERSION),
  owner: Address,
  version: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
  activeKey: z.string().min(1).max(96),
  authorizedApps: Address.array().max(32).optional(),
  keys: AccessKey.array().min(1).max(64),
})
export type AccessDocumentUnsigned = z.infer<typeof AccessDocumentUnsigned>

export const AccessDocument = AccessDocumentUnsigned.extend({
  signature: Base64UrlMLDSASignature,
})
export type AccessDocument = z.infer<typeof AccessDocument>

export const EncryptedObjectHeader = z.object({
  v: z.literal(DATA_PROTOCOL_VERSION),
  alg: z.literal('HKDF-SHA256-A256GCM'),
  owner: Address,
  path: z.string().min(1),
  keyId: z.string().min(1).max(96),
  iv: Base64UrlAesGcmIv,
  plaintextLength: z.number().int().nonnegative(),
})
export type EncryptedObjectHeader = z.infer<typeof EncryptedObjectHeader>

const MediaFragmentBase = {
  offset: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  sha256: Base64UrlSha256,
}
export const MediaFragment = z.discriminatedUnion('kind', [
  z.object({
    ...MediaFragmentBase,
    kind: z.literal('init'),
    length: z
      .number()
      .int()
      .positive()
      .max(4 * 1024 * 1024),
  }),
  z.object({
    ...MediaFragmentBase,
    kind: z.literal('media'),
    length: z
      .number()
      .int()
      .positive()
      .max(24 * 1024 * 1024),
    timeMs: z.number().int().nonnegative().max(90_000),
    durationMs: z.number().int().positive().max(60_000),
  }),
])
export type MediaFragment = z.infer<typeof MediaFragment>

const MediaManifestFields = {
  signingKey: SigningPublicKey,
  v: z.literal(DATA_PROTOCOL_VERSION),
  owner: Address,
  path: z.string().min(1).max(1024),
  codec: z
    .string()
    .min(1)
    .max(128)
    .regex(/^[A-Za-z0-9._-]+$/),
  contentType: z.string().startsWith('video/mp4; codecs="').max(255),
  startOffsetMs: z.number().int().nonnegative().max(90_000).optional(),
  plaintextLength: z.number().int().positive().max(MAX_OBJECT_BYTES),
  discardedBytes: z.number().int().nonnegative().max(MAX_OBJECT_BYTES).optional(),
  // The stored object length, including the index. Plain recordings keep this field name.
  encryptedLength: z.number().int().positive().max(MAX_OBJECT_BYTES),
  checksumSha256: Base64UrlSha256,
  fragments: MediaFragment.array().min(2).max(256),
}
const EncryptedMediaManifestUnsigned = z.object({
  ...MediaManifestFields,
  alg: z.literal('CENC-A256CTR'),
  keyId: z.string().min(1).max(96),
  kid: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
})
// A plain recording keeps the signed index and fragment hashes, but has no CENC key.
const PlainMediaManifestUnsigned = z.object({ ...MediaManifestFields, alg: z.literal(NO_ENCRYPTION) })
export const MediaManifestUnsigned = z.discriminatedUnion('alg', [EncryptedMediaManifestUnsigned, PlainMediaManifestUnsigned])
export type MediaManifestUnsigned = z.infer<typeof MediaManifestUnsigned>

export const MediaManifest = z.discriminatedUnion('alg', [EncryptedMediaManifestUnsigned.extend({ signature: Base64UrlMLDSASignature }), PlainMediaManifestUnsigned.extend({ signature: Base64UrlMLDSASignature })])
export type MediaManifest = z.infer<typeof MediaManifest>

export const PresignUploadRequest = z.object({
  path: z.string().min(1).max(1024),
  contentType: z.string().min(1).max(255).optional(),
  contentLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  plaintextLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES).optional(),
  sourceSha256: Base64UrlSha256.optional(),
  checksumSha256: Base64UrlSha256,
  replaceChecksumSha256: Base64UrlSha256.optional(),
  encryption: Encryption.optional(),
  expiresIn: z.number().int().positive().optional(),
})
export type PresignUploadRequest = z.infer<typeof PresignUploadRequest>

export const CompleteUploadRequest = z.object({
  path: z.string().min(1).max(1024),
  checksumSha256: Base64UrlSha256,
})
export type CompleteUploadRequest = z.infer<typeof CompleteUploadRequest>

export const UploadCompletionResponse = z.object({
  ok: z.literal(true),
  path: z.string(),
})
export type UploadCompletionResponse = z.infer<typeof UploadCompletionResponse>

export const RouteId = z.string().regex(/^[0-9a-f]{8}--[0-9a-f]{10}$/)
export type RouteId = z.infer<typeof RouteId>

export const RouteFile = z.object({
  path: z.string().min(1).max(1024),
  segment: z.number().int().nonnegative().max(10_000),
  name: z.string().min(1).max(64),
  contentType: z.string().min(1).max(255),
  plaintextLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  encryptedLength: z.number().int().nonnegative().max(MAX_OBJECT_BYTES),
  checksumSha256: Base64UrlSha256,
  sourceSha256: Base64UrlSha256.optional(),
  registeredAt: z.number().int().nonnegative(),
  uploadedAt: z.number().int().nonnegative().optional(),
  encryption: Encryption.optional(),
  media: MediaManifest.optional(),
})
export type RouteFile = z.infer<typeof RouteFile>

const Location = z.object({ latitude: z.number().min(-90).max(90), longitude: z.number().min(-180).max(180) }).nullable()
export const RouteEvent = z
  .object({
    start: z.number().nonnegative(),
    end: z.number().nonnegative(),
    state: z.enum(['engaged', 'disengaged', 'alert']),
    alert: z.string().max(4096).optional(),
    severity: z.enum(['warning', 'critical']).optional(),
  })
  .refine((event) => event.end >= event.start)
export const RouteSummary = z.object({
  version: z.literal(1),
  routeId: RouteId,
  status: z.enum(['unfinished', 'complete', 'deleted']),
  startTime: z.number().int().nonnegative().nullable(),
  timeEstimated: z.boolean().optional(),
  durationSeconds: z.number().nonnegative().nullable().optional(),
  distanceMeters: z.number().nonnegative().nullable().optional(),
  engagedSeconds: z.number().nonnegative().nullable().optional(),
  info: z
    .object({
      openpilotVersion: z.string().max(200).optional(),
      gitBranch: z.string().max(200).optional(),
      gitCommit: z.string().max(200).optional(),
      gitSrcCommit: z.string().max(200).optional(),
      gitRemote: z.string().max(200).optional(),
      deviceType: z.string().max(200).optional(),
      carFingerprint: z.string().max(200).optional(),
      carBrand: z.string().max(200).optional(),
    })
    .optional(),
  startLocation: Location.optional(),
  endLocation: Location.optional(),
  coords: z
    .tuple([z.number().nonnegative(), z.number().min(-90).max(90), z.number().min(-180).max(180)])
    .array()
    .optional(),
  events: RouteEvent.array().optional(),
})
export type RouteSummary = z.infer<typeof RouteSummary>
export const SummaryWrite = z.object({
  encrypted: z
    .string()
    .min(1)
    .max(Math.ceil(((MAX_SUMMARY_BYTES + 4096) * 4) / 3)),
  etag: z.string().optional(),
})
// A plain summary write carries the clear summary. The server stores it as readable JSON.
export const PlainSummaryWrite = z.object({ summary: RouteSummary, etag: z.string().optional() }).strict()
export const PreservationWrite = z.object({ preserved: z.boolean() })
export const StorageStatus = z.object({
  uploadAllowed: z.boolean(),
  usedBytes: z.number().int().nonnegative(),
  reservedBytes: z.number().int().nonnegative(),
  limitBytes: z.number().int().positive(),
  retentionDays: z.number().int().positive(),
  preserved: RouteId.array(),
  canManage: z.boolean(),
})
export type StorageStatus = z.infer<typeof StorageStatus>

export const RouteState = z.object({
  v: z.literal(DATA_PROTOCOL_VERSION),
  owner: Address,
  routeId: RouteId,
  summary: RouteSummary.optional(),
  encryptedSummary: z.string().optional(),
  plainSummary: z.string().optional(),
  encryption: Encryption.optional(),
  deleted: z.boolean().optional(),
  etag: z.string().optional(),
  createdAt: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
})
export type RouteState = z.infer<typeof RouteState>

export const RouteRecord = RouteState.extend({ files: RouteFile.array() })
export type RouteRecord = z.infer<typeof RouteRecord>

// Plain files are published without a key. Encrypted files require their 256-bit file key.
export const RouteFileKey = z.object({
  path: z.string().min(1).max(1024),
  checksumSha256: Base64UrlSha256,
  key: z
    .string()
    .regex(/^[A-Za-z0-9_-]{43}$/)
    .optional(),
})
export type RouteFileKey = z.infer<typeof RouteFileKey>
export const RoutePublication = z.object({ enabled: z.boolean(), files: RouteFileKey.array().max(4096) })
export type RoutePublication = z.infer<typeof RoutePublication>
export const PublishedRoute = RouteRecord.extend({ keys: RouteFileKey.array() })
export type PublishedRoute = z.infer<typeof PublishedRoute>

export const RouteListResponse = z.object({
  owner: Address,
  routes: RouteState.array(),
  cursor: z.string().optional(),
})
export type RouteListResponse = z.infer<typeof RouteListResponse>

export const DataServiceConfig = z.object({
  sharingPublicKey: Address.optional(),
  sharingStoragePublicKey: z
    .string()
    .regex(/^[A-Za-z0-9_-]{1622}$/)
    .optional(),
})
export type DataServiceConfig = z.infer<typeof DataServiceConfig>

export const PresignDownloadRequest = z.object({
  path: z.string().min(1).max(1024),
  expiresIn: z.number().int().positive().optional(),
})
export type PresignDownloadRequest = z.infer<typeof PresignDownloadRequest>

export const PresignDownloadBatchRequest = z.object({
  paths: z.string().min(1).max(1024).array().min(1).max(100),
  expiresIn: z.number().int().positive().optional(),
})
export type PresignDownloadBatchRequest = z.infer<typeof PresignDownloadBatchRequest>

export const PresignedObject = z.object({
  owner: Address,
  path: z.string(),
  key: z.string(),
})
export type PresignedObject = z.infer<typeof PresignedObject>

export const PresignedUrl = z.object({
  method: z.enum(['GET', 'PUT']),
  url: z.string(),
  headers: z.record(z.string(), z.string()),
  expiresAt: z.number().int().nonnegative(),
  object: PresignedObject,
})
export type PresignedUrl = z.infer<typeof PresignedUrl>

export const StoredObject = z.object({
  owner: Address,
  path: z.string(),
  key: z.string(),
  checksumSha256: Base64UrlSha256.optional(),
  size: z.number().int().nonnegative(),
  updatedAt: z.number().int().nonnegative(),
  etag: z.string().optional(),
  metadata: z.record(z.string(), z.string()).optional(),
})
export type StoredObject = z.infer<typeof StoredObject>

export const ErrorResponse = z.object({
  error: z.string(),
})
export type ErrorResponse = z.infer<typeof ErrorResponse>
