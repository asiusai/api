import { OpenAPIHono, createRoute, z } from '@hono/zod-openapi'
import { Address } from '../../schema/address.ts'
import { Health } from '../../schema/api.ts'
import { ASIUS_SIGNATURE_SECURITY, errorResponses, jsonContent, registerAsiusSecurity } from '../../schema/openapi.ts'
import {
  AccessDocument,
  CompleteUploadRequest,
  DownloadRequest,
  DownloadUrls,
  PresignUploadRequest,
  PresignedUrl,
  PreservationWrite,
  PublicationStatus,
  PublicationWrite,
  PublishedRecording,
  Recording,
  RecordingFileList,
  RecordingId,
  RecordingList,
  StorageConfig,
  StorageStatus,
  SummaryWrite,
  SummaryWriteResult,
  UploadCompletion,
  UploadReady,
} from '../../schema/storage.ts'

export const STORAGE_OPENAPI_INFO = {
  openapi: '3.1.0',
  info: {
    title: 'Asius Storage API',
    version: '2.0.0',
    description: 'Encrypted and plain recording storage, presigned transfers, access grants, quotas, retention, and public sharing on storage.asius.ai (or self-hosted).',
  },
  servers: [{ url: 'https://storage.asius.ai', description: 'Production' }],
}

const AddressParam = z.object({ address: Address.describe('Device identity address that owns the recordings') })
const RecordingParams = z.object({
  address: Address.describe('Device identity address that owns the recording'),
  recording: RecordingId.describe('Recording ID chosen by the program'),
})
const PageQuery = z.object({
  limit: z.string().optional().describe('Page size (1..100)'),
  cursor: z.string().optional().describe('Opaque pagination cursor from the previous response'),
})

export const storageRoutes = {
  health: createRoute({
    method: 'get',
    path: '/health',
    tags: ['System'],
    summary: 'Service health',
    description: 'Returns service name, deployed version identifier, and status.',
    responses: { 200: jsonContent(Health, 'Service is healthy') },
  }),

  config: createRoute({
    method: 'get',
    path: '/v1/config',
    tags: ['System'],
    summary: 'Storage configuration',
    description: 'Returns the optional public sharing keys advertised by this storage server. No signature required.',
    responses: { 200: jsonContent(StorageConfig, 'Public storage configuration'), ...errorResponses(429, 503) },
  }),

  getPublished: createRoute({
    method: 'get',
    path: '/v1/published/{address}/{recording}',
    tags: ['Public sharing'],
    summary: 'Read a published recording',
    description: 'Returns the published snapshot, summary, file metadata, and per-file decryption keys (for encrypted recordings) of a publicly shared recording. No signature required.',
    request: { params: RecordingParams },
    responses: { 200: jsonContent(PublishedRecording, 'Published recording snapshot'), ...errorResponses(400, 404, 429, 503) },
  }),

  getPublishedFileUrl: createRoute({
    method: 'get',
    path: '/v1/published/{address}/{recording}/file-url',
    tags: ['Public sharing'],
    summary: 'Get download URL for a published file',
    description: 'Issues a short-lived presigned GET URL for one file in a published recording. No signature required.',
    request: {
      params: RecordingParams,
      query: z.object({ path: z.string().min(1).describe('Object path of the file (`recordings/<id>/files/<file>`)') }),
    },
    responses: { 200: jsonContent(PresignedUrl, 'Presigned download URL'), ...errorResponses(400, 404, 429, 503) },
  }),

  getAccess: createRoute({
    method: 'get',
    path: '/v1/{address}/access',
    tags: ['Access'],
    summary: 'Read access document',
    description: 'Returns the signed access document listing authorized apps and wrapped recording keys.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: AddressParam },
    responses: { 200: jsonContent(AccessDocument, 'Signed access document'), ...errorResponses(400, 401, 403, 404, 429, 503) },
  }),

  putAccess: createRoute({
    method: 'put',
    path: '/v1/{address}/access',
    tags: ['Access'],
    summary: 'Update access document',
    description: 'Replaces the owner access document. Must be signed by the device, carry a strictly increasing `version`, and pass conditional write checks.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: AddressParam,
      body: { required: true, content: { 'application/json': { schema: AccessDocument } } },
    },
    responses: { 200: jsonContent(AccessDocument, 'Stored access document'), ...errorResponses(400, 401, 403, 409, 413, 429, 503) },
  }),

  getStorageStatus: createRoute({
    method: 'get',
    path: '/v1/{address}/storage',
    tags: ['Quota'],
    summary: 'Get storage usage and quota',
    description: 'Returns used bytes, reserved bytes, quota limit, retention days, preserved recording IDs, and management permission.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: AddressParam },
    responses: { 200: jsonContent(StorageStatus, 'Storage usage and policy'), ...errorResponses(400, 401, 403, 429, 503) },
  }),

  presignUpload: createRoute({
    method: 'post',
    path: '/v1/{address}/uploads',
    tags: ['Transfers'],
    summary: 'Request upload URL',
    description: 'Reserves quota and returns a presigned PUT URL for a recording file, or `{ uploaded: true }` when an identical checksum is already stored.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: AddressParam,
      body: { required: true, content: { 'application/json': { schema: PresignUploadRequest } } },
    },
    responses: {
      200: jsonContent(z.union([PresignedUrl, UploadReady]), 'Presigned upload URL or deduplicated confirmation'),
      ...errorResponses(400, 401, 403, 409, 410, 413, 429, 503, 507),
    },
  }),

  completeUpload: createRoute({
    method: 'post',
    path: '/v1/{address}/uploads/complete',
    tags: ['Transfers'],
    summary: 'Complete an upload',
    description: 'Verifies the uploaded object checksum and commits it into the recording file index.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: AddressParam,
      body: { required: true, content: { 'application/json': { schema: CompleteUploadRequest } } },
    },
    responses: { 200: jsonContent(UploadCompletion, 'Confirmed file path'), ...errorResponses(400, 401, 403, 404, 409, 410, 413, 429, 503) },
  }),

  downloads: createRoute({
    method: 'post',
    path: '/v1/{address}/downloads/presign',
    tags: ['Transfers'],
    summary: 'Request download URLs',
    description: 'Issues short-lived presigned GET URLs for up to 100 stored recording files.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: AddressParam,
      body: { required: true, content: { 'application/json': { schema: DownloadRequest } } },
    },
    responses: { 200: jsonContent(DownloadUrls, 'Presigned download URLs'), ...errorResponses(400, 401, 403, 404, 413, 429, 503) },
  }),

  listRecordings: createRoute({
    method: 'get',
    path: '/v1/{address}/recordings',
    tags: ['Recordings'],
    summary: 'List recordings',
    description: 'Lists recordings for an owner, newest first by `createdAt`, with cursor pagination.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: AddressParam, query: PageQuery },
    responses: { 200: jsonContent(RecordingList, 'Page of recordings'), ...errorResponses(400, 401, 403, 429, 503) },
  }),

  getRecording: createRoute({
    method: 'get',
    path: '/v1/{address}/recordings/{recording}',
    tags: ['Recordings'],
    summary: 'Get recording summary',
    description: 'Returns metadata and the stored summary (`encryptedSummary` or plain `summary`) for one recording.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: RecordingParams },
    responses: { 200: jsonContent(Recording, 'Recording metadata and summary'), ...errorResponses(400, 401, 403, 404, 429, 503) },
  }),

  putRecording: createRoute({
    method: 'put',
    path: '/v1/{address}/recordings/{recording}',
    tags: ['Recordings'],
    summary: 'Write recording summary',
    description: 'Creates or updates a recording summary (encrypted envelope or plain JSON). Device-only; supports optimistic concurrency via `etag`.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: RecordingParams,
      body: { required: true, content: { 'application/json': { schema: SummaryWrite } } },
    },
    responses: { 200: jsonContent(SummaryWriteResult, 'Updated summary etag'), ...errorResponses(400, 401, 403, 409, 410, 412, 413, 429, 503, 507) },
  }),

  deleteRecording: createRoute({
    method: 'delete',
    path: '/v1/{address}/recordings/{recording}',
    tags: ['Recordings'],
    summary: 'Delete recording',
    description: 'Marks a recording as deleted (tombstone) and removes stored files.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: RecordingParams,
      body: { required: true, content: { 'application/json': { schema: SummaryWrite } } },
    },
    responses: { 200: jsonContent(SummaryWriteResult, 'Deleted summary etag'), ...errorResponses(400, 401, 403, 404, 409, 410, 412, 413, 429, 503) },
  }),

  listRecordingFiles: createRoute({
    method: 'get',
    path: '/v1/{address}/recordings/{recording}/files',
    tags: ['Recordings'],
    summary: 'List recording files',
    description: 'Lists uploaded files belonging to a recording with sizes, checksums, and encryption state.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: RecordingParams, query: PageQuery },
    responses: { 200: jsonContent(RecordingFileList, 'Page of stored files'), ...errorResponses(400, 401, 403, 404, 429, 503) },
  }),

  putPreservation: createRoute({
    method: 'put',
    path: '/v1/{address}/recordings/{recording}/preservation',
    tags: ['Recordings'],
    summary: 'Toggle recording preservation',
    description: 'Marks or unmarks a recording as preserved so retention does not expire it.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: RecordingParams,
      body: { required: true, content: { 'application/json': { schema: PreservationWrite } } },
    },
    responses: { 200: jsonContent(StorageStatus, 'Updated storage status'), ...errorResponses(400, 401, 403, 404, 410, 413, 429, 503) },
  }),

  getPublication: createRoute({
    method: 'get',
    path: '/v1/{address}/recordings/{recording}/publication',
    tags: ['Public sharing'],
    summary: 'Get publication status',
    description: 'Returns whether a recording is publicly shared and how many files are published.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: { params: RecordingParams },
    responses: { 200: jsonContent(PublicationStatus, 'Publication state'), ...errorResponses(400, 401, 403, 429, 503) },
  }),

  putPublication: createRoute({
    method: 'put',
    path: '/v1/{address}/recordings/{recording}/publication',
    tags: ['Public sharing'],
    summary: 'Update public sharing',
    description: 'Enables or disables public sharing for a recording, storing the published file list and per-file keys when encrypted.',
    security: ASIUS_SIGNATURE_SECURITY,
    request: {
      params: RecordingParams,
      body: { required: true, content: { 'application/json': { schema: PublicationWrite } } },
    },
    responses: { 200: jsonContent(PublicationStatus, 'Updated publication state'), ...errorResponses(400, 401, 403, 404, 409, 410, 413, 429, 503) },
  }),
}

/** Builds the Storage OpenAPI 3.1 document without needing a live storage backend. */
export function storageOpenApiDocument() {
  const app = new OpenAPIHono()
  registerAsiusSecurity(app)
  for (const route of Object.values(storageRoutes)) app.openAPIRegistry.registerPath(route)
  return app.getOpenAPI31Document(STORAGE_OPENAPI_INFO)
}
