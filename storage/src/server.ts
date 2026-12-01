import z from 'zod'
import { summaryPath, storedRoute, writeSummary, requireClaim, storedFile, claim, isPlainClaim, summaryFields } from './route-store.ts'
import { fromBase64Url, parseJSON } from '../../auth/helpers.ts'
import { accessAllowsReader, accessAllowsPublication, sha256Base64Url, verifyCanonical, verifyAccessDocument } from './crypto.ts'
import {
  AccessDocument,
  Address,
  CompleteUploadRequest,
  DATA_AUTH_SCHEME,
  DataServiceConfig,
  DataRequestProof,
  ErrorResponse,
  MAX_REQUEST_BODY_BYTES,
  NO_ENCRYPTION,
  PresignDownloadBatchRequest,
  PresignDownloadRequest,
  PresignUploadRequest,
  RouteId,
  RoutePublication,
  SummaryWrite,
} from './schema.ts'
import { StorageDriver } from './storage.ts'
import { UsageStore, type UsageOptions } from './usage-store.ts'
import { DEVICE_STORAGE_BYTES } from './upload-policy.ts'
import { DEFAULT_PRESIGN_EXPIRES_SECONDS, MAX_PRESIGN_EXPIRES_SECONDS, PreservationWrite } from './schema.ts'

const textDecoder = new TextDecoder()
const textEncoder = new TextEncoder()

type AuthenticatedRequest = {
  identity: string
  body: Uint8Array
  json: unknown
  pathWithQuery: string
}

export type StorageFetchOptions = UsageOptions & {
  isRegistered?: (device: string) => Promise<boolean>
  now?: () => number
  corsOrigin?: string
  publicBaseUrl?: string
  sharingPublicKey?: string
  sharingStoragePublicKey?: string
}

const MAX_AUTH_AGE_SECONDS = 300
const MAX_CLOCK_SKEW_SECONDS = 60

const jsonResponse = (body: unknown, init: ResponseInit = {}) => Response.json(body, init)

const textResponse = (body: string, init: ResponseInit = {}) => new Response(body, init)

const errorResponse = (error: string, status = 400) => jsonResponse(ErrorResponse.parse({ error }), { status })

export const accessObjectKey = (owner: string) => `${owner}/access.json`
export const routePublicationKey = (owner: string, routeId: string) => `${owner}/routes/${normalizeRouteId(routeId)}/public.json`
export const dataObjectKey = (owner: string, path: string) => `${owner}/${normalizeObjectPath(path)}`

export const normalizeObjectPath = (path: string) => {
  const decoded = path.trim()
  if (!decoded || decoded.startsWith('/') || decoded.includes('\\')) throw new Error('invalid object path')
  const parts = decoded.split('/')
  if (parts.some((part) => !part || part === '.' || part === '..')) throw new Error('invalid object path')
  return parts.join('/')
}

export const normalizeRouteId = (routeId: string) => RouteId.parse(routeId.trim())

const ROUTE_FILE_LIMITS: Record<string, number> = {
  'qlog.zst': 32 * 1024 * 1024,
  'rlog.zst': 128 * 1024 * 1024,
  'qcamera.mp4': 32 * 1024 * 1024,
  'fcamera.mp4': 128 * 1024 * 1024,
  'dcamera.mp4': 128 * 1024 * 1024,
  'ecamera.mp4': 128 * 1024 * 1024,
}
const MIN_ENCRYPTED_BYTES = 36
const MAX_STORED_OVERHEAD = 8 * 1024 * 1024
// Every recorded MP4 starts with the signed 64 KiB index, also without CENC.
const MEDIA_INDEX_BYTES = 65536

// Plain logs are the device file bytes. Plain MP4 files add only the signed index and can omit an incomplete tail.
const validRecordingSize = (request: PresignUploadRequest, route: ReturnType<typeof parseRouteObjectPath>) => {
  if (!request.plaintextLength || request.plaintextLength > route.maxPlaintextLength) return false
  if (request.encryption !== NO_ENCRYPTION) return request.contentLength >= MIN_ENCRYPTED_BYTES && request.contentLength <= route.maxPlaintextLength + MAX_STORED_OVERHEAD
  if (!route.name.endsWith('.mp4')) return request.contentLength === request.plaintextLength
  return request.contentLength > MEDIA_INDEX_BYTES && request.contentLength <= request.plaintextLength + MEDIA_INDEX_BYTES
}

export const parseRouteObjectPath = (path: string) => {
  const normalized = normalizeObjectPath(path)
  const match = /^routes\/([0-9a-f]{8}--[0-9a-f]{10})\/(\d+)\/([^/]+)$/.exec(normalized)
  if (!match) throw new Error('route objects must use routes/<route>/<segment>/<file>')
  const routeId = normalizeRouteId(match[1])
  const segment = Number(match[2])
  if (!Number.isSafeInteger(segment) || segment < 0 || segment > 10_000) throw new Error('invalid route segment')
  const name = match[3]
  const maxPlaintextLength = ROUTE_FILE_LIMITS[name]
  if (!maxPlaintextLength) throw new Error('unsupported route file')
  return { path: normalized, routeId, segment, name, maxPlaintextLength }
}

const ownerFromPath = (pathname: string) => {
  const match = /^\/v1\/([^/]+)(?:\/|$)/.exec(pathname)
  return match?.[1]
}

const route = (pathname: string, owner: string) => pathname.slice(`/v1/${owner}`.length) || '/'

const parseBodyJson = (body: Uint8Array) => {
  if (!body.length) return undefined
  return parseJSON(textDecoder.decode(body))
}

const assertOwner = (auth: AuthenticatedRequest, owner: string) => {
  if (auth.identity !== owner) throw new Response('only owner can write this identity folder', { status: 403 })
}

const authorizationToken = (req: Request) => {
  const header = req.headers.get('authorization')
  if (!header) return undefined

  const [scheme, token] = header.split(/\s+/, 2)
  if (!token) return undefined
  if (scheme.toLowerCase() !== DATA_AUTH_SCHEME.toLowerCase()) return undefined
  return token
}

const getAccess = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest) => {
  if (!(await canRead(storage, owner, auth.identity))) return errorResponse('not allowed to read this identity folder', 403)

  const access = await loadAccess(storage, owner)
  if (!access) return errorResponse('access document not found', 404)
  return jsonResponse(access)
}

const authenticate = async (req: Request, body: Uint8Array, url: URL, now: number): Promise<AuthenticatedRequest | Response> => {
  const token = authorizationToken(req)
  if (!token) return errorResponse('missing authorization', 401)

  if (token.length > 16384) return errorResponse('invalid authorization proof', 401)
  let document: any
  try {
    document = JSON.parse(textDecoder.decode(fromBase64Url(token)))
  } catch {
    return errorResponse('invalid authorization proof', 401)
  }
  const verified = DataRequestProof.safeParse(document)
  if (!verified.success || typeof document.signature !== 'string' || !(await verifyCanonical(verified.data, document.signature, verified.data.identity, verified.data.signingKey))) {
    return errorResponse('invalid authorization signature', 401)
  }
  const nowSeconds = Math.floor(now / 1000)
  if (verified.data.timestamp < nowSeconds - MAX_AUTH_AGE_SECONDS || verified.data.timestamp > nowSeconds + MAX_CLOCK_SKEW_SECONDS) {
    return errorResponse('expired authorization proof', 401)
  }

  const pathWithQuery = `${url.pathname}${url.search}`
  const bodyHash = await sha256Base64Url(body)
  if (verified.data.method !== req.method) return errorResponse('authorization method mismatch', 401)
  if (verified.data.path !== pathWithQuery) return errorResponse('authorization path mismatch', 401)
  if (verified.data.bodyHash !== bodyHash) return errorResponse('authorization body hash mismatch', 401)

  return {
    identity: verified.data.identity,
    body,
    json: parseBodyJson(body),
    pathWithQuery,
  }
}

const loadAccess = async (storage: StorageDriver, owner: string) => {
  const text = await storage.getText(accessObjectKey(owner))
  if (!text) return undefined

  const access = AccessDocument.safeParse(parseJSON(text))
  if (!access.success) return undefined
  if (!(await verifyAccessDocument(access.data))) return undefined

  return access.data
}

const loadRoute = storedRoute

const canRead = async (storage: StorageDriver, owner: string, identity: string) => {
  if (owner === identity) return true
  const access = await loadAccess(storage, owner)
  return access ? accessAllowsReader(access, identity) : false
}

const loadPublication = async (storage: StorageDriver, owner: string, routeId: string) => {
  const text = await storage.getText(routePublicationKey(owner, routeId))
  return text
    ? RoutePublication.extend({ encryptedSummary: SummaryWrite.shape.encrypted.optional(), plainSummary: z.string().optional() }).parse(parseJSON(text))
    : { enabled: false, files: [], encryptedSummary: undefined, plainSummary: undefined }
}

const canManagePublication = async (storage: StorageDriver, owner: string, identity: string) => {
  if (identity === owner) return true
  const access = await loadAccess(storage, owner)
  return access ? accessAllowsPublication(access, identity) : false
}

const publicationFileCount = (files: { path: string }[]) => files.filter((file) => file.path.startsWith('routes/')).length

const putRoutePublication = async (storage: StorageDriver, owner: string, routeId: string, auth: AuthenticatedRequest, usage: UsageStore) => {
  if (!(await canManagePublication(storage, owner, auth.identity))) return errorResponse('only device owners can change route visibility', 403)
  await requireClaim(storage, owner, routeId)
  const publication = RoutePublication.parse(auth.json)
  const record = await loadRoute(storage, owner, routeId)
  if (!record) return errorResponse('route not found', 404)
  if (publication.enabled && !publication.files.length) return errorResponse('upload route files before publishing', 400)
  if (publication.enabled && !publication.files.some((file) => file.path === summaryPath(routeId))) return errorResponse('include the route summary key', 400)
  const plainRoute = record.encryption === NO_ENCRYPTION
  const summaryBytes = plainRoute ? textEncoder.encode(record.plainSummary ?? '') : fromBase64Url(record.encryptedSummary ?? '')
  for (const entry of publication.files) {
    const isSummary = entry.path === summaryPath(routeId)
    const file = record.files.find((file) => file.path === entry.path && file.uploadedAt && file.checksumSha256 === entry.checksumSha256)
    // RoutePublication validates 256-bit file keys for both CENC video and GCM objects.
    if (isSummary ? entry.checksumSha256 !== (await sha256Base64Url(summaryBytes)) : !file) return errorResponse('publication contains an invalid route file', 400)
    // Plain files are published without keys. Encrypted files always require their file key.
    const plainFile = isSummary ? plainRoute : file?.encryption === NO_ENCRYPTION
    if (plainFile !== (entry.key === undefined)) return errorResponse('publication keys do not match file encryption', 400)
  }
  const summary = plainRoute ? { plainSummary: record.plainSummary } : { encryptedSummary: record.encryptedSummary }
  const value = publication.enabled ? { ...publication, ...summary } : { enabled: false, files: [] }
  const key = routePublicationKey(owner, routeId)
  await usage.recover(key.slice(owner.length + 1))
  const previous = await storage.head(key)
  if (!(await usage.writeText(key.slice(owner.length + 1), JSON.stringify(value), previous?.etag, {}, routeId))) return errorResponse('Publication changed. Please retry.', 409)
  return jsonResponse({ enabled: value.enabled, fileCount: publicationFileCount(value.files) }, { headers: { 'Cache-Control': 'no-store' } })
}

const getPublishedRoute = async (storage: StorageDriver, owner: string, routeId: string, url: URL, options: StorageFetchOptions) => {
  const publication = await loadPublication(storage, owner, routeId)
  const record = publication.enabled ? await loadRoute(storage, owner, routeId) : undefined
  if (!record) return errorResponse('This route is private or unavailable.', 404)
  const files = record.files.filter((file) => file.uploadedAt && publication.files.some((key) => key.path === file.path && key.checksumSha256 === file.checksumSha256))
  if (url.pathname.endsWith('/file-url')) {
    const path = url.searchParams.get('path')
    const file = files.find((file) => file.path === path)
    if (!file) return errorResponse('file is not published', 403)
    const key = dataObjectKey(owner, file.path)
    const signed = await storage.presignGet({ key, expiresIn: 60, baseUrl: baseUrlForRequest(url, options), object: { owner, path: file.path, key } })
    return jsonResponse(signed, { headers: { 'Cache-Control': 'no-store' } })
  }
  return jsonResponse(
    { ...record, encryptedSummary: publication.encryptedSummary, plainSummary: publication.plainSummary, files, keys: publication.files.filter((key) => key.path === summaryPath(routeId) || files.some((file) => file.path === key.path)) },
    { headers: { 'Cache-Control': 'no-store' } },
  )
}

const authError = (error: unknown) => {
  if (error instanceof Response) return error
  return errorResponse(error instanceof Error ? error.message : String(error), 400)
}

const baseUrlForRequest = (url: URL, options: StorageFetchOptions) => options.publicBaseUrl ?? url.origin

const putAccess = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, usage: UsageStore) => {
  assertOwner(auth, owner)

  const access = AccessDocument.safeParse(auth.json)
  if (!access.success) return errorResponse('invalid access document', 400)
  if (access.data.owner !== owner) return errorResponse('access document owner mismatch', 400)
  if (!(await verifyAccessDocument(access.data))) return errorResponse('invalid access document signature', 400)

  const key = accessObjectKey(owner)
  const stored = await storage.getTextVersion(key)
  // Existing devices can still revoke readers when uploads are disabled.
  if (!stored) usage.requireAllowed()
  if (auth.body.length > 1024 * 1024) return errorResponse('Access document too large', 413)
  // Replacement needs the stored revision, not decryptable grants from its key format.
  // The incoming document still requires the current schema and the owner's signature.
  const current = stored ? AccessDocument.pick({ owner: true, version: true }).parse(JSON.parse(stored.text)) : undefined
  if (current && current.owner !== owner) return errorResponse('stored access document owner mismatch', 500)
  if (current && access.data.version <= current.version) return errorResponse('access document version must increase', 409)

  if (!(await storage.putTextIfMatch(key, JSON.stringify(access.data), stored?.etag))) {
    return errorResponse('access document changed; reload before retrying', 409)
  }
  return jsonResponse(access.data)
}

const presignUpload = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, url: URL, options: StorageFetchOptions, usage: UsageStore) => {
  assertOwner(auth, owner)
  usage.requireAllowed()
  const request = PresignUploadRequest.parse(auth.json)
  const route = parseRouteObjectPath(request.path)
  await usage.assertActive(route.routeId)
  const routeClaim = await requireClaim(storage, owner, route.routeId)
  // A route uses one encryption mode, fixed by its first summary.
  if (isPlainClaim(routeClaim.metadata) !== (request.encryption === NO_ENCRYPTION)) throw new Error('Recording encryption does not match the route')
  if (!validRecordingSize(request, route)) throw new Error('Invalid recording size')
  const key = dataObjectKey(owner, route.path)
  await usage.recover(route.path)
  const existing = await storage.head(key)
  if (existing && !existing.metadata?.reservation) {
    if (existing.checksumSha256 === request.checksumSha256 && existing.size === request.contentLength) {
      await usage.complete(route.path, request.checksumSha256)
      return jsonResponse({ uploaded: true })
    }
    if (!request.replaceChecksumSha256) return errorResponse('Recording is immutable without an explicit replacement checksum', 409)
    if (existing.checksumSha256 !== request.replaceChecksumSha256 || !existing.etag) return errorResponse('Recording changed; reload before replacing', 412)
  } else if (request.replaceChecksumSha256 && !existing?.metadata?.reservation) {
    return errorResponse('Recording to replace no longer exists', 412)
  }
  const expiresIn = Math.min(request.expiresIn ?? DEFAULT_PRESIGN_EXPIRES_SECONDS, MAX_PRESIGN_EXPIRES_SECONDS)
  const reservation = await usage.reserveUpload(route.path, request.contentLength, request.checksumSha256, expiresIn, existing?.etag)
  return jsonResponse(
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
      baseUrl: baseUrlForRequest(url, options),
      object: { owner, path: route.path, key },
    }),
  )
}
const completeUpload = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, usage: UsageStore) => {
  assertOwner(auth, owner)
  const body = CompleteUploadRequest.parse(auth.json)
  const route = parseRouteObjectPath(body.path)
  await usage.assertActive(route.routeId)
  await requireClaim(storage, owner, route.routeId)
  const object = await storage.head(dataObjectKey(owner, route.path))
  if (!object || object.checksumSha256 !== body.checksumSha256) return errorResponse('Uploaded recording does not match', 409)
  await usage.complete(route.path, body.checksumSha256)
  return jsonResponse({ ok: true, path: route.path })
}
const listRoutes = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, url: URL) => {
  if (!(await canRead(storage, owner, auth.identity))) return errorResponse('Not authorized', 403)
  const limit = Number(url.searchParams.get('limit') ?? 20)
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('Invalid page size')
  const page = await storage.listPage(`${owner}/summaries/`, limit, url.searchParams.get('cursor') ?? undefined)
  const entries = await Promise.all(
    page.objects.map(async (o) => {
      const info = await storage.head(o.key)
      return {
        path: o.key.slice(owner.length + 1),
        etag: info?.etag ?? o.etag,
        updatedAt: o.updatedAt,
        routeId: info?.metadata?.route,
        expired: info?.metadata?.expired === 'true',
        deleted: info?.metadata?.deleted === 'true',
        ...(isPlainClaim(info?.metadata) ? { encryption: NO_ENCRYPTION } : {}),
      }
    }),
  )
  return jsonResponse({ owner, entries, cursor: page.cursor })
}
const getRoute = async (storage: StorageDriver, owner: string, routeId: string, auth: AuthenticatedRequest) => {
  if (!(await canRead(storage, owner, auth.identity))) return errorResponse('Not authorized', 403)
  const summary = await claim(storage, owner, routeId)
  return summary ? jsonResponse({ v: 2, owner, routeId, createdAt: 0, updatedAt: 0, ...summaryFields(summary), deleted: summary.metadata?.deleted === 'true', etag: summary.etag }) : errorResponse('Route not found', 404)
}

const presignDownload = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, url: URL, options: StorageFetchOptions) => {
  if (!(await canRead(storage, owner, auth.identity))) return errorResponse('not allowed to read this identity folder', 403)

  const body = PresignDownloadRequest.safeParse(auth.json)
  if (!body.success) return errorResponse('invalid download presign request', 400)

  const path = normalizeObjectPath(body.data.path)
  const key = dataObjectKey(owner, path)
  const head = await storage.head(key)
  if (!head) return errorResponse('object not found', 404)

  return jsonResponse(
    await storage.presignGet({
      key,
      expiresIn: body.data.expiresIn,
      baseUrl: baseUrlForRequest(url, options),
      object: { owner, path, key },
    }),
  )
}

const presignDownloadBatch = async (storage: StorageDriver, owner: string, auth: AuthenticatedRequest, url: URL, options: StorageFetchOptions) => {
  if (!(await canRead(storage, owner, auth.identity))) return errorResponse('not allowed to read this identity folder', 403)

  const body = PresignDownloadBatchRequest.safeParse(auth.json)
  if (!body.success) return errorResponse('invalid download presign request', 400)

  const urls = await Promise.all(
    body.data.paths.map(async (requestedPath) => {
      const path = normalizeObjectPath(requestedPath)
      const key = dataObjectKey(owner, path)
      const head = await storage.head(key)
      if (!head) throw new Error(`object not found: ${path}`)
      return storage.presignGet({
        key,
        expiresIn: body.data.expiresIn,
        baseUrl: baseUrlForRequest(url, options),
        object: { owner, path, key },
      })
    }),
  )

  return jsonResponse({ urls })
}

const withCors = (response: Response, origin: string) => {
  const headers = new Headers(response.headers)
  headers.set('Access-Control-Allow-Origin', origin)
  headers.set('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS')
  headers.set('Access-Control-Allow-Headers', 'Authorization,Content-Type,Range,X-Amz-Meta-Asius-Sha256')
  headers.set('Access-Control-Expose-Headers', 'Content-Length,Content-Range,Accept-Ranges')
  headers.append('Vary', 'Origin')
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers })
}

async function readRequestBody(req: Request, declaredLength: number) {
  const reader = req.body?.getReader()
  if (!reader) return new Uint8Array()
  const chunks: Uint8Array[] = []
  let length = 0
  try {
    while (true) {
      const next = await reader.read()
      if (next.done) break
      length += next.value.length
      if (length > declaredLength || length > MAX_REQUEST_BODY_BYTES) {
        await reader.cancel()
        return errorResponse('request body too large', 413)
      }
      chunks.push(next.value)
    }
  } finally {
    reader.releaseLock()
  }
  if (length !== declaredLength) return errorResponse('request body length mismatch', 400)
  const body = new Uint8Array(length)
  let offset = 0
  for (const chunk of chunks) {
    body.set(chunk, offset)
    offset += chunk.length
  }
  return body
}

export const createStorageFetch = (storage: StorageDriver, options: StorageFetchOptions = {}) => {
  const handle = async (req: Request) => {
    const url = new URL(req.url)

    if (req.method === 'OPTIONS') return new Response(null, { status: 204 })
    if (req.method === 'GET' && url.pathname === '/') return textResponse('Asius encrypted Storage API')
    if (req.method === 'GET' && url.pathname === '/health') return textResponse('ok')
    if (req.method === 'GET' && url.pathname === '/v1/config') {
      const sharingPublicKey = options.sharingPublicKey?.trim() || undefined
      const sharingStoragePublicKey = options.sharingStoragePublicKey?.trim() || undefined
      return jsonResponse(DataServiceConfig.parse({ sharingPublicKey, sharingStoragePublicKey }))
    }
    if (url.pathname.startsWith('/v1/blob/') && storage.handleLocalBlobRequest) {
      return storage.handleLocalBlobRequest(req, url.pathname.slice('/v1/blob/'.length))
    }

    if (!url.pathname.startsWith('/v1/')) return errorResponse('not found', 404)

    const published = /^\/v1\/published\/([^/]+)\/([^/]+)(?:\/file-url)?$/.exec(url.pathname)
    if (published && req.method === 'GET') {
      if (!Address.safeParse(published[1]).success) return errorResponse('invalid owner', 400)
      try {
        if (!(await options.isRegistered?.(published[1]))) return errorResponse('This route is private or unavailable.', 404)
      } catch {
        return errorResponse('Device registration is unavailable', 503)
      }
      try {
        return await getPublishedRoute(storage, published[1], normalizeRouteId(published[2]), url, options)
      } catch (error) {
        return authError(error)
      }
    }

    const owner = ownerFromPath(url.pathname)
    if (!owner) return errorResponse('missing owner', 404)
    if (!Address.safeParse(owner).success) return errorResponse('invalid owner', 400)

    const contentLength = req.headers.get('content-length')
    if ((req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE') && contentLength === null) return errorResponse('Content-Length required', 411)
    const declaredLength = Number(contentLength ?? 0)
    if (!Number.isSafeInteger(declaredLength) || declaredLength < 0 || declaredLength > MAX_REQUEST_BODY_BYTES) return errorResponse('request body too large', 413)
    const body = await readRequestBody(req, declaredLength)
    if (body instanceof Response) return body
    const now = (options.now ?? Date.now)()
    let auth: Awaited<ReturnType<typeof authenticate>>
    try {
      auth = await authenticate(req, body, url, now)
    } catch {
      return errorResponse('invalid authenticated request', 400)
    }
    if (auth instanceof Response) return auth

    try {
      if (!(await options.isRegistered?.(owner))) return errorResponse('Connect over Bluetooth and enable Asius services in the app.', 403)
    } catch {
      return errorResponse('Device registration is unavailable', 503)
    }

    try {
      const ownerRoute = route(url.pathname, owner)
      const usage = new UsageStore(storage, owner, { ...options, registered: true })

      if (ownerRoute === '/access' && req.method === 'GET') return await getAccess(storage, owner, auth)
      if (ownerRoute === '/access' && req.method === 'PUT') return await putAccess(storage, owner, auth, usage)
      if (ownerRoute === '/storage' && req.method === 'GET') {
        if (!usage.allowed && !(await storage.head(accessObjectKey(owner)))) {
          return jsonResponse({ uploadAllowed: false, usedBytes: 0, reservedBytes: 0, limitBytes: options.storageLimitBytes ?? DEVICE_STORAGE_BYTES, retentionDays: options.retentionDays ?? 30, preserved: [], canManage: false })
        }
        if (!(await canRead(storage, owner, auth.identity))) return errorResponse('Not authorized', 403)
        return jsonResponse(await usage.status(await canManagePublication(storage, owner, auth.identity)), { headers: { 'Cache-Control': 'no-store' } })
      }
      const preservationMatch = /^\/routes\/([^/]+)\/preservation$/.exec(ownerRoute)
      if (preservationMatch && req.method === 'PUT') {
        if (!(await canManagePublication(storage, owner, auth.identity))) return errorResponse('Only device owners can preserve routes', 403)
        const routeId = normalizeRouteId(preservationMatch[1])
        await requireClaim(storage, owner, routeId)
        return jsonResponse(await usage.setPreserved(routeId, PreservationWrite.parse(auth.json).preserved))
      }
      if (ownerRoute === '/routes' && req.method === 'GET') return await listRoutes(storage, owner, auth, url)
      const publicationMatch = /^\/routes\/([^/]+)\/public$/.exec(ownerRoute)
      if (publicationMatch) {
        const routeId = normalizeRouteId(publicationMatch[1])
        if (req.method === 'PUT') return await putRoutePublication(storage, owner, routeId, auth, usage)
        if (req.method === 'GET') {
          if (!(await canRead(storage, owner, auth.identity))) return errorResponse('not allowed', 403)
          const publication = await loadPublication(storage, owner, routeId)
          return jsonResponse({ enabled: publication.enabled, fileCount: publicationFileCount(publication.files), canManage: await canManagePublication(storage, owner, auth.identity) }, { headers: { 'Cache-Control': 'no-store' } })
        }
      }
      const filesMatch = /^\/routes\/([^/]+)\/files$/.exec(ownerRoute)
      if (filesMatch && req.method === 'GET') {
        if (!(await canRead(storage, owner, auth.identity))) return errorResponse('Not authorized', 403)
        const routeId = normalizeRouteId(filesMatch[1])
        if (!(await claim(storage, owner, routeId))) return errorResponse('Route not found', 404)
        const page = await storage.listPage(`${owner}/routes/${routeId}/`, 100, url.searchParams.get('cursor') ?? undefined)
        return jsonResponse({ files: (await Promise.all(page.objects.map((o) => storedFile(storage, owner, o.key)))).filter(Boolean), cursor: page.cursor })
      }
      const routeMatch = /^\/routes\/([^/]+)$/.exec(ownerRoute)
      if (routeMatch && (req.method === 'PUT' || req.method === 'DELETE')) {
        if (req.method === 'DELETE') {
          if (!(await canManagePublication(storage, owner, auth.identity))) return errorResponse('Not authorized', 403)
        } else {
          assertOwner(auth, owner)
          usage.requireAllowed()
        }
        return await writeSummary(storage, owner, normalizeRouteId(routeMatch[1]), auth.json, req.method === 'DELETE', usage)
      }
      if (routeMatch && req.method === 'GET') return await getRoute(storage, owner, routeMatch[1], auth)
      if (ownerRoute === '/uploads' && req.method === 'POST') {
        return await presignUpload(storage, owner, auth, url, options, usage)
      }
      if (ownerRoute === '/uploads/complete' && req.method === 'POST') return await completeUpload(storage, owner, auth, usage)
      if (ownerRoute === '/downloads' && req.method === 'POST') return await presignDownload(storage, owner, auth, url, options)
      if (ownerRoute === '/downloads/batch' && req.method === 'POST') {
        return await presignDownloadBatch(storage, owner, auth, url, options)
      }
    } catch (error) {
      return authError(error)
    }

    return errorResponse('not found', 404)
  }
  const corsOrigin = options.corsOrigin ?? '*'
  return async (req: Request) => withCors(await handle(req), corsOrigin)
}
