import { fail } from '../../auth/errors.ts'
import { DEFAULT_PRESIGN_EXPIRES_SECONDS, MAX_PRESIGN_EXPIRES_SECONDS, PresignedUrl, StoredObject } from '../../schema/storage.ts'
import { md5Base64 } from './md5.ts'

const textEncoder = new TextEncoder()

const arrayBuffer = (bytes: Uint8Array): ArrayBuffer =>
  bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
    ? bytes.buffer
    : (bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer)
const cryptoBytes = (data: Uint8Array | string) => arrayBuffer(typeof data === 'string' ? textEncoder.encode(data) : data)

export type PresignPutOptions = {
  key: string
  contentType?: string
  contentLength?: number
  checksumSha256?: string
  metadata?: Record<string, string>
  immutable?: boolean
  ifMatch?: string
  expiresIn?: number
  baseUrl: string
  path: string
}

export type PresignGetOptions = {
  key: string
  expiresIn?: number
  baseUrl: string
  path: string
}

export type PutTextResult = { ok: true; etag?: string } | { ok: false }

export type StorageDriver = {
  presignPut(options: PresignPutOptions): Promise<PresignedUrl>
  presignGet(options: PresignGetOptions): Promise<PresignedUrl>
  list(prefix: string): Promise<Omit<StoredObject, 'owner' | 'path'>[]>
  listPage(prefix: string, limit: number, cursor?: string): Promise<{ objects: Omit<StoredObject, 'owner' | 'path'>[]; cursor?: string }>
  listNamespaces(): Promise<string[]>
  head(key: string): Promise<Omit<StoredObject, 'owner' | 'path'> | undefined>
  getText(key: string): Promise<string | undefined>
  getTextVersion(key: string): Promise<{ text: string; etag: string; updatedAt?: number; metadata?: Record<string, string> } | undefined>
  putTextIfMatch(key: string, text: string, etag: string | undefined, metadata?: Record<string, string>): Promise<PutTextResult>
  putText(key: string, text: string, contentType?: string): Promise<void>
  delete(key: string): Promise<void>
  deleteMany(keys: string[]): Promise<void>
  handleLocalBlobRequest?(req: Request, token: string): Promise<Response>
}

const normalizeExpiresIn = (expiresIn?: number) => Math.min(Math.max(expiresIn ?? DEFAULT_PRESIGN_EXPIRES_SECONDS, 1), MAX_PRESIGN_EXPIRES_SECONDS)

const assertSafeKey = (key: string) => {
  if (!key || key.startsWith('/') || key.includes('\\')) throw new Error('invalid object key')
  if (key.split('/').some((part) => !part || part === '.' || part === '..')) throw new Error('invalid object key')
}

const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('')

const awsEncode = (value: string) =>
  encodeURIComponent(value)
    .replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`)
    .replace(/%2F/g, '/')

const awsQueryEncode = (value: string) => encodeURIComponent(value).replace(/[!'()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`)

const canonicalQuery = (params: [string, string][]) =>
  params
    .map(([key, value]) => [awsQueryEncode(key), awsQueryEncode(value)] as const)
    .sort(([aKey, aValue], [bKey, bValue]) => (aKey === bKey ? aValue.localeCompare(bValue) : aKey.localeCompare(bKey)))
    .map(([key, value]) => `${key}=${value}`)
    .join('&')

const sha256Hex = async (data: Uint8Array | string) => toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', cryptoBytes(data))))

const hmac = async (key: Uint8Array | string, data: Uint8Array | string) => {
  const cryptoKey = await crypto.subtle.importKey('raw', cryptoBytes(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, cryptoBytes(data)))
}

const s3Date = (date = new Date()) => {
  const iso = date.toISOString().replaceAll('-', '').replaceAll(':', '')
  return { dateTime: `${iso.slice(0, 15)}Z`, date: iso.slice(0, 8) }
}

const parseS3Time = (value: string | null) => {
  const time = value ? Date.parse(value) : NaN
  return Number.isFinite(time) ? time : Date.now()
}

const xmlText = (value: string) => value.replaceAll('&amp;', '&').replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&quot;', '"').replaceAll('&apos;', "'")

export type S3StorageConfig = {
  endpoint: string
  bucket: string
  region: string
  accessKeyId: string
  secretAccessKey: string
  forcePathStyle?: boolean
}

export const createS3Storage = (config: S3StorageConfig): StorageDriver => {
  const endpoint = new URL(config.endpoint)
  const hostForBucket = config.forcePathStyle ? endpoint.host : `${config.bucket}.${endpoint.host}`
  const basePath = config.forcePathStyle ? `/${config.bucket}` : ''

  const urlForKey = (key: string, query: [string, string][] = []) => {
    if (key) assertSafeKey(key)
    const url = new URL(`${endpoint.protocol}//${hostForBucket}${basePath}/${key ? awsEncode(key) : ''}`)
    for (const [name, value] of query) url.searchParams.append(name, value)
    return url
  }

  let cachedSigningDate = ''
  let cachedSigningKey: Promise<CryptoKey> | undefined

  const signingKey = (date: string) => {
    if (cachedSigningDate === date && cachedSigningKey) return cachedSigningKey
    cachedSigningDate = date
    const pending = (async () => {
      const kDate = await hmac(`AWS4${config.secretAccessKey}`, date)
      const kRegion = await hmac(kDate, config.region)
      const kService = await hmac(kRegion, 's3')
      const kSigning = await hmac(kService, 'aws4_request')
      return crypto.subtle.importKey('raw', arrayBuffer(kSigning), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
    })()
    cachedSigningKey = pending.catch((err) => {
      if (cachedSigningKey === pending) cachedSigningKey = undefined
      throw err
    })
    return cachedSigningKey
  }

  const signString = async (stringToSign: string, date: string) => toHex(new Uint8Array(await crypto.subtle.sign('HMAC', await signingKey(date), cryptoBytes(stringToSign))))

  const credentialScope = (date: string) => `${date}/${config.region}/s3/aws4_request`

  const presign = async (
    method: 'GET' | 'PUT',
    key: string,
    expiresIn: number,
    path: string,
    contentType?: string,
    contentLength?: number,
    checksumSha256?: string,
    metadata?: Record<string, string>,
    immutable?: boolean,
    ifMatch?: string,
  ): Promise<PresignedUrl> => {
    const { date, dateTime } = s3Date()
    const scope = credentialScope(date)
    const credential = `${config.accessKeyId}/${scope}`
    const url = urlForKey(key)
    const canonicalHeaderValues: Record<string, string> = { host: url.host }
    if (method === 'PUT' && contentLength !== undefined) canonicalHeaderValues['content-length'] = String(contentLength)
    if (method === 'PUT' && contentType) canonicalHeaderValues['content-type'] = contentType
    if (method === 'PUT' && checksumSha256) canonicalHeaderValues['x-amz-meta-asius-sha256'] = checksumSha256
    if (method === 'PUT') {
      for (const [name, value] of Object.entries(metadata ?? {})) canonicalHeaderValues[`x-amz-meta-${name}`] = value
      if (immutable) canonicalHeaderValues['if-none-match'] = '*'
      if (ifMatch) canonicalHeaderValues['if-match'] = ifMatch
    }
    const signedHeaderNames = Object.keys(canonicalHeaderValues).sort()
    const signedHeaders = signedHeaderNames.join(';')
    const query: [string, string][] = [
      ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
      ['X-Amz-Credential', credential],
      ['X-Amz-Date', dateTime],
      ['X-Amz-Expires', String(normalizeExpiresIn(expiresIn))],
      ['X-Amz-SignedHeaders', signedHeaders],
    ]
    const canonicalHeaders = signedHeaderNames.map((name) => `${name}:${canonicalHeaderValues[name]}\n`).join('')
    const encodedQuery = canonicalQuery(query)
    const canonicalRequest = [method, url.pathname, encodedQuery, canonicalHeaders, signedHeaders, 'UNSIGNED-PAYLOAD'].join('\n')
    const signature = await signString(['AWS4-HMAC-SHA256', dateTime, scope, await sha256Hex(canonicalRequest)].join('\n'), date)

    const headers: Record<string, string> = {}
    if (method === 'PUT' && contentType) headers['content-type'] = contentType
    if (method === 'PUT' && checksumSha256) headers['x-amz-meta-asius-sha256'] = checksumSha256

    if (method === 'PUT') {
      for (const [name, value] of Object.entries(metadata ?? {})) headers[`x-amz-meta-${name}`] = value
      if (immutable) headers['if-none-match'] = '*'
      if (ifMatch) headers['if-match'] = ifMatch
    }
    return {
      method,
      url: `${url.origin}${url.pathname}?${encodedQuery}&X-Amz-Signature=${signature}`,
      headers,
      expiresAt: Date.now() + normalizeExpiresIn(expiresIn) * 1000,
      path,
    }
  }

  const EMPTY_SHA256_HEX = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

  const signedFetch = async (method: string, key: string, init: { body?: Uint8Array | string; query?: [string, string][]; contentType?: string; condition?: Record<string, string> } = {}) => {
    const { date, dateTime } = s3Date()
    const url = urlForKey(key, init.query)
    const bodyBytes = typeof init.body === 'string' ? textEncoder.encode(init.body) : init.body
    const payloadHash = bodyBytes && bodyBytes.byteLength > 0 ? await sha256Hex(bodyBytes) : EMPTY_SHA256_HEX
    const canonicalHeaderValues: Record<string, string> = {
      host: url.host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': dateTime,
      ...init.condition,
    }
    if (init.contentType) canonicalHeaderValues['content-type'] = init.contentType

    const signedHeaderNames = Object.keys(canonicalHeaderValues).sort()
    const canonicalHeaders = signedHeaderNames.map((name) => `${name}:${canonicalHeaderValues[name]}\n`).join('')
    const canonicalRequest = [method, url.pathname, canonicalQuery([...url.searchParams.entries()]), canonicalHeaders, signedHeaderNames.join(';'), payloadHash].join('\n')
    const scope = credentialScope(date)
    const signature = await signString(['AWS4-HMAC-SHA256', dateTime, scope, await sha256Hex(canonicalRequest)].join('\n'), date)

    return fetch(url, {
      method,
      headers: {
        'x-amz-content-sha256': payloadHash,
        'x-amz-date': dateTime,
        ...init.condition,
        ...(init.contentType ? { 'content-type': init.contentType } : {}),
        authorization: `AWS4-HMAC-SHA256 Credential=${config.accessKeyId}/${scope}, SignedHeaders=${signedHeaderNames.join(';')}, Signature=${signature}`,
      },
      body: init.body instanceof Uint8Array ? arrayBuffer(init.body) : init.body,
    })
  }

  const listPage: StorageDriver['listPage'] = async (prefix, limit, cursor) => {
    const query: [string, string][] = [
      ['list-type', '2'],
      ['prefix', prefix],
      ['max-keys', String(limit)],
    ]
    if (cursor) query.push(['continuation-token', cursor])
    const response = await signedFetch('GET', '', { query })
    if (!response.ok) {
      const text = await response.text()
      if (cursor && response.status === 400) fail('bad_request', 'Invalid cursor')
      throw new Error(`S3 list failed: ${response.status} ${text}`)
    }

    const xml = await response.text()
    const contents = [...xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)]
    const objects = contents.map((match) => {
      const block = match[1]
      return {
        key: xmlText(/<Key>([\s\S]*?)<\/Key>/.exec(block)?.[1] ?? ''),
        size: Number(/<Size>([\s\S]*?)<\/Size>/.exec(block)?.[1] ?? 0),
        updatedAt: parseS3Time(/<LastModified>([\s\S]*?)<\/LastModified>/.exec(block)?.[1] ?? null),
        etag: xmlText(/<ETag>"?([\s\S]*?)"?<\/ETag>/.exec(block)?.[1] ?? ''),
      }
    })
    const nextCursor = /<IsTruncated>true<\/IsTruncated>/.test(xml) ? xmlText(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/.exec(xml)?.[1] ?? '') || undefined : undefined
    return { objects, cursor: nextCursor }
  }
  return {
    presignPut: async ({ key, contentType, contentLength, checksumSha256, expiresIn, path, metadata, immutable, ifMatch }) =>
      presign('PUT', key, normalizeExpiresIn(expiresIn), path, contentType, contentLength, checksumSha256, metadata, immutable, ifMatch),
    presignGet: async ({ key, expiresIn, path }) => presign('GET', key, normalizeExpiresIn(expiresIn), path),
    listPage,
    listNamespaces: async () => {
      const prefixes: string[] = []
      let cursor: string | undefined
      do {
        const query: [string, string][] = [
          ['list-type', '2'],
          ['delimiter', '/'],
          ['max-keys', '1000'],
        ]
        if (cursor) query.push(['continuation-token', cursor])
        const response = await signedFetch('GET', '', { query })
        if (!response.ok) throw new Error(`S3 namespace list failed: ${response.status}`)
        const xml = await response.text()
        for (const match of xml.matchAll(/<CommonPrefixes>\s*<Prefix>([\s\S]*?)<\/Prefix>\s*<\/CommonPrefixes>/g)) prefixes.push(xmlText(match[1]).replace(/\/$/, ''))
        cursor = /<IsTruncated>true<\/IsTruncated>/.test(xml) ? xmlText(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/.exec(xml)?.[1] ?? '') || undefined : undefined
      } while (cursor)
      return prefixes
    },
    list: async (prefix) => {
      const objects: Omit<StoredObject, 'owner' | 'path'>[] = []
      let cursor: string | undefined
      do {
        const page = await listPage(prefix, 1000, cursor)
        objects.push(...page.objects)
        cursor = page.cursor
      } while (cursor)
      return objects
    },
    head: async (key) => {
      const response = await signedFetch('HEAD', key)
      if (response.status === 404) {
        void response.body?.cancel()
        return undefined
      }
      if (!response.ok) throw new Error(`S3 HEAD failed: ${response.status} ${await response.text()}`)
      void response.body?.cancel()
      return {
        key,
        size: Number(response.headers.get('content-length') ?? 0),
        updatedAt: parseS3Time(response.headers.get('last-modified')),
        etag: response.headers.get('etag') ?? undefined,
        checksumSha256: response.headers.get('x-amz-meta-asius-sha256') ?? undefined,
        metadata: Object.fromEntries([...response.headers].filter(([key]) => key.startsWith('x-amz-meta-')).map(([key, value]) => [key.slice(11), value])),
      }
    },
    getText: async (key) => {
      const response = await signedFetch('GET', key)
      if (response.status === 404) {
        void response.body?.cancel()
        return undefined
      }
      if (!response.ok) throw new Error(`S3 GET failed: ${response.status} ${await response.text()}`)
      return response.text()
    },
    getTextVersion: async (key) => {
      const response = await signedFetch('GET', key)
      if (response.status === 404) {
        void response.body?.cancel()
        return undefined
      }
      if (!response.ok) {
        void response.body?.cancel()
        throw new Error(`S3 GET failed: ${response.status}`)
      }
      const etag = response.headers.get('etag')
      if (!etag) {
        void response.body?.cancel()
        throw new Error('S3 object has no ETag')
      }
      return {
        text: await response.text(),
        etag,
        updatedAt: parseS3Time(response.headers.get('last-modified')),
        metadata: Object.fromEntries([...response.headers].filter(([key]) => key.startsWith('x-amz-meta-')).map(([key, value]) => [key.slice(11), value])),
      }
    },
    putTextIfMatch: async (key, text, etag, metadata) => {
      const response = await signedFetch('PUT', key, {
        body: text,
        contentType: 'application/json',
        condition: { ...(etag === undefined ? { 'if-none-match': '*' } : { 'if-match': etag }), ...Object.fromEntries(Object.entries(metadata ?? {}).map(([name, value]) => [`x-amz-meta-${name}`, value])) },
      })
      void response.body?.cancel()
      if (response.status === 412 || response.status === 409) return { ok: false }
      if (!response.ok) throw new Error(`S3 conditional PUT failed: ${response.status}`)
      return { ok: true, etag: response.headers.get('etag') ?? undefined }
    },
    putText: async (key, text, contentType = 'application/json') => {
      const response = await signedFetch('PUT', key, { body: text, contentType })
      if (!response.ok) throw new Error(`S3 PUT failed: ${response.status} ${await response.text()}`)
      void response.body?.cancel()
    },
    delete: async (key) => {
      const response = await signedFetch('DELETE', key)
      if (!response.ok && response.status !== 404) throw new Error(`S3 DELETE failed: ${response.status} ${await response.text()}`)
      void response.body?.cancel()
    },
    deleteMany: async (keys) => {
      const xmlKey = (key: string) => key.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&apos;')
      for (const key of keys) assertSafeKey(key)
      for (let offset = 0; offset < keys.length; offset += 1000) {
        const body = `<Delete><Quiet>true</Quiet>${keys
          .slice(offset, offset + 1000)
          .map((key) => `<Object><Key>${xmlKey(key)}</Key></Object>`)
          .join('')}</Delete>`
        const response = await signedFetch('POST', '', { query: [['delete', '']], body, contentType: 'application/xml', condition: { 'content-md5': md5Base64(body) } })
        const result = await response.text()
        if (!response.ok || /<Error(?:\s|>)/.test(result)) throw new Error(`S3 batch delete failed: ${response.status}`)
      }
    },
  }
}
