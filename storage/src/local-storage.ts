import { mkdir, open, readdir, readFile, rename, stat, unlink, writeFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { dirname, join, resolve, sep } from 'node:path'
import { toBase64Url } from '../../auth/crypto.ts'
import { errorResponse } from '../../auth/errors.ts'
import { DEFAULT_PRESIGN_EXPIRES_SECONDS, MAX_PRESIGN_EXPIRES_SECONDS } from '../../schema/storage.ts'
import type { StorageDriver } from './storage.ts'

type LocalToken = {
  method: 'GET' | 'PUT'
  key: string
  expiresAt: number
  contentType?: string
  contentLength?: number
  checksumSha256?: string
  immutable?: boolean
  ifMatch?: string
  metadata?: Record<string, string>
}

const normalizeExpiresIn = (expiresIn?: number) => Math.min(Math.max(expiresIn ?? DEFAULT_PRESIGN_EXPIRES_SECONDS, 1), MAX_PRESIGN_EXPIRES_SECONDS)

const assertSafeKey = (key: string) => {
  if (!key || key.startsWith('/') || key.includes('\\')) throw new Error('invalid object key')
  if (key.split('/').some((part) => !part || part === '.' || part === '..')) throw new Error('invalid object key')
}

const objectPath = (root: string, key: string) => {
  assertSafeKey(key)
  const path = resolve(root, ...key.split('/'))
  const normalizedRoot = resolve(root)
  if (path !== normalizedRoot && !path.startsWith(`${normalizedRoot}${sep}`)) throw new Error('invalid object key')
  return path
}

const contentRange = (range: string | null, size: number) => {
  if (!range) return undefined
  const match = /^bytes=(\d*)-(\d*)$/.exec(range)
  if (!match) return undefined

  const [, startRaw, endRaw] = match
  if (!startRaw && !endRaw) return undefined

  if (!startRaw) {
    const suffixLength = Number(endRaw)
    if (!Number.isSafeInteger(suffixLength) || suffixLength <= 0) return undefined
    const start = Math.max(size - suffixLength, 0)
    return { start, end: size - 1 }
  }

  const start = Number(startRaw)
  const end = endRaw ? Number(endRaw) : size - 1
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || end < start || start >= size) return undefined

  return { start, end: Math.min(end, size - 1) }
}

export const createLocalStorage = (root = '.storage'): StorageDriver => {
  const metadataPath = (key: string) => join(root, '.metadata', createHash('sha256').update(key).digest('hex'))
  const readMetadata = async (key: string): Promise<Record<string, string>> => JSON.parse(await readFile(metadataPath(key), 'utf8').catch(() => '{}'))
  const writeMetadata = async (key: string, metadata: Record<string, string>) => {
    await mkdir(join(root, '.metadata'), { recursive: true })
    await writeFile(metadataPath(key), JSON.stringify(metadata))
  }
  const etagCache = new Map<string, { mtimeMs: number; size: number; etag: string }>()
  const computeEtag = async (path: string, mtimeMs: number, size: number) => {
    const cached = etagCache.get(path)
    if (cached && cached.mtimeMs === mtimeMs && cached.size === size) return cached.etag
    const etag = createHash('sha256')
      .update(await readFile(path))
      .digest('hex')
    if (etagCache.size > 4096) etagCache.clear()
    etagCache.set(path, { mtimeMs, size, etag })
    return etag
  }
  const getTextVersion = async (key: string) => {
    try {
      const path = objectPath(root, key)
      const [text, info, metadata] = await Promise.all([readFile(path, 'utf8'), stat(path), readMetadata(key)])
      return { text, etag: createHash('sha256').update(text).digest('hex'), updatedAt: Math.floor(info.mtimeMs), metadata }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
      throw error
    }
  }
  const tokens = new Map<string, LocalToken>()
  const localResponse = (body: BodyInit | null, init: ResponseInit = {}) => {
    const headers = new Headers(init.headers)
    headers.set('Access-Control-Allow-Origin', process.env.STORAGE_CORS_ORIGIN ?? '*')
    headers.set('Access-Control-Expose-Headers', 'Content-Length,Content-Range,Accept-Ranges')
    return new Response(body, { ...init, headers })
  }

  const fileInfo = async (key: string) => {
    try {
      const path = objectPath(root, key)
      const info = await stat(path)
      if (!info.isFile()) return undefined
      const [etag, metadata] = await Promise.all([computeEtag(path, info.mtimeMs, info.size), readMetadata(key)])
      return {
        key,
        size: info.size,
        updatedAt: Math.floor(info.mtimeMs),
        etag,
        metadata,
        checksumSha256: metadata['asius-sha256'],
      }
    } catch {
      return undefined
    }
  }

  const walk = async (directory: string, prefixParts: string[] = []): Promise<string[]> => {
    const entries = await readdir(directory, { withFileTypes: true }).catch(() => [])
    const keys = await Promise.all(
      entries
        .filter((entry) => !entry.name.startsWith('.'))
        .map(async (entry) => {
          const parts = [...prefixParts, entry.name]
          const path = join(directory, entry.name)
          if (entry.isDirectory()) return walk(path, parts)
          if (entry.isFile()) return [parts.join('/')]
          return []
        }),
    )

    return keys.flat()
  }

  const walkPrefix = async (prefix: string): Promise<string[]> => {
    const slash = prefix.lastIndexOf('/')
    const dirParts = slash > 0 ? prefix.slice(0, slash).split('/').filter(Boolean) : []
    const baseDir = dirParts.length ? resolve(root, ...dirParts) : resolve(root)
    return (await walk(baseDir, dirParts)).filter((key) => key.startsWith(prefix))
  }

  const presign = (
    method: 'GET' | 'PUT',
    key: string,
    expiresIn: number,
    baseUrl: string,
    path: string,
    contentType?: string,
    contentLength?: number,
    checksumSha256?: string,
    metadata?: Record<string, string>,
    immutable?: boolean,
    ifMatch?: string,
  ) => {
    assertSafeKey(key)
    for (const [token, entry] of tokens) if (entry.expiresAt <= Date.now()) tokens.delete(token)
    const token = crypto.randomUUID()
    const expiresAt = Date.now() + expiresIn * 1000
    const headers: Record<string, string> = {}
    if (method === 'PUT' && contentType) headers['content-type'] = contentType
    tokens.set(token, { method, key, expiresAt, contentType, contentLength, checksumSha256, metadata, immutable, ifMatch })
    if (immutable) headers['if-none-match'] = '*'
    if (ifMatch) headers['if-match'] = ifMatch

    return {
      method,
      url: `${baseUrl.replace(/\/$/, '')}/v1/blob/${token}`,
      headers,
      expiresAt,
      path,
    }
  }

  return {
    presignPut: async ({ key, contentType, contentLength, checksumSha256, expiresIn, baseUrl, path, metadata, immutable, ifMatch }) =>
      presign('PUT', key, normalizeExpiresIn(expiresIn), baseUrl, path, contentType, contentLength, checksumSha256, metadata, immutable, ifMatch),
    presignGet: async ({ key, expiresIn, baseUrl, path }) => presign('GET', key, normalizeExpiresIn(expiresIn), baseUrl, path),
    list: async (prefix) => {
      assertSafeKey(prefix.endsWith('/') ? `${prefix}x` : prefix || 'x')
      const keys = await walkPrefix(prefix)
      return (await Promise.all(keys.map(fileInfo))).filter((value): value is NonNullable<typeof value> => Boolean(value))
    },
    listPage: async (prefix, limit, cursor) => {
      const keys = (await walkPrefix(prefix)).filter((key) => !cursor || key > cursor).sort()
      const page = keys.slice(0, limit)
      const objects = (await Promise.all(page.map(fileInfo))).filter((v): v is NonNullable<typeof v> => !!v)
      return { objects, cursor: keys.length > limit ? page.at(-1) : undefined }
    },
    listNamespaces: async () => (await readdir(root, { withFileTypes: true }).catch(() => [])).filter((entry) => entry.isDirectory() && !entry.name.startsWith('.')).map((entry) => entry.name),
    head: fileInfo,
    getText: async (key) => {
      try {
        return await readFile(objectPath(root, key), 'utf8')
      } catch {
        return undefined
      }
    },
    getTextVersion,
    putTextIfMatch: async (key, text, etag, metadata) => {
      const path = objectPath(root, key)
      await mkdir(dirname(path), { recursive: true })
      // Exclusive file creation also serializes separate local server processes.
      const lockPath = `${path}.lock`
      const lock = await open(lockPath, 'wx').catch((error: NodeJS.ErrnoException) => {
        if (error.code === 'EEXIST') return undefined
        throw error
      })
      if (!lock) return { ok: false }
      const temporary = `${path}.${crypto.randomUUID()}.tmp`
      try {
        if ((await getTextVersion(key))?.etag !== etag) return { ok: false }
        await writeFile(temporary, text)
        await rename(temporary, path)
        if (metadata) await writeMetadata(key, metadata)
        return { ok: true, etag: createHash('sha256').update(text).digest('hex') }
      } finally {
        await unlink(temporary).catch(() => {})
        await lock.close()
        await unlink(lockPath)
      }
    },
    putText: async (key, text) => {
      const path = objectPath(root, key)
      await mkdir(dirname(path), { recursive: true })
      await writeFile(path, text)
    },
    delete: async (key) => {
      const path = objectPath(root, key)
      etagCache.delete(path)
      await unlink(path).catch((error: NodeJS.ErrnoException) => {
        if (error.code !== 'ENOENT') throw error
      })
      await unlink(metadataPath(key)).catch(() => {})
    },
    deleteMany: async (keys) => {
      for (const key of keys) {
        const path = objectPath(root, key)
        etagCache.delete(path)
        await unlink(path).catch((error: NodeJS.ErrnoException) => {
          if (error.code !== 'ENOENT') throw error
        })
        await unlink(metadataPath(key)).catch(() => {})
      }
    },
    handleLocalBlobRequest: async (req, token) => {
      const entry = tokens.get(token)
      if (!entry || entry.expiresAt < Date.now()) return errorResponse('forbidden', 'Expired or invalid download or upload URL')
      if (req.method !== entry.method) return errorResponse('method_not_allowed', 'Invalid method for this URL')

      const path = objectPath(root, entry.key)
      if (entry.method === 'PUT') {
        tokens.delete(token)
        if (entry.contentType && req.headers.get('content-type') !== entry.contentType) return errorResponse('bad_request', 'Content-Type mismatch')
        const declaredLength = req.headers.get('content-length')
        if (entry.contentLength !== undefined && declaredLength !== String(entry.contentLength)) return errorResponse('bad_request', 'Content-Length mismatch')
        const bytes = new Uint8Array(await req.arrayBuffer())
        if (entry.contentLength !== undefined && bytes.length !== entry.contentLength) return errorResponse('bad_request', 'Content-Length mismatch')
        if (entry.checksumSha256 && toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))) !== entry.checksumSha256) {
          return errorResponse('bad_request', 'Checksum mismatch')
        }
        await mkdir(dirname(path), { recursive: true })
        const lockPath = `${path}.lock`
        const lock = await open(lockPath, 'wx').catch((error: NodeJS.ErrnoException) => {
          if (error.code === 'EEXIST') return undefined
          throw error
        })
        if (!lock) return errorResponse('precondition_failed', 'The file changed')
        const temporary = `${path}.${crypto.randomUUID()}.tmp`
        try {
          const existing = await fileInfo(entry.key)
          if (entry.immutable && existing) return errorResponse('precondition_failed', 'The file exists')
          if (entry.ifMatch && existing?.etag !== entry.ifMatch) return errorResponse('precondition_failed', 'The file changed')
          await writeFile(temporary, bytes)
          await rename(temporary, path)
          await writeMetadata(entry.key, { ...entry.metadata, ...(entry.checksumSha256 ? { 'asius-sha256': entry.checksumSha256 } : {}) })
        } finally {
          await unlink(temporary).catch(() => {})
          await lock.close()
          await unlink(lockPath)
        }
        return localResponse(null, { status: 204 })
      }

      const file = Bun.file(path)
      if (!(await file.exists())) return errorResponse('not_found', 'File not found')
      const range = contentRange(req.headers.get('range'), file.size)
      if (req.headers.has('range') && !range) return localResponse(null, { status: 416, headers: { 'Content-Range': `bytes */${file.size}` } })
      if (range) {
        const body = file.slice(range.start, range.end + 1)
        return localResponse(body, {
          status: 206,
          headers: {
            'Accept-Ranges': 'bytes',
            'Content-Length': String(body.size),
            'Content-Range': `bytes ${range.start}-${range.end}/${file.size}`,
            'Content-Type': entry.contentType ?? 'application/octet-stream',
          },
        })
      }

      return localResponse(file, {
        headers: {
          'Accept-Ranges': 'bytes',
          'Content-Length': String(file.size),
          'Content-Type': entry.contentType ?? 'application/octet-stream',
        },
      })
    },
  }
}

