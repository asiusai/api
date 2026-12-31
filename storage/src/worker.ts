import { WorkerEntrypoint } from 'cloudflare:workers'
import { createStorageAdminFetch } from './admin.ts'
import { createStorageFetch, type Limiter } from './server.ts'
import { createS3Storage } from './storage.ts'
import { maintainStorage } from './usage-store.ts'
import type { DurableObjectNamespace, SecretsStoreSecret } from '@cloudflare/workers-types'
import { deviceRecord, deviceRegistered } from '../../auth/registration.ts'
import { durableReplayGuard } from '../../auth/replay.ts'

type RateLimit = { limit(options: { key: string }): Promise<{ success: boolean }> }
type StorageWorkerEnv = {
  REGISTRY: DurableObjectNamespace
  NONCES: DurableObjectNamespace
  STORAGE_IP_LIMITER: RateLimit
  STORAGE_IDENTITY_LIMITER: RateLimit
  STORAGE_PUBLISHED_LIMITER: RateLimit
  STORAGE_S3_ENDPOINT: string
  STORAGE_S3_BUCKET: string
  STORAGE_S3_REGION: string
  STORAGE_S3_ACCESS_KEY_ID: SecretsStoreSecret
  STORAGE_S3_SECRET_ACCESS_KEY: SecretsStoreSecret
  STORAGE_S3_FORCE_PATH_STYLE?: string
  STORAGE_CORS_ORIGIN?: string
  STORAGE_PUBLIC_BASE_URL?: string
  STORAGE_SHARING_PUBLIC_KEY?: string
  STORAGE_SHARING_STORAGE_PUBLIC_KEY?: string
  CF_VERSION_METADATA?: { id: string }
}

const required = (env: StorageWorkerEnv, name: keyof StorageWorkerEnv) => {
  const raw = env[name]
  const value = typeof raw === 'string' ? raw.trim() : undefined
  if (!value) throw new Error(`${name} is required`)
  return value
}

const STORAGE_CACHE_TTL_MS = 5 * 60_000
let cachedStorage: { key: string; expiresAt: number; promise: Promise<ReturnType<typeof createS3Storage>> } | undefined

const storageForEnv = (env: StorageWorkerEnv) => {
  const endpoint = required(env, 'STORAGE_S3_ENDPOINT')
  const bucket = required(env, 'STORAGE_S3_BUCKET')
  const region = required(env, 'STORAGE_S3_REGION')
  const forcePathStyle = env.STORAGE_S3_FORCE_PATH_STYLE === '1'
  const cacheKey = `${endpoint}|${bucket}|${region}|${forcePathStyle ? '1' : '0'}`
  const now = Date.now()
  if (cachedStorage && cachedStorage.key === cacheKey && cachedStorage.expiresAt > now) {
    return cachedStorage.promise
  }
  const pending = (async () => {
    const [accessKeyId, secretAccessKey] = await Promise.all([env.STORAGE_S3_ACCESS_KEY_ID.get(), env.STORAGE_S3_SECRET_ACCESS_KEY.get()])
    if (!accessKeyId || !secretAccessKey) throw new Error('Storage credentials are required')
    return createS3Storage({
      endpoint,
      bucket,
      region,
      accessKeyId,
      secretAccessKey,
      forcePathStyle,
    })
  })()
  const entry = {
    key: cacheKey,
    expiresAt: now + STORAGE_CACHE_TTL_MS,
    promise: pending.catch((err) => {
      if (cachedStorage === entry) cachedStorage = undefined
      throw err
    }),
  }
  cachedStorage = entry
  return entry.promise
}

const limiter =
  (binding: RateLimit, scope: string): Limiter =>
  async (key) =>
    (await binding.limit({ key: `${scope}:${key}` })).success

/** Operator API (src/admin.ts). It has no public route: only a service binding (Asius Ops) reaches this entrypoint. */
export class StorageAdmin extends WorkerEntrypoint<StorageWorkerEnv> {
  async fetch(request: Request) {
    return createStorageAdminFetch(await storageForEnv(this.env), {
      isRegistered: (device) => deviceRegistered(this.env.REGISTRY, device),
      deviceRecord: (device) => deviceRecord(this.env.REGISTRY, device),
      sharingPublicKey: this.env.STORAGE_SHARING_PUBLIC_KEY,
      sharingStoragePublicKey: this.env.STORAGE_SHARING_STORAGE_PUBLIC_KEY,
      publicBaseUrl: this.env.STORAGE_PUBLIC_BASE_URL,
    })(request)
  }
}

export default {
  async scheduled(_controller: unknown, env: StorageWorkerEnv) {
    await maintainStorage(await storageForEnv(env))
  },
  async fetch(request: Request, env: StorageWorkerEnv) {
    return createStorageFetch(await storageForEnv(env), {
      corsOrigin: env.STORAGE_CORS_ORIGIN ?? '*',
      publicBaseUrl: env.STORAGE_PUBLIC_BASE_URL,
      sharingPublicKey: env.STORAGE_SHARING_PUBLIC_KEY,
      sharingStoragePublicKey: env.STORAGE_SHARING_STORAGE_PUBLIC_KEY,
      isRegistered: (device) => deviceRegistered(env.REGISTRY, device),
      replay: durableReplayGuard(env.NONCES),
      ipLimiter: limiter(env.STORAGE_IP_LIMITER, 'ip'),
      identityLimiter: limiter(env.STORAGE_IDENTITY_LIMITER, 'identity'),
      publishedLimiter: limiter(env.STORAGE_PUBLISHED_LIMITER, 'published'),
      version: env.CF_VERSION_METADATA?.id,
    })(request)
  },
}
