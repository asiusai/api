import { WorkerEntrypoint } from 'cloudflare:workers'
import { createStorageAdminFetch } from './admin.ts'
import { createStorageFetch } from './server.ts'
import { createS3Storage } from './storage.ts'
import { maintainStorage } from './usage-store.ts'
import type { DurableObjectNamespace, SecretsStoreSecret } from '@cloudflare/workers-types'
import { deviceRecord, deviceRegistered } from '../../auth/registration.ts'

type StorageWorkerEnv = {
  REGISTRY: DurableObjectNamespace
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
}

const required = (env: StorageWorkerEnv, name: keyof StorageWorkerEnv) => {
  const raw = env[name]
  const value = typeof raw === 'string' ? raw.trim() : undefined
  if (!value) throw new Error(`${name} is required`)
  return value
}

const storageForEnv = async (env: StorageWorkerEnv) => {
  const [accessKeyId, secretAccessKey] = await Promise.all([env.STORAGE_S3_ACCESS_KEY_ID.get(), env.STORAGE_S3_SECRET_ACCESS_KEY.get()])
  if (!accessKeyId || !secretAccessKey) throw new Error('Storage credentials are required')
  return createS3Storage({
    endpoint: required(env, 'STORAGE_S3_ENDPOINT'),
    bucket: required(env, 'STORAGE_S3_BUCKET'),
    region: required(env, 'STORAGE_S3_REGION'),
    accessKeyId,
    secretAccessKey,
    forcePathStyle: env.STORAGE_S3_FORCE_PATH_STYLE === '1',
  })
}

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
    })(request)
  },
}
