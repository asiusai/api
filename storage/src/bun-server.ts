import { isAddress } from '../../schema/address.ts'
import { createLocalStorage } from './local-storage.ts'
import { createStorageFetch, memoryLimiter, type StorageFetchOptions } from './server.ts'
import { createS3Storage, StorageDriver } from './storage.ts'
import { maintainStorage } from './usage-store.ts'

// Self-hosted storage runs the same request handler as the Cloudflare Worker. All settings are environment variables.
type Env = Record<string, string | undefined>

const required = (env: Env, name: string) => {
  const value = env[name]?.trim()
  if (!value) throw new Error(`${name} is required`)
  return value
}

const positive = (env: Env, name: string) => {
  const raw = env[name]?.trim()
  if (!raw) return undefined
  const value = Number(raw)
  if (!Number.isFinite(value) || value <= 0) throw new Error(`${name} must be a positive number`)
  return value
}

const secureOrigin = (value: string, name: string) => {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash || /[\s\\]/.test(value)) throw new Error(`${name} must be an https origin`)
  return url.origin
}

export const storageFromEnv = (env: Env = process.env): StorageDriver => {
  const backend = env.STORAGE_BACKEND ?? 'local'
  if (backend === 'local') return createLocalStorage(env.STORAGE_DIR ?? '.storage')
  if (backend !== 's3') throw new Error('STORAGE_BACKEND must be local or s3')
  return createS3Storage({
    endpoint: required(env, 'STORAGE_S3_ENDPOINT'),
    bucket: required(env, 'STORAGE_S3_BUCKET'),
    region: required(env, 'STORAGE_S3_REGION'),
    accessKeyId: required(env, 'STORAGE_S3_ACCESS_KEY_ID'),
    secretAccessKey: required(env, 'STORAGE_S3_SECRET_ACCESS_KEY'),
    forcePathStyle: env.STORAGE_S3_FORCE_PATH_STYLE === '1',
  })
}

/**
 * STORAGE_DEVICES lists the device keys that can use this server, separated by commas or spaces.
 * The value `registered` instead admits every device registered with the Asius API at REGISTRATION_ORIGIN.
 */
export const deviceCheckFromEnv = (env: Env = process.env): ((device: string) => Promise<boolean>) => {
  const devices = env.STORAGE_DEVICES?.split(/[\s,]+/).filter(Boolean) ?? []
  if (!devices.length) throw new Error('STORAGE_DEVICES is required: list permitted device keys, or use "registered" for Asius-registered devices')
  if (devices.length === 1 && devices[0] === 'registered') {
    const origin = secureOrigin(env.REGISTRATION_ORIGIN ?? 'https://api.asius.ai', 'REGISTRATION_ORIGIN')
    // Positive answers are kept for one minute. A revoked registration stops working within that minute.
    const known = new Map<string, number>()
    return async (device) => {
      if ((known.get(device) ?? 0) > Date.now()) return true
      const response = await fetch(`${origin}/v1/devices/${encodeURIComponent(device)}/registration`, { signal: AbortSignal.timeout(10_000), redirect: 'error' })
      if (!response.ok) throw new Error('Device registration is unavailable')
      const registered = ((await response.json()) as { registered: boolean }).registered === true
      if (registered) {
        if (known.size > 10_000) known.clear()
        known.set(device, Date.now() + 60_000)
      }
      return registered
    }
  }
  const invalid = devices.find((device) => !isAddress(device))
  if (invalid) throw new Error(`STORAGE_DEVICES contains an invalid device key: ${invalid}`)
  const allowed = new Set(devices)
  return async (device) => allowed.has(device)
}

export const fetchOptionsFromEnv = (env: Env = process.env): StorageFetchOptions => {
  const quotaGb = positive(env, 'STORAGE_QUOTA_GB')
  return {
    corsOrigin: env.STORAGE_CORS_ORIGIN ?? '*',
    publicBaseUrl: env.STORAGE_PUBLIC_URL ? secureOrigin(env.STORAGE_PUBLIC_URL, 'STORAGE_PUBLIC_URL') : undefined,
    sharingPublicKey: env.STORAGE_SHARING_PUBLIC_KEY,
    sharingStoragePublicKey: env.STORAGE_SHARING_STORAGE_PUBLIC_KEY,
    storageLimitBytes: quotaGb === undefined ? undefined : Math.round(quotaGb * 1_000_000_000),
    retentionDays: positive(env, 'STORAGE_RETENTION_DAYS'),
    ipLimiter: memoryLimiter(600),
    identityLimiter: memoryLimiter(600),
    publishedLimiter: memoryLimiter(120),
  }
}

export type StorageServerOptions = StorageFetchOptions & {
  storage?: StorageDriver
  hostname?: string
  port?: number
  /** Hourly retention and reconciliation, as on Cloudflare. Tests disable it. */
  maintenance?: boolean
}

export const startStorageServer = (options: StorageServerOptions = {}) => {
  const storage = options.storage ?? storageFromEnv()
  const configured = { ...fetchOptionsFromEnv(), ...options }
  configured.isRegistered ??= deviceCheckFromEnv()
  const server = Bun.serve({
    hostname: options.hostname ?? process.env.STORAGE_HOST ?? '127.0.0.1',
    port: options.port ?? Number(process.env.STORAGE_PORT ?? 8081),
    maxRequestBodySize: 160 * 1024 * 1024,
    development: process.env.NODE_ENV !== 'production',
    fetch: createStorageFetch(storage, configured),
  })
  if (options.maintenance !== false) {
    let running = false
    const maintain = async () => {
      if (running) return
      running = true
      try {
        await maintainStorage(storage, { retentionDays: configured.retentionDays })
      } catch (error) {
        console.error('Storage maintenance failed', error)
      } finally {
        running = false
      }
    }
    const timer = setInterval(maintain, 60 * 60 * 1000)
    timer.unref?.()
    void maintain()
  }

  console.log(`Asius storage on http://${server.hostname}:${server.port}${configured.publicBaseUrl ? ` (public ${configured.publicBaseUrl})` : ''}`)
  return server
}
