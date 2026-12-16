import type { DurableObjectNamespace, DurableObjectState } from '@cloudflare/workers-types'
import { DeviceRegistry } from '../src/registration.ts'
import { RequestNonces } from '../../auth/replay.ts'
import { toBase64Url } from '../../auth/crypto.ts'
import { deviceCertificateMessage, factoryKeyId } from '../../auth/device-certificate.ts'
import { ml_dsa65 } from '../../auth/pqc.ts'
import type { Env } from '../src/env.ts'

const testFactoryKey = ml_dsa65.keygen(new Uint8Array(32).fill(7))
export const TEST_FACTORY_PUBLIC_KEY = btoa(String.fromCharCode(...testFactoryKey.publicKey))

/** Signs a v1 factory device certificate with the test factory key. */
export function issueTestCertificate(device: string, serial = '3615161049') {
  const segment = toBase64Url(JSON.stringify({ type: 'asius-device-certificate', v: 1, kid: factoryKeyId(testFactoryKey.publicKey), device, serial, iat: 1_800_000_000 }))
  return `${segment}.${toBase64Url(ml_dsa65.sign(deviceCertificateMessage(segment), testFactoryKey.secretKey))}`
}

/** In-memory Durable Object storage. Requests to one object run one at a time, like the input gate. */
export function memoryStorage() {
  const values = new Map<string, unknown>()
  let alarm: number | null = null
  const many = (keys: string | string[]) => Array.isArray(keys)
  return {
    values,
    get: async (keys: string | string[]) => (many(keys) ? new Map((keys as string[]).filter((key) => values.has(key)).map((key) => [key, structuredClone(values.get(key))])) : structuredClone(values.get(keys as string))),
    put: async (key: string | Record<string, unknown>, value?: unknown) => {
      if (typeof key === 'string') values.set(key, structuredClone(value))
      else for (const [name, item] of Object.entries(key)) values.set(name, structuredClone(item))
    },
    delete: async (keys: string | string[]) => {
      for (const key of Array.isArray(keys) ? keys : [keys]) values.delete(key)
    },
    list: async ({ prefix = '' }: { prefix?: string } = {}) => new Map([...values].filter(([key]) => key.startsWith(prefix)).sort(([a], [b]) => (a < b ? -1 : 1))),
    getAlarm: async () => alarm,
    setAlarm: async (time: number) => {
      alarm = time
    },
  }
}

/** A namespace that creates one object per name. `objects` shows the names in use. */
export function memoryNamespace<T extends { fetch(request: Request): Promise<Response> }>(create: (state: DurableObjectState) => T) {
  const objects = new Map<string, { instance: T; storage: ReturnType<typeof memoryStorage>; queue: Promise<unknown> }>()
  const namespace = {
    objects,
    idFromName: (name: string) => name,
    get: (name: string) => ({
      fetch: (url: string, init?: RequestInit) => {
        let entry = objects.get(name)
        if (!entry) {
          const storage = memoryStorage()
          entry = { instance: create({ storage } as unknown as DurableObjectState), storage, queue: Promise.resolve() }
          objects.set(name, entry)
        }
        const target = entry
        const run = target.queue.then(() => target.instance.fetch(new Request(url, init)))
        target.queue = run.catch(() => {})
        return run
      },
    }),
  }
  return namespace as typeof namespace & DurableObjectNamespace
}

const allow = { limit: async () => ({ success: true }) }

/** A test environment with in-memory registry and nonce objects and open rate limits. */
export function testEnv(overrides: Partial<Env> = {}) {
  const env = {
    FACTORY_PUBLIC_KEYS: TEST_FACTORY_PUBLIC_KEY,
    REGISTRATION_LIMITER: allow,
    STORAGE_HOME_LIMITER: allow,
    DEVICE_READ_LIMITER: allow,
    CONNECTION_LIMITER: allow,
    HANDOFF_LIMITER: allow,
    DEVICE_SEARCH_LIMITER: allow,
    DEVICE_DIRECTIONS_LIMITER: allow,
    DEVICE_MAP_LIMITER: allow,
    DEVICE_TURN_LIMITER: allow,
    TURN_RATE_LIMITER: allow,
    NAV_RATE_LIMITER: allow,
    MAP_RATE_LIMITER: allow,
    LOCATE_RATE_LIMITER: allow,
    GNSS_RATE_LIMITER: allow,
    MAPBOX_API_TOKEN: { get: async () => 'sk.test-token' },
    CLOUDFLARE_TURN_KEY_ID: 'test-key-id',
    CLOUDFLARE_TURN_KEY: { get: async () => 'test-key' },
    TURN_CREDENTIAL_TTL_SECONDS: '3600',
    ...overrides,
  } as unknown as Env
  const registry = memoryNamespace((state) => new DeviceRegistry(state, env))
  const nonces = memoryNamespace((state) => new RequestNonces(state))
  Object.assign(env, { REGISTRY: registry, NONCES: nonces, PEERS: {} })
  return { env, registry, nonces }
}
