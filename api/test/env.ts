import type { DurableObjectNamespace, DurableObjectState, WebSocket as Socket } from '@cloudflare/workers-types'
import { DeviceRegistry } from '../src/registration.ts'
import { Peer } from '../src/relay.ts'
import { RequestNonces } from '../../auth/replay.ts'
import type { Env } from '../src/env.ts'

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
          const sockets: Socket[] = []
          const state = {
            storage,
            getWebSockets: () => sockets,
            acceptWebSocket: (ws: Socket) => {
              sockets.push(ws)
            },
          } as unknown as DurableObjectState
          entry = { instance: create(state), storage, queue: Promise.resolve() }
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

/** A test environment with in-memory registry, nonce, and peer objects and open rate limits. */
export function testEnv(overrides: Partial<Env> = {}) {
  const env = {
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
  const peers = memoryNamespace((state) => new Peer(state))
  Object.assign(env, { REGISTRY: registry, NONCES: nonces, PEERS: peers })
  return { env, registry, nonces, peers }
}
