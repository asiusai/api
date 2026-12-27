import type { DurableObjectNamespace, DurableObjectState, WebSocket as Socket } from '@cloudflare/workers-types'
import { DeviceRegistry } from '../src/registration.ts'
import { Peer } from '../src/relay.ts'
import { OAuthStore } from '../src/mcp/oauth-store.ts'
import { RequestNonces } from '../../auth/replay.ts'
import type { Env } from '../src/env.ts'
import { REGISTRATION_TERMS, registryFetch } from '../../auth/registration.ts'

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
    MCP_LIMITER: allow,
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
    TURNSTILE_SITE_KEY: '1x00000000000000000000AA',
    TURNSTILE_SECRET_KEY: { get: async () => 'turnstile-secret' },
    TURNSTILE_HOSTNAMES: 'api.asius.ai',
    ...overrides,
  } as unknown as Env
  const registry = memoryNamespace((state) => new DeviceRegistry(state, env))
  const nonces = memoryNamespace((state) => new RequestNonces(state))
  const peers = memoryNamespace((state) => new Peer(state))
  const oauth = memoryNamespace((state) => new OAuthStore(state))
  Object.assign(env, { REGISTRY: registry, NONCES: nonces, PEERS: peers, OAUTH: oauth })
  return { env, registry, nonces, peers, oauth }
}

/** Register a device in the registry directly, for tests of other routes. Registration tests use the HTTP route. */
export async function registerTestDevice(env: Env, device: string) {
  const response = (await registryFetch(env.REGISTRY, 'register', device, { method: 'POST', body: JSON.stringify({ terms: REGISTRATION_TERMS }) })) as unknown as Response
  if (!response.ok) throw new Error(`Cannot register ${device}`)
}

/**
 * A siteverify stand-in. Token `pass:<device>` passes for that device (cData), `fail` fails, `down` answers 500.
 * Other requests go to `fallback`.
 */
export function turnstileFetch(fallback: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> = async () => new Response('unexpected request', { status: 500 })) {
  const calls: { response: string; remoteip?: string; secret: string }[] = []
  const handler = async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) !== 'https://challenges.cloudflare.com/turnstile/v0/siteverify') return fallback(input, init)
    const body = JSON.parse(String(init?.body)) as { response: string; remoteip?: string; secret: string }
    calls.push(body)
    if (body.response === 'down') return new Response('unavailable', { status: 500 })
    const device = body.response.startsWith('pass:') ? body.response.slice(5) : ''
    return Response.json({ success: !!device, action: 'register-device', hostname: 'api.asius.ai', cdata: device })
  }
  return { calls, handler: handler as typeof globalThis.fetch }
}
