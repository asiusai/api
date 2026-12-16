import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { fail } from './errors.ts'

export const REGISTRATION_TERMS = '2026-12-15'
export const REGISTRATION_TERMS_URL = 'https://asius.ai/terms-of-service'
export const REGISTRATION_REQUIRED = 'Connect over Bluetooth and enable Asius services in the app.'

/** Registrations are spread over this many DeviceRegistry objects. Changing the count moves records: never change it. */
export const REGISTRY_SHARDS = 64
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
export const registryShard = (device: string) => (ALPHABET.indexOf(device.at(-2) ?? '1') * 58 + ALPHABET.indexOf(device.at(-1) ?? '1')) % REGISTRY_SHARDS
/** A request to the shard of one device: `device`, `record`, `storage`, or `register`. */
export const registryFetch = (registry: DurableObjectNamespace, kind: string, device: string, init?: RequestInit) =>
  registry.get(registry.idFromName(`devices:${registryShard(device)}`)).fetch(`https://registry/${kind}/${encodeURIComponent(device)}?shard=${registryShard(device)}`, init as never) as unknown as Promise<Response>

/** The stored registration of one device. Times are Unix milliseconds. `serial` is the hardware serial. `storage` is the storage pointer. */
export type DeviceRecord = { registeredAt: number; terms: string; serial: string | null; storage: string | null; storageUpdatedAt: number | null }

/**
 * Positive lookups are cached for 30 s in the isolate and at the edge. A registration is never revoked today;
 * a revocation takes effect within 30 s. Negative lookups are not cached, so a new registration works at once.
 */
export const REGISTRATION_CACHE_SECONDS = 30
const memory = new Map<string, number>()
const cacheKey = (device: string) => `https://registry.asius.internal/devices/${device}`
const edgeCache = () => (globalThis as { caches?: { default?: Cache } }).caches?.default

export async function deviceRegistered(registry: DurableObjectNamespace, device: string): Promise<boolean> {
  const now = Date.now()
  if ((memory.get(device) ?? 0) > now) return true
  const cache = edgeCache()
  if (cache && (await cache.match(cacheKey(device)))) {
    memory.set(device, now + REGISTRATION_CACHE_SECONDS * 1000)
    return true
  }
  const response = await registryFetch(registry, 'device', device)
  if (!response.ok) return fail('unavailable', 'Device registration is unavailable. Please retry.', { retryAfter: 5 })
  const registered = ((await response.json()) as { registered: boolean }).registered === true
  if (registered) {
    if (memory.size > 10_000) memory.clear()
    memory.set(device, now + REGISTRATION_CACHE_SECONDS * 1000)
    await cache?.put(cacheKey(device), new Response('1', { headers: { 'cache-control': `max-age=${REGISTRATION_CACHE_SECONDS}` } }))
  }
  return registered
}

/** Fails with `registration_required` for an unregistered device. */
export async function requireRegistered(registry: DurableObjectNamespace, device: string) {
  if (!(await deviceRegistered(registry, device))) fail('registration_required', REGISTRATION_REQUIRED)
}

/** The registration record, or null. Only Durable Object bindings reach this path; no public route forwards to it. */
export async function deviceRecord(registry: DurableObjectNamespace, device: string): Promise<DeviceRecord | null> {
  const response = await registryFetch(registry, 'record', device)
  if (!response.ok) return fail('unavailable', 'Device registration is unavailable. Please retry.', { retryAfter: 5 })
  return ((await response.json()) as { record: DeviceRecord | null }).record
}
