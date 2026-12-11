import type { DurableObjectNamespace } from '@cloudflare/workers-types'

export const REGISTRATION_TERMS = '2026-10-22'
export const REGISTRATION_TERMS_URL = 'https://asius.ai/terms-of-service'
export const REGISTRATION_REQUIRED = 'Connect over Bluetooth and enable Asius services in the app.'

export async function deviceRegistered(registry: DurableObjectNamespace, device: string): Promise<boolean> {
  const response = await registry.get(registry.idFromName('devices')).fetch(`https://registry/device/${encodeURIComponent(device)}`)
  if (!response.ok) throw new Error('Device registration is unavailable')
  return ((await response.json()) as { registered: boolean }).registered === true
}

/** The stored registration of one device. Times are Unix milliseconds. `serial` is optional hardware serial. `storage` is the signed storage pointer. */
export type DeviceRecord = { registeredAt: number; terms: string; openpilotTerms: string; serial: string | null; storage: string | null; storageUpdatedAt: number | null }

/** The registration record, or null for an unregistered device. Only Durable Object bindings reach this path; no public route forwards to it. */
export async function deviceRecord(registry: DurableObjectNamespace, device: string): Promise<DeviceRecord | null> {
  const response = await registry.get(registry.idFromName('devices')).fetch(`https://registry/record/${encodeURIComponent(device)}`)
  if (!response.ok) throw new Error('Device registration is unavailable')
  return ((await response.json()) as { record: DeviceRecord | null }).record
}
