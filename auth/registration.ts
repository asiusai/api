import type { DurableObjectNamespace } from '@cloudflare/workers-types'

export const REGISTRATION_TERMS = '2026-10-22'
export const REGISTRATION_TERMS_URL = 'https://asius.ai/terms-of-service'
export const REGISTRATION_REQUIRED = 'Connect over Bluetooth and enable Asius services in the app.'

export async function deviceRegistered(registry: DurableObjectNamespace, device: string): Promise<boolean> {
  const response = await registry.get(registry.idFromName('devices')).fetch(`https://registry/device/${encodeURIComponent(device)}`)
  if (!response.ok) throw new Error('Device registration is unavailable')
  return ((await response.json()) as { registered: boolean }).registered === true
}
