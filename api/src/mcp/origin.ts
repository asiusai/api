import { z } from 'zod'

export function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.+$/, '')
  return lower === 'localhost' || lower.endsWith('.localhost') || lower === '127.0.0.1' || lower === '[::1]'
}

export function isPrivateOrBlockedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.+$/, '')
  if (!lower) return true
  if (isLoopbackHost(lower) || lower.endsWith('.local') || lower.endsWith('.internal') || lower.endsWith('.home.arpa')) return true
  if (/^\d+\.\d+\.\d+\.\d+$/.test(lower)) {
    const [a, b, c] = lower.split('.').map(Number)
    if (
      a === 0 ||
      a === 10 ||
      (a === 100 && b >= 64 && b <= 127) ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 0 && c === 0) ||
      (a === 192 && b === 168) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    ) {
      return true
    }
  }
  if (lower.includes(':')) return true
  return false
}

export function isPublicHttpsOrigin(value: string): boolean {
  if (value.length > 256 || /[\s\\?#@]/.test(value)) return false
  try {
    const url = new URL(value)
    return (
      url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      (url.pathname === '/' || url.pathname === '') &&
      !url.search &&
      !url.hash &&
      Boolean(url.hostname) &&
      !isPrivateOrBlockedHost(url.hostname)
    )
  } catch {
    return false
  }
}

export function isPublicHttpsUrl(value: string): boolean {
  if (value.length > 4096) return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && !url.username && !url.password && Boolean(url.hostname) && !isPrivateOrBlockedHost(url.hostname)
  } catch {
    return false
  }
}

export const SafeOrigin = z
  .string()
  .max(256)
  .refine((value) => {
    try {
      const url = new URL(value)
      return (
        (url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))) &&
        !url.username &&
        !url.password &&
        (url.pathname === '/' || url.pathname === '') &&
        !url.search &&
        !url.hash
      )
    } catch {
      return false
    }
  }, 'Invalid origin')
  .transform((value) => new URL(value).origin)

export const PublicHttpsOrigin = z
  .string()
  .max(256)
  .refine(isPublicHttpsOrigin, 'Invalid public https origin')
  .transform((value) => new URL(value).origin)
