import { z } from 'zod'
import { Address } from './address.ts'

/**
 * One request signature for every Asius HTTP service (API and storage).
 * `Authorization: Asius <base64url(canonical JSON of the claims and their signature)>`.
 * The signature is ML-DSA-65 over the canonical JSON of the claims without `signature`.
 */
export const REQUEST_AUTH_SCHEME = 'Asius'
export const REQUEST_SCOPE = 'asius-request-v1'
export const MAX_REQUEST_LIFETIME_SECONDS = 120
export const CLOCK_SKEW_SECONDS = 60
export const MAX_AUTHORIZATION_LENGTH = 16384
export const REQUEST_METHODS = ['GET', 'POST', 'PUT', 'DELETE'] as const

const Base64UrlSha256 = z.string().regex(/^[A-Za-z0-9_-]{43}$/)
export const RequestClaims = z
  .object({
    scope: z.literal(REQUEST_SCOPE),
    /** The service origin, for example `https://storage.asius.ai`. */
    aud: z.string().regex(/^https?:\/\/[^/\s?#@\\]+$/).max(256),
    identity: Address,
    signingKey: z.string().regex(/^[A-Za-z0-9_-]{2603}$/),
    method: z.enum(REQUEST_METHODS),
    /** Path and query exactly as sent. */
    path: z.string().startsWith('/').max(2048),
    /** base64url SHA-256 of the exact body bytes (empty body: hash of nothing). */
    bodyHash: Base64UrlSha256,
    iat: z.number().int().nonnegative(),
    exp: z.number().int().nonnegative(),
    /** 16 random bytes, base64url. Servers reject a nonce that they saw before its expiry. */
    nonce: z.string().regex(/^[A-Za-z0-9_-]{22}$/),
  })
  .strict()
export type RequestClaims = z.infer<typeof RequestClaims>
export const SignedRequest = RequestClaims.extend({ signature: z.string().regex(/^[A-Za-z0-9_-]{4412}$/) }).strict()
export type SignedRequest = z.infer<typeof SignedRequest>

export const canonicalJSON = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.entries(value)
      .filter(([, item]) => item !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonicalJSON(item)}`)
      .join(',')}}`
  }
  return JSON.stringify(value)
}

export const base64Url = (bytes: Uint8Array) => {
  let binary: string
  if (bytes.length <= 8192) {
    binary = String.fromCharCode(...bytes)
  } else {
    const parts: string[] = []
    for (let i = 0; i < bytes.length; i += 8192) parts.push(String.fromCharCode(...bytes.subarray(i, i + 8192)))
    binary = parts.join('')
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

const textEncoder = new TextEncoder()
const EMPTY_BODY_HASH = '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU'

export const bodyHash = async (body: Uint8Array | string = '') => {
  if (typeof body === 'string') {
    if (body.length === 0) return EMPTY_BODY_HASH
    return base64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(body))))
  }
  if (body.byteLength === 0) return EMPTY_BODY_HASH
  return base64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', body as Uint8Array<ArrayBuffer>)))
}

export type RequestSigner = { identity: string; signingKey: string; sign(message: Uint8Array): Promise<Uint8Array> }

/** Builds the Authorization header value for one request. `path` includes the query. */
export async function signRequest(signer: RequestSigner, request: { aud: string; method: (typeof REQUEST_METHODS)[number]; path: string; body?: Uint8Array | string; now?: number; lifetime?: number }) {
  const iat = Math.floor((request.now ?? Date.now()) / 1000)
  const claims: RequestClaims = {
    scope: REQUEST_SCOPE,
    aud: request.aud,
    identity: signer.identity,
    signingKey: signer.signingKey,
    method: request.method,
    path: request.path,
    bodyHash: await bodyHash(request.body),
    iat,
    exp: iat + Math.min(request.lifetime ?? MAX_REQUEST_LIFETIME_SECONDS, MAX_REQUEST_LIFETIME_SECONDS),
    nonce: base64Url(crypto.getRandomValues(new Uint8Array(16))),
  }
  const signature = base64Url(await signer.sign(textEncoder.encode(canonicalJSON(claims))))
  return `${REQUEST_AUTH_SCHEME} ${base64Url(textEncoder.encode(canonicalJSON({ ...claims, signature })))}`
}
