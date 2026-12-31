import { z } from 'zod'
import { fromBase64Url } from './crypto.ts'
import { verifyPqSignature } from './pqc.ts'
import { fail } from './errors.ts'
import { bodyHash, canonicalJSON, CLOCK_SKEW_SECONDS, MAX_AUTHORIZATION_LENGTH, MAX_REQUEST_LIFETIME_SECONDS, REQUEST_AUTH_SCHEME, SignedRequest, type RequestClaims } from '../schema/request-proof.ts'

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

/** Returns true when the nonce is new. A guard remembers each nonce until `exp` plus the clock skew. */
export type ReplayGuard = (identity: string, nonce: string, exp: number) => Promise<boolean>

/** One process (self-hosted storage, tests). Workers use the RequestNonces Durable Object. */
export function memoryReplayGuard(now = () => Date.now()): ReplayGuard {
  const seen = new Map<string, number>()
  let lastPrune = 0
  return async (identity, nonce, exp) => {
    const time = now()
    if (seen.size > 100_000 && time - lastPrune >= 5_000) {
      lastPrune = time
      for (const [key, until] of seen) if (until < time) seen.delete(key)
    }
    const key = `${identity}:${nonce}`
    if ((seen.get(key) ?? 0) >= time) return false
    // Keep nonces past the floored-second clock-skew boundary so no replay window exists at exp + CLOCK_SKEW_SECONDS.
    seen.set(key, (exp + CLOCK_SKEW_SECONDS + 2) * 1000)
    return true
  }
}

export type VerifyOptions = {
  audience: string
  replay: ReplayGuard
  now?: number
  /** Optional authorization gate run after signature verification and before persisting the replay nonce. */
  authorize?: (claims: RequestClaims) => Promise<void> | void
}

/** Verifies `Authorization: Asius …` for this exact request and body. Throws a ServiceError. */
export async function verifyRequest(request: Request, body: Uint8Array, options: VerifyOptions): Promise<RequestClaims> {
  const header = request.headers.get('authorization') ?? ''
  const token = header.startsWith(`${REQUEST_AUTH_SCHEME} `) ? header.slice(REQUEST_AUTH_SCHEME.length + 1) : ''
  if (!token || token.length > MAX_AUTHORIZATION_LENGTH || !/^[A-Za-z0-9_-]+$/.test(token)) return fail('unauthorized', 'Missing or invalid authorization')
  let signed: z.infer<typeof SignedRequest>
  try {
    signed = SignedRequest.parse(JSON.parse(textDecoder.decode(fromBase64Url(token))))
  } catch {
    return fail('unauthorized', 'Invalid authorization')
  }
  const { signature, ...claims } = signed
  const url = new URL(request.url)
  if (claims.aud !== options.audience || claims.method !== request.method || claims.path !== url.pathname + url.search) return fail('unauthorized', 'The signature is for another request')
  const now = Math.floor((options.now ?? Date.now()) / 1000)
  if (claims.exp <= claims.iat || claims.exp - claims.iat > MAX_REQUEST_LIFETIME_SECONDS) return fail('unauthorized', 'Invalid signature lifetime')
  if (claims.iat > now + CLOCK_SKEW_SECONDS || claims.exp <= now - CLOCK_SKEW_SECONDS) return fail('clock_skew', 'The signature time is outside the allowed window', { serverTime: now })
  if (claims.bodyHash !== (await bodyHash(body))) return fail('unauthorized', 'The signature is for another body')
  if (!verifyPqSignature(claims.identity, fromBase64Url(claims.signingKey), fromBase64Url(signature), textEncoder.encode(canonicalJSON(claims)))) return fail('unauthorized', 'Invalid signature')
  if (options.authorize) await options.authorize(claims)
  if (!(await options.replay(claims.identity, claims.nonce, claims.exp))) return fail('replayed_request', 'This request was already used')
  return claims
}
