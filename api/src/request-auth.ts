import { Address, decodeJWT, verifyJWT } from '../../auth/helpers.ts'

const MAX_TOKEN_LENGTH = 16384
const MAX_AGE_SECONDS = 90
const CLOCK_SKEW_SECONDS = 30

/** Returns the identity that signed a short-lived token for this exact method and path. */
export async function requestIdentity(request: Request, type: string, audience: string, nowMs = Date.now()) {
  const token = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')?.[1]
  if (!token || token.length > MAX_TOKEN_LENGTH) return
  const identity = Address.safeParse(decodeJWT(token)?.identity)
  if (!identity.success) return
  const claims = await verifyJWT(token, identity.data)
  const url = new URL(request.url)
  const now = Math.floor(nowMs / 1000)
  if (!claims || claims.type !== type || claims.aud !== audience || claims.identity !== identity.data) return
  if (claims.method !== request.method || claims.path !== url.pathname + url.search) return
  if (!Number.isFinite(claims.iat) || !Number.isFinite(claims.exp)) return
  if (claims.exp <= now || claims.iat > now + CLOCK_SKEW_SECONDS || claims.iat < now - MAX_AGE_SECONDS || claims.exp > claims.iat + MAX_AGE_SECONDS) return
  return identity.data as string
}
