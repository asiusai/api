import type { SecretsStoreSecret } from '@cloudflare/workers-types'
import { Address } from '../../schema/address.ts'
import { errorResponse } from '../../auth/errors.ts'

/**
 * Cloudflare Turnstile for new device registrations. The app shows `GET /v1/registration/verify?device=<address>`
 * in a frame. The page posts `{ type: 'asius-verification', device, token }` to its parent. The device sends the
 * token in the `asius-turnstile-token` header: it signs the body, not this header.
 */
export type TurnstileEnv = {
  TURNSTILE_SITE_KEY?: string
  TURNSTILE_SECRET_KEY?: SecretsStoreSecret
  TURNSTILE_HOSTNAMES?: string
}
export const TURNSTILE_HEADER = 'asius-turnstile-token'
export const REGISTRATION_ACTION = 'register-device'
const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'
const MAX_TOKEN = 2048

/** All three settings are present. Without them registration fails closed. */
export const turnstileConfigured = (env: TurnstileEnv) => !!env.TURNSTILE_SITE_KEY && !!env.TURNSTILE_SECRET_KEY && !!env.TURNSTILE_HOSTNAMES?.trim()

export const validTokenShape = (token: string | null): token is string => !!token && token.length <= MAX_TOKEN && /^[\x21-\x7e]+$/.test(token)

/** 'ok', 'failed' (Cloudflare refused the token), or 'unavailable' (no answer). */
export async function verifyRegistrationToken(env: TurnstileEnv, token: string, ip: string, device: string): Promise<'ok' | 'failed' | 'unavailable'> {
  if (!turnstileConfigured(env)) return 'unavailable'
  let result: { success?: boolean; action?: string; hostname?: string; cdata?: string }
  try {
    const response = await fetch(SITEVERIFY, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({ secret: await env.TURNSTILE_SECRET_KEY!.get(), response: token, remoteip: ip, idempotency_key: crypto.randomUUID() }),
    })
    if (!response.ok) return 'unavailable'
    result = await response.json()
  } catch {
    return 'unavailable'
  }
  const hostnames = env.TURNSTILE_HOSTNAMES!.split(',').map((value) => value.trim())
  // cData binds the token to the device that registers.
  const valid = result.success === true && result.action === REGISTRATION_ACTION && hostnames.includes(result.hostname ?? '') && result.cdata === device
  return valid ? 'ok' : 'failed'
}

/** The Turnstile frame for one device. */
export function verificationPage(url: URL, env: TurnstileEnv) {
  const device = url.searchParams.get('device') ?? ''
  if (!Address.safeParse(device).success) return errorResponse('bad_request', 'Invalid device address')
  if (!turnstileConfigured(env)) return errorResponse('unavailable', 'Verification is unavailable')
  const nonce = crypto.randomUUID()
  // Base58 addresses and Turnstile site keys hold no HTML or script characters. JSON quoting keeps them literal.
  const siteKey = JSON.stringify(env.TURNSTILE_SITE_KEY)
  const address = JSON.stringify(device)
  const script = `function ready(){const compact=innerWidth<300;const send=(message)=>parent.postMessage({device:${address},...message},'*');send({type:'asius-verification-size',height:compact?140:65});turnstile.render('#verification',{sitekey:${siteKey},action:'${REGISTRATION_ACTION}',cData:${address},size:compact?'compact':'flexible',theme:'auto',callback:(token)=>send({type:'asius-verification',token}),'expired-callback':()=>send({type:'asius-verification',token:''}),'error-callback':()=>send({type:'asius-verification',token:'',error:true})})}`
  return new Response(
    `<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><style nonce="${nonce}">body{margin:0;background:transparent;display:flex;justify-content:center}#verification{width:100%}</style><div id="verification"></div><script nonce="${nonce}">${script}</script><script nonce="${nonce}" src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=ready&render=explicit" defer></script></html>`,
    {
      headers: {
        'content-type': 'text/html;charset=utf-8',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'content-security-policy': `default-src 'none'; script-src 'nonce-${nonce}' https://challenges.cloudflare.com; style-src 'nonce-${nonce}'; frame-src https://challenges.cloudflare.com; connect-src https://challenges.cloudflare.com`,
      },
    },
  )
}
