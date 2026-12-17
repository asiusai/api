import { errorResponse } from '../../auth/errors.ts'

export type RateLimiter = { limit(options: { key: string }): Promise<{ success: boolean }> }

/** CF-Connecting-IP is supplied by the Worker edge. Never use client-supplied X-Forwarded-For. Returns an error response or undefined. */
export async function checkIpLimit(request: Request, limiter: RateLimiter | undefined, category: string): Promise<Response | undefined> {
  const ip = request.headers.get('cf-connecting-ip')
  if (!ip) return errorResponse('unavailable', 'Client address unavailable')
  return checkLimit(limiter, `${category}:ip:${ip}`)
}

export async function checkLimit(limiter: RateLimiter | undefined, key: string): Promise<Response | undefined> {
  if (!limiter) return errorResponse('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
  try {
    if ((await limiter.limit({ key })).success) return undefined
  } catch {
    return errorResponse('unavailable', 'Rate limits are unavailable. Please retry.', { retryAfter: 5 })
  }
  return errorResponse('rate_limited', 'Too many requests. Try again shortly.', { retryAfter: 60 })
}
