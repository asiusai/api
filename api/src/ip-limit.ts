export type RateLimiter = { limit(options: { key: string }): Promise<{ success: boolean }> }

/** CF-Connecting-IP is supplied by the Worker edge. Never use client-supplied X-Forwarded-For. */
export async function checkIpLimit(request: Request, limiter: RateLimiter | undefined, category: string): Promise<429 | 503 | undefined> {
  if (!limiter) return 503
  try {
    const { success } = await limiter.limit({ key: `${category}:ip:${request.headers.get('cf-connecting-ip') ?? 'unknown'}` })
    return success ? undefined : 429
  } catch {
    return 503
  }
}
