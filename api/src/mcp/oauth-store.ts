import type { DurableObjectState } from '@cloudflare/workers-types'

type StoredEntry = { value: unknown; expiresAt: number }

/**
 * Ephemeral OAuth 2.1 state (pending authorization requests, 60 s PKCE codes, and DCR clients).
 * Never stores long-term agent private keys: PKCE codes are deleted atomically on exchange.
 */
export class OAuthStore {
  private alarmAt: number | null | undefined
  constructor(private ctx: DurableObjectState) {}

  private async schedule(expiresAt: number) {
    if (this.alarmAt === undefined) this.alarmAt = await this.ctx.storage.getAlarm()
    const target = expiresAt + 5_000
    if (this.alarmAt === null || this.alarmAt > target) {
      await this.ctx.storage.setAlarm(target)
      this.alarmAt = target
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url)
    const key = url.searchParams.get('key')
    if (!key || key.length > 256) return Response.json({ error: 'invalid_key' }, { status: 400 })
    const now = Date.now()

    if (url.pathname === '/get' && request.method === 'GET') {
      const entry = await this.ctx.storage.get<StoredEntry>(key)
      if (!entry || entry.expiresAt <= now) {
        if (entry) await this.ctx.storage.delete(key)
        return Response.json({ found: false })
      }
      return Response.json({ found: true, value: entry.value })
    }

    if (url.pathname === '/consume' && request.method === 'POST') {
      const entry = await this.ctx.storage.get<StoredEntry>(key)
      if (entry) await this.ctx.storage.delete(key)
      if (!entry || entry.expiresAt <= now) return Response.json({ found: false })
      return Response.json({ found: true, value: entry.value })
    }

    if (url.pathname === '/put' && request.method === 'POST') {
      const body = (await request.json()) as { value: unknown; ttlMs: number; ifAbsent?: boolean }
      if (!Number.isFinite(body.ttlMs) || body.ttlMs <= 0 || body.ttlMs > 31 * 86_400_000) {
        return Response.json({ error: 'invalid_ttl' }, { status: 400 })
      }
      if (body.ifAbsent) {
        const existing = await this.ctx.storage.get<StoredEntry>(key)
        if (existing && existing.expiresAt > now) return Response.json({ stored: false })
      }
      const expiresAt = now + Math.floor(body.ttlMs)
      await this.ctx.storage.put(key, { value: body.value, expiresAt } satisfies StoredEntry)
      await this.schedule(expiresAt)
      return Response.json({ stored: true, expiresAt })
    }

    if (url.pathname === '/delete' && request.method === 'POST') {
      await this.ctx.storage.delete(key)
      return Response.json({ deleted: true })
    }

    return Response.json({ error: 'not_found' }, { status: 404 })
  }

  async alarm() {
    this.alarmAt = null
    const now = Date.now()
    const entries = await this.ctx.storage.list<StoredEntry>()
    const expired: string[] = []
    let next = Infinity
    for (const [key, entry] of entries) {
      if (!entry || entry.expiresAt <= now) expired.push(key)
      else next = Math.min(next, entry.expiresAt + 5_000)
    }
    for (let i = 0; i < expired.length; i += 128) await this.ctx.storage.delete(expired.slice(i, i + 128))
    if (Number.isFinite(next)) {
      await this.ctx.storage.setAlarm(next)
      this.alarmAt = next
    }
  }
}
