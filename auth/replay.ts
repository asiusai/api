import type { DurableObjectNamespace, DurableObjectState } from '@cloudflare/workers-types'
import { CLOCK_SKEW_SECONDS } from '../schema/request-proof.ts'
import type { ReplayGuard } from './request-auth.ts'
import { fail } from './errors.ts'

/** Nonces of one identity until their expiry. The API owns the class; storage binds it by script name. */
export class RequestNonces {
  private alarmScheduled: boolean | undefined

  constructor(private ctx: DurableObjectState) {}

  async fetch(request: Request) {
    const { nonce, exp } = (await request.json()) as { nonce: string; exp: number }
    const key = `n:${nonce}`
    // No other await between get and put: the input gate keeps the check and the write atomic.
    if ((await this.ctx.storage.get(key)) !== undefined) return Response.json({ fresh: false })
    // Keep nonces past the floored-second clock-skew boundary so no replay window exists at exp + CLOCK_SKEW_SECONDS.
    await this.ctx.storage.put(key, (exp + CLOCK_SKEW_SECONDS + 2) * 1000)
    if (this.alarmScheduled === undefined) this.alarmScheduled = (await this.ctx.storage.getAlarm()) !== null
    if (!this.alarmScheduled) {
      await this.ctx.storage.setAlarm(Date.now() + 5 * 60_000)
      this.alarmScheduled = true
    }
    return Response.json({ fresh: true })
  }

  async alarm() {
    this.alarmScheduled = false
    const now = Date.now()
    const entries = await this.ctx.storage.list<number>({ prefix: 'n:' })
    const expired = [...entries].filter(([, until]) => until < now).map(([key]) => key)
    for (let index = 0; index < expired.length; index += 128) await this.ctx.storage.delete(expired.slice(index, index + 128))
    if (entries.size > expired.length) {
      await this.ctx.storage.setAlarm(now + 5 * 60_000)
      this.alarmScheduled = true
    }
  }
}

export const durableReplayGuard =
  (nonces: DurableObjectNamespace): ReplayGuard =>
  async (identity, nonce, exp) => {
    const response = await nonces.get(nonces.idFromName(identity)).fetch('https://nonces/check', { method: 'POST', body: JSON.stringify({ nonce, exp }) })
    if (!response.ok) return fail('unavailable', 'Request check is unavailable. Please retry.', { retryAfter: 5 })
    return ((await response.json()) as { fresh: boolean }).fresh === true
  }
