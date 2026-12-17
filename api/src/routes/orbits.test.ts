import { expect, spyOn, test } from 'bun:test'
import type { Env } from '../env.ts'
import { loadOrbits, orbitMessage, orbitsRequest, RinexParser } from './orbits.ts'

const now = Date.UTC(2026, 11, 7, 14, 30)
const env = { GNSS_RATE_LIMITER: { limit: async () => ({ success: true }) } } as unknown as Env
const number = (value: number) => value.toExponential(12).padStart(19)
const record = (satellite: number, hour: number, sqrtA = 5153.6) => {
  const rows = [
    [10, 20, 4e-9, 1],
    [1e-6, 0.01, 2e-6, sqrtA],
    [136800, 1e-8, -1, 1e-8],
    [0.96, 200, 0.5, -8e-9],
    [1e-10, 1, 2448, 0],
    [2, 0, -1e-8, 10],
    [129600, 4, 0, 0],
  ]
  const head = `G${String(satellite).padStart(2, '0')} 2026 12 07 ${String(hour).padStart(2, '0')} 00 00${[1e-4, 1e-12, 0].map(number).join('')}`
  return [head, ...rows.map((row) => `    ${row.map(number).join('')}`)].join('\n')
}
const file = (...records: string[]) => `     3.05           N: GNSS NAV DATA\n${' '.repeat(60)}END OF HEADER\n${records.join('\n')}\n`
const gzip = (text: string) => new Response(Bun.gzipSync(text))
const satellites = (count: number, hour = 14) => Array.from({ length: count }, (_, i) => record(i + 1, hour))

test('keeps the newest current GPS record and skips other systems', () => {
  const parser = new RinexParser(now)
  for (const line of file(record(1, 14), record(1, 13), record(2, 2), record(3, 14).replace('G03', 'E03')).split('\n')) parser.line(line)
  expect([...parser.orbits.keys()]).toEqual([1])
  expect(parser.orbits.get(1)?.time).toBe(Date.UTC(2026, 11, 7, 14))
})

test('encodes UBX-MGA-GPS-EPH and rejects values that do not fit', () => {
  const parser = new RinexParser(now)
  for (const line of file(record(7, 14), record(8, 14, 99999)).split('\n')) parser.line(line)
  const message = orbitMessage(parser.orbits.get(7)!)!
  const view = new DataView(message.buffer)
  expect([...message.subarray(0, 9)]).toEqual([0xb5, 0x62, 0x13, 0x00, 68, 0, 1, 0, 7])
  expect(view.getUint16(6 + 10, true) * 16).toBe(86400 + 14 * 3600) // clock reference: Monday 14:00
  expect(view.getUint32(6 + 36, true) / 2 ** 19).toBeCloseTo(5153.6, 4)
  expect(orbitMessage(parser.orbits.get(8)!)).toBeUndefined()
})

test('uses the file of the day before when the new file is almost empty', async () => {
  const urls: string[] = []
  const fetcher = (async (url: string) => {
    urls.push(url)
    return gzip(urls.length === 1 ? file(record(1, 14)) : file(...satellites(30, 13)))
  }) as unknown as typeof fetch
  expect((await loadOrbits(now, fetcher)).length).toBe(30 * 76)
  expect(urls.map((url) => url.split('/').slice(-3, -1).join('/'))).toEqual(['2026/341', '2026/340'])
})

test('fails when the source is down, damaged, or old', async () => {
  const warn = spyOn(console, 'warn').mockImplementation(() => {})
  for (const response of [() => new Response('', { status: 500 }), () => new Response('not gzip'), () => gzip(file(...satellites(30, 2)))]) {
    await expect(loadOrbits(now, (async () => response()) as unknown as typeof fetch)).rejects.toThrow('Too few current orbits')
  }
  warn.mockRestore()
})

test('serves cacheable public data and a short-lived failure', async () => {
  const request = new Request('https://api.asius.ai/v1/gnss/ubx-mga-gps-eph', { headers: { 'cf-connecting-ip': '192.0.2.1' } })
  const good = await orbitsRequest(request, env, async () => new Uint8Array(76))
  expect([good.status, good.headers.get('cache-control'), good.headers.get('content-type')]).toEqual([200, 'public, max-age=1800', 'application/vnd.u-blox.ubx'])
  const error = spyOn(console, 'error').mockImplementation(() => {})
  const bad = await orbitsRequest(request, env, async () => Promise.reject(new Error('down')))
  error.mockRestore()
  expect([bad.status, bad.headers.get('cache-control')]).toEqual([503, 'public, max-age=60'])
  expect(await bad.json()).toEqual({ error: { code: 'unavailable', message: 'Orbits are unavailable', retryAfter: 600 } })
  expect((await orbitsRequest(new Request(request, { method: 'POST' }), env)).status).toBe(405)
  const busy = { GNSS_RATE_LIMITER: { limit: async () => ({ success: false }) } } as unknown as Env
  expect((await orbitsRequest(request, busy)).status).toBe(429)
})
