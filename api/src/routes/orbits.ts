import { checkIpLimit } from '../ip-limit.ts'
import type { Env } from '../env.ts'
import { errorResponse } from '../../../auth/errors.ts'
import { GNSS_EPHEMERIS_CONTENT_TYPE, GNSS_EPHEMERIS_PATH, UBX_MGA_GPS_EPH_BYTES } from '../../../schema/api.ts'

// GPS orbits for u-blox receivers, from the public IGS broadcast files of BKG. The files change about every 15 minutes.
const SOURCE = 'https://igs.bkg.bund.de/root_ftp/IGS/BRDC'
const CACHE_SECONDS = 1800
const FAILURE_CACHE_SECONDS = 60
const FETCH_TIMEOUT = 15_000
const MAX_COMPRESSED_BYTES = 8 * 1024 * 1024
const MAX_TEXT_BYTES = 64 * 1024 * 1024
const MAX_AGE = 2 * 3600_000 // Broadcast orbits are valid for two hours on each side of their reference time.
const ENOUGH_SATELLITES = 24
const MIN_SATELLITES = 8
const GPS_EPOCH = Date.UTC(1980, 0, 6)
const WEEK = 604_800
const URA_METERS = [2.4, 3.4, 4.85, 6.85, 9.65, 13.65, 24, 48, 96, 192, 384, 768, 1536, 3072, 6144]

export type Orbit = { satellite: number; time: number; values: number[] }

const field = (line: string, start: number) => {
  const text = line.slice(start, start + 19).trim()
  return text ? Number(text.replace(/[Dd]/, 'E')) : 0
}

/** Keeps the newest valid record of each GPS satellite. `time` is GPS time in Unix-style milliseconds. */
export class RinexParser {
  readonly orbits = new Map<number, Orbit>()
  private record: string[] = []
  private body = false

  constructor(private readonly now: number) {}

  line(line: string) {
    if (!this.body) {
      this.body = line.includes('END OF HEADER')
      return
    }
    if (line[0] !== ' ') this.record = line[0] === 'G' ? [line] : []
    else if (this.record.length) this.record.push(line)
    if (this.record.length === 8) {
      this.add(this.record)
      this.record = []
    }
  }

  private add(lines: string[]) {
    const first = lines[0]
    const satellite = Number(first.slice(1, 3))
    const [year, month, day, hour, minute, second] = first.slice(4, 23).trim().split(/\s+/).map(Number)
    const time = Date.UTC(year, month - 1, day, hour, minute, second)
    const values = [23, 42, 61].map((start) => field(first, start))
    for (const line of lines.slice(1)) for (const start of [4, 23, 42, 61]) values.push(field(line, start))
    if (!(satellite >= 1 && satellite <= 32) || !Number.isFinite(time) || !values.every(Number.isFinite)) return
    if (Math.abs(time - this.now) > MAX_AGE) return
    const previous = this.orbits.get(satellite)
    if (!previous || time > previous.time) this.orbits.set(satellite, { satellite, time, values })
  }
}

/** UBX-MGA-GPS-EPH. Returns undefined when a value does not fit its field. */
export function orbitMessage({ satellite, time, values }: Orbit): Uint8Array | undefined {
  const [af0, af1, af2, , crs, deltaN, m0, cuc, e, cus, sqrtA, toe, cic, omega0, cis, i0, crc, omega, omegaDot, iDot, , , , ura, health, tgd, iodc] = values
  const bytes = new Uint8Array(76)
  const view = new DataView(bytes.buffer)
  let offset = 6
  let valid = true
  const write = (size: 1 | 2 | 4, signed: boolean, value: number) => {
    const rounded = Math.round(value)
    const range = 2 ** (size * 8)
    if (signed ? rounded < -range / 2 || rounded >= range / 2 : rounded < 0 || rounded >= range) valid = false
    if (size === 1) view.setUint8(offset, rounded)
    else if (size === 2) view.setUint16(offset, rounded, true)
    else view.setUint32(offset, rounded, true)
    offset += size
  }
  const u = (size: 1 | 2 | 4, value: number) => write(size, false, value)
  const s = (size: 1 | 2 | 4, value: number, power: number) => write(size, true, value * 2 ** power)
  const angle = (size: 2 | 4, value: number, power: number) => s(size, value / Math.PI, power) // radians to semicircles
  const uraIndex = URA_METERS.findIndex((limit) => ura <= limit)

  bytes.set([0xb5, 0x62, 0x13, 0x00, 68, 0])
  u(1, 1) // type: ephemeris
  u(1, 0) // version
  u(1, satellite)
  u(1, 0)
  u(1, 0) // fit interval: four hours
  u(1, uraIndex < 0 ? 15 : uraIndex)
  u(1, health)
  s(1, tgd, 31)
  u(2, iodc)
  u(2, (((time - GPS_EPOCH) / 1000) % WEEK) / 16)
  u(1, 0)
  s(1, af2, 55)
  s(2, af1, 43)
  s(4, af0, 31)
  s(2, crs, 5)
  angle(2, deltaN, 43)
  angle(4, m0, 31)
  s(2, cuc, 29)
  s(2, cus, 29)
  u(4, e * 2 ** 33)
  u(4, sqrtA * 2 ** 19)
  u(2, toe / 16)
  s(2, cic, 29)
  angle(4, omega0, 31)
  s(2, cis, 29)
  s(2, crc, 5)
  angle(4, i0, 31)
  angle(4, omega, 31)
  angle(4, omegaDot, 43)
  angle(2, iDot, 43)
  let a = 0
  let b = 0
  for (const byte of bytes.subarray(2, 74)) {
    a = (a + byte) & 255
    b = (b + a) & 255
  }
  bytes.set([a, b], 74)
  return valid ? bytes : undefined
}

const sourceUrl = (time: number) => {
  const year = new Date(time).getUTCFullYear()
  const day = String(Math.floor((time - Date.UTC(year, 0, 1)) / 86_400_000) + 1).padStart(3, '0')
  return `${SOURCE}/${year}/${day}/BRDC00WRD_S_${year}${day}0000_01D_MN.rnx.gz`
}

async function readSource(url: string, parser: RinexParser, fetcher: typeof fetch) {
  const response = await fetcher(url, { redirect: 'manual', signal: AbortSignal.timeout(FETCH_TIMEOUT) })
  if (!response.ok || !response.body) throw new Error(`Orbit source returned ${response.status}`)
  if (Number(response.headers.get('content-length') ?? 0) > MAX_COMPRESSED_BYTES) throw new Error('Orbit source is too large')
  const decoder = new TextDecoder()
  let rest = ''
  let size = 0
  for await (const chunk of response.body.pipeThrough(new DecompressionStream('gzip') as unknown as ReadableWritablePair<Uint8Array, Uint8Array>) as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength
    if (size > MAX_TEXT_BYTES) throw new Error('Orbit source is too large')
    const lines = (rest + decoder.decode(chunk, { stream: true })).split('\n')
    rest = lines.pop() ?? ''
    for (const line of lines) parser.line(line)
  }
  const tail = rest + decoder.decode()
  if (tail) parser.line(tail)
  return parser
}

export async function loadOrbits(now = Date.now(), fetcher: typeof fetch = fetch): Promise<Uint8Array> {
  const orbits = new Map<number, Orbit>()
  // The file of a new day starts almost empty. The file of the day before still has valid orbits.
  for (const time of [now, now - 86_400_000]) {
    if (orbits.size >= ENOUGH_SATELLITES) break
    try {
      const parser = await readSource(sourceUrl(time), new RinexParser(now), fetcher)
      for (const [satellite, orbit] of parser.orbits) if (!orbits.has(satellite)) orbits.set(satellite, orbit)
    } catch (error) {
      console.warn(error instanceof Error ? error.message : 'Orbit source failed')
    }
  }
  const messages = [...orbits.values()]
    .sort((a, b) => a.satellite - b.satellite)
    .map(orbitMessage)
    .filter((message) => message !== undefined)
  if (messages.length < MIN_SATELLITES) throw new Error('Too few current orbits')
  const result = new Uint8Array(messages.length * UBX_MGA_GPS_EPH_BYTES)
  messages.forEach((message, index) => {
    result.set(message, index * UBX_MGA_GPS_EPH_BYTES)
  })
  return result
}

let inflightOrbits: Promise<Response> | undefined

/** Public data without a device identity, so the service does not learn which device starts. */
export async function orbitsRequest(request: Request, env: Pick<Env, 'GNSS_RATE_LIMITER'>, load: () => Promise<Uint8Array> = loadOrbits) {
  if (request.method !== 'GET') return errorResponse('method_not_allowed', 'Method not allowed')
  const limited = await checkIpLimit(request, env.GNSS_RATE_LIMITER, 'gnss')
  if (limited) return limited

  const cache = (globalThis.caches as unknown as { default?: Cache } | undefined)?.default
  const key = new URL(GNSS_EPHEMERIS_PATH, request.url).href
  const cached = await cache?.match(key)
  if (cached) return cached

  const fetchFresh = async (): Promise<Response> => {
    let response: Response
    try {
      response = new Response((await load()) as BodyInit, { headers: { 'content-type': GNSS_EPHEMERIS_CONTENT_TYPE, 'cache-control': `public, max-age=${CACHE_SECONDS}` } })
    } catch (error) {
      console.error(error instanceof Error ? error.message : 'Orbits failed')
      // Cache failures briefly, so an outage does not send each device to the source.
      response = errorResponse('unavailable', 'Orbits are unavailable', { retryAfter: 600 }, { 'cache-control': `public, max-age=${FAILURE_CACHE_SECONDS}` })
    }
    await cache?.put(key, response.clone())
    return response
  }

  if (load !== loadOrbits) return fetchFresh()
  if (!inflightOrbits) {
    inflightOrbits = fetchFresh().finally(() => {
      inflightOrbits = undefined
    })
  }
  return (await inflightOrbits).clone()
}
