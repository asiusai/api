import * as capnp from 'capnp-ts'
import { decompress } from 'fzstd'
import * as Log from './capnp/log.capnp.ts'

const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd]
const textDecoder = new TextDecoder()

type ProtoField = { method: string; isMethod: string; capsName: string; camel: string }
const PROTO_FIELDS = new WeakMap<object, ProtoField[]>()

function getProtoFields(proto: object): ProtoField[] {
  let cached = PROTO_FIELDS.get(proto)
  if (cached) return cached
  cached = []
  for (const method of Object.getOwnPropertyNames(proto)) {
    if (!method.startsWith('get') || method.length <= 3) continue
    const rawName = method.slice(3)
    let capsName = ''
    let wasLower = false
    for (let i = 0; i < rawName.length; i++) {
      if (rawName[i].toLowerCase() !== rawName[i]) {
        if (wasLower) capsName += '_'
        wasLower = false
      } else wasLower = true
      capsName += rawName[i].toUpperCase()
    }
    cached.push({
      method,
      isMethod: `is${rawName}`,
      capsName,
      camel: rawName[0].toLowerCase() + rawName.slice(1),
    })
  }
  PROTO_FIELDS.set(proto, cached)
  return cached
}

// Map Event union enum value -> camelCase openpilot service name (for example CAR_STATE -> carState).
const WHICH_TO_SERVICE = new Map<number, string>()
const ENUM_RECORD = Log.Event_Which as unknown as Record<string, number | string>
for (const [key, value] of Object.entries(ENUM_RECORD)) {
  if (typeof value === 'number') {
    const camel = key
      .toLowerCase()
      .replace(/_([a-z0-9])/g, (_, ch: string) => ch.toUpperCase())
    WHICH_TO_SERVICE.set(value, camel)
  }
}

const SERVICE_TO_GETTER = new Map<string, string>()
for (const name of WHICH_TO_SERVICE.values()) {
  SERVICE_TO_GETTER.set(name, `get${name[0].toUpperCase()}${name.slice(1)}`)
}

function maybeDecompress(bytes: Uint8Array): Uint8Array {
  if (bytes.length >= 4 && bytes[0] === ZSTD_MAGIC[0] && bytes[1] === ZSTD_MAGIC[1] && bytes[2] === ZSTD_MAGIC[2] && bytes[3] === ZSTD_MAGIC[3]) {
    return decompress(bytes)
  }
  return bytes
}

function messageSize(view: DataView, offset: number): number | null {
  const remaining = view.byteLength - offset
  if (remaining < 8) return null
  const segmentCount = view.getUint32(offset, true) + 1
  if (segmentCount < 1 || segmentCount > 512) return null
  const headerSize = 4 + segmentCount * 4
  const paddedHeaderSize = headerSize + (headerSize % 8 === 0 ? 0 : 8 - (headerSize % 8))
  if (remaining < paddedHeaderSize) return null
  let totalBody = 0
  for (let i = 0; i < segmentCount; i++) {
    totalBody += view.getUint32(offset + 4 + i * 4, true) * 8
  }
  const total = paddedHeaderSize + totalBody
  return total <= remaining ? total : null
}

function capnpToPlain(value: any, depth = 0): unknown {
  if (value === null || value === undefined || typeof value !== 'object') return value
  if (depth > 8) return '[max-depth]'
  if (Array.isArray(value)) return value.map((item) => capnpToPlain(item, depth + 1))
  if (value instanceof capnp.Uint64) {
    const dv = value.toDataView() as DataView
    const n = value instanceof capnp.Int64 ? dv.getBigInt64(0, true) : dv.getBigUint64(0, true)
    return n >= BigInt(Number.MIN_SAFE_INTEGER) && n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n.toString()
  }
  if (value instanceof capnp.Data) {
    const bytes = value.toUint8Array()
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  }
  if (value.constructor === capnp.Pointer) {
    try {
      let arr = capnp.Data.fromPointer(value).toUint8Array()
      if (arr.byteLength > 0 && arr[arr.byteLength - 1] === 0) arr = arr.subarray(0, arr.byteLength - 1)
      return textDecoder.decode(arr)
    } catch {
      return undefined
    }
  }
  if (!value._capnp) return value
  if (String(value.constructor?._capnp?.displayName ?? '').startsWith('List')) {
    return value.toArray().map((item: unknown) => capnpToPlain(item, depth + 1))
  }
  const ctor = value.constructor
  const which = typeof value.which === 'function' ? value.which() : -1
  const out: Record<string, unknown> = {}
  const fields = getProtoFields(Object.getPrototypeOf(value))
  for (const field of fields) {
    const isField = value[field.isMethod]
    if (which !== -1 && typeof isField === 'function' && !isField.call(value)) continue
    if (which !== -1 && typeof isField !== 'function' && ctor?.[field.capsName] !== undefined && which !== ctor[field.capsName]) continue
    try {
      out[field.camel] = capnpToPlain(value[field.method](), depth + 1)
    } catch {
      // Skip unreadable union/pointer fields.
    }
  }
  return out
}

function readMonoNs(event: Log.Event): bigint {
  const dv = event.getLogMonoTime().toDataView() as DataView
  return dv.getBigUint64(0, true)
}

function iterateDecompressedEvents(bytes: Uint8Array, onEvent: (event: Log.Event, service: string, monoNs: bigint) => boolean | void) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  let offset = 0
  while (offset < bytes.byteLength) {
    const size = messageSize(view, offset)
    if (!size) break
    const slice = bytes.subarray(offset, offset + size)
    offset += size
    try {
      const msg = new capnp.Message(slice, false)
      const event = msg.getRoot(Log.Event)
      const service = WHICH_TO_SERVICE.get(event.which()) ?? `unknown_${event.which()}`
      const monoNs = readMonoNs(event)
      if (onEvent(event, service, monoNs) === false) break
    } catch {
      // Skip truncated/malformed trailing message.
      break
    }
  }
}

function extractEventPayload(event: Log.Event, service: string): unknown {
  const getter = SERVICE_TO_GETTER.get(service)
  if (!getter || typeof (event as unknown as Record<string, unknown>)[getter] !== 'function') return null
  return capnpToPlain((event as unknown as Record<string, () => unknown>)[getter]())
}

function readPath(record: Record<string, unknown>, path: string): { found: boolean; value: unknown } {
  if (path in record) return { found: true, value: record[path] }
  if (!path.includes('.')) return { found: false, value: undefined }
  let current: unknown = record
  for (const part of path.split('.')) {
    if (!current || typeof current !== 'object' || Array.isArray(current) || !(part in (current as Record<string, unknown>))) {
      return { found: false, value: undefined }
    }
    current = (current as Record<string, unknown>)[part]
  }
  return { found: true, value: current }
}

function pickFields(value: unknown, fields?: string[], matchedFields?: Set<string>): unknown {
  if (!fields || !fields.length || !value || typeof value !== 'object' || Array.isArray(value)) return value
  const record = value as Record<string, unknown>
  const out: Record<string, unknown> = {}
  for (const field of fields) {
    const res = readPath(record, field)
    if (res.found) {
      out[field] = res.value
      matchedFields?.add(field)
    }
  }
  return out
}

function maybeParseJsonString(value: unknown): unknown {
  if (typeof value !== 'string') return value
  const trimmed = value.trim()
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return value
  try {
    return JSON.parse(trimmed)
  } catch {
    return value
  }
}

function segmentTiming(bytes: Uint8Array) {
  let initDataNs: bigint | null = null
  let firstNonInitNs: bigint | null = null
  let lastNonInitNs: bigint | null = null
  let anyFirstNs: bigint | null = null
  let anyLastNs: bigint | null = null
  iterateDecompressedEvents(bytes, (_event, service, monoNs) => {
    if (anyFirstNs === null || monoNs < anyFirstNs) anyFirstNs = monoNs
    if (anyLastNs === null || monoNs > anyLastNs) anyLastNs = monoNs
    if (service === 'initData') {
      if (initDataNs === null) initDataNs = monoNs
      return
    }
    if (firstNonInitNs === null || monoNs < firstNonInitNs) firstNonInitNs = monoNs
    if (lastNonInitNs === null || monoNs > lastNonInitNs) lastNonInitNs = monoNs
  })
  const baseNs = firstNonInitNs ?? anyFirstNs
  const endNs = lastNonInitNs ?? anyLastNs
  const durationSeconds = baseNs !== null && endNs !== null && endNs >= baseNs ? Number(endNs - baseNs) / 1e9 : 0
  const routeOffsetSec =
    initDataNs !== null && baseNs !== null && baseNs > initDataNs ? Math.round((Number(baseNs - initDataNs) / 1e9) * 1000) / 1000 : 0
  return { baseNs, durationSeconds: Math.round(durationSeconds * 1000) / 1000, routeOffsetSec }
}

function relativeSec(monoNs: bigint, baseNs: bigint, service: string): number {
  if (service === 'initData' || monoNs <= baseNs) return 0
  return Number(monoNs - baseNs) / 1e9
}

export function listLogServices(rawBytes: Uint8Array) {
  const bytes = maybeDecompress(rawBytes)
  const counts: Record<string, number> = {}
  let totalEvents = 0
  let initDataNs: bigint | null = null
  let firstNonInitNs: bigint | null = null
  let lastNonInitNs: bigint | null = null
  let anyFirstNs: bigint | null = null
  let anyLastNs: bigint | null = null
  iterateDecompressedEvents(bytes, (_event, service, monoNs) => {
    totalEvents++
    counts[service] = (counts[service] ?? 0) + 1
    if (anyFirstNs === null || monoNs < anyFirstNs) anyFirstNs = monoNs
    if (anyLastNs === null || monoNs > anyLastNs) anyLastNs = monoNs
    if (service === 'initData') {
      if (initDataNs === null) initDataNs = monoNs
      return
    }
    if (firstNonInitNs === null || monoNs < firstNonInitNs) firstNonInitNs = monoNs
    if (lastNonInitNs === null || monoNs > lastNonInitNs) lastNonInitNs = monoNs
  })
  const baseNs = firstNonInitNs ?? anyFirstNs
  const endNs = lastNonInitNs ?? anyLastNs
  const durationSeconds = baseNs !== null && endNs !== null && endNs >= baseNs ? Math.round((Number(endNs - baseNs) / 1e9) * 1000) / 1000 : 0
  const routeOffsetSec =
    initDataNs !== null && baseNs !== null && baseNs > initDataNs ? Math.round((Number(baseNs - initDataNs) / 1e9) * 1000) / 1000 : 0
  return {
    totalEvents,
    durationSeconds,
    routeOffsetSec,
    services: Object.fromEntries(Object.entries(counts).sort(([, a], [, b]) => b - a)),
  }
}

export type QueryLogOptions = {
  services: string[]
  startSec?: number
  endSec?: number
  sampleHz?: number
  fields?: string[]
  limit?: number
  includeEmpty?: boolean
}

export function queryLog(rawBytes: Uint8Array, options: QueryLogOptions) {
  const bytes = maybeDecompress(rawBytes)
  const wanted = new Set(options.services)
  const unknownServices = options.services.filter((s) => !SERVICE_TO_GETTER.has(s))
  const seenServices = new Set<string>()
  const matchedFields = new Set<string>()
  const limit = Math.max(1, Math.min(250, Math.floor(options.limit ?? 50)))
  const minIntervalSec = options.sampleHz && options.sampleHz > 0 ? 1 / options.sampleHz : 0
  const { baseNs, durationSeconds, routeOffsetSec } = segmentTiming(bytes)
  const lastEmitted = new Map<string, number>()
  const records: { t: number; service: string; valid: boolean; data: unknown }[] = []
  let truncated = false
  let skippedEmptyCount = 0

  iterateDecompressedEvents(bytes, (event, service, monoNs) => {
    seenServices.add(service)
    if (!wanted.has(service)) return
    const t = baseNs !== null ? relativeSec(monoNs, baseNs, service) : 0
    if (options.startSec !== undefined && t < options.startSec) return
    if (options.endSec !== undefined && t > options.endSec) return
    let rawPayload = extractEventPayload(event, service)
    if (service === 'errorLogMessage' || service === 'logMessage') {
      rawPayload = maybeParseJsonString(rawPayload)
    }
    if (!options.includeEmpty && service === 'onroadEvents' && Array.isArray(rawPayload) && rawPayload.length === 0) {
      skippedEmptyCount++
      return
    }
    if (minIntervalSec > 0) {
      const prev = lastEmitted.get(service)
      if (prev !== undefined && t - prev < minIntervalSec) return
      lastEmitted.set(service, t)
    }
    if (records.length >= limit) {
      truncated = true
      return false
    }
    const data = pickFields(rawPayload, options.fields, matchedFields)
    records.push({ t: Math.round(t * 1000) / 1000, service, valid: event.getValid(), data })
  })

  const missingServices = options.services.filter((s) => !unknownServices.includes(s) && !seenServices.has(s))
  const missingFields =
    options.fields?.length && records.length > 0 ? options.fields.filter((f) => !matchedFields.has(f)) : []

  return {
    durationSeconds,
    routeOffsetSec,
    count: records.length,
    truncated,
    ...(skippedEmptyCount > 0 ? { skippedEmptyCount } : {}),
    ...(unknownServices.length ? { unknownServices } : {}),
    ...(missingServices.length ? { missingServices } : {}),
    ...(missingFields.length ? { missingFields } : {}),
    records,
  }
}

export type QueryCanOptions = {
  addresses?: number[]
  bus?: number
  startSec?: number
  endSec?: number
  limit?: number
}

export function queryCan(rawBytes: Uint8Array, options: QueryCanOptions = {}) {
  const bytes = maybeDecompress(rawBytes)
  const wantedAddresses = options.addresses?.length ? new Set(options.addresses) : undefined
  const limit = Math.max(1, Math.min(500, Math.floor(options.limit ?? 200)))
  const { baseNs, durationSeconds, routeOffsetSec } = segmentTiming(bytes)
  const frames: { t: number; bus: number; address: number; addressHex: string; dataHex: string; length: number }[] = []
  const addressCounts = new Map<string, number>()
  let truncated = false

  iterateDecompressedEvents(bytes, (event, service, monoNs) => {
    if (service !== 'can' && service !== 'sendcan') return
    const t = baseNs !== null ? relativeSec(monoNs, baseNs, service) : 0
    if (options.startSec !== undefined && t < options.startSec) return
    if (options.endSec !== undefined && t > options.endSec) return
    const list = service === 'can' ? event.getCan() : event.getSendcan()
    const count = list.getLength()
    for (let i = 0; i < count; i++) {
      const item = list.get(i)
      const bus = item.getSrc()
      const address = item.getAddress()
      if (options.bus !== undefined && bus !== options.bus) continue
      if (wantedAddresses && !wantedAddresses.has(address)) continue
      const key = `${bus}:0x${address.toString(16)}`
      addressCounts.set(key, (addressCounts.get(key) ?? 0) + 1)
      if (frames.length < limit) {
        const data = item.getDat().toUint8Array()
        frames.push({
          t: Math.round(t * 1000) / 1000,
          bus,
          address,
          addressHex: `0x${address.toString(16)}`,
          dataHex: Array.from(data, (b) => b.toString(16).padStart(2, '0')).join(''),
          length: data.byteLength,
        })
      } else {
        truncated = true
      }
    }
  })

  return {
    durationSeconds,
    routeOffsetSec,
    count: frames.length,
    truncated,
    addressCounts: Object.fromEntries([...addressCounts.entries()].sort(([, a], [, b]) => b - a).slice(0, 100)),
    frames,
  }
}

export function analyzeLogSegment(rawBytes: Uint8Array) {
  const bytes = maybeDecompress(rawBytes)
  const { baseNs, durationSeconds, routeOffsetSec } = segmentTiming(bytes)
  let speedMin = Infinity
  let speedMax = -Infinity
  let speedSum = 0
  let speedCount = 0
  let maxAbsTorque = 0
  let engagedSamples = 0
  let selfdriveSamples = 0
  let maxTempC = -Infinity
  let maxCpuPct = 0
  let maxMemPct = 0
  const alerts: { t: number; text1: string; text2: string; size?: unknown; status?: unknown }[] = []
  let lastAlertKey = ''
  const errors: { t: number; service: string; message: unknown; count?: number }[] = []
  const errorIndex = new Map<string, number>()
  const pushError = (t: number, service: string, raw: string) => {
    const parsed = maybeParseJsonString(raw)
    let compact: unknown
    let dedupeKey: string
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>
      const ctx = obj.ctx && typeof obj.ctx === 'object' && !Array.isArray(obj.ctx) ? (obj.ctx as Record<string, unknown>) : undefined
      const daemon = typeof ctx?.daemon === 'string' ? ctx.daemon : typeof obj.name === 'string' ? obj.name : undefined
      const msgVal = obj.msg ?? obj.message ?? obj.exc_info
      const msgStr = typeof msgVal === 'string' ? msgVal : msgVal !== undefined ? JSON.stringify(msgVal) : raw
      const trimmedMsg = msgStr.slice(0, 300)
      compact = {
        ...(daemon ? { daemon } : {}),
        ...(typeof obj.levelname === 'string' ? { level: obj.levelname } : {}),
        msg: trimmedMsg,
      }
      dedupeKey = `${service}|${daemon ?? ''}|${trimmedMsg}`
    } else {
      const trimmed = raw.slice(0, 300)
      compact = trimmed
      dedupeKey = `${service}|${trimmed}`
    }
    const existing = errorIndex.get(dedupeKey)
    if (existing !== undefined) {
      errors[existing].count = (errors[existing].count ?? 1) + 1
      return
    }
    if (errors.length < 30) {
      errorIndex.set(dedupeKey, errors.length)
      errors.push({ t, service, message: compact })
    }
  }
  let prevEnabled: boolean | null = null
  const transitions: { t: number; enabled: boolean }[] = []

  iterateDecompressedEvents(bytes, (event, service, monoNs) => {
    const t = Math.round((baseNs !== null ? relativeSec(monoNs, baseNs, service) : 0) * 100) / 100

    if (service === 'carState') {
      const cs = event.getCarState()
      const v = cs.getVEgo()
      if (Number.isFinite(v)) {
        if (v < speedMin) speedMin = v
        if (v > speedMax) speedMax = v
        speedSum += v
        speedCount++
      }
      const tq = Math.abs(cs.getSteeringTorque())
      if (Number.isFinite(tq) && tq > maxAbsTorque) maxAbsTorque = tq
    } else if (service === 'selfdriveState') {
      const sd = event.getSelfdriveState()
      const enabled = sd.getEnabled()
      selfdriveSamples++
      if (enabled) engagedSamples++
      if (prevEnabled !== null && enabled !== prevEnabled && transitions.length < 40) {
        transitions.push({ t, enabled })
      }
      prevEnabled = enabled
      const t1 = sd.getAlertText1()
      const t2 = sd.getAlertText2()
      const key = `${t1}|${t2}`
      if ((t1 || t2) && key !== lastAlertKey && alerts.length < 40) {
        alerts.push({ t, text1: t1, text2: t2, size: sd.getAlertSize(), status: sd.getAlertStatus() })
      }
      lastAlertKey = key
    } else if (service === 'deviceState') {
      const ds = event.getDeviceState()
      const maxTemp = ds.getMaxTempC()
      if (Number.isFinite(maxTemp) && maxTemp > maxTempC) maxTempC = maxTemp
      const mem = ds.getMemoryUsagePercent()
      if (Number.isFinite(mem) && mem > maxMemPct) maxMemPct = mem
      const cpus = ds.getCpuUsagePercent().toArray()
      for (const c of cpus) if (Number.isFinite(c) && c > maxCpuPct) maxCpuPct = c
    } else if (service === 'errorLogMessage') {
      pushError(t, service, event.getErrorLogMessage())
    } else if (service === 'logMessage') {
      const raw = event.getLogMessage()
      if (raw.includes('"levelnum":40') || raw.includes('"levelnum":50') || raw.includes('"levelname":"ERROR"') || raw.includes('"levelname":"CRITICAL"')) {
        pushError(t, service, raw)
      }
    }
  })

  return {
    durationSeconds: round2(durationSeconds),
    routeOffsetSec: round2(routeOffsetSec),
    speedMps: speedCount ? { min: round2(speedMin), avg: round2(speedSum / speedCount), max: round2(speedMax) } : null,
    engagedFraction: selfdriveSamples ? round2(engagedSamples / selfdriveSamples) : null,
    engagementTransitions: transitions,
    maxAbsSteeringTorque: round2(maxAbsTorque),
    maxTempC: Number.isFinite(maxTempC) ? round2(maxTempC) : null,
    maxCpuUsagePct: round2(maxCpuPct),
    maxMemoryUsagePct: round2(maxMemPct),
    alerts,
    errors,
  }
}

const round2 = (n: number) => Math.round(n * 100) / 100
