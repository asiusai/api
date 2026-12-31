import * as capnp from 'capnp-ts'
import { decompress } from 'fzstd'
import * as Log from './capnp/log.capnp.ts'

const ZSTD_MAGIC = [0x28, 0xb5, 0x2f, 0xfd]
const textDecoder = new TextDecoder()
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER)
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)
const HEX_BYTE = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'))
const INIT_DATA_WHICH = Log.Event_Which.INIT_DATA
const CAN_WHICH = Log.Event_Which.CAN
const SENDCAN_WHICH = Log.Event_Which.SENDCAN
const CAR_STATE_WHICH = Log.Event_Which.CAR_STATE
const SELFDRIVE_STATE_WHICH = Log.Event_Which.SELFDRIVE_STATE
const DEVICE_STATE_WHICH = Log.Event_Which.DEVICE_STATE
const ERROR_LOG_MESSAGE_WHICH = Log.Event_Which.ERROR_LOG_MESSAGE
const LOG_MESSAGE_WHICH = Log.Event_Which.LOG_MESSAGE
const ONROAD_EVENTS_WHICH = Log.Event_Which.ONROAD_EVENTS
const CAN_ADDR_STRIDE = 0x20000000

function bytesToHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.byteLength; i++) out += HEX_BYTE[bytes[i]]
  return out
}

type ProtoField = { method: string; camel: string }
type FallbackUnionField = { method: string; isMethod: string; camel: string }
type ProtoInfo = {
  isList: boolean
  hasWhich: boolean
  nonUnionFields: ProtoField[]
  unionByWhich: Map<number, ProtoField>
  fallbackUnionFields: FallbackUnionField[]
}
const PROTO_INFO = new WeakMap<object, ProtoInfo>()

function getProtoInfo(proto: object, ctor: Record<string, unknown> | undefined): ProtoInfo {
  let cached = PROTO_INFO.get(proto)
  if (cached) return cached
  const capnpMeta = ctor?._capnp as { displayName?: string } | undefined
  const isList = typeof capnpMeta?.displayName === 'string' && capnpMeta.displayName.startsWith('List')
  const hasWhich = typeof (proto as Record<string, unknown>).which === 'function'
  const nonUnionFields: ProtoField[] = []
  const unionByWhich = new Map<number, ProtoField>()
  const fallbackUnionFields: FallbackUnionField[] = []
  if (!isList) {
    for (const method of Object.getOwnPropertyNames(proto)) {
      if (!method.startsWith('get') || method.length <= 3) continue
      const rawName = method.slice(3)
      const camel = rawName[0].toLowerCase() + rawName.slice(1)
      if (!hasWhich) {
        nonUnionFields.push({ method, camel })
        continue
      }
      let capsName = ''
      let wasLower = false
      for (let i = 0; i < rawName.length; i++) {
        const ch = rawName[i]
        if (ch.toLowerCase() !== ch) {
          if (wasLower) capsName += '_'
          wasLower = false
        } else wasLower = true
        capsName += ch.toUpperCase()
      }
      const isMethod = `is${rawName}`
      const hasIs = typeof (proto as Record<string, unknown>)[isMethod] === 'function'
      const enumVal = ctor?.[capsName]
      if (typeof enumVal === 'number') {
        unionByWhich.set(enumVal, { method, camel })
      } else if (hasIs) {
        fallbackUnionFields.push({ method, isMethod, camel })
      } else {
        nonUnionFields.push({ method, camel })
      }
    }
  }
  cached = { isList, hasWhich, nonUnionFields, unionByWhich, fallbackUnionFields }
  PROTO_INFO.set(proto, cached)
  return cached
}

// Map Event union enum value -> camelCase openpilot service name (for example CAR_STATE -> carState).
const WHICH_TO_SERVICE = new Map<number, string>()
const SERVICE_TO_WHICH = new Map<string, number>()
const ENUM_RECORD = Log.Event_Which as unknown as Record<string, number | string>
for (const [key, value] of Object.entries(ENUM_RECORD)) {
  if (typeof value === 'number') {
    const camel = key
      .toLowerCase()
      .replace(/_([a-z0-9])/g, (_, ch: string) => ch.toUpperCase())
    WHICH_TO_SERVICE.set(value, camel)
    SERVICE_TO_WHICH.set(camel, value)
  }
}

const SERVICE_TO_GETTER = new Map<string, string>()
const WHICH_TO_GETTER = new Map<number, string>()
for (const [which, name] of WHICH_TO_SERVICE.entries()) {
  const getter = `get${name[0].toUpperCase()}${name.slice(1)}`
  SERVICE_TO_GETTER.set(name, getter)
  WHICH_TO_GETTER.set(which, getter)
}

function serviceNameFor(which: number): string {
  return WHICH_TO_SERVICE.get(which) ?? `unknown_${which}`
}

function maybeDecompress(bytes: Uint8Array): Uint8Array {
  if (bytes.length >= 4 && bytes[0] === ZSTD_MAGIC[0] && bytes[1] === ZSTD_MAGIC[1] && bytes[2] === ZSTD_MAGIC[2] && bytes[3] === ZSTD_MAGIC[3]) {
    return decompress(bytes)
  }
  return bytes
}

function capnpToPlain(value: any, depth = 0): unknown {
  if (value === null || value === undefined || typeof value !== 'object') return value
  if (depth > 8) return '[max-depth]'
  if (Array.isArray(value)) return value.map((item) => capnpToPlain(item, depth + 1))
  if (value instanceof capnp.Uint64) {
    const dv = value.toDataView() as DataView
    const n = value instanceof capnp.Int64 ? dv.getBigInt64(0, true) : dv.getBigUint64(0, true)
    return n >= MIN_SAFE_BIGINT && n <= MAX_SAFE_BIGINT ? Number(n) : n.toString()
  }
  if (value instanceof capnp.Data) {
    return bytesToHex(value.toUint8Array())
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
  const info = getProtoInfo(Object.getPrototypeOf(value), value.constructor as Record<string, unknown> | undefined)
  if (info.isList) {
    const len = value.getLength() as number
    const arr = new Array<unknown>(len)
    for (let i = 0; i < len; i++) arr[i] = capnpToPlain(value.get(i), depth + 1)
    return arr
  }
  const out: Record<string, unknown> = {}
  const nonUnion = info.nonUnionFields
  for (let i = 0; i < nonUnion.length; i++) {
    const field = nonUnion[i]
    try {
      out[field.camel] = capnpToPlain(value[field.method](), depth + 1)
    } catch {
      // Skip unreadable union/pointer fields.
    }
  }
  if (info.hasWhich) {
    const which = value.which() as number
    const active = info.unionByWhich.get(which)
    if (active) {
      try {
        out[active.camel] = capnpToPlain(value[active.method](), depth + 1)
      } catch {
        // Skip unreadable union/pointer fields.
      }
    } else if (info.fallbackUnionFields.length) {
      for (let i = 0; i < info.fallbackUnionFields.length; i++) {
        const field = info.fallbackUnionFields[i]
        if (!value[field.isMethod]()) continue
        try {
          out[field.camel] = capnpToPlain(value[field.method](), depth + 1)
        } catch {
          // Skip unreadable union/pointer fields.
        }
        break
      }
    }
  }
  return out
}

function readMonoNs(event: Log.Event): bigint {
  const dv = event.getLogMonoTime().toDataView() as DataView
  return dv.getBigUint64(0, true)
}

type FrameMatch = { offset: number; size: number; which: number; valid: boolean; monoNs: bigint }

type ScanResult = {
  totalEvents: number
  baseNs: bigint | null
  durationSeconds: number
  routeOffsetSec: number
  counts?: Map<number, number>
  seenWhich?: Set<number>
  matches?: FrameMatch[]
}

/** Single-pass raw Cap'n Proto wire header scanner. Reads Log.Event logMonoTime/which/valid directly without allocating capnp.Message on skipped frames. */
function scanLogFrames(
  bytes: Uint8Array,
  opts: { countAll?: boolean; trackSeen?: boolean; collectWhich?: Set<number> },
): ScanResult {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const len = bytes.byteLength
  const counts = opts.countAll ? new Map<number, number>() : undefined
  const seenWhich = opts.trackSeen ? new Set<number>() : undefined
  const collectWhich = opts.collectWhich
  const matches = collectWhich ? ([] as FrameMatch[]) : undefined
  let totalEvents = 0
  let initDataNs: bigint | null = null
  let firstNonInitNs: bigint | null = null
  let lastNonInitNs: bigint | null = null
  let anyFirstNs: bigint | null = null
  let anyLastNs: bigint | null = null

  let offset = 0
  while (offset < len) {
    const remaining = len - offset
    if (remaining < 8) break
    const segmentCount = view.getUint32(offset, true) + 1
    if (segmentCount < 1 || segmentCount > 512) break
    const paddedHeaderSize = (4 + segmentCount * 4 + 7) & ~7
    if (remaining < paddedHeaderSize) break
    const seg0Bytes = view.getUint32(offset + 4, true) * 8
    let totalBody = seg0Bytes
    for (let i = 1; i < segmentCount; i++) {
      totalBody += view.getUint32(offset + 4 + i * 4, true) * 8
    }
    const size = paddedHeaderSize + totalBody
    if (size > remaining) break

    let which: number
    let monoNs: bigint
    let valid: boolean
    const dataStart = offset + paddedHeaderSize
    let fastOk = false
    if (seg0Bytes >= 8) {
      const ptrLo = view.getUint32(dataStart, true)
      const ptrHi = view.getUint32(dataStart + 4, true)
      if ((ptrLo & 3) === 0 && (ptrLo !== 0 || ptrHi !== 0)) {
        const structData = dataStart + 8 + (ptrLo >> 2) * 8
        const dataWords = ptrHi & 0xffff
        if (structData >= dataStart && structData + dataWords * 8 <= dataStart + seg0Bytes) {
          monoNs = dataWords >= 1 ? view.getBigUint64(structData, true) : 0n
          which = dataWords >= 2 ? view.getUint16(structData + 8, true) : 0
          valid = dataWords >= 2 ? (bytes[structData + 10] & 1) === 0 : true
          fastOk = true
        }
      }
    }
    if (!fastOk) {
      try {
        const msg = new capnp.Message(bytes.subarray(offset, offset + size), false)
        const event = msg.getRoot(Log.Event)
        which = event.which()
        monoNs = readMonoNs(event)
        valid = event.getValid()
      } catch {
        break
      }
    }

    totalEvents++
    if (counts) counts.set(which!, (counts.get(which!) ?? 0) + 1)
    if (seenWhich) seenWhich.add(which!)
    if (anyFirstNs === null || monoNs! < anyFirstNs) anyFirstNs = monoNs!
    if (anyLastNs === null || monoNs! > anyLastNs) anyLastNs = monoNs!
    if (which! === INIT_DATA_WHICH) {
      if (initDataNs === null) initDataNs = monoNs!
    } else {
      if (firstNonInitNs === null || monoNs! < firstNonInitNs) firstNonInitNs = monoNs!
      if (lastNonInitNs === null || monoNs! > lastNonInitNs) lastNonInitNs = monoNs!
    }
    if (collectWhich?.has(which!)) {
      matches!.push({ offset, size, which: which!, valid: valid!, monoNs: monoNs! })
    }
    offset += size
  }

  const baseNs = firstNonInitNs ?? anyFirstNs
  const endNs = lastNonInitNs ?? anyLastNs
  const durationSeconds = baseNs !== null && endNs !== null && endNs >= baseNs ? Math.round((Number(endNs - baseNs) / 1e9) * 1000) / 1000 : 0
  const routeOffsetSec =
    initDataNs !== null && baseNs !== null && baseNs > initDataNs ? Math.round((Number(baseNs - initDataNs) / 1e9) * 1000) / 1000 : 0
  return { totalEvents, baseNs, durationSeconds, routeOffsetSec, counts, seenWhich, matches }
}

function extractEventPayload(event: Log.Event, which: number): unknown {
  const getter = WHICH_TO_GETTER.get(which)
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

function relativeSec(monoNs: bigint, baseNs: bigint, which: number): number {
  if (which === INIT_DATA_WHICH || monoNs <= baseNs) return 0
  return Number(monoNs - baseNs) / 1e9
}

export function listLogServices(rawBytes: Uint8Array) {
  const bytes = maybeDecompress(rawBytes)
  const { totalEvents, durationSeconds, routeOffsetSec, counts } = scanLogFrames(bytes, { countAll: true })
  const entries = [...counts!.entries()].sort(([, a], [, b]) => b - a)
  const services: Record<string, number> = {}
  for (let i = 0; i < entries.length; i++) {
    services[serviceNameFor(entries[i][0])] = entries[i][1]
  }
  return {
    totalEvents,
    durationSeconds,
    routeOffsetSec,
    services,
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
  const unknownServices: string[] = []
  const wantedWhich = new Set<number>()
  for (const name of options.services) {
    const which = SERVICE_TO_WHICH.get(name)
    if (which === undefined) unknownServices.push(name)
    else wantedWhich.add(which)
  }
  const matchedFields = new Set<string>()
  const limit = Math.max(1, Math.min(250, Math.floor(options.limit ?? 50)))
  const minIntervalSec = options.sampleHz && options.sampleHz > 0 ? 1 / options.sampleHz : 0
  const { baseNs, durationSeconds, routeOffsetSec, seenWhich, matches } = scanLogFrames(bytes, {
    trackSeen: true,
    collectWhich: wantedWhich,
  })
  const lastEmitted = new Map<number, number>()
  const records: { t: number; service: string; valid: boolean; data: unknown }[] = []
  let truncated = false
  let skippedEmptyCount = 0

  for (let i = 0; i < matches!.length; i++) {
    const frame = matches![i]
    const which = frame.which
    const t = baseNs !== null ? relativeSec(frame.monoNs, baseNs, which) : 0
    if (options.startSec !== undefined && t < options.startSec) continue
    if (options.endSec !== undefined && t > options.endSec) continue
    const checkEmptyOnroad = !options.includeEmpty && which === ONROAD_EVENTS_WHICH
    if (!checkEmptyOnroad) {
      if (minIntervalSec > 0) {
        const prev = lastEmitted.get(which)
        if (prev !== undefined && t - prev < minIntervalSec) continue
        lastEmitted.set(which, t)
      }
      if (records.length >= limit) {
        truncated = true
        break
      }
    }
    let event: Log.Event
    try {
      event = new capnp.Message(bytes.subarray(frame.offset, frame.offset + frame.size), false).getRoot(Log.Event)
    } catch {
      continue
    }
    let rawPayload = extractEventPayload(event, which)
    if (which === ERROR_LOG_MESSAGE_WHICH || which === LOG_MESSAGE_WHICH) {
      rawPayload = maybeParseJsonString(rawPayload)
    }
    if (checkEmptyOnroad) {
      if (Array.isArray(rawPayload) && rawPayload.length === 0) {
        skippedEmptyCount++
        continue
      }
      if (minIntervalSec > 0) {
        const prev = lastEmitted.get(which)
        if (prev !== undefined && t - prev < minIntervalSec) continue
        lastEmitted.set(which, t)
      }
      if (records.length >= limit) {
        truncated = true
        break
      }
    }
    const data = pickFields(rawPayload, options.fields, matchedFields)
    records.push({ t: Math.round(t * 1000) / 1000, service: serviceNameFor(which), valid: frame.valid, data })
  }

  const missingServices = options.services.filter((s) => {
    const which = SERVICE_TO_WHICH.get(s)
    return which !== undefined && !seenWhich!.has(which)
  })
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

const CAN_WHICH_SET = new Set<number>([CAN_WHICH, SENDCAN_WHICH])

export function queryCan(rawBytes: Uint8Array, options: QueryCanOptions = {}) {
  const bytes = maybeDecompress(rawBytes)
  const wantedAddresses = options.addresses?.length ? new Set(options.addresses) : undefined
  const limit = Math.max(1, Math.min(500, Math.floor(options.limit ?? 200)))
  const { baseNs, durationSeconds, routeOffsetSec, matches } = scanLogFrames(bytes, { collectWhich: CAN_WHICH_SET })
  const frames: { t: number; bus: number; address: number; addressHex: string; dataHex: string; length: number }[] = []
  const packedCounts = new Map<number, number>()
  let extraCounts: Map<string, number> | undefined
  let truncated = false

  for (let m = 0; m < matches!.length; m++) {
    const frame = matches![m]
    const t = baseNs !== null ? relativeSec(frame.monoNs, baseNs, frame.which) : 0
    if (options.startSec !== undefined && t < options.startSec) continue
    if (options.endSec !== undefined && t > options.endSec) continue
    let event: Log.Event
    try {
      event = new capnp.Message(bytes.subarray(frame.offset, frame.offset + frame.size), false).getRoot(Log.Event)
    } catch {
      continue
    }
    const list = frame.which === CAN_WHICH ? event.getCan() : event.getSendcan()
    const count = list.getLength()
    const roundedT = Math.round(t * 1000) / 1000
    for (let i = 0; i < count; i++) {
      const item = list.get(i)
      const bus = item.getSrc()
      const address = item.getAddress()
      if (options.bus !== undefined && bus !== options.bus) continue
      if (wantedAddresses && !wantedAddresses.has(address)) continue
      if (bus >= 0 && bus <= 0xffff && address >= 0 && address < CAN_ADDR_STRIDE) {
        const key = bus * CAN_ADDR_STRIDE + address
        packedCounts.set(key, (packedCounts.get(key) ?? 0) + 1)
      } else {
        extraCounts ??= new Map<string, number>()
        const key = `${bus}:0x${address.toString(16)}`
        extraCounts.set(key, (extraCounts.get(key) ?? 0) + 1)
      }
      if (frames.length < limit) {
        const data = item.getDat().toUint8Array()
        frames.push({
          t: roundedT,
          bus,
          address,
          addressHex: `0x${address.toString(16)}`,
          dataHex: bytesToHex(data),
          length: data.byteLength,
        })
      } else {
        truncated = true
      }
    }
  }

  const countEntries: [string, number][] = []
  for (const [packed, count] of packedCounts.entries()) {
    const bus = Math.floor(packed / CAN_ADDR_STRIDE)
    const address = packed - bus * CAN_ADDR_STRIDE
    countEntries.push([`${bus}:0x${address.toString(16)}`, count])
  }
  if (extraCounts) {
    for (const entry of extraCounts.entries()) countEntries.push(entry)
  }
  countEntries.sort(([, a], [, b]) => b - a)

  return {
    durationSeconds,
    routeOffsetSec,
    count: frames.length,
    truncated,
    addressCounts: Object.fromEntries(countEntries.slice(0, 100)),
    frames,
  }
}

const ANALYZE_WHICH_SET = new Set<number>([
  CAR_STATE_WHICH,
  SELFDRIVE_STATE_WHICH,
  DEVICE_STATE_WHICH,
  ERROR_LOG_MESSAGE_WHICH,
  LOG_MESSAGE_WHICH,
])

export function analyzeLogSegment(rawBytes: Uint8Array) {
  const bytes = maybeDecompress(rawBytes)
  const { baseNs, durationSeconds, routeOffsetSec, matches } = scanLogFrames(bytes, { collectWhich: ANALYZE_WHICH_SET })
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

  for (let m = 0; m < matches!.length; m++) {
    const frame = matches![m]
    const which = frame.which
    const t = Math.round((baseNs !== null ? relativeSec(frame.monoNs, baseNs, which) : 0) * 100) / 100
    let event: Log.Event
    try {
      event = new capnp.Message(bytes.subarray(frame.offset, frame.offset + frame.size), false).getRoot(Log.Event)
    } catch {
      continue
    }

    if (which === CAR_STATE_WHICH) {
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
    } else if (which === SELFDRIVE_STATE_WHICH) {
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
    } else if (which === DEVICE_STATE_WHICH) {
      const ds = event.getDeviceState()
      const maxTemp = ds.getMaxTempC()
      if (Number.isFinite(maxTemp) && maxTemp > maxTempC) maxTempC = maxTemp
      const mem = ds.getMemoryUsagePercent()
      if (Number.isFinite(mem) && mem > maxMemPct) maxMemPct = mem
      const cpus = ds.getCpuUsagePercent()
      const cpuLen = cpus.getLength()
      for (let i = 0; i < cpuLen; i++) {
        const c = cpus.get(i)
        if (Number.isFinite(c) && c > maxCpuPct) maxCpuPct = c
      }
    } else if (which === ERROR_LOG_MESSAGE_WHICH) {
      pushError(t, 'errorLogMessage', event.getErrorLogMessage())
    } else if (which === LOG_MESSAGE_WHICH) {
      const raw = event.getLogMessage()
      if (raw.includes('"levelnum":40') || raw.includes('"levelnum":50') || raw.includes('"levelname":"ERROR"') || raw.includes('"levelname":"CRITICAL"')) {
        pushError(t, 'logMessage', raw)
      }
    }
  }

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
