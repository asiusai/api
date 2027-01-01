import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { z } from 'zod'
import { readLimitedBody } from '../body.ts'
import type { RateLimiter } from '../ip-limit.ts'
import { AgentDeviceClient, DeviceRpcError, durableObjectRelayConnector, RelayConnectError, type RelaySocketConnector } from './device-client.ts'
import { mcpLandingPage } from './landing.ts'
import { AgentStorageClient, resolveStorageOrigin, type FetchLike } from './storage-client.ts'
import { decodeAgentToken, deriveAgentIdentity, wipeAgentIdentity, type AgentIdentity, type AgentTokenPayload } from './token.ts'

let logParserPromise: Promise<typeof import('./log-parser.ts')> | undefined
const getLogParser = () => (logParserPromise ??= import('./log-parser.ts'))

export type McpEnv = {
  PEERS: DurableObjectNamespace
  REGISTRY: DurableObjectNamespace
  MCP_LIMITER?: RateLimiter
}

export type McpDependencies = {
  relayConnector?: (payload: AgentTokenPayload, clientIp: string) => RelaySocketConnector
  fetchImpl?: FetchLike
}

const SUPPORTED_PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'] as const

type ToolAnnotations = {
  title?: string
  readOnlyHint?: boolean
  destructiveHint?: boolean
  idempotentHint?: boolean
  openWorldHint?: boolean
}

type ToolRequirement = 'storage' | 'read' | 'write'

type ToolDefinition = {
  name: string
  description: string
  requirement: ToolRequirement
  annotations: ToolAnnotations
  inputSchema: Record<string, unknown>
  handler: (args: Record<string, unknown>, ctx: ToolContext) => Promise<unknown>
}

type ToolContext = {
  payload: AgentTokenPayload
  env: McpEnv
  clientIp: string
  requestOrigin: string
  deps: McpDependencies
  withDevice: <T>(fn: (client: AgentDeviceClient) => Promise<T>) => Promise<T>
  withStorage: <T>(fn: (storage: AgentStorageClient) => Promise<T>) => Promise<T>
}

function originOf(request: Request): string {
  const url = new URL(request.url)
  return `${url.protocol}//${url.host}`
}

function unauthorized(request: Request, detail = 'Authorization required'): Response {
  const origin = originOf(request)
  return Response.json(
    { error: 'unauthorized', message: detail },
    {
      status: 401,
      headers: {
        'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource", scope="storage read write"`,
        'cache-control': 'no-store',
      },
    },
  )
}

function jsonRpcResult(id: unknown, result: unknown) {
  return { jsonrpc: '2.0', id, result }
}

function jsonRpcError(id: unknown, code: number, message: string) {
  return { jsonrpc: '2.0', id, error: { code, message } }
}

const READABLE_VAMOS_SETTINGS = ['DeviceName', 'SshEnabled', 'ApiHost', 'GithubUsername', 'PhysicalPasswordLogin', 'AppTerminalEnabled'] as const
const WRITABLE_VAMOS_SETTINGS = ['SshEnabled', 'PhysicalPasswordLogin', 'ApiHost'] as const
const MAX_SINGLE_CALL_BYTES = 131072
const DEFAULT_CMD_OUTPUT_BYTES = 32768

function formatZodError(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      if (issue.code === 'unrecognized_keys' && 'keys' in issue && Array.isArray(issue.keys)) {
        return `Unrecognized argument(s): ${issue.keys.join(', ')}`
      }
      const path = issue.path.length ? `${issue.path.join('.')}: ` : ''
      return `${path}${issue.message}`
    })
    .join('; ')
}

function cleanParamError(error: DeviceRpcError): string {
  const msg = error.message.trim()
  const bytesMatch = /^b'([^']+)'$/.exec(msg)
  if (bytesMatch) return `Unknown parameter '${bytesMatch[1]}'`
  const typeMatch = /Type mismatch while writing param b'([^']+)':\s*proposed_type=<class '([^']+)'>\s*expected_type=<ParamKeyType\.([^:>]+)(?::\s*\d+)?>/i.exec(msg)
  if (typeMatch) return `Invalid type for parameter '${typeMatch[1]}': got ${typeMatch[2]}, expected ${typeMatch[3]}`
  return `Device error (${error.code}): ${msg || 'Request failed'}`
}

const MAX_MCP_BODY_BYTES = 256 * 1024
const ANALYZE_CONCURRENCY = 2
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

async function mapLimit<T, R>(items: T[], limit: number, run: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const idx = next++
      results[idx] = await run(items[idx])
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker))
  return results
}

function compactRouteSummary(summary: unknown): Record<string, unknown> | null {
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return null
  const s = summary as Record<string, unknown>
  const out: Record<string, unknown> = {}
  for (const key of ['program', 'status', 'startTime', 'timeEstimated', 'endTime', 'durationSeconds', 'sizeBytes', 'bounds']) {
    if (key in s) out[key] = s[key]
  }
  const data = s.data && typeof s.data === 'object' && !Array.isArray(s.data) ? (s.data as Record<string, unknown>) : s
  for (const key of ['distanceMeters', 'engagedSeconds', 'info', 'car', 'carFingerprint', 'git', 'version', 'platform', 'segments', 'segmentCount', 'startLocation', 'endLocation', 'startCoord', 'endCoord']) {
    if (key in data && !(key in out)) out[key] = data[key]
  }
  if (Array.isArray(data.alerts)) out.alertsCount = data.alerts.length
  if (Array.isArray(data.events)) out.eventsCount = data.events.length
  if (Array.isArray(data.coords)) out.coordsCount = data.coords.length
  if (Array.isArray(s.files)) out.deviceFileCount = s.files.length
  return out
}

function stripCoords(summary: unknown): unknown {
  if (!summary || typeof summary !== 'object' || Array.isArray(summary)) return summary
  const copy = { ...(summary as Record<string, unknown>) }
  delete copy.coords
  delete copy.files
  if (copy.data && typeof copy.data === 'object' && !Array.isArray(copy.data)) {
    const dataCopy = { ...(copy.data as Record<string, unknown>) }
    if (Array.isArray(dataCopy.coords)) {
      dataCopy.coordsCount = dataCopy.coords.length
      delete dataCopy.coords
    }
    copy.data = dataCopy
  }
  return copy
}

function availableLogTypes(files: { file: string }[], segment: number): ('qlog' | 'rlog')[] {
  const types: ('qlog' | 'rlog')[] = []
  if (files.some((f) => f.file === `${segment}/qlog.zst` || f.file === `${segment}/qlog`)) types.push('qlog')
  if (files.some((f) => f.file === `${segment}/rlog.zst` || f.file === `${segment}/rlog`)) types.push('rlog')
  return types
}

async function resolveLogFile(storage: AgentStorageClient, routeId: string, segment: number, logType?: string) {
  const files = await storage.listRouteFiles(routeId)
  const candidates =
    logType === 'rlog'
      ? [`${segment}/rlog.zst`, `${segment}/rlog`]
      : logType === 'qlog'
        ? [`${segment}/qlog.zst`, `${segment}/qlog`]
        : [`${segment}/rlog.zst`, `${segment}/rlog`, `${segment}/qlog.zst`, `${segment}/qlog`]
  const match = candidates.map((path) => files.find((file) => file.file === path)).find((f) => f !== undefined)
  if (!match) {
    const avail = availableLogTypes(files, segment)
    const hint = avail.length ? ` Available uploaded log types for segment ${segment}: ${avail.join(', ')}.` : ''
    throw new Error(`No ${logType ?? 'qlog/rlog'} uploaded for route ${routeId} segment ${segment}.${hint} Use request_route_upload if full logs are on the device.`)
  }
  return { file: match.file, entry: match, files, available: availableLogTypes(files, segment) }
}

const LIST_ROUTES_ARGS = z.object({ limit: z.number().int().min(1).max(50).optional(), cursor: z.string().max(256).optional() }).strict()
const GET_ROUTE_ARGS = z.object({ route_id: z.string().min(1).max(64) }).strict()
const LIST_LOG_SERVICES_ARGS = z
  .object({ route_id: z.string().min(1).max(64), segment: z.number().int().min(0), log_type: z.enum(['qlog', 'rlog']).optional() })
  .strict()
const QUERY_LOG_ARGS = z
  .object({
    route_id: z.string().min(1).max(64),
    segment: z.number().int().min(0),
    services: z.array(z.string().min(1).max(64)).min(1).max(8),
    log_type: z.enum(['qlog', 'rlog']).optional(),
    start_sec: z.number().min(0).optional(),
    end_sec: z.number().min(0).optional(),
    sample_hz: z.number().positive().optional(),
    fields: z.array(z.string().min(1).max(64)).max(32).optional(),
    limit: z.number().int().min(1).max(250).optional(),
    include_empty: z.boolean().optional(),
  })
  .strict()
const ANALYZE_ROUTE_ARGS = z
  .object({ route_id: z.string().min(1).max(64), segments: z.array(z.number().int().min(0)).min(1).max(10).optional() })
  .strict()
const QUERY_CAN_ARGS = z
  .object({
    route_id: z.string().min(1).max(64),
    segment: z.number().int().min(0),
    addresses: z.array(z.number().int().min(0)).max(64).optional(),
    bus: z.number().int().min(0).optional(),
    log_type: z.enum(['qlog', 'rlog']).optional(),
    start_sec: z.number().min(0).optional(),
    end_sec: z.number().min(0).optional(),
    limit: z.number().int().min(1).max(500).optional(),
  })
  .strict()
const EMPTY_ARGS = z.object({}).strict()
const GET_PARAMS_ARGS = z.object({ names: z.array(z.string().min(1)).min(1).max(256).optional(), include_null: z.boolean().optional() }).strict()
const GET_SETTINGS_ARGS = z.object({ names: z.array(z.string().min(1)).min(1).optional() }).strict()
const GET_NETWORK_STATE_ARGS = z.object({ scan: z.boolean().optional(), all_networks: z.boolean().optional() }).strict()
const GET_CEREAL_MESSAGE_ARGS = z.object({ service: z.string().min(1).max(64), timeout_ms: z.number().int().min(100).max(10000).optional() }).strict()
const SET_NAVIGATION_ARGS = z
  .object({
    destination: z
      .object({
        latitude: z.number().min(-90).max(90),
        longitude: z.number().min(-180).max(180),
        name: z.string().min(1).max(256),
        address: z.string().max(1024),
      })
      .strict()
      .nullable(),
  })
  .strict()
const REQUEST_ROUTE_UPLOAD_ARGS = z.object({ paths: z.array(z.string().min(1).max(256)).min(1).max(256) }).strict()
const SET_PARAMS_ARGS = z.object({ params: z.record(z.string().min(1), z.unknown()) }).strict()
const SET_SETTINGS_ARGS = z.object({ settings: z.record(z.string().min(1), z.unknown()) }).strict()
const LIST_FILES_ARGS = z
  .object({ path: z.string().min(1), max_entries: z.number().int().min(1).max(1000).optional(), offset: z.number().int().min(0).optional() })
  .strict()
const READ_FILE_ARGS = z
  .object({
    path: z.string().min(1),
    start_line: z.number().int().min(1).optional(),
    end_line: z.number().int().min(1).optional(),
    max_bytes: z.number().int().min(1024).max(MAX_SINGLE_CALL_BYTES).optional(),
  })
  .strict()
const WRITE_FILE_ARGS = z.object({ path: z.string().min(1), content: z.string() }).strict()
const EDIT_FILE_ARGS = z
  .object({ path: z.string().min(1), old_text: z.string().min(1), new_text: z.string(), replace_all: z.boolean().optional() })
  .strict()
const SEARCH_FILES_ARGS = z.object({ path: z.string().min(1), query: z.string().min(1), max_matches: z.number().int().min(1).max(200).optional() }).strict()
const RUN_COMMAND_ARGS = z
  .object({
    command: z.string().min(1),
    cwd: z.string().min(1).optional(),
    timeout_ms: z.number().int().min(100).max(120000).optional(),
    max_output_bytes: z.number().int().min(1024).max(MAX_SINGLE_CALL_BYTES).optional(),
  })
  .strict()
const START_COMMAND_ARGS = z.object({ command: z.string().min(1), cwd: z.string().min(1).optional() }).strict()
const POLL_COMMAND_ARGS = z.object({ session_id: z.string().min(1), max_bytes: z.number().int().min(1024).max(MAX_SINGLE_CALL_BYTES).optional() }).strict()
const STOP_COMMAND_ARGS = z.object({ session_id: z.string().min(1) }).strict()

const TOOLS: ToolDefinition[] = [
  // --- Storage / Routes / Log parsing ---
  {
    name: 'list_routes',
    description: 'List recorded driving routes from storage (newest first), with compact decrypted summaries (duration, distance, car, branch, counts). Use get_route for full coordinates, timeline, and file lists. Works offline.',
    requirement: 'storage',
    annotations: { title: 'List routes', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Number of routes to return (default 10, max 50).' },
        cursor: { type: 'string', maxLength: 256, description: 'Pagination cursor from a previous list_routes response.' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = LIST_ROUTES_ARGS.parse(args)
      const listed = await ctx.withStorage((s) => s.listRoutes(parsed.limit ?? 10, parsed.cursor))
      return {
        cursor: listed.cursor,
        routes: listed.routes.map((route) => ({
          recordingId: route.recordingId,
          createdAt: route.createdAt,
          updatedAt: route.updatedAt,
          encrypted: route.encrypted,
          summary: compactRouteSummary(route.summary),
        })),
      }
    },
  },
  {
    name: 'get_route',
    description: 'Get full decrypted summary, timeline events, car/software info, and uploaded files list for one route. Works offline.',
    requirement: 'storage',
    annotations: { title: 'Get route details', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['route_id'],
      properties: {
        route_id: { type: 'string', minLength: 1, maxLength: 64, description: 'Recording/route ID from list_routes.' },
      },
    },
    handler: async (args, ctx) => {
      const { route_id } = GET_ROUTE_ARGS.parse(args)
      return await ctx.withStorage(async (s) => {
        const [summary, files] = await Promise.all([s.getRouteSummary(route_id), s.listRouteFiles(route_id)])
        return { ...summary, uploadedFiles: files.map((f) => ({ file: f.file, size: f.plaintextLength, uploadedAt: f.uploadedAt })) }
      })
    },
  },
  {
    name: 'list_log_services',
    description: "Parse a route segment Cap'n Proto log (qlog or rlog) and list available cereal service names with message counts, segment duration, and available uploaded log types.",
    requirement: 'storage',
    annotations: { title: 'List log services', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['route_id', 'segment'],
      properties: {
        route_id: { type: 'string', minLength: 1, maxLength: 64, description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index (each segment is ~60 seconds).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Log resolution to parse (defaults to rlog if uploaded, else qlog).' },
      },
    },
    handler: async (args, ctx) => {
      const { route_id, segment, log_type } = LIST_LOG_SERVICES_ARGS.parse(args)
      return await ctx.withStorage(async (s) => {
        const [{ file, entry, available }, { listLogServices }] = await Promise.all([resolveLogFile(s, route_id, segment, log_type), getLogParser()])
        const bytes = await s.downloadFile(route_id, file, entry)
        return { route_id, segment, file, availableLogTypes: available, ...listLogServices(bytes) }
      })
    },
  },
  {
    name: 'query_log',
    description: 'Parse and query specific openpilot cereal services (for example carState, controlsState, selfdriveState, longitudinalPlan, onroadEvents, deviceState, logMessage, errorLogMessage) from a route segment log. Timestamps t, start_sec, and end_sec are relative to segment start (0..60s). Supports dot-path fields (for example wheelSpeeds.fl).',
    requirement: 'storage',
    annotations: { title: 'Query route log', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['route_id', 'segment', 'services'],
      properties: {
        route_id: { type: 'string', minLength: 1, maxLength: 64, description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index.' },
        services: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 64 }, minItems: 1, maxItems: 8, description: 'Cereal service names to extract (camelCase, e.g. ["carState", "selfdriveState"]).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Prefer qlog or rlog (defaults to rlog if uploaded, else qlog).' },
        start_sec: { type: 'number', minimum: 0, description: 'Start time in seconds relative to segment start.' },
        end_sec: { type: 'number', minimum: 0, description: 'End time in seconds relative to segment start.' },
        sample_hz: { type: 'number', exclusiveMinimum: 0, description: 'Downsample each service to at most this frequency in Hz (for example 1 or 2).' },
        fields: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 64 }, maxItems: 32, description: 'Optional subset of fields (supports dot paths like "wheelSpeeds.fl") to keep from each message.' },
        limit: { type: 'integer', minimum: 1, maximum: 250, description: 'Max records to return (default 50, max 250).' },
        include_empty: { type: 'boolean', description: 'Include empty onroadEvents arrays (default false).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = QUERY_LOG_ARGS.parse(args)
      return await ctx.withStorage(async (s) => {
        const [{ file, entry }, { queryLog }] = await Promise.all([resolveLogFile(s, parsed.route_id, parsed.segment, parsed.log_type), getLogParser()])
        const bytes = await s.downloadFile(parsed.route_id, file, entry)
        return {
          route_id: parsed.route_id,
          segment: parsed.segment,
          file,
          ...queryLog(bytes, {
            services: parsed.services,
            startSec: parsed.start_sec,
            endSec: parsed.end_sec,
            sampleHz: parsed.sample_hz,
            fields: parsed.fields,
            limit: parsed.limit,
            includeEmpty: parsed.include_empty,
          }),
        }
      })
    },
  },
  {
    name: 'analyze_route',
    description: 'Analyze a route across its uploaded qlogs and compact summary: speed, engagement transitions, steering torque peaks, alerts, CPU/thermal peaks, and error logs.',
    requirement: 'storage',
    annotations: { title: 'Analyze route', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['route_id'],
      properties: {
        route_id: { type: 'string', minLength: 1, maxLength: 64, description: 'Route ID.' },
        segments: { type: 'array', items: { type: 'integer', minimum: 0 }, minItems: 1, maxItems: 10, description: 'Specific uploaded segment indices to analyze (defaults to first 5 uploaded segments).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = ANALYZE_ROUTE_ARGS.parse(args)
      return await ctx.withStorage(async (s) => {
        const [summary, files] = await Promise.all([s.getRouteSummary(parsed.route_id), s.listRouteFiles(parsed.route_id)])
        const qlogs = files
          .filter((f) => /^\d+\/qlog(\.zst)?$/.test(f.file))
          .map((f) => ({ segment: Number(f.file.split('/')[0]), file: f.file, entry: f }))
          .sort((a, b) => a.segment - b.segment)
        const availableSegments = qlogs.map((q) => q.segment)
        const missingSegments = parsed.segments ? parsed.segments.filter((seg) => !availableSegments.includes(seg)) : []
        const selected = parsed.segments ? qlogs.filter((q) => parsed.segments!.includes(q.segment)) : qlogs.slice(0, 5)
        if (parsed.segments && selected.length === 0) {
          throw new Error(`Requested segment(s) [${parsed.segments.join(', ')}] not uploaded for route ${parsed.route_id}. Available uploaded qlog segments: [${availableSegments.join(', ')}].`)
        }
        const [presigned, { analyzeLogSegment }] = await Promise.all([s.presignFiles(parsed.route_id, selected.map((q) => q.file)), getLogParser()])
        const segmentAnalyses = await mapLimit(selected, ANALYZE_CONCURRENCY, async (q) => {
          const objectPath = `recordings/${parsed.route_id}/files/${q.file}`
          const bytes = await s.downloadFile(parsed.route_id, q.file, q.entry, presigned.get(objectPath))
          return { segment: q.segment, file: q.file, ...analyzeLogSegment(bytes) }
        })
        return {
          route_id: parsed.route_id,
          totalUploadedQlogs: qlogs.length,
          analyzedSegments: segmentAnalyses.length,
          ...(missingSegments.length ? { missingSegments, availableSegments } : {}),
          summary: stripCoords(summary.summary),
          segments: segmentAnalyses,
        }
      })
    },
  },
  {
    name: 'query_can',
    description: 'Extract CAN frames (can/sendcan) from a route segment log, filtered by bus, CAN address, and segment-relative time window. Note: qlog omits most CAN traffic; full CAN requires rlog.',
    requirement: 'storage',
    annotations: { title: 'Query CAN frames', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['route_id', 'segment'],
      properties: {
        route_id: { type: 'string', minLength: 1, maxLength: 64, description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index.' },
        addresses: { type: 'array', items: { type: 'integer', minimum: 0 }, maxItems: 64, description: 'Optional decimal CAN message addresses to include.' },
        bus: { type: 'integer', minimum: 0, description: 'Optional CAN bus index (0, 1, 2, ...).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Log file to parse (defaults to rlog if uploaded, else qlog).' },
        start_sec: { type: 'number', minimum: 0, description: 'Start time in seconds relative to segment start.' },
        end_sec: { type: 'number', minimum: 0, description: 'End time in seconds relative to segment start.' },
        limit: { type: 'integer', minimum: 1, maximum: 500, description: 'Max frames to return (default 200, max 500).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = QUERY_CAN_ARGS.parse(args)
      return await ctx.withStorage(async (s) => {
        const [{ file, entry, available }, { queryCan }] = await Promise.all([resolveLogFile(s, parsed.route_id, parsed.segment, parsed.log_type), getLogParser()])
        const bytes = await s.downloadFile(parsed.route_id, file, entry)
        const result = queryCan(bytes, {
          addresses: parsed.addresses,
          bus: parsed.bus,
          startSec: parsed.start_sec,
          endSec: parsed.end_sec,
          limit: parsed.limit,
        })
        const note =
          result.count === 0 && file.includes('/qlog') && !available.includes('rlog')
            ? `No CAN frames in ${file} (qlog omits full CAN traffic). No rlog is uploaded for segment ${parsed.segment}; call request_route_upload with ["${parsed.route_id}--${parsed.segment}/rlog.zst"] if the device still has it.`
            : undefined
        return {
          route_id: parsed.route_id,
          segment: parsed.segment,
          file,
          availableLogTypes: available,
          ...(note ? { note } : {}),
          ...result,
        }
      })
    },
  },

  // --- Live device read + navigation ---
  {
    name: 'get_device_state',
    description: 'Get the current live state and capabilities of the online device (OS/stack version, busy lock, car, GPS, thermal/battery, openpilot state, offroad alerts, settings).',
    requirement: 'read',
    annotations: { title: 'Get device live state', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    handler: async (args, ctx) => {
      EMPTY_ARGS.parse(args)
      return await ctx.withDevice(async (device) => {
        let liveStateError: string | undefined
        const [capabilities, liveState] = await Promise.all([
          device.call('getCapabilities'),
          device.getLiveState(3_000).catch((err) => {
            liveStateError = err instanceof Error ? err.message : String(err)
            return null
          }),
        ])
        return { device: ctx.payload.device, capabilities, liveState, ...(liveStateError ? { liveStateError } : {}) }
      })
    },
  },
  {
    name: 'get_params',
    description: 'Read openpilot parameters from the online device. Pass names to read specific params. When names is omitted, returns all non-null readable params (truncating GitDiff over 2 KB; pass names:["GitDiff"] for the full diff or include_null:true to include unset params).',
    requirement: 'read',
    annotations: { title: 'Get openpilot params', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        names: { type: 'array', items: { type: 'string', minLength: 1 }, minItems: 1, maxItems: 256, description: 'Optional list of parameter names to read.' },
        include_null: { type: 'boolean', description: 'When names is omitted, include null/unset parameters (default false).' },
      },
    },
    handler: async (args, ctx) => {
      const { names, include_null } = GET_PARAMS_ARGS.parse(args)
      try {
        const result = (await ctx.withDevice((d) => d.call<Record<string, unknown>>('getParams', names ? { names } : {}))) ?? {}
        if (names) return result
        const out: Record<string, unknown> = {}
        let omittedNullCount = 0
        for (const [k, v] of Object.entries(result)) {
          if (v === null && !include_null) {
            omittedNullCount++
            continue
          }
          if (k === 'GitDiff' && typeof v === 'string' && v.length > 2048) {
            out[k] = `${v.slice(0, 2048)}\n... [truncated ${v.length - 2048} bytes; call get_params with names:["GitDiff"] for full diff]`
            continue
          }
          out[k] = v
        }
        return omittedNullCount > 0 ? { params: out, omittedNullCount } : out
      } catch (error) {
        if (error instanceof DeviceRpcError) throw new Error(cleanParamError(error))
        throw error
      }
    },
  },
  {
    name: 'get_settings',
    description: `Read VamOS device settings (${READABLE_VAMOS_SETTINGS.join(', ')}).`,
    requirement: 'read',
    annotations: { title: 'Get device settings', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        names: { type: 'array', items: { type: 'string', enum: [...READABLE_VAMOS_SETTINGS] }, minItems: 1, description: 'Optional subset of VamOS setting names.' },
      },
    },
    handler: async (args, ctx) => {
      const { names } = GET_SETTINGS_ARGS.parse(args)
      if (names) {
        const bad = names.filter((n) => !(READABLE_VAMOS_SETTINGS as readonly string[]).includes(n))
        if (bad.length) throw new Error(`Unknown VamOS setting(s): ${bad.join(', ')}. Valid readable settings: ${READABLE_VAMOS_SETTINGS.join(', ')}.`)
      }
      return await ctx.withDevice((d) => d.call('getSettings', names ? { names } : {}))
    },
  },
  {
    name: 'get_network_state',
    description: 'Read the device network status, local IP addresses, Wi-Fi connection, and nearby Wi-Fi networks (top 15 by signal by default).',
    requirement: 'read',
    annotations: { title: 'Get network state', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        scan: { type: 'boolean', description: 'Set true to run a fresh Wi-Fi scan first.' },
        all_networks: { type: 'boolean', description: 'Return all visible Wi-Fi networks instead of top 15 by signal (default false).' },
      },
    },
    handler: async (args, ctx) => {
      const { scan, all_networks } = GET_NETWORK_STATE_ARGS.parse(args)
      const state = (await ctx.withDevice((d) => d.call<Record<string, unknown>>('getNetworkState', scan !== undefined ? { scan } : {}))) ?? {}
      if (!all_networks && Array.isArray(state.networks) && state.networks.length > 15) {
        return { ...state, totalNetworks: state.networks.length, networks: state.networks.slice(0, 15), networksTruncated: true }
      }
      return state
    },
  },
  {
    name: 'get_cereal_message',
    description: 'Read one live openpilot cereal message (for example deviceState, pandaStates, peripheralState offroad; carState, controlsState, selfdriveState, modelV2 only publish while onroad).',
    requirement: 'read',
    annotations: { title: 'Get live cereal message', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['service'],
      properties: {
        service: { type: 'string', minLength: 1, maxLength: 64, description: 'Cereal service name.' },
        timeout_ms: { type: 'integer', minimum: 100, maximum: 10000, description: 'Timeout in milliseconds (default 2000, max 10000).' },
      },
    },
    handler: async (args, ctx) => {
      const { service, timeout_ms } = GET_CEREAL_MESSAGE_ARGS.parse(args)
      try {
        return await ctx.withDevice((d) => d.call('getMessage', { service, ...(timeout_ms ? { timeout: timeout_ms } : {}) }))
      } catch (error) {
        if (error instanceof DeviceRpcError) {
          if (error.code === -32602) throw new Error(`Unknown or disallowed cereal service '${service}'.`)
          if (!error.message.trim()) {
            throw new Error(`No '${service}' message received within ${timeout_ms ?? 2000} ms. Onroad services (carState, controlsState, selfdriveState, modelV2) only publish while the device is onroad; check get_device_state first.`)
          }
        }
        throw error
      }
    },
  },
  {
    name: 'set_navigation',
    description: 'Set or clear the navigation destination on the device. Pass destination=null to clear. Setting a destination also prepends it to NavRecentDestinations.',
    requirement: 'read',
    annotations: { title: 'Set navigation destination', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['destination'],
      properties: {
        destination: {
          type: ['object', 'null'],
          additionalProperties: false,
          properties: {
            latitude: { type: 'number', minimum: -90, maximum: 90, description: 'Latitude in degrees (-90 to 90).' },
            longitude: { type: 'number', minimum: -180, maximum: 180, description: 'Longitude in degrees (-180 to 180).' },
            name: { type: 'string', minLength: 1, maxLength: 256, description: 'Place display name.' },
            address: { type: 'string', maxLength: 1024, description: 'Formatted street address.' },
          },
          required: ['latitude', 'longitude', 'name', 'address'],
        },
      },
    },
    handler: async (args, ctx) => {
      const parsed = SET_NAVIGATION_ARGS.parse(args)
      await ctx.withDevice((d) => d.call('setNavigationDestination', { destination: parsed.destination }))
      return parsed.destination ? { ok: true, destination: parsed.destination } : { ok: true, cleared: true }
    },
  },
  {
    name: 'request_route_upload',
    description: 'Ask the online device to upload full log or camera files (for example ["<route>--0/rlog.zst"]) to storage.',
    requirement: 'read',
    annotations: { title: 'Request route file upload', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['paths'],
      properties: {
        paths: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 256 }, minItems: 1, maxItems: 256, description: 'Relative file paths on the device, e.g. ["<route>--0/rlog.zst"].' },
      },
    },
    handler: async (args, ctx) => {
      const { paths } = REQUEST_ROUTE_UPLOAD_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('requestRouteUpload', { paths }))
    },
  },

  // --- Device Write, Files, and Terminal ---
  {
    name: 'set_params',
    description: 'Write one or more openpilot parameters on the device. Blocked while openpilot is engaged.',
    requirement: 'write',
    annotations: { title: 'Set openpilot params', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['params'],
      properties: {
        params: { type: 'object', additionalProperties: true, description: 'Map of parameter name to value (null removes).' },
      },
    },
    handler: async (args, ctx) => {
      const { params } = SET_PARAMS_ARGS.parse(args)
      const keys = Object.keys(params)
      if (!keys.length) throw new Error('params must contain at least one parameter name')
      try {
        await ctx.withDevice((d) => d.call('setParams', { params }))
        return { ok: true, updated: keys }
      } catch (error) {
        if (error instanceof DeviceRpcError) throw new Error(cleanParamError(error))
        throw error
      }
    },
  },
  {
    name: 'set_settings',
    description: `Write VamOS settings (${WRITABLE_VAMOS_SETTINGS.join(', ')}). Pass null to reset a key to default. Blocked while openpilot is engaged.`,
    requirement: 'write',
    annotations: { title: 'Set device settings', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['settings'],
      properties: {
        settings: { type: 'object', additionalProperties: true, description: `Map of writable VamOS settings (${WRITABLE_VAMOS_SETTINGS.join(', ')}).` },
      },
    },
    handler: async (args, ctx) => {
      const { settings } = SET_SETTINGS_ARGS.parse(args)
      const keys = Object.keys(settings)
      if (!keys.length) throw new Error('settings must contain at least one key')
      const bad = keys.filter((k) => !(WRITABLE_VAMOS_SETTINGS as readonly string[]).includes(k))
      if (bad.length) throw new Error(`Unknown or non-writable VamOS setting(s): ${bad.join(', ')}. Valid writable settings: ${WRITABLE_VAMOS_SETTINGS.join(', ')}.`)
      const updated = await ctx.withDevice((d) => d.call('setSettings', { settings }))
      return updated ?? { ok: true, updated: keys }
    },
  },
  {
    name: 'list_files',
    description: 'List files and directories at a path on the device (runs as user vamos). Supports offset pagination.',
    requirement: 'write',
    annotations: { title: 'List files on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['path'],
      properties: {
        path: { type: 'string', minLength: 1, description: 'Directory path on the device (for example /data/openpilot).' },
        max_entries: { type: 'integer', minimum: 1, maximum: 1000, description: 'Max entries per page (default 200, max 1000).' },
        offset: { type: 'integer', minimum: 0, description: '0-based entry offset for pagination (default 0).' },
      },
    },
    handler: async (args, ctx) => {
      const { path, max_entries, offset } = LIST_FILES_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('listFiles', { path, ...(max_entries ? { maxEntries: max_entries } : {}), ...(offset ? { offset } : {}) }))
    },
  },
  {
    name: 'read_file',
    description: 'Read a UTF-8 text file (or line range) from the device as user vamos (default max_bytes 65536, max 131072).',
    requirement: 'write',
    annotations: { title: 'Read file on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['path'],
      properties: {
        path: { type: 'string', minLength: 1, description: 'File path on the device.' },
        start_line: { type: 'integer', minimum: 1, description: '1-based start line (default 1).' },
        end_line: { type: 'integer', minimum: 1, description: '1-based inclusive end line (must be >= start_line).' },
        max_bytes: { type: 'integer', minimum: 1024, maximum: MAX_SINGLE_CALL_BYTES, description: 'Max UTF-8 bytes to return (default 65536, max 131072).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = READ_FILE_ARGS.parse(args)
      if (parsed.start_line !== undefined && parsed.end_line !== undefined && parsed.end_line < parsed.start_line) {
        throw new Error(`end_line (${parsed.end_line}) must be >= start_line (${parsed.start_line})`)
      }
      return await ctx.withDevice((d) =>
        d.call('readFile', {
          path: parsed.path,
          ...(parsed.start_line ? { startLine: parsed.start_line } : {}),
          ...(parsed.end_line ? { endLine: parsed.end_line } : {}),
          ...(parsed.max_bytes ? { maxBytes: parsed.max_bytes } : {}),
        }),
      )
    },
  },
  {
    name: 'write_file',
    description: 'Atomically create or overwrite a UTF-8 file on the device as user vamos (auto-creates missing parent directories; max 128 KiB per call). Blocked while engaged.',
    requirement: 'write',
    annotations: { title: 'Write file on device', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['path', 'content'],
      properties: {
        path: { type: 'string', minLength: 1, description: 'File path on the device (missing parent directories are created automatically).' },
        content: { type: 'string', maxLength: MAX_SINGLE_CALL_BYTES, description: 'Full UTF-8 file content (max 128 KiB per call).' },
      },
    },
    handler: async (args, ctx) => {
      const { path, content } = WRITE_FILE_ARGS.parse(args)
      if (textEncoder.encode(content).byteLength > MAX_SINGLE_CALL_BYTES) {
        throw new Error('File content exceeds 128 KiB single-call limit; use edit_file or run_command for larger files')
      }
      return await ctx.withDevice((d) => d.call('writeFile', { path, content }))
    },
  },
  {
    name: 'edit_file',
    description: 'Apply an exact search-and-replace edit to a text file on the device as user vamos. Blocked while engaged.',
    requirement: 'write',
    annotations: { title: 'Edit file on device', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['path', 'old_text', 'new_text'],
      properties: {
        path: { type: 'string', minLength: 1, description: 'File path on the device.' },
        old_text: { type: 'string', minLength: 1, description: 'Exact text to replace.' },
        new_text: { type: 'string', description: 'Replacement text (empty string deletes old_text).' },
        replace_all: { type: 'boolean', description: 'Replace every match instead of requiring a single unique match (default false).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = EDIT_FILE_ARGS.parse(args)
      return await ctx.withDevice((d) =>
        d.call('editFile', { path: parsed.path, oldText: parsed.old_text, newText: parsed.new_text, ...(parsed.replace_all !== undefined ? { replaceAll: parsed.replace_all } : {}) }),
      )
    },
  },
  {
    name: 'search_files',
    description: 'Search UTF-8 text files under a file or directory on the device for an exact substring match.',
    requirement: 'write',
    annotations: { title: 'Search files on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['path', 'query'],
      properties: {
        path: { type: 'string', minLength: 1, description: 'Directory or file path on the device.' },
        query: { type: 'string', minLength: 1, description: 'Literal text substring to search for.' },
        max_matches: { type: 'integer', minimum: 1, maximum: 200, description: 'Max matching lines to return (default 100, max 200).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = SEARCH_FILES_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('searchFiles', { path: parsed.path, query: parsed.query, ...(parsed.max_matches ? { maxMatches: parsed.max_matches } : {}) }))
    },
  },
  {
    name: 'run_command',
    description: `Run a shell command (bash -lc) on the device as user vamos and return structured exitCode, stdout, and stderr (combined output default ${DEFAULT_CMD_OUTPUT_BYTES} bytes, max ${MAX_SINGLE_CALL_BYTES} bytes). Blocked while openpilot is engaged.`,
    requirement: 'write',
    annotations: { title: 'Run shell command', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['command'],
      properties: {
        command: { type: 'string', minLength: 1, description: 'Shell command to execute.' },
        cwd: { type: 'string', minLength: 1, description: 'Working directory (defaults to /data).' },
        timeout_ms: { type: 'integer', minimum: 100, maximum: 120000, description: 'Command timeout in ms (default 30000, max 120000).' },
        max_output_bytes: { type: 'integer', minimum: 1024, maximum: MAX_SINGLE_CALL_BYTES, description: `Max combined stdout+stderr bytes (default ${DEFAULT_CMD_OUTPUT_BYTES}, max ${MAX_SINGLE_CALL_BYTES}).` },
      },
    },
    handler: async (args, ctx) => {
      const parsed = RUN_COMMAND_ARGS.parse(args)
      const timeout = (parsed.timeout_ms ?? 30_000) + 10_000
      return await ctx.withDevice((d) =>
        d.call(
          'execCommand',
          {
            command: parsed.command,
            ...(parsed.cwd ? { cwd: parsed.cwd } : {}),
            ...(parsed.timeout_ms ? { timeoutMs: parsed.timeout_ms } : {}),
            ...(parsed.max_output_bytes ? { maxOutputBytes: parsed.max_output_bytes } : {}),
          },
          timeout,
        ),
      )
    },
  },
  {
    name: 'start_command',
    description: 'Start a long-running background shell command on the device (for example pytest or log tailing). Pass the returned sessionId as session_id to poll_command and stop_command (up to 8 concurrent commands).',
    requirement: 'write',
    annotations: { title: 'Start background command', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['command'],
      properties: {
        command: { type: 'string', minLength: 1, description: 'Shell command to start.' },
        cwd: { type: 'string', minLength: 1, description: 'Working directory (defaults to /data).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = START_COMMAND_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('startCommand', { command: parsed.command, ...(parsed.cwd ? { cwd: parsed.cwd } : {}) }))
    },
  },
  {
    name: 'poll_command',
    description: 'Read buffered stdout/stderr and running/exit status from a background command started with start_command. Sessions are removed after the final poll following exit.',
    requirement: 'write',
    annotations: { title: 'Poll background command', readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', minLength: 1, description: 'Session ID returned by start_command.' },
        max_bytes: { type: 'integer', minimum: 1024, maximum: MAX_SINGLE_CALL_BYTES, description: `Max combined stdout+stderr bytes per poll (default ${DEFAULT_CMD_OUTPUT_BYTES}, max ${MAX_SINGLE_CALL_BYTES}).` },
      },
    },
    handler: async (args, ctx) => {
      const parsed = POLL_COMMAND_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('pollCommand', { sessionId: parsed.session_id, ...(parsed.max_bytes ? { maxBytes: parsed.max_bytes } : {}) }))
    },
  },
  {
    name: 'stop_command',
    description: 'Terminate a background command started with start_command and return any remaining unread stdout/stderr.',
    requirement: 'write',
    annotations: { title: 'Stop background command', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', minLength: 1, description: 'Session ID returned by start_command.' },
      },
    },
    handler: async (args, ctx) => {
      const { session_id } = STOP_COMMAND_ARGS.parse(args)
      return await ctx.withDevice((d) => d.call('stopCommand', { sessionId: session_id }))
    },
  },
]

const TOOLS_BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]))

function tokenScopes(payload: AgentTokenPayload): Set<ToolRequirement> | undefined {
  return payload.scopes ? new Set<ToolRequirement>(payload.scopes) : undefined
}

async function allowedRequirements(ctx: ToolContext): Promise<Set<ToolRequirement>> {
  const scopes = tokenScopes(ctx.payload)
  const permits = (req: ToolRequirement) => !scopes || scopes.has(req)
  const allowed = new Set<ToolRequirement>()

  let deviceForbidden = false
  if (permits('read') || permits('write')) {
    // Probe device capabilities if online (short timeout so offline devices stay snappy).
    const caps = await ctx
      .withDevice((d) => d.call<{ permissions?: { storage?: boolean; read?: boolean; write?: boolean } }>('getCapabilities', undefined, 4000))
      .catch((error) => {
        if (error instanceof RelayConnectError && error.code === 'forbidden') deviceForbidden = true
        return null
      })
    if (caps?.permissions) {
      if (caps.permissions.storage && permits('storage')) allowed.add('storage')
      if (caps.permissions.read && permits('read')) allowed.add('read')
      if (caps.permissions.write && permits('write')) allowed.add('write')
      return allowed
    }
  }

  // Device is offline, storage-only, or token is storage-scoped: check storage access directly.
  if (permits('storage')) {
    const hasStorage = await ctx.withStorage((s) => s.hasStorageAccess()).catch(() => false)
    if (hasStorage) allowed.add('storage')
  }
  if (!deviceForbidden) {
    if (permits('read')) allowed.add('read')
    if (permits('write')) allowed.add('write')
  }
  return allowed
}

async function handleJsonRpcMessage(msg: unknown, ctx: ToolContext): Promise<Record<string, unknown> | null> {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return jsonRpcError(null, -32600, 'Invalid Request')
  const record = msg as Record<string, unknown>
  const id = record.id
  const method = record.method
  const isNotification = id === undefined
  if (record.jsonrpc !== '2.0' || typeof method !== 'string') {
    return isNotification ? null : jsonRpcError(id ?? null, -32600, 'Invalid Request')
  }

  if (method === 'notifications/initialized' || method.startsWith('notifications/')) return null

  if (method === 'initialize') {
    const requested = typeof (record.params as Record<string, unknown> | undefined)?.protocolVersion === 'string'
      ? String((record.params as Record<string, unknown>).protocolVersion)
      : SUPPORTED_PROTOCOLS[0]
    const protocolVersion = (SUPPORTED_PROTOCOLS as readonly string[]).includes(requested) ? requested : SUPPORTED_PROTOCOLS[0]
    return jsonRpcResult(id, {
      protocolVersion,
      capabilities: { tools: {} },
      serverInfo: {
        name: 'asius-device',
        title: 'Asius',
        version: '1.0.0',
        websiteUrl: 'https://asius.ai',
        icons: [
          { src: `${ctx.requestOrigin}/icon.svg`, mimeType: 'image/svg+xml', sizes: ['any'] },
          { src: 'https://asius.ai/apple-touch-icon.png', mimeType: 'image/png', sizes: ['180x180'] },
        ],
      },
      instructions: `Connected to Asius device ${ctx.payload.device}. Route and log tools work even while the device is offline. Device write, file, and command tools require the device to be online and disengaged.`,
    })
  }

  if (method === 'ping') return jsonRpcResult(id, {})

  if (method === 'tools/list') {
    const allowed = await allowedRequirements(ctx)
    const tools = TOOLS.filter((tool) => allowed.has(tool.requirement)).map((tool) => ({
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: tool.annotations,
    }))
    return jsonRpcResult(id, { tools })
  }

  if (method === 'tools/call') {
    const params = (record.params ?? {}) as Record<string, unknown>
    const name = typeof params.name === 'string' ? params.name : ''
    const tool = TOOLS_BY_NAME.get(name)
    if (!tool) return jsonRpcError(id, -32602, `Unknown tool: ${name}`)
    const scopes = tokenScopes(ctx.payload)
    if (scopes && !scopes.has(tool.requirement)) {
      return jsonRpcResult(id, {
        content: [{ type: 'text', text: `Insufficient token scope: '${name}' requires '${tool.requirement}' scope` }],
        isError: true,
      })
    }
    if (params.arguments !== undefined && (!params.arguments || typeof params.arguments !== 'object' || Array.isArray(params.arguments))) {
      return jsonRpcResult(id, { content: [{ type: 'text', text: 'Invalid arguments: expected a JSON object' }], isError: true })
    }
    const args = (params.arguments as Record<string, unknown> | undefined) ?? {}
    try {
      const result = await tool.handler(args, ctx)
      return jsonRpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(result) }],
        isError: false,
      })
    } catch (error) {
      const message =
        error instanceof z.ZodError
          ? formatZodError(error)
          : error instanceof DeviceRpcError
            ? `Device error (${error.code}): ${error.message || 'Request failed'}`
            : error instanceof Error
              ? error.message
              : String(error)
      return jsonRpcResult(id, {
        content: [{ type: 'text', text: message }],
        isError: true,
      })
    }
  }

  return isNotification ? null : jsonRpcError(id, -32601, `Method not found: ${method}`)
}

function isBrowserHtmlRequest(request: Request): boolean {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false
  if (request.headers.has('authorization') || request.headers.has('mcp-session-id') || request.headers.has('mcp-protocol-version')) return false
  const accept = (request.headers.get('accept') ?? '').toLowerCase()
  if (accept.includes('text/event-stream')) return false
  return accept.includes('text/html')
}

export async function mcpRequest(request: Request, env: McpEnv, deps: McpDependencies = {}): Promise<Response> {
  if (request.method === 'DELETE') return new Response(null, { status: 204 })
  if (isBrowserHtmlRequest(request)) return mcpLandingPage(originOf(request), TOOLS, request.method === 'HEAD')
  if (request.method === 'GET') {
    return Response.json(
      { error: 'method_not_allowed', message: 'Use POST for Streamable HTTP MCP requests' },
      { status: 405, headers: { allow: 'POST, DELETE, OPTIONS', vary: 'Accept' } },
    )
  }
  if (request.method !== 'POST') return Response.json({ error: 'method_not_allowed' }, { status: 405, headers: { allow: 'POST, DELETE, OPTIONS' } })

  const clientIp = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1'
  if (env.MCP_LIMITER) {
    try {
      if (!(await env.MCP_LIMITER.limit({ key: clientIp })).success) {
        return Response.json(jsonRpcError(null, -32029, 'Rate limit exceeded. Retry after 60 seconds.'), {
          status: 429,
          headers: { 'retry-after': '60', 'cache-control': 'no-store' },
        })
      }
    } catch {
      return Response.json(jsonRpcError(null, -32003, 'Rate limiter unavailable'), { status: 503, headers: { 'cache-control': 'no-store' } })
    }
  }

  const authHeader = request.headers.get('authorization') ?? ''
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim())
  if (!match) return unauthorized(request)
  const payload = decodeAgentToken(match[1])
  if (!payload) return unauthorized(request, 'Invalid or malformed Asius agent token')

  const rawBody = await readLimitedBody(request, MAX_MCP_BODY_BYTES)
  if (!rawBody) return Response.json(jsonRpcError(null, -32600, 'Request body too large'), { status: 413 })
  let body: unknown
  try {
    body = JSON.parse(textDecoder.decode(rawBody))
  } catch {
    return Response.json(jsonRpcError(null, -32700, 'Parse error'), { status: 400 })
  }

  let derivedIdentity: AgentIdentity | undefined
  const getIdentity = () => {
    if (!derivedIdentity) derivedIdentity = deriveAgentIdentity(payload.seed)
    return derivedIdentity
  }
  const requestOrigin = originOf(request)
  if (payload.apiHost && payload.apiHost !== requestOrigin) {
    return unauthorized(request, 'Token apiHost does not match this server')
  }
  const connector = deps.relayConnector ? deps.relayConnector(payload, clientIp) : durableObjectRelayConnector(env.PEERS, clientIp)

  const ctx: ToolContext = {
    payload,
    env,
    clientIp,
    requestOrigin,
    deps,
    withDevice: async (fn) => {
      const client = new AgentDeviceClient(payload.device, getIdentity(), connector)
      try {
        await client.connect()
        return await fn(client)
      } finally {
        client.close()
      }
    },
    withStorage: async (fn) => {
      const storageOrigin = await resolveStorageOrigin(payload.device, env.REGISTRY, payload.storageHost)
      const storage = new AgentStorageClient(storageOrigin, payload.device, getIdentity(), deps.fetchImpl)
      try {
        return await fn(storage)
      } finally {
        storage.close()
      }
    },
  }

  try {
    if (Array.isArray(body)) {
      if (!body.length || body.length > 16) return Response.json(jsonRpcError(null, -32600, 'Invalid batch'), { status: 400 })
      const replies = (await Promise.all(body.map((item) => handleJsonRpcMessage(item, ctx)))).filter((r): r is Record<string, unknown> => r !== null)
      if (!replies.length) return new Response(null, { status: 202 })
      return Response.json(replies, { headers: { 'cache-control': 'no-store' } })
    }
    const reply = await handleJsonRpcMessage(body, ctx)
    if (reply === null) return new Response(null, { status: 202 })
    return Response.json(reply, { headers: { 'cache-control': 'no-store' } })
  } finally {
    if (derivedIdentity) wipeAgentIdentity(derivedIdentity)
  }
}
