import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { z } from 'zod'
import type { RateLimiter } from '../ip-limit.ts'
import { AgentDeviceClient, DeviceRpcError, durableObjectRelayConnector, externalRelayConnector, type RelaySocketConnector } from './device-client.ts'
import { analyzeLogSegment, listLogServices, queryCan, queryLog } from './log-parser.ts'
import { AgentStorageClient, resolveStorageOrigin, type FetchLike } from './storage-client.ts'
import { decodeAgentToken, deriveAgentIdentity, wipeAgentIdentity, type AgentIdentity, type AgentTokenPayload } from './token.ts'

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
  identity: AgentIdentity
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

async function resolveLogFile(storage: AgentStorageClient, routeId: string, segment: number, logType?: string) {
  const files = await storage.listRouteFiles(routeId)
  const candidates =
    logType === 'rlog'
      ? [`${segment}/rlog.zst`, `${segment}/rlog`]
      : logType === 'qlog'
        ? [`${segment}/qlog.zst`, `${segment}/qlog`]
        : [`${segment}/rlog.zst`, `${segment}/rlog`, `${segment}/qlog.zst`, `${segment}/qlog`]
  const match = candidates.find((path) => files.some((file) => file.file === path))
  if (!match) throw new Error(`No ${logType ?? 'qlog/rlog'} uploaded for route ${routeId} segment ${segment}. Use request_route_upload if full logs are on the device.`)
  return match
}

const TOOLS: ToolDefinition[] = [
  // --- Storage / Routes / Log parsing ---
  {
    name: 'list_routes',
    description: 'List recorded driving routes from storage (newest first), with decrypted summaries (duration, distance, car, branch, alerts). Works even when the device is offline.',
    requirement: 'storage',
    annotations: { title: 'List routes', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Number of routes to return (default 20, max 50).' },
        cursor: { type: 'string', description: 'Pagination cursor from a previous list_routes response.' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z.object({ limit: z.number().int().min(1).max(50).optional(), cursor: z.string().max(256).optional() }).parse(args)
      return await ctx.withStorage((s) => s.listRoutes(parsed.limit ?? 20, parsed.cursor))
    },
  },
  {
    name: 'get_route',
    description: 'Get full decrypted summary, timeline events, car/software info, and uploaded files list for one route. Works offline.',
    requirement: 'storage',
    annotations: { title: 'Get route details', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['route_id'],
      properties: {
        route_id: { type: 'string', description: 'Recording/route ID from list_routes.' },
      },
    },
    handler: async (args, ctx) => {
      const { route_id } = z.object({ route_id: z.string().min(1).max(64) }).parse(args)
      return await ctx.withStorage(async (s) => {
        const [summary, files] = await Promise.all([s.getRouteSummary(route_id), s.listRouteFiles(route_id)])
        return { ...summary, uploadedFiles: files.map((f) => ({ file: f.file, size: f.plaintextLength, uploadedAt: f.uploadedAt })) }
      })
    },
  },
  {
    name: 'list_log_services',
    description: 'Parse a route segment Cap\'n Proto log (qlog or rlog) and list all available cereal service names with message counts and duration.',
    requirement: 'storage',
    annotations: { title: 'List log services', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['route_id', 'segment'],
      properties: {
        route_id: { type: 'string', description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index (each segment is ~60 seconds).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Log resolution to parse (defaults to rlog if uploaded, else qlog).' },
      },
    },
    handler: async (args, ctx) => {
      const { route_id, segment, log_type } = z
        .object({ route_id: z.string().min(1).max(64), segment: z.number().int().min(0), log_type: z.enum(['qlog', 'rlog']).optional() })
        .parse(args)
      return await ctx.withStorage(async (s) => {
        const file = await resolveLogFile(s, route_id, segment, log_type)
        const bytes = await s.downloadFile(route_id, file)
        return { route_id, segment, file, ...listLogServices(bytes) }
      })
    },
  },
  {
    name: 'query_log',
    description: 'Parse and query specific openpilot cereal services (for example carState, controlsState, selfdriveState, longitudinalPlan, onroadEvents, deviceState, logMessage, errorLogMessage) from a route segment log.',
    requirement: 'storage',
    annotations: { title: 'Query route log', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['route_id', 'segment', 'services'],
      properties: {
        route_id: { type: 'string', description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index.' },
        services: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 8, description: 'Cereal service names to extract (camelCase, e.g. ["carState", "selfdriveState"]).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Prefer qlog or rlog (defaults to rlog if uploaded, else qlog).' },
        start_sec: { type: 'number', minimum: 0, description: 'Start time in seconds relative to segment start.' },
        end_sec: { type: 'number', minimum: 0, description: 'End time in seconds relative to segment start.' },
        sample_hz: { type: 'number', exclusiveMinimum: 0, description: 'Downsample each service to at most this frequency in Hz (for example 1 or 2).' },
        fields: { type: 'array', items: { type: 'string' }, description: 'Optional subset of fields to keep from each message.' },
        limit: { type: 'integer', minimum: 1, maximum: 500, description: 'Max records to return (default 100, max 500).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({
          route_id: z.string().min(1).max(64),
          segment: z.number().int().min(0),
          services: z.array(z.string().min(1).max(64)).min(1).max(8),
          log_type: z.enum(['qlog', 'rlog']).optional(),
          start_sec: z.number().min(0).optional(),
          end_sec: z.number().min(0).optional(),
          sample_hz: z.number().positive().optional(),
          fields: z.array(z.string().min(1).max(64)).max(32).optional(),
          limit: z.number().int().min(1).max(500).optional(),
        })
        .parse(args)
      return await ctx.withStorage(async (s) => {
        const file = await resolveLogFile(s, parsed.route_id, parsed.segment, parsed.log_type)
        const bytes = await s.downloadFile(parsed.route_id, file)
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
          }),
        }
      })
    },
  },
  {
    name: 'analyze_route',
    description: 'Analyze a route across its uploaded qlogs and summary: speed, engagement transitions, steering torque peaks, alerts, CPU/thermal peaks, and error logs.',
    requirement: 'storage',
    annotations: { title: 'Analyze route', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['route_id'],
      properties: {
        route_id: { type: 'string', description: 'Route ID.' },
        segments: { type: 'array', items: { type: 'integer', minimum: 0 }, maxItems: 10, description: 'Specific segments to analyze (defaults to first 5 uploaded segments).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({ route_id: z.string().min(1).max(64), segments: z.array(z.number().int().min(0)).max(10).optional() })
        .parse(args)
      return await ctx.withStorage(async (s) => {
        const [summary, files] = await Promise.all([s.getRouteSummary(parsed.route_id), s.listRouteFiles(parsed.route_id)])
        const qlogs = files
          .filter((f) => /^\d+\/qlog(\.zst)?$/.test(f.file))
          .map((f) => ({ segment: Number(f.file.split('/')[0]), file: f.file }))
          .sort((a, b) => a.segment - b.segment)
        const selected = parsed.segments?.length ? qlogs.filter((q) => parsed.segments!.includes(q.segment)) : qlogs.slice(0, 5)
        const segmentAnalyses = await Promise.all(
          selected.map(async (q) => {
            const bytes = await s.downloadFile(parsed.route_id, q.file)
            return { segment: q.segment, file: q.file, ...analyzeLogSegment(bytes) }
          }),
        )
        return {
          route_id: parsed.route_id,
          totalUploadedQlogs: qlogs.length,
          analyzedSegments: segmentAnalyses.length,
          summary: summary.summary,
          segments: segmentAnalyses,
        }
      })
    },
  },
  {
    name: 'query_can',
    description: 'Extract CAN frames (can/sendcan) from a route segment log, filtered by bus, CAN address, and time window.',
    requirement: 'storage',
    annotations: { title: 'Query CAN frames', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['route_id', 'segment'],
      properties: {
        route_id: { type: 'string', description: 'Route ID.' },
        segment: { type: 'integer', minimum: 0, description: '0-based segment index.' },
        addresses: { type: 'array', items: { type: 'integer', minimum: 0 }, description: 'Optional decimal CAN message addresses to include.' },
        bus: { type: 'integer', minimum: 0, description: 'Optional CAN bus index (0, 1, 2, ...).' },
        log_type: { type: 'string', enum: ['qlog', 'rlog'], description: 'Log file to parse (rlog has full CAN traffic).' },
        start_sec: { type: 'number', minimum: 0 },
        end_sec: { type: 'number', minimum: 0 },
        limit: { type: 'integer', minimum: 1, maximum: 500, description: 'Max frames to return (default 200).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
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
        .parse(args)
      return await ctx.withStorage(async (s) => {
        const file = await resolveLogFile(s, parsed.route_id, parsed.segment, parsed.log_type)
        const bytes = await s.downloadFile(parsed.route_id, file)
        return {
          route_id: parsed.route_id,
          segment: parsed.segment,
          file,
          ...queryCan(bytes, {
            addresses: parsed.addresses,
            bus: parsed.bus,
            startSec: parsed.start_sec,
            endSec: parsed.end_sec,
            limit: parsed.limit,
          }),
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
    inputSchema: { type: 'object', properties: {} },
    handler: async (_args, ctx) =>
      await ctx.withDevice(async (device) => {
        const [capabilities, liveState] = await Promise.all([device.call('getCapabilities'), device.getLiveState().catch(() => null)])
        return { device: ctx.payload.device, capabilities, liveState }
      }),
  },
  {
    name: 'get_params',
    description: 'Read openpilot parameters from the online device. Omit names to read all readable non-binary parameters.',
    requirement: 'read',
    annotations: { title: 'Get openpilot params', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        names: { type: 'array', items: { type: 'string' }, maxItems: 256, description: 'Optional list of parameter names.' },
      },
    },
    handler: async (args, ctx) => {
      const { names } = z.object({ names: z.array(z.string().min(1)).max(256).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('getParams', names ? { names } : {}))
    },
  },
  {
    name: 'get_settings',
    description: 'Read VamOS device settings (DeviceName, SshEnabled, ApiHost, GithubUsername, PhysicalPasswordLogin, AppTerminalEnabled).',
    requirement: 'read',
    annotations: { title: 'Get device settings', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        names: { type: 'array', items: { type: 'string' }, description: 'Optional subset of VamOS setting names.' },
      },
    },
    handler: async (args, ctx) => {
      const { names } = z.object({ names: z.array(z.string().min(1)).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('getSettings', names ? { names } : {}))
    },
  },
  {
    name: 'get_network_state',
    description: 'Read the device network status, local IP addresses, Wi-Fi connection, and optionally scan nearby Wi-Fi networks.',
    requirement: 'read',
    annotations: { title: 'Get network state', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        scan: { type: 'boolean', description: 'Set true to run a fresh Wi-Fi scan first.' },
      },
    },
    handler: async (args, ctx) => {
      const { scan } = z.object({ scan: z.boolean().optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('getNetworkState', scan !== undefined ? { scan } : {}))
    },
  },
  {
    name: 'get_cereal_message',
    description: 'Read one live openpilot cereal message (for example deviceState, carState, gpsLocationExternal, peripheralState, selfdriveState).',
    requirement: 'read',
    annotations: { title: 'Get live cereal message', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['service'],
      properties: {
        service: { type: 'string', description: 'Cereal service name.' },
        timeout_ms: { type: 'integer', minimum: 100, maximum: 10000, description: 'Timeout in milliseconds (default 2000, max 10000).' },
      },
    },
    handler: async (args, ctx) => {
      const { service, timeout_ms } = z.object({ service: z.string().min(1).max(64), timeout_ms: z.number().int().min(100).max(10000).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('getMessage', { service, ...(timeout_ms ? { timeout: timeout_ms } : {}) }))
    },
  },
  {
    name: 'set_navigation',
    description: 'Set or clear the navigation destination on the device. Pass destination=null to clear.',
    requirement: 'read',
    annotations: { title: 'Set navigation destination', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['destination'],
      properties: {
        destination: {
          type: ['object', 'null'],
          properties: {
            latitude: { type: 'number' },
            longitude: { type: 'number' },
            name: { type: 'string' },
            address: { type: 'string' },
          },
          required: ['latitude', 'longitude', 'name', 'address'],
        },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({
          destination: z
            .object({
              latitude: z.number().min(-90).max(90),
              longitude: z.number().min(-180).max(180),
              name: z.string().min(1).max(256),
              address: z.string().max(1024),
            })
            .nullable(),
        })
        .parse(args)
      return await ctx.withDevice((d) => d.call('setNavigationDestination', { destination: parsed.destination }))
    },
  },
  {
    name: 'request_route_upload',
    description: 'Ask the online device to upload full log or camera files (for example ["<route>--0/rlog.zst"]) to storage.',
    requirement: 'read',
    annotations: { title: 'Request route file upload', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['paths'],
      properties: {
        paths: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 256, description: 'Relative file paths on the device, e.g. ["<route>--0/rlog.zst"].' },
      },
    },
    handler: async (args, ctx) => {
      const { paths } = z.object({ paths: z.array(z.string().min(1).max(256)).min(1).max(256) }).parse(args)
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
      required: ['params'],
      properties: {
        params: { type: 'object', additionalProperties: true, description: 'Map of parameter name to value (null removes).' },
      },
    },
    handler: async (args, ctx) => {
      const { params } = z.object({ params: z.record(z.string(), z.unknown()) }).parse(args)
      return await ctx.withDevice((d) => d.call('setParams', { params }))
    },
  },
  {
    name: 'set_settings',
    description: 'Write VamOS settings (SshEnabled, PhysicalPasswordLogin, ApiHost). Blocked while openpilot is engaged.',
    requirement: 'write',
    annotations: { title: 'Set device settings', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['settings'],
      properties: {
        settings: { type: 'object', additionalProperties: true, description: 'Map of writable VamOS settings.' },
      },
    },
    handler: async (args, ctx) => {
      const { settings } = z.object({ settings: z.record(z.string(), z.unknown()) }).parse(args)
      return await ctx.withDevice((d) => d.call('setSettings', { settings }))
    },
  },
  {
    name: 'list_files',
    description: 'List files and directories at a path on the device (runs as user vamos).',
    requirement: 'write',
    annotations: { title: 'List files on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['path'],
      properties: {
        path: { type: 'string', description: 'Directory path on the device (for example /data/openpilot).' },
        max_entries: { type: 'integer', minimum: 1, maximum: 1000 },
      },
    },
    handler: async (args, ctx) => {
      const { path, max_entries } = z.object({ path: z.string().min(1), max_entries: z.number().int().min(1).max(1000).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('listFiles', { path, ...(max_entries ? { maxEntries: max_entries } : {}) }))
    },
  },
  {
    name: 'read_file',
    description: 'Read a UTF-8 text file (or line range) from the device as user vamos.',
    requirement: 'write',
    annotations: { title: 'Read file on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['path'],
      properties: {
        path: { type: 'string', description: 'File path on the device.' },
        start_line: { type: 'integer', minimum: 1, description: '1-based start line (default 1).' },
        end_line: { type: 'integer', minimum: 1, description: '1-based inclusive end line.' },
        max_bytes: { type: 'integer', minimum: 1024, maximum: 262144 },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({
          path: z.string().min(1),
          start_line: z.number().int().min(1).optional(),
          end_line: z.number().int().min(1).optional(),
          max_bytes: z.number().int().min(1024).max(262144).optional(),
        })
        .parse(args)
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
    description: 'Atomically create or overwrite a UTF-8 file on the device as user vamos. Blocked while engaged.',
    requirement: 'write',
    annotations: { title: 'Write file on device', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['path', 'content'],
      properties: {
        path: { type: 'string', description: 'File path on the device.' },
        content: { type: 'string', description: 'Full UTF-8 file content (max 1 MiB).' },
      },
    },
    handler: async (args, ctx) => {
      const { path, content } = z.object({ path: z.string().min(1), content: z.string() }).parse(args)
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
      required: ['path', 'old_text', 'new_text'],
      properties: {
        path: { type: 'string', description: 'File path on the device.' },
        old_text: { type: 'string', description: 'Exact text to replace.' },
        new_text: { type: 'string', description: 'Replacement text.' },
        replace_all: { type: 'boolean', description: 'Replace every match instead of requiring a single match.' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({ path: z.string().min(1), old_text: z.string().min(1), new_text: z.string(), replace_all: z.boolean().optional() })
        .parse(args)
      return await ctx.withDevice((d) =>
        d.call('editFile', { path: parsed.path, oldText: parsed.old_text, newText: parsed.new_text, ...(parsed.replace_all !== undefined ? { replaceAll: parsed.replace_all } : {}) }),
      )
    },
  },
  {
    name: 'search_files',
    description: 'Search UTF-8 text files under a file or directory on the device for a substring match.',
    requirement: 'write',
    annotations: { title: 'Search files on device', readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['path', 'query'],
      properties: {
        path: { type: 'string', description: 'Directory or file path on the device.' },
        query: { type: 'string', description: 'Text substring to search for.' },
        max_matches: { type: 'integer', minimum: 1, maximum: 200 },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z.object({ path: z.string().min(1), query: z.string().min(1), max_matches: z.number().int().min(1).max(200).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('searchFiles', { path: parsed.path, query: parsed.query, ...(parsed.max_matches ? { maxMatches: parsed.max_matches } : {}) }))
    },
  },
  {
    name: 'run_command',
    description: 'Run a shell command (bash -lc) on the device as user vamos and return structured exitCode, stdout, and stderr. Blocked while openpilot is engaged.',
    requirement: 'write',
    annotations: { title: 'Run shell command', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      required: ['command'],
      properties: {
        command: { type: 'string', description: 'Shell command to execute.' },
        cwd: { type: 'string', description: 'Working directory (defaults to /data).' },
        timeout_ms: { type: 'integer', minimum: 100, maximum: 120000, description: 'Command timeout in ms (default 30000, max 120000).' },
        max_output_bytes: { type: 'integer', minimum: 1024, maximum: 262144 },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z
        .object({
          command: z.string().min(1),
          cwd: z.string().min(1).optional(),
          timeout_ms: z.number().int().min(100).max(120000).optional(),
          max_output_bytes: z.number().int().min(1024).max(262144).optional(),
        })
        .parse(args)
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
    description: 'Start a long-running background shell command on the device (for example pytest or log tailing). Use poll_command and stop_command with the returned sessionId.',
    requirement: 'write',
    annotations: { title: 'Start background command', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      required: ['command'],
      properties: {
        command: { type: 'string', description: 'Shell command to start.' },
        cwd: { type: 'string', description: 'Working directory (defaults to /data).' },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z.object({ command: z.string().min(1), cwd: z.string().min(1).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('startCommand', { command: parsed.command, ...(parsed.cwd ? { cwd: parsed.cwd } : {}) }))
    },
  },
  {
    name: 'poll_command',
    description: 'Read buffered stdout/stderr and running/exit status from a background command started with start_command.',
    requirement: 'write',
    annotations: { title: 'Poll background command', readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', description: 'sessionId returned by start_command.' },
        max_bytes: { type: 'integer', minimum: 1024, maximum: 262144 },
      },
    },
    handler: async (args, ctx) => {
      const parsed = z.object({ session_id: z.string().min(1), max_bytes: z.number().int().min(1024).max(262144).optional() }).parse(args)
      return await ctx.withDevice((d) => d.call('pollCommand', { sessionId: parsed.session_id, ...(parsed.max_bytes ? { maxBytes: parsed.max_bytes } : {}) }))
    },
  },
  {
    name: 'stop_command',
    description: 'Terminate a background command started with start_command.',
    requirement: 'write',
    annotations: { title: 'Stop background command', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', description: 'sessionId returned by start_command.' },
      },
    },
    handler: async (args, ctx) => {
      const { session_id } = z.object({ session_id: z.string().min(1) }).parse(args)
      return await ctx.withDevice((d) => d.call('stopCommand', { sessionId: session_id }))
    },
  },
]

const TOOLS_BY_NAME = new Map(TOOLS.map((tool) => [tool.name, tool]))

async function allowedRequirements(ctx: ToolContext): Promise<Set<ToolRequirement>> {
  const allowed = new Set<ToolRequirement>()
  // Probe device capabilities if online (short timeout so offline devices stay snappy).
  const caps = await ctx
    .withDevice((d) => d.call<{ permissions?: { storage?: boolean; read?: boolean; write?: boolean } }>('getCapabilities', undefined, 4000))
    .catch(() => null)
  if (caps?.permissions) {
    if (caps.permissions.storage) allowed.add('storage')
    if (caps.permissions.read) allowed.add('read')
    if (caps.permissions.write) allowed.add('write')
    return allowed
  }
  // Device is offline or storage-only: check storage access directly, and still expose read/write tools if storage is unknown so agents know what exists.
  const hasStorage = await ctx.withStorage((s) => s.hasStorageAccess()).catch(() => false)
  if (hasStorage) allowed.add('storage')
  allowed.add('read')
  allowed.add('write')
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
    const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
      ? (params.arguments as Record<string, unknown>)
      : {}
    try {
      const result = await tool.handler(args, ctx)
      return jsonRpcResult(id, {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        ...(result && typeof result === 'object' && !Array.isArray(result) ? { structuredContent: result } : {}),
        isError: false,
      })
    } catch (error) {
      const message =
        error instanceof DeviceRpcError
          ? `Device error (${error.code}): ${error.message}`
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

export async function mcpRequest(request: Request, env: McpEnv, deps: McpDependencies = {}): Promise<Response> {
  if (request.method === 'DELETE') return new Response(null, { status: 204 })
  if (request.method === 'GET') return Response.json({ error: 'method_not_allowed', message: 'Use POST for Streamable HTTP MCP requests' }, { status: 405, headers: { allow: 'POST, DELETE, OPTIONS' } })
  if (request.method !== 'POST') return Response.json({ error: 'method_not_allowed' }, { status: 405, headers: { allow: 'POST, DELETE, OPTIONS' } })

  const clientIp = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1'
  if (env.MCP_LIMITER) {
    try {
      if (!(await env.MCP_LIMITER.limit({ key: clientIp })).success) {
        return Response.json({ error: 'rate_limited', message: 'Too many MCP requests' }, { status: 429, headers: { 'retry-after': '60' } })
      }
    } catch {
      return Response.json({ error: 'unavailable', message: 'Rate limiter unavailable' }, { status: 503 })
    }
  }

  const authHeader = request.headers.get('authorization') ?? ''
  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim())
  if (!match) return unauthorized(request)
  const payload = decodeAgentToken(match[1])
  if (!payload) return unauthorized(request, 'Invalid or malformed Asius agent token')

  let body: unknown
  try {
    body = await request.json()
  } catch {
    return Response.json(jsonRpcError(null, -32700, 'Parse error'), { status: 400 })
  }

  const identity = deriveAgentIdentity(payload.seed)
  const requestOrigin = originOf(request)
  const connector = deps.relayConnector
    ? deps.relayConnector(payload, clientIp)
    : payload.apiHost && payload.apiHost !== requestOrigin
      ? externalRelayConnector(payload.apiHost)
      : durableObjectRelayConnector(env.PEERS, clientIp)

  const ctx: ToolContext = {
    payload,
    identity,
    env,
    clientIp,
    requestOrigin,
    deps,
    withDevice: async (fn) => {
      const client = new AgentDeviceClient(payload.device, identity, connector)
      try {
        await client.connect()
        return await fn(client)
      } finally {
        client.close()
      }
    },
    withStorage: async (fn) => {
      const storageOrigin = await resolveStorageOrigin(payload.device, env.REGISTRY, payload.storageHost)
      const storage = new AgentStorageClient(storageOrigin, payload.device, identity, deps.fetchImpl)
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
    wipeAgentIdentity(identity)
  }
}
