import z from 'zod'
import type { DeviceRecord } from '../../auth/registration.ts'
import { verifyAccessDocument } from './crypto.ts'
import { summaryFields } from './route-store.ts'
import { AccessDocument, Address, RouteId, type WrappedAccessKey } from './schema.ts'
import { accessObjectKey } from './server.ts'
import type { StorageDriver } from './storage.ts'
import { DAY_MS, DEVICE_STORAGE_BYTES, ROUTE_RETENTION_MS } from './upload-policy.ts'
import { UsageStore, type UsageOptions, type UsageReport } from './usage-store.ts'

// Operator API: usage of every owner, everything storage knows about one owner, the block and custom limit,
// and the encrypted route summaries of an owner that shares with Asius.
// Only the StorageAdmin entrypoint of the Worker serves it, and only a service binding reaches that entrypoint.
// The public handler and the self-hosted Bun server never route to it.

export type StorageAdminOptions = UsageOptions & {
  isRegistered?: (owner: string) => Promise<boolean>
  deviceRecord?: (owner: string) => Promise<DeviceRecord | null>
  /** The Asius sharing recipient: its address and X-Wing public key (the values of `/v1/config`). */
  sharingPublicKey?: string
  sharingStoragePublicKey?: string
}

/** What `access.json` says. Never holds wrapped keys. */
export type AccessReport = {
  bytes: number
  /** The schema and the device signature verify. */
  valid: boolean
  version: number | null
  updatedAt: number | null
  activeKey: string | null
  authorizedApps: string[]
  /** Every grant recipient except the device itself. */
  readers: string[]
  keys: { id: string; createdAt: number; active: boolean; recipients: string[] }[]
  /** Valid, and the active key has a grant for the Asius sharing recipient ("Share with Asius"). */
  sharesWithAsius: boolean
}

/** A route with an enabled public link. Never holds file keys or the summary snapshot. */
export type PublicationReport = { routeId: string; files: number; summary: boolean; bytes: number }

const PolicyWrite = z.object({ blocked: z.boolean(), limitBytes: z.number().int().positive().max(1e15).nullable() }).strict()
const LooseAccess = z.object({ version: z.number().int(), updatedAt: z.number().int() }).partial()
const StoredPublication = z.object({ enabled: z.boolean(), files: z.object({ path: z.string() }).array() })

// Each owner costs one index read and one registry check. Bound the parallel subrequests.
const CONCURRENCY = 8
// Summaries hold up to 4 MiB of clear text. Ten per page stays far below the Worker memory limit.
const SUMMARY_PAGE = 10

async function mapLimit<T, R>(items: T[], run: (item: T) => Promise<R>) {
  const results: R[] = new Array(items.length)
  let next = 0
  const worker = async () => {
    while (next < items.length) {
      const index = next++
      results[index] = await run(items[index])
    }
  }
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, worker))
  return results
}

const errorResponse = (error: string, status: number) => Response.json({ error }, { status, headers: { 'Cache-Control': 'no-store' } })
const json = (body: unknown) => Response.json(body, { headers: { 'Cache-Control': 'no-store' } })
const sizeOf = (text: string) => new TextEncoder().encode(text).length
const parse = (text: string) => {
  try {
    return JSON.parse(text) as unknown
  } catch {
    return undefined
  }
}

const sharesWith = (document: AccessDocument, reader: string | undefined) => !!reader && !!document.keys.find((key) => key.id === document.activeKey)?.grants.some((grant) => grant.to === reader)

/** `access.json` of an owner: parsed, checked, and its signature verified. Undefined when missing. */
async function loadAccess(storage: StorageDriver, owner: string) {
  const text = await storage.getText(accessObjectKey(owner))
  if (text === undefined) return undefined
  const parsed = AccessDocument.safeParse(parse(text))
  const document = parsed.success && parsed.data.owner === owner && (await verifyAccessDocument(parsed.data)) ? parsed.data : undefined
  return { text, document }
}

function accessReport(owner: string, text: string, document: AccessDocument | undefined, sharingPublicKey: string | undefined): AccessReport {
  if (!document) {
    const loose = LooseAccess.safeParse(parse(text))
    const fields = loose.success ? loose.data : {}
    return { bytes: sizeOf(text), valid: false, version: fields.version ?? null, updatedAt: fields.updatedAt ?? null, activeKey: null, authorizedApps: [], readers: [], keys: [], sharesWithAsius: false }
  }
  const keys = document.keys.map((key) => ({ id: key.id, createdAt: key.createdAt, active: key.id === document.activeKey, recipients: key.grants.map((grant) => grant.to) }))
  return {
    bytes: sizeOf(text),
    valid: true,
    version: document.version,
    updatedAt: document.updatedAt,
    activeKey: document.activeKey,
    authorizedApps: document.authorizedApps ?? [],
    readers: [...new Set(keys.flatMap((key) => key.recipients))].filter((reader) => reader !== owner),
    keys,
    sharesWithAsius: sharesWith(document, sharingPublicKey),
  }
}

/** Routes with an enabled public link. Reads only the `public.json` files that the usage index lists. */
async function publications(storage: StorageDriver, owner: string, routeIds: string[]) {
  const found = await mapLimit(routeIds, async (routeId): Promise<PublicationReport | null> => {
    const text = await storage.getText(`${owner}/routes/${routeId}/public.json`)
    const publication = text === undefined ? undefined : StoredPublication.safeParse(parse(text))
    if (!text || !publication?.success || !publication.data.enabled) return null
    const files = publication.data.files
    return { routeId, files: files.filter((file) => file.path.startsWith('routes/')).length, summary: files.some((file) => file.path.startsWith('summaries/')), bytes: sizeOf(text) }
  })
  return found.filter((entry) => entry !== null)
}

export const createStorageAdminFetch = (storage: StorageDriver, options: StorageAdminOptions = {}) => {
  const defaultLimitBytes = options.storageLimitBytes ?? DEVICE_STORAGE_BYTES
  const retentionDays = options.retentionDays ?? ROUTE_RETENTION_MS / DAY_MS
  const sharingPublicKey = options.sharingPublicKey?.trim() || undefined
  const sharingStoragePublicKey = options.sharingStoragePublicKey?.trim() || undefined
  const usage = (owner: string) => new UsageStore(storage, owner, options)
  // Unknown (null) when the registry fails. The list still loads.
  const registered = async (owner: string) => {
    try {
      return options.isRegistered ? await options.isRegistered(owner) : null
    } catch {
      return null
    }
  }
  const withRegistration = async <T extends UsageReport>(report: T) => ({ ...report, registered: await registered(report.owner) })

  /** Everything storage and the registry know about one owner. Reads only; never creates an index. */
  const detail = async (owner: string) => {
    const [{ publicationRoutes, ...report }, access, registration] = await Promise.all([
      usage(owner)
        .inspect()
        .then((inspected) => ({ ...inspected, publicationRoutes: inspected.routes.filter((route) => route.publicationBytes > 0).map((route) => route.routeId) })),
      loadAccess(storage, owner),
      (async () => {
        if (!options.deviceRecord) return { record: null, registered: await registered(owner) }
        try {
          const record = await options.deviceRecord(owner)
          return { record, registered: record !== null }
        } catch {
          // An older registry has no record route. Fall back to the plain check.
          return { record: null, registered: await registered(owner) }
        }
      })(),
    ])
    return {
      defaultLimitBytes,
      retentionDays,
      ...report,
      registered: registration.registered,
      registration: registration.record,
      access: access ? accessReport(owner, access.text, access.document, sharingPublicKey) : null,
      publications: await publications(storage, owner, publicationRoutes),
      sharing: { publicKey: sharingPublicKey ?? null },
    }
  }

  /**
   * The stored route summaries of an owner whose valid `access.json` grants Asius ("Share with Asius"), newest first,
   * with the Asius grants that unwrap their keys. Encrypted summaries stay encrypted; Ops decrypts them.
   * Without the grant this refuses, also for plain routes.
   */
  const sharedRoutes = async (owner: string, url: URL) => {
    if (!sharingPublicKey || !sharingStoragePublicKey) return errorResponse('Asius sharing is not configured', 503)
    const access = await loadAccess(storage, owner)
    if (!access?.document || !sharesWith(access.document, sharingPublicKey)) return errorResponse('The device does not share recordings with Asius', 403)
    const limit = Number(url.searchParams.get('limit') ?? SUMMARY_PAGE)
    if (!Number.isInteger(limit) || limit < 1 || limit > SUMMARY_PAGE) return errorResponse('Invalid page size', 400)
    const page = await storage.listPage(`${owner}/summaries/`, limit, url.searchParams.get('cursor') || undefined)
    const summaries = await mapLimit(page.objects, async (object) => {
      const found = await storage.getTextVersion(object.key)
      const routeId = found?.metadata?.route
      if (!found || !RouteId.safeParse(routeId).success) return null
      return { routeId: routeId as string, updatedAt: object.updatedAt, deleted: found.metadata?.deleted === 'true', expired: found.metadata?.expired === 'true', ...summaryFields(found) }
    })
    const grants: WrappedAccessKey[] = access.document.keys.flatMap((key) => key.grants.filter((grant) => grant.to === sharingPublicKey))
    return json({ owner, sharing: { publicKey: sharingPublicKey, storagePublicKey: sharingStoragePublicKey }, grants, summaries: summaries.filter((entry) => entry !== null), cursor: page.cursor ?? null })
  }

  return async (request: Request) => {
    const url = new URL(request.url)
    try {
      if (url.pathname === '/owners' && request.method === 'GET') {
        const owners = (await storage.listNamespaces()).filter((owner) => Address.safeParse(owner).success)
        const reports = await mapLimit(owners, async (owner) => {
          const { routes: _routes, pending: _pending, indexBytes: _indexBytes, ...report } = await usage(owner).inspect()
          return withRegistration(report)
        })
        reports.sort((a, b) => b.usedBytes + b.reservedBytes - (a.usedBytes + a.reservedBytes) || a.owner.localeCompare(b.owner))
        return json({ defaultLimitBytes, retentionDays, owners: reports })
      }
      const match = /^\/owners\/([^/]+)(\/policy|\/shared-routes)?$/.exec(url.pathname)
      if (match) {
        const owner = decodeURIComponent(match[1])
        if (!Address.safeParse(owner).success) return errorResponse('Invalid owner', 400)
        if (!match[2] && request.method === 'GET') return json(await detail(owner))
        if (match[2] === '/shared-routes' && request.method === 'GET') return await sharedRoutes(owner, url)
        if (match[2] === '/policy' && request.method === 'PUT') {
          const policy = PolicyWrite.safeParse(await request.json().catch(() => null))
          if (!policy.success) return errorResponse('Invalid storage policy', 400)
          await usage(owner).setPolicy(policy.data)
          return json(await detail(owner))
        }
      }
      return errorResponse('Not found', 404)
    } catch (error) {
      if (error instanceof Response) return error
      return errorResponse(error instanceof Error ? error.message : String(error), 500)
    }
  }
}
