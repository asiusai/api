import z from 'zod'
import { Address } from './schema.ts'
import type { StorageDriver } from './storage.ts'
import { DAY_MS, DEVICE_STORAGE_BYTES, ROUTE_RETENTION_MS } from './upload-policy.ts'
import { UsageStore, type UsageOptions, type UsageReport } from './usage-store.ts'

// Operator API: usage of every owner, and the block and custom limit of one owner.
// Only the StorageAdmin entrypoint of the Worker serves it, and only a service binding reaches that entrypoint.
// The public handler and the self-hosted Bun server never route to it.

export type StorageAdminOptions = UsageOptions & { isRegistered?: (owner: string) => Promise<boolean> }

const PolicyWrite = z.object({ blocked: z.boolean(), limitBytes: z.number().int().positive().max(1e15).nullable() }).strict()

// Each owner costs one index read and one registry check. Bound the parallel subrequests.
const CONCURRENCY = 8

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

export const createStorageAdminFetch = (storage: StorageDriver, options: StorageAdminOptions = {}) => {
  const defaultLimitBytes = options.storageLimitBytes ?? DEVICE_STORAGE_BYTES
  const retentionDays = options.retentionDays ?? ROUTE_RETENTION_MS / DAY_MS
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

  return async (request: Request) => {
    const url = new URL(request.url)
    try {
      if (url.pathname === '/owners' && request.method === 'GET') {
        const owners = (await storage.listNamespaces()).filter((owner) => Address.safeParse(owner).success)
        const reports = await mapLimit(owners, async (owner) => {
          const { routes: _routes, ...report } = await usage(owner).inspect()
          return withRegistration(report)
        })
        reports.sort((a, b) => b.usedBytes + b.reservedBytes - (a.usedBytes + a.reservedBytes) || a.owner.localeCompare(b.owner))
        return json({ defaultLimitBytes, retentionDays, owners: reports })
      }
      const match = /^\/owners\/([^/]+)(\/policy)?$/.exec(url.pathname)
      if (match) {
        const owner = decodeURIComponent(match[1])
        if (!Address.safeParse(owner).success) return errorResponse('Invalid owner', 400)
        if (!match[2] && request.method === 'GET') return json({ defaultLimitBytes, retentionDays, ...(await withRegistration(await usage(owner).inspect())) })
        if (match[2] && request.method === 'PUT') {
          const policy = PolicyWrite.safeParse(await request.json().catch(() => null))
          if (!policy.success) return errorResponse('Invalid storage policy', 400)
          return json({ defaultLimitBytes, retentionDays, ...(await withRegistration(await usage(owner).setPolicy(policy.data))) })
        }
      }
      return errorResponse('Not found', 404)
    } catch (error) {
      if (error instanceof Response) return error
      return errorResponse(error instanceof Error ? error.message : String(error), 500)
    }
  }
}
