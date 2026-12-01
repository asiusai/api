import { RouteId, RouteFile, SummaryWrite, PlainSummaryWrite, MAX_SUMMARY_BYTES, NO_ENCRYPTION } from './schema.ts'
import type { StorageDriver } from './storage.ts'
import { decodeEncryptedObject } from './crypto.ts'
import { fromBase64Url } from '../../auth/helpers.ts'
import type { UsageStore } from './usage-store.ts'

import { summaryPath } from './route-path.ts'
export { summaryPath } from './route-path.ts'
export const summaryKey = (owner: string, routeId: string) => `${owner}/${summaryPath(routeId)}`
export const routeFilesPrefix = (owner: string, routeId: string) => `${owner}/routes/${RouteId.parse(routeId)}/`
export const publicKey = (owner: string, routeId: string) => `${routeFilesPrefix(owner, routeId)}public.json`
export const maxCounter = async (storage: StorageDriver, owner: string) => {
  const page = await storage.listPage(`${owner}/summaries/`, 1)
  return page.objects.length ? 0xffffffff - Number.parseInt(page.objects[0].key.split('/').at(-1)!.slice(0, 8), 16) : -1
}
export const claim = async (storage: StorageDriver, owner: string, routeId: string) => {
  const found = await storage.getTextVersion(summaryKey(owner, routeId))
  return found?.metadata?.route === routeId ? found : undefined
}
export const requireClaim = async (storage: StorageDriver, owner: string, routeId: string) => {
  const found = await storage.head(summaryKey(owner, routeId))
  if (!found || found.metadata?.route !== routeId) throw Response.json({ error: 'Upload the route summary first' }, { status: 409 })
  if (found.metadata.deleted === 'true') throw Response.json({ error: 'Route is deleted' }, { status: 410 })
  return found
}
const isPlainSummaryWrite = (value: unknown) => !!value && typeof value === 'object' && 'summary' in value
// Plain routes keep readable `encryption: none` metadata on the summary claim. Missing metadata means encrypted.
export const isPlainClaim = (metadata?: Record<string, string>) => metadata?.encryption === NO_ENCRYPTION
const parseSummaryWrite = (owner: string, routeId: string, value: unknown, deleted: boolean) => {
  const path = summaryPath(routeId)
  if (isPlainSummaryWrite(value)) {
    const body = PlainSummaryWrite.parse(value)
    // The clear summary must claim the same route. Only manual deletion writes a deleted summary.
    if (body.summary.routeId !== routeId || (body.summary.status === 'deleted') !== deleted) throw new Error('Invalid plain summary')
    const text = JSON.stringify(body.summary)
    if (new TextEncoder().encode(text).length > MAX_SUMMARY_BYTES) throw new Error('Summary is too large')
    return { plain: true, text, etag: body.etag }
  }
  const body = SummaryWrite.parse(value)
  const { header } = decodeEncryptedObject(fromBase64Url(body.encrypted))
  if (header.owner !== owner || header.path !== path || header.plaintextLength > MAX_SUMMARY_BYTES) throw new Error('Invalid summary encryption header')
  return { plain: false, text: body.encrypted, etag: body.etag }
}
export const writeSummary = async (storage: StorageDriver, owner: string, routeId: string, value: unknown, deleted: boolean, usage: UsageStore) => {
  const body = parseSummaryWrite(owner, routeId, value, deleted)
  const path = summaryPath(routeId)
  const key = `${owner}/${path}`
  await usage.recover(path)
  await usage.assertActive(routeId)
  const current = await storage.getTextVersion(key)
  if (current && current.metadata?.route !== routeId) return Response.json({ error: 'Route counter conflict', maxCounter: await maxCounter(storage, owner) }, { status: 409 })
  if (current?.metadata?.deleted === 'true') return Response.json({ error: 'Route is deleted' }, { status: 410 })
  if (deleted && !current) return Response.json({ error: 'Route not found' }, { status: 404 })
  // The first summary fixes the route encryption mode. Later writes cannot mix modes.
  if (current && isPlainClaim(current.metadata) !== body.plain) return Response.json({ error: 'Route encryption mode cannot change', encrypted: !isPlainClaim(current.metadata) }, { status: 409 })
  if (current?.etag !== body.etag) return Response.json({ error: 'Summary changed', etag: current?.etag }, { status: 412 })
  // Encrypted bodies are base64url envelopes. Plain bodies are summary JSON. Claim and deletion metadata is readable.
  if (deleted) {
    if (!(await usage.deleteRoute(routeId, { text: body.text, etag: current!.etag, plain: body.plain }))) return Response.json({ error: 'Route changed. Please retry.' }, { status: 409 })
    return Response.json({ etag: (await storage.head(key))!.etag })
  }
  const ok = await usage.writeText(path, body.text, current?.etag, { route: routeId, deleted: 'false', ...(body.plain ? { encryption: NO_ENCRYPTION } : {}) }, routeId)
  if (!ok) {
    const latest = await storage.getTextVersion(key)
    if (latest?.metadata?.route !== routeId) return Response.json({ error: 'Route counter conflict', maxCounter: await maxCounter(storage, owner) }, { status: 409 })
    return Response.json({ error: 'Summary changed', etag: latest.etag }, { status: 412 })
  }
  return Response.json({ etag: (await storage.head(key))!.etag })
}
// Return the stored summary in its own form. Plain summaries never use the encrypted field.
export const summaryFields = (summary: { text: string; metadata?: Record<string, string> }) =>
  isPlainClaim(summary.metadata) ? { plainSummary: summary.text || undefined, encryption: NO_ENCRYPTION } : { encryptedSummary: summary.text || undefined }
export const storedFile = async (storage: StorageDriver, owner: string, key: string) => {
  const path = key.slice(owner.length + 1)
  const match = /^routes\/([0-9a-f]{8}--[0-9a-f]{10})\/(\d+)\/(qcamera\.mp4|[fed]camera\.mp4|[qr]log\.zst)$/.exec(path)
  if (!match) return undefined
  const info = await storage.head(key)
  if (!info?.checksumSha256) return undefined
  return RouteFile.parse({
    path,
    segment: Number(match[2]),
    name: match[3],
    contentType: info.metadata?.type ?? 'application/octet-stream',
    plaintextLength: Number(info.metadata?.plain ?? info.size),
    encryptedLength: info.size,
    checksumSha256: info.checksumSha256,
    sourceSha256: info.metadata?.source,
    registeredAt: info.updatedAt,
    uploadedAt: info.updatedAt,
    ...(info.metadata?.encryption === NO_ENCRYPTION ? { encryption: NO_ENCRYPTION } : {}),
  })
}
export const storedRoute = async (storage: StorageDriver, owner: string, routeId: string) => {
  const summary = await claim(storage, owner, routeId)
  if (!summary || summary.metadata?.deleted === 'true') return undefined
  const files = (await Promise.all((await storage.list(routeFilesPrefix(owner, routeId))).map((o) => storedFile(storage, owner, o.key)))).filter((f) => !!f)
  return { v: 2 as const, owner, routeId, createdAt: 0, updatedAt: 0, ...summaryFields(summary), etag: summary.etag, files }
}
