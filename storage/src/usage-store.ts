import { summaryPath } from './route-path.ts'
import type { StorageDriver } from './storage.ts'
import { Address, NO_ENCRYPTION } from './schema.ts'
import { DAY_MS, DEVICE_STORAGE_BYTES, ROUTE_RETENTION_MS, STORAGE_FULL_MESSAGE, UPLOAD_BLOCKED_MESSAGE, UPLOAD_DISABLED_MESSAGE } from './upload-policy.ts'

type Pending = {
  id: string
  size: number
  expiresAt: number
  etag?: string
  checksum?: string
  text?: string
  metadata?: Record<string, string>
}
type AccountedObject = { size: number; pending?: Pending }
type SavedRoute = { createdAt: number; preserved: boolean; deleted?: boolean; cleaned?: boolean }
/** Operator settings for one owner. `limitBytes` replaces the default quota. A block refuses all growth. */
export type StoragePolicy = { blocked: boolean; limitBytes: number | null }
type SavedPolicy = { blocked?: true; limitBytes?: number; updatedAt: number }
type Usage = { v: 1; objects: Record<string, AccountedObject>; routes: Record<string, SavedRoute>; policy?: SavedPolicy; lastWriteAt?: number }
export type UsageOptions = { now?: () => number; registered?: boolean; storageLimitBytes?: number; retentionDays?: number }
export type UsageRoute = {
  routeId: string
  createdAt: number
  expiresAt: number | null
  usedBytes: number
  reservedBytes: number
  files: number
  /** Segments with at least one recording file. */
  segments: number
  /** Stored bytes per recording file name, for example `qcamera.mp4`. */
  fileBytes: Record<string, number>
  summaryBytes: number
  /** The size of `public.json`; 0 when the route was never published. */
  publicationBytes: number
  preserved: boolean
  deleted: boolean
  /** Deletion finished: the recordings are gone and only the summary claim stays. */
  cleaned: boolean
}
/** An upload or server write that holds a reservation now. */
export type UsagePending = { path: string; bytes: number; expiresAt: number }
export type UsageReport = {
  owner: string
  indexed: boolean
  usedBytes: number
  reservedBytes: number
  limitBytes: number
  customLimitBytes: number | null
  blocked: boolean
  policyUpdatedAt: number | null
  routeCount: number
  preservedCount: number
  lastWriteAt: number | null
}
const encoder = new TextEncoder()
const sizeOf = (text: string) => encoder.encode(text).length
const usagePath = (owner: string) => `${owner}/usage.json`
const fail = (error: string, status: number): never => {
  throw Response.json({ error }, { status })
}
const routeForPath = (path: string) => /^routes\/([^/]+)\//.exec(path)?.[1]
const sumObjects = (objects: AccountedObject[]) =>
  objects.reduce((sum, object) => ({ usedBytes: sum.usedBytes + object.size, reservedBytes: sum.reservedBytes + Math.max(0, (object.pending?.size ?? 0) - object.size) }), { usedBytes: 0, reservedBytes: 0 })
const totals = (state: Usage) => sumObjects(Object.values(state.objects))

// One conditional R2 object serializes byte reservations and preserved/deletion decisions.
// The object inventory remains authoritative for downloads and file metadata.
export class UsageStore {
  readonly limit: number
  readonly registered: boolean
  readonly now: () => number
  readonly retentionDays: number
  private get retentionMs() {
    return this.retentionDays * DAY_MS
  }
  constructor(
    readonly storage: StorageDriver,
    readonly owner: string,
    options: UsageOptions = {},
  ) {
    this.limit = options.storageLimitBytes ?? DEVICE_STORAGE_BYTES
    this.retentionDays = options.retentionDays ?? ROUTE_RETENTION_MS / DAY_MS
    this.registered = options.registered === true
    this.now = options.now ?? Date.now
  }
  get allowed() {
    return this.registered
  }
  requireAllowed() {
    if (!this.allowed) fail(UPLOAD_DISABLED_MESSAGE, 403)
  }
  /** The owner's custom limit replaces the default. */
  private limitOf(state: Usage) {
    return state.policy?.limitBytes ?? this.limit
  }

  private async load(): Promise<{ state: Usage; etag: string }> {
    const saved = await this.storage.getTextVersion(usagePath(this.owner))
    if (saved) return { state: JSON.parse(saved.text) as Usage, etag: saved.etag }
    const state: Usage = { v: 1, objects: {}, routes: {} }
    // Bootstrap existing namespaces once. Start their retention period at adoption,
    // since an overwritten encrypted summary cannot establish its original upload date.
    for (const object of await this.storage.list(`${this.owner}/`)) {
      const path = object.key.slice(this.owner.length + 1)
      if (!path.startsWith('routes/') && !path.startsWith('summaries/')) continue
      state.objects[path] = { size: object.size }
      if (path.startsWith('summaries/')) {
        const info = await this.storage.head(object.key)
        const id = info?.metadata?.route
        if (id) state.routes[id] = { createdAt: this.now(), preserved: false, deleted: info.metadata?.deleted === 'true' }
      }
    }
    if (!(await this.storage.putTextIfMatch(usagePath(this.owner), JSON.stringify(state), undefined))) return this.load()
    return this.load()
  }

  private async change<T>(update: (state: Usage) => T): Promise<T> {
    for (let attempt = 0; attempt < 30; attempt++) {
      const { state, etag } = await this.load()
      const value = update(state)
      const text = JSON.stringify(state)
      // Bound control-plane work even for a device sending many tiny files.
      if (sizeOf(text) > 8 * 1024 * 1024) fail('Storage index is full. Delete old routes before uploading.', 507)
      if (await this.storage.putTextIfMatch(usagePath(this.owner), text, etag)) return value
      await new Promise((resolve) => setTimeout(resolve, Math.min(5 * (attempt + 1), 100)))
    }
    return fail('Storage changed. Please retry.', 409)
  }

  async status(canManage = false) {
    const { state } = await this.load()
    const blocked = state.policy?.blocked === true
    return {
      uploadAllowed: this.allowed && !blocked,
      ...(blocked ? { blocked } : {}),
      ...totals(state),
      limitBytes: this.limitOf(state),
      retentionDays: this.retentionDays,
      canManage,
      preserved: Object.entries(state.routes)
        .filter(([, value]) => value.preserved && !value.deleted)
        .map(([id]) => id),
    }
  }

  async setPreserved(routeId: string, preserved: boolean) {
    return this.change((state) => {
      const route = state.routes[routeId]
      if (!route) return fail('Route not found', 404)
      if (route.deleted) return fail('Route is deleted', 410)
      route.preserved = preserved
      return { preserved }
    })
  }

  /** Set the operator policy. Stored data stays. The next reservation follows the new policy. */
  async setPolicy(policy: StoragePolicy) {
    await this.change((state) => {
      state.policy = { ...(policy.blocked ? { blocked: true as const } : {}), ...(policy.limitBytes === null ? {} : { limitBytes: policy.limitBytes }), updatedAt: this.now() }
    })
    return this.inspect()
  }

  /** Usage and routes for operators. Reads the index only and never creates it. */
  async inspect(): Promise<UsageReport & { routes: UsageRoute[]; pending: UsagePending[]; indexBytes: number | null }> {
    const saved = await this.storage.getText(usagePath(this.owner))
    const state: Usage = saved ? JSON.parse(saved) : { v: 1, objects: {}, routes: {} }
    const bySummary = new Map(Object.keys(state.routes).map((routeId) => [summaryPath(routeId), routeId]))
    type Group = { objects: AccountedObject[]; files: number; segments: Set<string>; fileBytes: Record<string, number>; summaryBytes: number; publicationBytes: number }
    const grouped = new Map<string, Group>()
    for (const [path, object] of Object.entries(state.objects)) {
      const routeId = routeForPath(path) ?? bySummary.get(path)
      if (!routeId) continue
      const group = grouped.get(routeId) ?? { objects: [], files: 0, segments: new Set(), fileBytes: {}, summaryBytes: 0, publicationBytes: 0 }
      group.objects.push(object)
      const file = /^routes\/[^/]+\/(\d+)\/([^/]+)$/.exec(path)
      if (file) {
        group.files++
        group.segments.add(file[1])
        group.fileBytes[file[2]] = (group.fileBytes[file[2]] ?? 0) + object.size
      } else if (path.endsWith('/public.json')) group.publicationBytes += object.size
      else if (bySummary.has(path)) group.summaryBytes += object.size
      grouped.set(routeId, group)
    }
    const routes = Object.entries(state.routes)
      .map(([routeId, route]): UsageRoute => {
        const deleted = route.deleted === true
        const preserved = route.preserved && !deleted
        const group = grouped.get(routeId)
        return {
          routeId,
          createdAt: route.createdAt,
          expiresAt: deleted || preserved ? null : route.createdAt + this.retentionMs,
          ...sumObjects(group?.objects ?? []),
          files: group?.files ?? 0,
          segments: group?.segments.size ?? 0,
          fileBytes: group?.fileBytes ?? {},
          summaryBytes: group?.summaryBytes ?? 0,
          publicationBytes: group?.publicationBytes ?? 0,
          preserved,
          deleted,
          cleaned: route.cleaned === true,
        }
      })
      .sort((a, b) => b.routeId.localeCompare(a.routeId))
    // Only sizes and times. The pending text, ETag, and metadata of a server write stay in the index.
    const pending = Object.entries(state.objects)
      .filter(([, object]) => object.pending)
      .map(([path, object]): UsagePending => ({ path, bytes: object.pending!.size, expiresAt: object.pending!.expiresAt }))
      .sort((a, b) => a.path.localeCompare(b.path))
    const lastRoute = Math.max(0, ...routes.map((route) => route.createdAt))
    return {
      owner: this.owner,
      indexed: saved !== undefined,
      ...totals(state),
      limitBytes: this.limitOf(state),
      customLimitBytes: state.policy?.limitBytes ?? null,
      blocked: state.policy?.blocked === true,
      policyUpdatedAt: state.policy?.updatedAt ?? null,
      routeCount: routes.filter((route) => !route.deleted).length,
      preservedCount: routes.filter((route) => route.preserved).length,
      lastWriteAt: state.lastWriteAt ?? (lastRoute || null),
      routes,
      pending,
      indexBytes: saved === undefined ? null : sizeOf(saved),
    }
  }

  async assertActive(routeId: string) {
    const { state } = await this.load()
    if (state.routes[routeId]?.deleted) fail('Route is deleted', 410)
  }

  private async reserve(path: string, pending: Pending, routeId?: string) {
    return this.change((state) => {
      if (routeId && state.routes[routeId]?.deleted) return fail('Route is deleted', 410)
      const object = state.objects[path] ?? { size: 0 }
      if (object.pending) return fail('An upload for this file is pending. Please retry.', 409)
      const before = totals(state)
      object.pending = pending
      state.objects[path] = object
      const after = totals(state)
      const grows = after.usedBytes + after.reservedBytes > before.usedBytes + before.reservedBytes
      // A block keeps stored data, reads, and deletion. It refuses every write that needs more space.
      if (grows && state.policy?.blocked) return fail(UPLOAD_BLOCKED_MESSAGE, 403)
      if (grows && after.usedBytes + after.reservedBytes > this.limitOf(state)) return fail(STORAGE_FULL_MESSAGE, 507)
      return pending
    })
  }

  private async settle(path: string, id: string, routeId?: string) {
    const actual = await this.storage.head(`${this.owner}/${path}`)
    await this.change((state) => {
      if (state.objects[path]?.pending?.id !== id) return
      if (actual) {
        state.objects[path] = { size: actual.size }
        state.lastWriteAt = this.now()
      } else delete state.objects[path]
      if (routeId && actual?.metadata?.route === routeId && !state.routes[routeId]) {
        state.routes[routeId] = { createdAt: this.now(), preserved: false }
      }
    })
  }

  // Persist the small server write as an intent. A later request can safely finish
  // the same conditional write after a Worker crash, without releasing bytes early.
  async writeText(path: string, text: string, etag: string | undefined, metadata: Record<string, string>, routeId: string) {
    await this.recover(path)
    const pending = await this.reserve(path, { id: crypto.randomUUID(), size: sizeOf(text), expiresAt: this.now() + 60_000, etag, text, metadata }, routeId)
    const ok = await this.storage.putTextIfMatch(`${this.owner}/${path}`, text, etag, metadata)
    await this.settle(path, pending.id, path === summaryPath(routeId) ? routeId : undefined)
    return ok
  }

  async reserveUpload(path: string, size: number, checksum: string, expiresIn: number, existingEtag?: string) {
    this.requireAllowed()
    await this.recover(path)
    const saved = (await this.load()).state.objects[path]?.pending
    // Exact retries reuse one reservation, including interrupted replacements.
    if (saved?.checksum === checksum && saved.size === size && saved.etag) {
      return this.change((state) => {
        if (state.routes[routeForPath(path)!]?.deleted) return fail('Route is deleted', 410)
        const pending = state.objects[path]?.pending
        if (pending?.id !== saved.id) return fail('Upload changed. Please retry.', 409)
        pending.expiresAt = this.now() + expiresIn * 1000 + 30_000
        return pending
      })
    }
    const pending = await this.reserve(path, { id: crypto.randomUUID(), size: Math.max(size, 36), checksum, expiresAt: this.now() + expiresIn * 1000 + 30_000, etag: existingEtag }, routeForPath(path))
    let etag = existingEtag
    if (!etag) {
      const key = `${this.owner}/${path}`
      // Every recording PUT uses If-Match, including its first upload. Removing a
      // route then invalidates outstanding PUTs instead of allowing resurrection.
      if (!(await this.storage.putTextIfMatch(key, pending.id, undefined, { reservation: pending.id }))) {
        await this.settle(path, pending.id)
        return fail('Recording changed. Please retry.', 409)
      }
      etag = (await this.storage.head(key))!.etag
    }
    if (!etag) return fail('Could not establish the upload precondition. Please retry.', 503)
    return this.change((state) => {
      if (state.routes[routeForPath(path)!]?.deleted) return fail('Route is deleted', 410)
      const current = state.objects[path]?.pending
      if (current?.id !== pending.id) return fail('Upload reservation expired. Please retry.', 409)
      current.etag = etag
      return current
    })
  }

  async complete(path: string, checksum: string) {
    const { state } = await this.load()
    const pending = state.objects[path]?.pending
    if (pending?.checksum === checksum) await this.settle(path, pending.id)
  }

  async recover(path: string) {
    const { state } = await this.load()
    const pending = state.objects[path]?.pending
    if (!pending) return
    const key = `${this.owner}/${path}`
    if (pending.text !== undefined) {
      await this.storage.putTextIfMatch(key, pending.text, pending.etag, pending.metadata)
      await this.settle(path, pending.id, pending.metadata?.route)
      return
    }
    const actual = await this.storage.head(key)
    if (actual && actual.checksumSha256 === pending.checksum && actual.size === pending.size) {
      await this.settle(path, pending.id)
    } else if (pending.expiresAt <= this.now() && (!actual || actual.metadata?.reservation === pending.id)) {
      // Fence a first-upload placeholder before dropping its reservation. All
      // previously signed requests require its old ETag and can no longer commit.
      if (actual && !(await this.storage.putTextIfMatch(key, crypto.randomUUID(), actual.etag, { reservation: pending.id }))) return
      if (actual) await this.storage.delete(key)
      await this.settle(path, pending.id)
    }
    // A failed replacement keeps its reservation and original recording. An exact
    // retry or route deletion releases it. Never guess that an in-flight PUT ended.
  }

  async deleteRoute(routeId: string, deletion?: { text: string; etag: string; plain?: boolean }, onlyExpired = false) {
    const path = summaryPath(routeId)
    await this.recover(path)
    if (deletion && (await this.storage.head(`${this.owner}/${path}`))?.etag !== deletion.etag) return fail('Summary changed. Reload before deleting.', 412)
    const selected = await this.change((state) => {
      const route = state.routes[routeId]
      if (!route) return false
      if (onlyExpired && !route.deleted && (route.preserved || route.createdAt + this.retentionMs > this.now())) return false
      const busy = Object.entries(state.objects).some(([key, value]) => (key === path || key.startsWith(`routes/${routeId}/`)) && value.pending && (value.pending.text !== undefined || !value.pending.etag))
      if (busy) return fail('Route uploads are being prepared. Please retry deletion.', 409)
      let text = deletion?.text ?? ''
      const summary = state.objects[path] ?? { size: 0 }
      const growth = Math.max(0, sizeOf(text) - summary.size)
      const total = totals(state)
      // Deletion must remain possible at the quota. A client-supplied tombstone
      // must not become a way to write unaccounted encrypted data.
      if ((growth > 0 && state.policy?.blocked) || total.usedBytes + total.reservedBytes + growth > this.limitOf(state)) text = ''
      else summary.size += growth
      state.objects[path] = summary
      route.deleted = true
      route.preserved = false
      return { text }
    })
    if (!selected) return false
    const key = `${this.owner}/${path}`
    const current = await this.storage.getTextVersion(key)
    if (current && current.metadata?.deleted !== 'true') {
      const plain: Record<string, string> = deletion?.plain && selected.text ? { encryption: NO_ENCRYPTION } : {}
      if (!(await this.storage.putTextIfMatch(key, selected.text, current.etag, { route: routeId, deleted: 'true', expired: String(!selected.text), ...plain }))) return false
    }
    await this.storage.deleteMany((await this.storage.list(`${this.owner}/routes/${routeId}/`)).map((object) => object.key))
    const summary = await this.storage.head(key)
    await this.change((state) => {
      for (const object of Object.keys(state.objects)) if (object.startsWith(`routes/${routeId}/`)) delete state.objects[object]
      if (summary) state.objects[path] = { size: summary.size }
      state.routes[routeId].cleaned = true
    })
    return true
  }

  async maintain() {
    const { state } = await this.load()
    for (const [path, object] of Object.entries(state.objects)) if (object.pending) await this.recover(path)
    for (const [id, route] of Object.entries((await this.load()).state.routes)) {
      if ((!route.deleted && !route.preserved && route.createdAt + this.retentionMs <= this.now()) || (route.deleted && !route.cleaned)) {
        try {
          await this.deleteRoute(id, undefined, true)
        } catch (error) {
          if (!(error instanceof Response) || error.status !== 409) throw error
          // An active metadata write can finish before the next cleanup pass.
        }
      }
    }
    await this.reconcile()
  }

  async reconcile() {
    // Do not overwrite a mutation which started while the inventory was loading.
    // In-flight PUTs retain their full reservation until completion is verified.
    for (let attempt = 0; attempt < 3; attempt++) {
      const { state, etag } = await this.load()
      const found = new Set<string>()
      for (const object of await this.storage.list(`${this.owner}/`)) {
        const path = object.key.slice(this.owner.length + 1)
        if (!path.startsWith('routes/') && !path.startsWith('summaries/')) continue
        const routeId = routeForPath(path)
        if (routeId && state.routes[routeId]?.deleted) {
          // Also remove late initialization placeholders after an interrupted
          // delete. Deleted routes never become writable again.
          await this.storage.delete(object.key)
          continue
        }
        found.add(path)
        if (!state.objects[path]?.pending) state.objects[path] = { size: object.size }
      }
      for (const [path, object] of Object.entries(state.objects)) if (!object.pending && !found.has(path)) delete state.objects[path]
      if (await this.storage.putTextIfMatch(usagePath(this.owner), JSON.stringify(state), etag)) return
    }
    throw new Error(`Storage reconciliation remained busy for ${this.owner}`)
  }
}

export async function maintainStorage(storage: StorageDriver, options: UsageOptions = {}) {
  // Retention continues independently of registration and service availability.
  const owners = new Set<string>()
  for (const owner of await storage.listNamespaces()) if (Address.safeParse(owner).success) owners.add(owner)
  const failures: unknown[] = []
  for (const owner of owners) {
    try {
      await new UsageStore(storage, owner, options).maintain()
    } catch (error) {
      failures.push(new Error(`Storage maintenance failed for ${owner}`, { cause: error }))
    }
  }
  if (failures.length) throw new AggregateError(failures, 'Storage maintenance failed')
}
