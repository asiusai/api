import type { StorageDriver } from './storage.ts'
import { isAddress } from '../../schema/address.ts'
import { NO_ENCRYPTION, summaryPath } from '../../schema/storage.ts'
import { fail, ServiceError } from '../../auth/errors.ts'
import { mapLimit } from './recording-store.ts'
import { DAY_MS, DEVICE_STORAGE_BYTES, RETENTION_MS, STORAGE_FULL_MESSAGE, UPLOAD_BLOCKED_MESSAGE, UPLOAD_DISABLED_MESSAGE } from './upload-policy.ts'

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
type SavedRecording = { createdAt: number; preserved: boolean; deleted?: boolean; cleaned?: boolean }
/** Operator settings for one owner. `limitBytes` replaces the default quota. A block refuses all growth. */
export type StoragePolicy = { blocked: boolean; limitBytes: number | null }
type SavedPolicy = { blocked?: true; limitBytes?: number; updatedAt: number }
type Usage = { v: 2; objects: Record<string, AccountedObject>; recordings: Record<string, SavedRecording>; policy?: SavedPolicy; lastWriteAt?: number }
export type UsageOptions = { now?: () => number; registered?: boolean; storageLimitBytes?: number; retentionDays?: number }
export type UsageRecording = {
  recordingId: string
  createdAt: number
  expiresAt: number | null
  usedBytes: number
  reservedBytes: number
  files: number
  /** Stored bytes per file name (the last part of the file path), for example `qcamera.mp4`. */
  fileBytes: Record<string, number>
  summaryBytes: number
  /** The size of `publication.json`; 0 when the recording was never published. */
  publicationBytes: number
  preserved: boolean
  deleted: boolean
  /** Deletion finished: the files are gone and only the summary claim stays. */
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
  recordingCount: number
  preservedCount: number
  lastWriteAt: number | null
}
const encoder = new TextEncoder()
const sizeOf = (text: string) => encoder.encode(text).length
const usagePath = (owner: string) => `${owner}/usage.json`
const recordingForPath = (path: string) => /^recordings\/([^/]+)\//.exec(path)?.[1]
export const publicationPath = (recordingId: string) => `recordings/${recordingId}/publication.json`
const filesPrefix = (recordingId: string) => `recordings/${recordingId}/files/`
const sumObjects = (objects: AccountedObject[]) => {
  let usedBytes = 0
  let reservedBytes = 0
  for (let i = 0; i < objects.length; i++) {
    const object = objects[i]!
    usedBytes += object.size
    const extra = (object.pending?.size ?? 0) - object.size
    if (extra > 0) reservedBytes += extra
  }
  return { usedBytes, reservedBytes }
}
const totals = (state: Usage) => {
  let usedBytes = 0
  let reservedBytes = 0
  for (const key in state.objects) {
    const object = state.objects[key]!
    usedBytes += object.size
    const extra = (object.pending?.size ?? 0) - object.size
    if (extra > 0) reservedBytes += extra
  }
  return { usedBytes, reservedBytes }
}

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
    this.retentionDays = options.retentionDays ?? RETENTION_MS / DAY_MS
    this.registered = options.registered === true
    this.now = options.now ?? Date.now
  }
  get allowed() {
    return this.registered
  }
  requireAllowed() {
    if (!this.allowed) fail('registration_required', UPLOAD_DISABLED_MESSAGE)
  }
  /** The owner's custom limit replaces the default. */
  private limitOf(state: Usage) {
    return state.policy?.limitBytes ?? this.limit
  }

  private async load(): Promise<{ state: Usage; etag: string }> {
    const saved = await this.storage.getTextVersion(usagePath(this.owner))
    const existing = saved ? (JSON.parse(saved.text) as Partial<Usage>) : undefined
    if (saved && existing?.v === 2 && existing.objects && existing.recordings) return { state: existing as Usage, etag: saved.etag }
    const state: Usage = { v: 2, objects: {}, recordings: {}, ...(existing?.policy ? { policy: existing.policy } : {}) }
    // Bootstrap existing namespaces once (also replaces retired v1 indexes). Start their retention period at adoption,
    // since an overwritten encrypted summary cannot establish its original upload date.
    for (const object of await this.storage.list(`${this.owner}/recordings/`)) {
      const path = object.key.slice(this.owner.length + 1)
      state.objects[path] = { size: object.size }
      const id = recordingForPath(path)
      if (id && path === summaryPath(id)) {
        const info = await this.storage.head(object.key)
        state.recordings[id] = { createdAt: this.now(), preserved: false, deleted: info?.metadata?.deleted === 'true' }
      }
    }
    const put = await this.storage.putTextIfMatch(usagePath(this.owner), JSON.stringify(state), saved?.etag)
    if (put.ok && put.etag) return { state, etag: put.etag }
    return this.load()
  }

  private async changeWithState<T>(update: (state: Usage) => T, initial?: { state: Usage; etag: string }): Promise<{ value: T; loaded?: { state: Usage; etag: string }; textBytes: number; state: Usage }> {
    for (let attempt = 0; attempt < 30; attempt++) {
      const { state, etag } = attempt === 0 && initial ? initial : await this.load()
      const value = update(state)
      const text = JSON.stringify(state)
      const textBytes = sizeOf(text)
      // Bound control-plane work even for a device sending many tiny files.
      if (textBytes > 8 * 1024 * 1024) fail('storage_full', 'Storage index is full. Delete old recordings before uploading.')
      const put = await this.storage.putTextIfMatch(usagePath(this.owner), text, etag)
      if (put.ok) return { value, loaded: put.etag ? { state, etag: put.etag } : undefined, textBytes, state }
      await new Promise((resolve) => setTimeout(resolve, Math.min(5 * (attempt + 1), 100)))
    }
    return fail('conflict', 'Storage changed. Please retry.')
  }

  private async change<T>(update: (state: Usage) => T, initial?: { state: Usage; etag: string }): Promise<T> {
    return (await this.changeWithState(update, initial)).value
  }

  private statusFrom(state: Usage, canManage: boolean) {
    const blocked = state.policy?.blocked === true
    return {
      uploadAllowed: this.allowed && !blocked,
      blocked,
      ...totals(state),
      limitBytes: this.limitOf(state),
      retentionDays: this.retentionDays,
      canManage,
      preserved: Object.entries(state.recordings)
        .filter(([, value]) => value.preserved && !value.deleted)
        .map(([id]) => id),
    }
  }

  async status(canManage = false) {
    const { state } = await this.load()
    return this.statusFrom(state, canManage)
  }

  async setPreserved(recordingId: string, preserved: boolean) {
    return this.change((state) => {
      const recording = state.recordings[recordingId]
      if (!recording) return fail('not_found', 'Recording not found')
      if (recording.deleted) return fail('recording_deleted', 'Recording is deleted')
      recording.preserved = preserved
      return { preserved, status: this.statusFrom(state, true) }
    })
  }

  /** Set the operator policy. Stored data stays. The next reservation follows the new policy. */
  async setPolicy(policy: StoragePolicy) {
    const { state, textBytes } = await this.changeWithState((current) => {
      current.policy = { ...(policy.blocked ? { blocked: true as const } : {}), ...(policy.limitBytes === null ? {} : { limitBytes: policy.limitBytes }), updatedAt: this.now() }
    })
    return this.inspectState(state, true, textBytes)
  }

  private inspectState(state: Usage, indexed: boolean, indexBytes: number | null): UsageReport & { recordings: UsageRecording[]; pending: UsagePending[]; indexBytes: number | null } {
    type Group = { objects: AccountedObject[]; files: number; fileBytes: Record<string, number>; summaryBytes: number; publicationBytes: number }
    const grouped = new Map<string, Group>()
    for (const [path, object] of Object.entries(state.objects)) {
      const recordingId = recordingForPath(path)
      if (!recordingId) continue
      const group = grouped.get(recordingId) ?? { objects: [], files: 0, fileBytes: {}, summaryBytes: 0, publicationBytes: 0 }
      group.objects.push(object)
      if (path.startsWith(filesPrefix(recordingId))) {
        const name = path.slice(path.lastIndexOf('/') + 1)
        group.files++
        group.fileBytes[name] = (group.fileBytes[name] ?? 0) + object.size
      } else if (path === publicationPath(recordingId)) group.publicationBytes += object.size
      else if (path === summaryPath(recordingId)) group.summaryBytes += object.size
      grouped.set(recordingId, group)
    }
    const recordings = Object.entries(state.recordings)
      .map(([recordingId, recording]): UsageRecording => {
        const deleted = recording.deleted === true
        const preserved = recording.preserved && !deleted
        const group = grouped.get(recordingId)
        return {
          recordingId,
          createdAt: recording.createdAt,
          expiresAt: deleted || preserved ? null : recording.createdAt + this.retentionMs,
          ...sumObjects(group?.objects ?? []),
          files: group?.files ?? 0,
          fileBytes: group?.fileBytes ?? {},
          summaryBytes: group?.summaryBytes ?? 0,
          publicationBytes: group?.publicationBytes ?? 0,
          preserved,
          deleted,
          cleaned: recording.cleaned === true,
        }
      })
      .sort((a, b) => b.createdAt - a.createdAt || b.recordingId.localeCompare(a.recordingId))
    // Only sizes and times. The pending text, ETag, and metadata of a server write stay in the index.
    const pending = Object.entries(state.objects)
      .filter(([, object]) => object.pending)
      .map(([path, object]): UsagePending => ({ path, bytes: object.pending!.size, expiresAt: object.pending!.expiresAt }))
      .sort((a, b) => a.path.localeCompare(b.path))
    let lastRecording = 0
    let recordingCount = 0
    let preservedCount = 0
    for (let i = 0; i < recordings.length; i++) {
      const recording = recordings[i]!
      if (recording.createdAt > lastRecording) lastRecording = recording.createdAt
      if (!recording.deleted) recordingCount++
      if (recording.preserved) preservedCount++
    }
    return {
      owner: this.owner,
      indexed,
      ...totals(state),
      limitBytes: this.limitOf(state),
      customLimitBytes: state.policy?.limitBytes ?? null,
      blocked: state.policy?.blocked === true,
      policyUpdatedAt: state.policy?.updatedAt ?? null,
      recordingCount,
      preservedCount,
      lastWriteAt: state.lastWriteAt ?? (lastRecording || null),
      recordings,
      pending,
      indexBytes,
    }
  }

  /** Usage and recordings for operators. Reads the index only and never creates it. */
  async inspect(): Promise<UsageReport & { recordings: UsageRecording[]; pending: UsagePending[]; indexBytes: number | null }> {
    const saved = await this.storage.getText(usagePath(this.owner))
    const parsed = saved ? (JSON.parse(saved) as Partial<Usage>) : undefined
    const state: Usage = parsed?.v === 2 && parsed.objects && parsed.recordings ? (parsed as Usage) : { v: 2, objects: {}, recordings: {}, ...(parsed?.policy ? { policy: parsed.policy } : {}) }
    return this.inspectState(state, saved !== undefined, saved === undefined ? null : sizeOf(saved))
  }

  async loadActive(recordingId: string): Promise<{ state: Usage; etag: string }> {
    const loaded = await this.load()
    if (loaded.state.recordings[recordingId]?.deleted) fail('recording_deleted', 'Recording is deleted')
    return loaded
  }

  async assertActive(recordingId: string) {
    await this.loadActive(recordingId)
  }

  private async reserve(path: string, pending: Pending, recordingId?: string, initial?: { state: Usage; etag: string }) {
    return this.changeWithState((state) => {
      if (recordingId && state.recordings[recordingId]?.deleted) return fail('recording_deleted', 'Recording is deleted')
      const object = state.objects[path] ?? { size: 0 }
      if (object.pending) return fail('conflict', 'An upload for this file is pending. Please retry.')
      const delta = Math.max(0, pending.size - object.size)
      // A block keeps stored data, reads, and deletion. It refuses every write that needs more space.
      if (delta > 0) {
        if (state.policy?.blocked) return fail('uploads_blocked', UPLOAD_BLOCKED_MESSAGE)
        const before = totals(state)
        if (before.usedBytes + before.reservedBytes + delta > this.limitOf(state)) return fail('storage_full', STORAGE_FULL_MESSAGE)
      }
      object.pending = pending
      state.objects[path] = object
      return pending
    }, initial)
  }

  private async settle(
    path: string,
    id: string,
    recordingId?: string,
    knownActual?: { size: number; metadata?: Record<string, string> },
    initial?: { state: Usage; etag: string },
  ) {
    const actual = knownActual ?? (await this.storage.head(`${this.owner}/${path}`))
    await this.change((state) => {
      if (state.objects[path]?.pending?.id !== id) return
      if (actual) {
        state.objects[path] = { size: actual.size }
        state.lastWriteAt = this.now()
      } else delete state.objects[path]
      if (recordingId && actual?.metadata?.recording === recordingId && !state.recordings[recordingId]) {
        state.recordings[recordingId] = { createdAt: Number(actual.metadata.created) || this.now(), preserved: false }
      }
    }, initial)
  }

  // Persist the small server write as an intent. A later request can safely finish
  // the same conditional write after a Worker crash, without releasing bytes early.
  async writeText(path: string, text: string, etag: string | undefined, metadata: Record<string, string>, recordingId: string, initial?: { state: Usage; etag: string }) {
    const loaded = initial ?? (await this.recover(path))
    const textSize = sizeOf(text)
    const { value: pending, loaded: afterReserve } = await this.reserve(
      path,
      { id: crypto.randomUUID(), size: textSize, expiresAt: this.now() + 60_000, etag, text, metadata },
      recordingId,
      loaded,
    )
    const put = await this.storage.putTextIfMatch(`${this.owner}/${path}`, text, etag, metadata)
    await this.settle(path, pending.id, path === summaryPath(recordingId) ? recordingId : undefined, put.ok ? { size: textSize, metadata } : undefined, afterReserve)
    return put
  }

  async reserveUpload(path: string, size: number, checksum: string, expiresIn: number, existingEtag?: string, initial?: { state: Usage; etag: string }) {
    this.requireAllowed()
    const loaded = initial ?? (await this.recover(path)) ?? (await this.load())
    const saved = loaded.state.objects[path]?.pending
    // Exact retries reuse one reservation, including interrupted replacements.
    if (saved?.checksum === checksum && saved.size === size && saved.etag) {
      return this.change((state) => {
        if (state.recordings[recordingForPath(path)!]?.deleted) return fail('recording_deleted', 'Recording is deleted')
        const pending = state.objects[path]?.pending
        if (pending?.id !== saved.id) return fail('conflict', 'Upload changed. Please retry.')
        pending.expiresAt = this.now() + expiresIn * 1000 + 30_000
        return pending
      }, loaded)
    }
    const { value: pending, loaded: afterReserve } = await this.reserve(
      path,
      { id: crypto.randomUUID(), size: Math.max(size, 36), checksum, expiresAt: this.now() + expiresIn * 1000 + 30_000, etag: existingEtag },
      recordingForPath(path),
      loaded,
    )
    let etag = existingEtag
    if (!etag) {
      const key = `${this.owner}/${path}`
      // Every recording PUT uses If-Match, including its first upload. Removing a
      // recording then invalidates outstanding PUTs instead of allowing resurrection.
      const put = await this.storage.putTextIfMatch(key, pending.id, undefined, { reservation: pending.id })
      if (!put.ok) {
        await this.settle(path, pending.id, undefined, undefined, afterReserve)
        return fail('conflict', 'The file changed. Please retry.')
      }
      etag = put.etag ?? (await this.storage.head(key))?.etag
    }
    if (!etag) return fail('unavailable', 'Could not establish the upload precondition. Please retry.')
    return this.change((state) => {
      if (state.recordings[recordingForPath(path)!]?.deleted) return fail('recording_deleted', 'Recording is deleted')
      const current = state.objects[path]?.pending
      if (current?.id !== pending.id) return fail('conflict', 'Upload reservation expired. Please retry.')
      current.etag = etag
      return current
    }, afterReserve)
  }

  async complete(path: string, checksum: string, opts?: { actual?: { size: number; metadata?: Record<string, string> }; initial?: { state: Usage; etag: string } }) {
    const loaded = opts?.initial ?? (await this.load())
    const pending = loaded.state.objects[path]?.pending
    if (pending?.checksum === checksum) await this.settle(path, pending.id, undefined, opts?.actual, loaded)
  }

  async recover(path: string): Promise<{ state: Usage; etag: string } | undefined> {
    const loaded = await this.load()
    const pending = loaded.state.objects[path]?.pending
    if (!pending) return loaded
    const key = `${this.owner}/${path}`
    if (pending.text !== undefined) {
      const put = await this.storage.putTextIfMatch(key, pending.text, pending.etag, pending.metadata)
      await this.settle(path, pending.id, pending.metadata?.recording, put.ok ? { size: sizeOf(pending.text), metadata: pending.metadata } : undefined, loaded)
      return undefined
    }
    const actual = await this.storage.head(key)
    if (actual && actual.checksumSha256 === pending.checksum && actual.size === pending.size) {
      await this.settle(path, pending.id, undefined, actual, loaded)
      return undefined
    } else if (pending.expiresAt <= this.now() && (!actual || actual.metadata?.reservation === pending.id)) {
      // Fence a first-upload placeholder before dropping its reservation. All
      // previously signed requests require its old ETag and can no longer commit.
      if (actual && !(await this.storage.putTextIfMatch(key, crypto.randomUUID(), actual.etag, { reservation: pending.id })).ok) return undefined
      if (actual) await this.storage.delete(key)
      await this.settle(path, pending.id, undefined, undefined, loaded)
      return undefined
    }
    // A failed replacement keeps its reservation and original recording. An exact
    // retry or recording deletion releases it. Never guess that an in-flight PUT ended.
    return loaded
  }

  async deleteRecording(
    recordingId: string,
    deletion?: { text: string; etag: string; plain?: boolean },
    onlyExpired = false,
    preloaded?: { loaded?: { state: Usage; etag: string }; current?: { text: string; etag: string; metadata?: Record<string, string> } },
  ): Promise<{ ok: true; etag?: string } | { ok: false }> {
    const path = summaryPath(recordingId)
    const key = `${this.owner}/${path}`
    const initialLoaded = preloaded?.loaded ?? (await this.recover(path))
    if (deletion && !preloaded?.current) {
      const head = await this.storage.head(key)
      if (head?.etag !== deletion.etag) return fail('precondition_failed', 'Summary changed. Reload before deleting.', head?.etag ? { etag: head.etag } : {})
    }
    const { value: selected, loaded: afterMark } = await this.changeWithState((state) => {
      const recording = state.recordings[recordingId]
      if (!recording) return false
      if (onlyExpired && !recording.deleted && (recording.preserved || recording.createdAt + this.retentionMs > this.now())) return false
      const busy = Object.entries(state.objects).some(([objectPath, value]) => objectPath.startsWith(`recordings/${recordingId}/`) && value.pending && (value.pending.text !== undefined || !value.pending.etag))
      if (busy) return fail('conflict', 'Uploads of this recording are being prepared. Please retry deletion.')
      let text = deletion?.text ?? ''
      const summary = state.objects[path] ?? { size: 0 }
      const growth = Math.max(0, sizeOf(text) - summary.size)
      const total = totals(state)
      // Deletion must remain possible at the quota. A client-supplied tombstone
      // must not become a way to write unaccounted encrypted data.
      if ((growth > 0 && state.policy?.blocked) || total.usedBytes + total.reservedBytes + growth > this.limitOf(state)) text = ''
      else summary.size += growth
      state.objects[path] = summary
      recording.deleted = true
      recording.preserved = false
      return { text }
    }, initialLoaded)
    if (!selected) return { ok: false }
    const current = preloaded?.current ?? (await this.storage.getTextVersion(key))
    let summarySize: number | undefined
    let summaryEtag = current?.etag
    if (current && current.metadata?.deleted !== 'true') {
      const plain: Record<string, string> = deletion?.plain && selected.text ? { encryption: NO_ENCRYPTION } : {}
      const created: Record<string, string> = current.metadata?.created ? { created: current.metadata.created } : {}
      const put = await this.storage.putTextIfMatch(key, selected.text, current.etag, { recording: recordingId, ...created, deleted: 'true', expired: String(!selected.text), ...plain })
      if (!put.ok) return { ok: false }
      summarySize = sizeOf(selected.text)
      summaryEtag = put.etag
    } else if (current) {
      summarySize = sizeOf(current.text)
    }
    const removed = [...(await this.storage.list(`${this.owner}/${filesPrefix(recordingId)}`)).map((object) => object.key), `${this.owner}/${publicationPath(recordingId)}`]
    await this.storage.deleteMany(removed)
    const finalSize = summarySize ?? (await this.storage.head(key))?.size
    await this.change((state) => {
      for (const object of Object.keys(state.objects)) if (object.startsWith(`recordings/${recordingId}/`) && object !== path) delete state.objects[object]
      if (finalSize !== undefined) state.objects[path] = { size: finalSize }
      state.recordings[recordingId].cleaned = true
    }, afterMark)
    return { ok: true, etag: summaryEtag }
  }

  async maintain() {
    const initial = await this.load()
    let recovered = false
    for (const [path, object] of Object.entries(initial.state.objects)) {
      if (object.pending) {
        await this.recover(path)
        recovered = true
      }
    }
    const { state } = recovered ? await this.load() : initial
    for (const [id, recording] of Object.entries(state.recordings)) {
      if ((!recording.deleted && !recording.preserved && recording.createdAt + this.retentionMs <= this.now()) || (recording.deleted && !recording.cleaned)) {
        try {
          await this.deleteRecording(id, undefined, true)
        } catch (error) {
          if (!(error instanceof ServiceError) || error.code !== 'conflict') throw error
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
      const stale: string[] = []
      let dirty = false
      for (const object of await this.storage.list(`${this.owner}/recordings/`)) {
        const path = object.key.slice(this.owner.length + 1)
        const recordingId = recordingForPath(path)
        if (recordingId && path !== summaryPath(recordingId) && state.recordings[recordingId]?.deleted) {
          // Also remove late initialization placeholders after an interrupted
          // delete. Deleted recordings never become writable again.
          stale.push(object.key)
          continue
        }
        found.add(path)
        const existing = state.objects[path]
        if (!existing?.pending && existing?.size !== object.size) {
          state.objects[path] = { size: object.size }
          dirty = true
        }
      }
      if (stale.length) await this.storage.deleteMany(stale)
      for (const [path, object] of Object.entries(state.objects)) {
        if (!object.pending && !found.has(path)) {
          delete state.objects[path]
          dirty = true
        }
      }
      if (!dirty) return
      if ((await this.storage.putTextIfMatch(usagePath(this.owner), JSON.stringify(state), etag)).ok) return
    }
    throw new Error(`Storage reconciliation remained busy for ${this.owner}`)
  }
}

export async function maintainStorage(storage: StorageDriver, options: UsageOptions = {}) {
  // Retention continues independently of registration and service availability.
  const owners = [...new Set((await storage.listNamespaces()).filter(isAddress))]
  const failures: unknown[] = []
  await mapLimit(owners, 8, async (owner) => {
    try {
      await new UsageStore(storage, owner, options).maintain()
    } catch (error) {
      failures.push(new Error(`Storage maintenance failed for ${owner}`, { cause: error }))
    }
  })
  if (failures.length) throw new AggregateError(failures, 'Storage maintenance failed')
}
