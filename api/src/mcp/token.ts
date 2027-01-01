import { z } from 'zod'
import { fromBase64Url, toBase64Url } from '../../../auth/crypto.ts'
import { identityFromPublic, ml_dsa65, recordingKeyFromRoot, ROOT_BYTES, signingKeyFromRoot } from '../../../auth/pqc.ts'
import { Address } from '../../../schema/address.ts'
import { canonicalJSON } from '../../../schema/request-proof.ts'
import { PublicHttpsOrigin, SafeOrigin } from './origin.ts'

export const ACCESS_TOKEN_PREFIX = 'asius_mcp_v1.'
export const REFRESH_TOKEN_PREFIX = 'asius_mcpr_v1.'
export const AGENT_SCOPES = ['storage', 'read', 'write'] as const
export type AgentScope = (typeof AGENT_SCOPES)[number]

const AgentScopeSchema = z.enum(AGENT_SCOPES)
const TokenScopes = z
  .array(AgentScopeSchema)
  .min(1)
  .max(AGENT_SCOPES.length)
  .refine((items) => new Set(items).size === items.length, 'Duplicate scope')

const TokenPayload = z
  .object({
    v: z.literal(1),
    s: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
    d: Address,
    a: SafeOrigin.optional(),
    t: PublicHttpsOrigin.optional(),
    c: z.string().min(1).max(512).optional(),
    sc: TokenScopes.optional(),
  })
  .strict()

export type AgentTokenPayload = {
  seed: string
  device: string
  apiHost?: string
  storageHost?: string
  clientId?: string
  scopes?: AgentScope[]
}

export type AgentIdentity = {
  publicKey: string
  signingPublicKey: string
  signingKey: Uint8Array
  storagePublicKey: string
  storageKey: Uint8Array
}

function normalizeScopes(scopes: readonly AgentScope[] | undefined): AgentScope[] | undefined {
  if (scopes === undefined) return undefined
  const set = new Set(scopes)
  const normalized = AGENT_SCOPES.filter((scope) => set.has(scope))
  if (!normalized.length) throw new Error('Agent scopes must not be empty')
  return normalized
}

function encodeWithPrefix(prefix: string, input: AgentTokenPayload): string {
  const seedBytes = fromBase64Url(input.seed)
  if (seedBytes.length !== ROOT_BYTES) throw new Error('Agent seed must be 64 bytes')
  const scopes = normalizeScopes(input.scopes)
  const payload = TokenPayload.parse({
    v: 1,
    s: input.seed,
    d: input.device,
    ...(input.apiHost ? { a: input.apiHost } : {}),
    ...(input.storageHost ? { t: input.storageHost } : {}),
    ...(input.clientId ? { c: input.clientId } : {}),
    ...(scopes ? { sc: scopes } : {}),
  })
  return prefix + toBase64Url(canonicalJSON(payload))
}

function decodeWithPrefix(prefix: string, token: string): AgentTokenPayload | undefined {
  if (!token.startsWith(prefix) || token.length > 2048) return undefined
  try {
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(fromBase64Url(token.slice(prefix.length)))
    const parsed = TokenPayload.safeParse(JSON.parse(raw))
    if (!parsed.success) return undefined
    const seedBytes = fromBase64Url(parsed.data.s)
    if (seedBytes.length !== ROOT_BYTES) return undefined
    const scopes = parsed.data.sc ? AGENT_SCOPES.filter((scope) => parsed.data.sc!.includes(scope)) : undefined
    return {
      seed: parsed.data.s,
      device: parsed.data.d,
      ...(parsed.data.a ? { apiHost: parsed.data.a } : {}),
      ...(parsed.data.t ? { storageHost: parsed.data.t } : {}),
      ...(parsed.data.c ? { clientId: parsed.data.c } : {}),
      ...(scopes ? { scopes } : {}),
    }
  } catch {
    return undefined
  }
}

export const encodeAgentToken = (input: AgentTokenPayload) => encodeWithPrefix(ACCESS_TOKEN_PREFIX, input)
export const decodeAgentToken = (token: string) => decodeWithPrefix(ACCESS_TOKEN_PREFIX, token)
export const encodeRefreshToken = (input: AgentTokenPayload) => encodeWithPrefix(REFRESH_TOKEN_PREFIX, input)
export const decodeRefreshToken = (token: string) => decodeWithPrefix(REFRESH_TOKEN_PREFIX, token)

const identityWipers = new WeakMap<AgentIdentity, () => void>()

export function deriveAgentIdentity(seedBase64Url: string): AgentIdentity {
  const root = fromBase64Url(seedBase64Url)
  if (root.length !== ROOT_BYTES) throw new Error('Agent seed must be 64 bytes')
  const signing = signingKeyFromRoot(root)
  let recording: { publicKey: string; secretKey: Uint8Array } | undefined
  let wiped = false
  const ensureRecording = () => {
    if (!recording) {
      if (wiped) throw new Error('Agent identity has been wiped')
      const derived = recordingKeyFromRoot(root)
      root.fill(0)
      recording = { publicKey: toBase64Url(derived.publicKey), secretKey: derived.secretKey }
    }
    return recording
  }
  const identity: AgentIdentity = {
    publicKey: identityFromPublic(signing.publicKey),
    signingPublicKey: toBase64Url(signing.publicKey),
    signingKey: signing.secretKey,
    get storagePublicKey() {
      return ensureRecording().publicKey
    },
    get storageKey() {
      return ensureRecording().secretKey
    },
  }
  identityWipers.set(identity, () => {
    wiped = true
    root.fill(0)
    signing.secretKey.fill(0)
    recording?.secretKey.fill(0)
  })
  return identity
}

export function signAgentMessage(identity: AgentIdentity, data: Uint8Array): Uint8Array {
  return ml_dsa65.sign(data, identity.signingKey)
}

export function wipeAgentIdentity(identity: AgentIdentity): void {
  const wipe = identityWipers.get(identity)
  if (wipe) {
    wipe()
    return
  }
  identity.signingKey.fill(0)
  identity.storageKey.fill(0)
}
