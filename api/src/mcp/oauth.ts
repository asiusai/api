import type { DurableObjectNamespace } from '@cloudflare/workers-types'
import { z } from 'zod'
import { fromBase64Url, toBase64Url } from '../../../auth/crypto.ts'
import { ROOT_BYTES } from '../../../auth/pqc.ts'
import { Address } from '../../../schema/address.ts'
import { readLimitedBody } from '../body.ts'
import type { RateLimiter } from '../ip-limit.ts'
import { isLoopbackHost, isPrivateOrBlockedHost, PublicHttpsOrigin, SafeOrigin } from './origin.ts'
import { AGENT_SCOPES, type AgentScope, decodeRefreshToken, encodeAgentToken, encodeRefreshToken } from './token.ts'

export type OAuthEnv = {
  OAUTH: DurableObjectNamespace
  MCP_LIMITER?: RateLimiter
  APP_ORIGIN?: string
}

const DEFAULT_APP_ORIGIN = 'https://app.asius.ai'
const AUTH_REQUEST_TTL_MS = 5 * 60_000
const AUTH_CODE_TTL_MS = 60_000
const DCR_CLIENT_TTL_MS = 30 * 86_400_000
const ACCESS_TOKEN_TTL_SECONDS = 3600

// Standard public redirect hosts used by major web MCP hosts.
const KNOWN_PUBLIC_REDIRECT_HOSTS = new Set([
  'oauth-redirect.googleusercontent.com',
  'vertexaisearch.cloud.google.com',
  'claude.ai',
  'chatgpt.com',
  'chat.openai.com',
  'gemini.google.com',
])

type PendingAuthRequest = {
  clientId: string
  clientName: string
  redirectUri: string
  state?: string
  codeChallenge: string
  resource?: string
  scope: string
  createdAt: number
  expiresAt: number
  completed?: boolean
  redirectUrl?: string
}

type AuthCodeRecord = {
  seed: string
  device: string
  storageHost?: string
  apiHost?: string
  clientId: string
  redirectUri: string
  codeChallenge: string
  resource?: string
  scope: string
}

type DcrClient = {
  clientId: string
  clientName: string
  redirectUris: string[]
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const MAX_OAUTH_BODY_BYTES = 16 * 1024
const MAX_CIMD_BYTES = 16 * 1024

async function checkOAuthRateLimit(request: Request, env: OAuthEnv, scope: string): Promise<Response | undefined> {
  if (!env.MCP_LIMITER) return undefined
  const ip = request.headers.get('cf-connecting-ip') ?? '127.0.0.1'
  try {
    if (!(await env.MCP_LIMITER.limit({ key: `oauth:${scope}:${ip}` })).success) {
      return Response.json(
        { error: 'rate_limited', error_description: 'Too many requests. Retry after 60 seconds.' },
        { status: 429, headers: { 'retry-after': '60', 'cache-control': 'no-store' } },
      )
    }
  } catch {
    return oauthError(503, 'temporarily_unavailable', 'Rate limiter unavailable')
  }
  return undefined
}

async function readStreamLimited(response: Response, limit: number): Promise<string | undefined> {
  const declared = Number(response.headers.get('content-length') ?? 0)
  if (declared > limit) {
    await response.body?.cancel().catch(() => {})
    return undefined
  }
  const reader = response.body?.getReader()
  if (!reader) return ''
  const chunks: Uint8Array[] = []
  let total = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > limit) {
      await reader.cancel().catch(() => {})
      return undefined
    }
    chunks.push(value)
  }
  const combined = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    combined.set(chunk, offset)
    offset += chunk.byteLength
  }
  return decoder.decode(combined)
}

function randomHex(bytes: number): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, '0')).join('')
}

async function sha256Base64Url(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(text))
  return toBase64Url(new Uint8Array(digest))
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

function parseRequestedScopes(raw: string | null): AgentScope[] | undefined {
  const trimmed = raw?.trim() ?? ''
  if (!trimmed) return [...AGENT_SCOPES]
  if (trimmed.length > 256) return undefined
  const requested = new Set(trimmed.split(/\s+/))
  const granted = AGENT_SCOPES.filter((scope) => requested.has(scope))
  return granted.length ? granted : undefined
}

function parseStrictScopes(raw: string): AgentScope[] | undefined {
  const trimmed = raw.trim()
  if (!trimmed || trimmed.length > 256) return undefined
  const parts = trimmed.split(/\s+/)
  const allowed = new Set<string>(AGENT_SCOPES)
  if (parts.some((part) => !allowed.has(part))) return undefined
  const requested = new Set(parts)
  return AGENT_SCOPES.filter((scope) => requested.has(scope))
}

function isValidRedirectUri(raw: string): boolean {
  try {
    const url = new URL(raw)
    if (url.hash || url.username || url.password) return false
    if (url.protocol === 'https:') return true
    return url.protocol === 'http:' && isLoopbackHost(url.hostname)
  } catch {
    return false
  }
}

function oauthError(status: number, error: string, description: string): Response {
  return Response.json({ error, error_description: description }, { status, headers: { 'cache-control': 'no-store' } })
}

function storeStub(env: OAuthEnv, shard: string) {
  return env.OAUTH.get(env.OAUTH.idFromName(shard))
}

async function storeGet<T>(env: OAuthEnv, shard: string, key: string): Promise<T | undefined> {
  const response = (await storeStub(env, shard).fetch(`https://oauth/get?key=${encodeURIComponent(key)}`)) as unknown as Response
  if (!response.ok) return undefined
  const body = (await response.json()) as { found: boolean; value?: T }
  return body.found ? body.value : undefined
}

async function storeConsume<T>(env: OAuthEnv, shard: string, key: string): Promise<T | undefined> {
  const response = (await storeStub(env, shard).fetch(`https://oauth/consume?key=${encodeURIComponent(key)}`, { method: 'POST' })) as unknown as Response
  if (!response.ok) return undefined
  const body = (await response.json()) as { found: boolean; value?: T }
  return body.found ? body.value : undefined
}

async function storePut(env: OAuthEnv, shard: string, key: string, value: unknown, ttlMs: number, ifAbsent = false): Promise<boolean> {
  const response = (await storeStub(env, shard).fetch(`https://oauth/put?key=${encodeURIComponent(key)}`, {
    method: 'POST',
    body: JSON.stringify({ value, ttlMs, ifAbsent }),
  })) as unknown as Response
  if (!response.ok) return false
  const body = (await response.json()) as { stored?: boolean }
  return body.stored === true
}

function originOf(request: Request): string {
  const url = new URL(request.url)
  return `${url.protocol}//${url.host}`
}

function providerGroup(hostname: string): 'claude' | 'chatgpt' | 'gemini' | undefined {
  const host = hostname.toLowerCase()
  if (host === 'claude.ai') return 'claude'
  if (host === 'chatgpt.com' || host === 'chat.openai.com') return 'chatgpt'
  if (host === 'oauth-redirect.googleusercontent.com' || host === 'vertexaisearch.cloud.google.com' || host === 'gemini.google.com') return 'gemini'
  return undefined
}

function friendlyHostName(uri: string): string {
  try {
    const host = new URL(uri).hostname.toLowerCase()
    const group = providerGroup(host)
    if (group === 'claude') return 'Claude'
    if (group === 'chatgpt') return 'ChatGPT'
    if (group === 'gemini') return 'Gemini'
    return host
  } catch {
    return 'AI agent'
  }
}

function normalizeClientName(rawName: string | undefined, redirectUri: string): string {
  const trimmed = rawName?.trim()
  try {
    const group = providerGroup(new URL(redirectUri).hostname)
    if (group === 'gemini' && (!trimmed || trimmed.toLowerCase() === 'google')) return 'Gemini'
    if (group === 'chatgpt' && (!trimmed || trimmed.toLowerCase() === 'openai')) return 'ChatGPT'
    if (group === 'claude' && (!trimmed || trimmed.toLowerCase() === 'anthropic')) return 'Claude'
  } catch {
    // Fall back to trimmed name or host below.
  }
  return trimmed || friendlyHostName(redirectUri)
}

async function fetchCimdClient(clientId: string): Promise<DcrClient | undefined> {
  let url: URL
  try {
    url = new URL(clientId)
  } catch {
    return undefined
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || isPrivateOrBlockedHost(url.hostname)) return undefined
  if (!url.pathname || url.pathname === '/') return undefined
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 5000)
  try {
    const response = await fetch(url.toString(), {
      headers: { accept: 'application/json', 'user-agent': 'Asius-MCP-OAuth/1.0 (+https://api.asius.ai)' },
      redirect: 'error',
      signal: controller.signal,
    })
    if (!response.ok) return undefined
    const text = await readStreamLimited(response, MAX_CIMD_BYTES)
    if (!text) return undefined
    const parsed = z
      .object({
        client_id: z.string(),
        client_name: z.string().min(1).max(120).optional(),
        redirect_uris: z.array(z.string().max(1024)).min(1).max(32),
      })
      .safeParse(JSON.parse(text))
    if (!parsed.success || parsed.data.client_id !== clientId) return undefined
    return {
      clientId,
      clientName: parsed.data.client_name ?? url.hostname,
      redirectUris: parsed.data.redirect_uris.filter(isValidRedirectUri),
    }
  } catch {
    return undefined
  } finally {
    clearTimeout(timer)
  }
}

async function resolveClient(env: OAuthEnv, clientId: string, redirectUri: string): Promise<{ clientId: string; clientName: string } | undefined> {
  if (!isValidRedirectUri(redirectUri)) return undefined
  if (clientId.startsWith('https://')) {
    const cimd = await fetchCimdClient(clientId)
    if (cimd) {
      if (!cimd.redirectUris.includes(redirectUri)) return undefined
      return { clientId: cimd.clientId, clientName: normalizeClientName(cimd.clientName, redirectUri) }
    }
    // Upstream WAFs (for example Cloudflare Bot Management on chatgpt.com) can block Worker-to-Worker CIMD fetches.
    // Allow fallback only when client_id and redirect_uri are both https on the same known public AI host group.
    try {
      const clientUrl = new URL(clientId)
      const redirectUrl = new URL(redirectUri)
      const clientGroup = providerGroup(clientUrl.hostname)
      const redirectGroup = providerGroup(redirectUrl.hostname)
      if (
        clientUrl.protocol === 'https:' &&
        redirectUrl.protocol === 'https:' &&
        clientUrl.pathname &&
        clientUrl.pathname !== '/' &&
        clientGroup &&
        clientGroup === redirectGroup
      ) {
        return { clientId, clientName: friendlyHostName(redirectUri) }
      }
    } catch {
      return undefined
    }
    return undefined
  }
  if (clientId.startsWith('dcr_')) {
    const dcr = await storeGet<DcrClient>(env, 'dcr', `dcr:${clientId}`)
    if (!dcr || !dcr.redirectUris.includes(redirectUri)) return undefined
    return { clientId: dcr.clientId, clientName: normalizeClientName(dcr.clientName, redirectUri) }
  }
  const parsed = new URL(redirectUri)
  if (isLoopbackHost(parsed.hostname) || KNOWN_PUBLIC_REDIRECT_HOSTS.has(parsed.hostname.toLowerCase())) {
    return { clientId, clientName: friendlyHostName(redirectUri) }
  }
  return undefined
}

export function protectedResourceMetadata(request: Request): Response {
  const origin = originOf(request)
  return Response.json(
    {
      resource: `${origin}/mcp`,
      authorization_servers: [origin],
      bearer_methods_supported: ['header'],
      scopes_supported: ['storage', 'read', 'write'],
    },
    { headers: { 'cache-control': 'public, max-age=300' } },
  )
}

export function authorizationServerMetadata(request: Request): Response {
  const origin = originOf(request)
  return Response.json(
    {
      issuer: origin,
      authorization_endpoint: `${origin}/oauth/authorize`,
      token_endpoint: `${origin}/oauth/token`,
      registration_endpoint: `${origin}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
      scopes_supported: ['storage', 'read', 'write'],
      client_id_metadata_document_supported: true,
    },
    { headers: { 'cache-control': 'public, max-age=300' } },
  )
}

const DcrRequest = z.object({
  client_name: z.string().trim().min(1).max(120).optional(),
  redirect_uris: z.array(z.string().max(1024)).min(1).max(16),
  grant_types: z.array(z.string()).optional(),
  response_types: z.array(z.string()).optional(),
  token_endpoint_auth_method: z.string().optional(),
})

export async function handleRegister(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'POST') return oauthError(405, 'invalid_request', 'Use POST')
  const limited = await checkOAuthRateLimit(request, env, 'register')
  if (limited) return limited
  const raw = await readLimitedBody(request, MAX_OAUTH_BODY_BYTES)
  if (!raw) return oauthError(413, 'invalid_client_metadata', 'Request body too large')
  let body: unknown
  try {
    body = JSON.parse(decoder.decode(raw))
  } catch {
    return oauthError(400, 'invalid_client_metadata', 'Invalid JSON body')
  }
  const parsed = DcrRequest.safeParse(body)
  if (!parsed.success) return oauthError(400, 'invalid_client_metadata', 'Invalid client registration fields')
  if (parsed.data.redirect_uris.some((uri) => !isValidRedirectUri(uri))) {
    return oauthError(400, 'invalid_redirect_uri', 'Redirect URIs must use https or loopback http')
  }
  const clientId = `dcr_${randomHex(16)}`
  const clientName = normalizeClientName(parsed.data.client_name, parsed.data.redirect_uris[0])
  const record: DcrClient = { clientId, clientName, redirectUris: parsed.data.redirect_uris }
  if (!(await storePut(env, 'dcr', `dcr:${clientId}`, record, DCR_CLIENT_TTL_MS))) {
    return oauthError(503, 'temporarily_unavailable', 'Failed to save client registration')
  }
  return Response.json(
    {
      client_id: clientId,
      client_name: clientName,
      redirect_uris: record.redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'none',
    },
    { status: 201, headers: { 'cache-control': 'no-store' } },
  )
}

export async function handleAuthorize(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'GET') return oauthError(405, 'invalid_request', 'Use GET')
  const limited = await checkOAuthRateLimit(request, env, 'authorize')
  if (limited) return limited
  const url = new URL(request.url)
  const responseType = url.searchParams.get('response_type')
  const clientId = url.searchParams.get('client_id') ?? ''
  const redirectUri = url.searchParams.get('redirect_uri') ?? ''
  const codeChallenge = url.searchParams.get('code_challenge') ?? ''
  const codeChallengeMethod = url.searchParams.get('code_challenge_method') ?? ''
  const state = url.searchParams.get('state') ?? undefined
  const resource = url.searchParams.get('resource') ?? undefined
  const scopes = parseRequestedScopes(url.searchParams.get('scope'))

  if (responseType !== 'code') return oauthError(400, 'unsupported_response_type', 'Only response_type=code is supported')
  if (!clientId || clientId.length > 512) return oauthError(400, 'invalid_request', 'Missing or invalid client_id')
  if (!scopes) return oauthError(400, 'invalid_scope', 'Supported scopes are: storage, read, write')
  if (!codeChallenge || codeChallenge.length < 43 || codeChallenge.length > 128 || codeChallengeMethod !== 'S256') {
    return oauthError(400, 'invalid_request', 'PKCE with code_challenge_method=S256 is required')
  }
  const client = await resolveClient(env, clientId, redirectUri)
  if (!client) return oauthError(400, 'invalid_client', 'Client or redirect_uri could not be verified')

  const reqId = randomHex(24)
  const now = Date.now()
  const pending: PendingAuthRequest = {
    clientId: client.clientId,
    clientName: client.clientName,
    redirectUri,
    state,
    codeChallenge,
    resource,
    scope: scopes.join(' '),
    createdAt: now,
    expiresAt: now + AUTH_REQUEST_TTL_MS,
  }
  if (!(await storePut(env, `req:${reqId}`, 'req', pending, AUTH_REQUEST_TTL_MS, true))) {
    return oauthError(503, 'temporarily_unavailable', 'Failed to create authorization request')
  }

  const appOrigin = (env.APP_ORIGIN || DEFAULT_APP_ORIGIN).replace(/\/$/, '')
  const apiOrigin = originOf(request)
  const target = new URL('/authorize', appOrigin)
  target.searchParams.set('request', reqId)
  if (apiOrigin !== 'https://api.asius.ai') target.searchParams.set('api', apiOrigin)
  return new Response(null, { status: 302, headers: { location: target.toString(), 'cache-control': 'no-store' } })
}

export async function handleRequestInfo(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'GET') return oauthError(405, 'invalid_request', 'Use GET')
  const reqId = new URL(request.url).searchParams.get('request') ?? ''
  if (!/^[a-f0-9]{48}$/.test(reqId)) return oauthError(400, 'invalid_request', 'Invalid request id')
  const pending = await storeGet<PendingAuthRequest>(env, `req:${reqId}`, 'req')
  if (!pending) return oauthError(404, 'invalid_request', 'Authorization request expired or not found')
  return Response.json(
    {
      clientName: pending.clientName,
      clientId: pending.clientId,
      redirectHost: new URL(pending.redirectUri).host,
      scope: pending.scope,
      expiresAt: pending.expiresAt,
      completed: !!pending.completed,
    },
    { headers: { 'cache-control': 'no-store' } },
  )
}

const CompleteBody = z
  .object({
    request: z.string().regex(/^[a-f0-9]{48}$/),
    seed: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
    device: Address,
    storageHost: PublicHttpsOrigin.optional(),
    apiHost: SafeOrigin.optional(),
  })
  .strict()

export async function handleComplete(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'POST') return oauthError(405, 'invalid_request', 'Use POST')
  const limited = await checkOAuthRateLimit(request, env, 'complete')
  if (limited) return limited
  const raw = await readLimitedBody(request, MAX_OAUTH_BODY_BYTES)
  if (!raw) return oauthError(413, 'invalid_request', 'Request body too large')
  let json: unknown
  try {
    json = JSON.parse(decoder.decode(raw))
  } catch {
    return oauthError(400, 'invalid_request', 'Invalid JSON body')
  }
  const parsed = CompleteBody.safeParse(json)
  if (!parsed.success) return oauthError(400, 'invalid_request', 'Invalid authorization completion payload')
  if (fromBase64Url(parsed.data.seed).length !== ROOT_BYTES) return oauthError(400, 'invalid_request', 'Invalid agent seed')
  if (parsed.data.apiHost && parsed.data.apiHost !== originOf(request)) {
    return oauthError(400, 'invalid_request', 'apiHost must match this server')
  }

  const pending = await storeGet<PendingAuthRequest>(env, `req:${parsed.data.request}`, 'req')
  if (!pending || pending.completed) return oauthError(404, 'invalid_request', 'Authorization request expired or already completed')

  const code = randomHex(24)
  const codeHash = await sha256Base64Url(code)
  const record: AuthCodeRecord = {
    seed: parsed.data.seed,
    device: parsed.data.device,
    storageHost: parsed.data.storageHost,
    apiHost: parsed.data.apiHost,
    clientId: pending.clientId,
    redirectUri: pending.redirectUri,
    codeChallenge: pending.codeChallenge,
    resource: pending.resource,
    scope: pending.scope,
  }
  if (!(await storePut(env, `code:${codeHash}`, 'code', record, AUTH_CODE_TTL_MS, true))) {
    return oauthError(503, 'temporarily_unavailable', 'Failed to store authorization code')
  }

  const redirect = new URL(pending.redirectUri)
  redirect.searchParams.set('code', code)
  if (pending.state !== undefined) redirect.searchParams.set('state', pending.state)
  const redirectUrl = redirect.toString()

  // Keep the redirect URL briefly so a separate browser waiting on QR approval can finish redirecting.
  if (!(await storePut(env, `req:${parsed.data.request}`, 'req', { ...pending, completed: true, redirectUrl }, AUTH_CODE_TTL_MS))) {
    return oauthError(503, 'temporarily_unavailable', 'Failed to complete authorization request')
  }
  return Response.json({ redirectUrl }, { headers: { 'cache-control': 'no-store' } })
}

export async function handleStatus(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'GET') return oauthError(405, 'invalid_request', 'Use GET')
  const reqId = new URL(request.url).searchParams.get('request') ?? ''
  if (!/^[a-f0-9]{48}$/.test(reqId)) return oauthError(400, 'invalid_request', 'Invalid request id')
  const pending = await storeGet<PendingAuthRequest>(env, `req:${reqId}`, 'req')
  if (!pending) return Response.json({ status: 'expired' }, { headers: { 'cache-control': 'no-store' } })
  if (pending.completed && pending.redirectUrl) {
    const consumed = await storeConsume<PendingAuthRequest>(env, `req:${reqId}`, 'req')
    if (consumed?.redirectUrl) return Response.json({ status: 'completed', redirectUrl: consumed.redirectUrl }, { headers: { 'cache-control': 'no-store' } })
  }
  return Response.json({ status: 'pending' }, { headers: { 'cache-control': 'no-store' } })
}

async function parseTokenBody(request: Request): Promise<Record<string, string> | null> {
  const raw = await readLimitedBody(request, MAX_OAUTH_BODY_BYTES)
  if (!raw) return null
  const text = decoder.decode(raw)
  const contentType = (request.headers.get('content-type') ?? '').toLowerCase()
  if (contentType.includes('application/json')) {
    const body = JSON.parse(text) as Record<string, unknown>
    return Object.fromEntries(Object.entries(body).filter(([, v]) => typeof v === 'string')) as Record<string, string>
  }
  const params = new URLSearchParams(text)
  return Object.fromEntries(params.entries())
}

export async function handleToken(request: Request, env: OAuthEnv): Promise<Response> {
  if (request.method !== 'POST') return oauthError(405, 'invalid_request', 'Use POST')
  const limited = await checkOAuthRateLimit(request, env, 'token')
  if (limited) return limited
  let params: Record<string, string> | null
  try {
    params = await parseTokenBody(request)
  } catch {
    return oauthError(400, 'invalid_request', 'Invalid token request body')
  }
  if (!params) return oauthError(413, 'invalid_request', 'Request body too large')
  const grantType = params.grant_type

  if (grantType === 'authorization_code') {
    const code = params.code ?? ''
    const verifier = params.code_verifier ?? ''
    const redirectUri = params.redirect_uri ?? ''
    const clientId = params.client_id ?? ''
    if (!/^[a-f0-9]{48}$/.test(code) || !verifier) return oauthError(400, 'invalid_grant', 'Missing code or code_verifier')

    const codeHash = await sha256Base64Url(code)
    const record = await storeConsume<AuthCodeRecord>(env, `code:${codeHash}`, 'code')
    if (!record) return oauthError(400, 'invalid_grant', 'Authorization code expired or already used')
    if (clientId && clientId !== record.clientId) return oauthError(400, 'invalid_grant', 'client_id mismatch')
    if (redirectUri && redirectUri !== record.redirectUri) return oauthError(400, 'invalid_grant', 'redirect_uri mismatch')
    const expectedChallenge = await sha256Base64Url(verifier)
    if (!timingSafeEqual(expectedChallenge, record.codeChallenge)) return oauthError(400, 'invalid_grant', 'Invalid PKCE code_verifier')

    const scopes = parseStrictScopes(record.scope) ?? [...AGENT_SCOPES]
    const tokenInput = {
      seed: record.seed,
      device: record.device,
      apiHost: record.apiHost,
      storageHost: record.storageHost,
      clientId: record.clientId,
      scopes,
    }
    return Response.json(
      {
        access_token: encodeAgentToken(tokenInput),
        token_type: 'Bearer',
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: encodeRefreshToken(tokenInput),
        scope: scopes.join(' '),
      },
      { headers: { 'cache-control': 'no-store' } },
    )
  }

  if (grantType === 'refresh_token') {
    const refresh = params.refresh_token ?? ''
    const decoded = decodeRefreshToken(refresh)
    if (!decoded) return oauthError(400, 'invalid_grant', 'Invalid refresh token')
    if (params.client_id && decoded.clientId && params.client_id !== decoded.clientId) {
      return oauthError(400, 'invalid_grant', 'client_id mismatch')
    }
    const grantedScopes = decoded.scopes ?? [...AGENT_SCOPES]
    let nextScopes = grantedScopes
    if (params.scope !== undefined && params.scope.trim() !== '') {
      const requested = parseStrictScopes(params.scope)
      if (!requested || requested.some((scope) => !grantedScopes.includes(scope))) {
        return oauthError(400, 'invalid_scope', 'Requested scope exceeds original grant')
      }
      nextScopes = requested
    }
    return Response.json(
      {
        access_token: encodeAgentToken({ ...decoded, scopes: nextScopes }),
        token_type: 'Bearer',
        expires_in: ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: encodeRefreshToken({ ...decoded, scopes: grantedScopes }),
        scope: nextScopes.join(' '),
      },
      { headers: { 'cache-control': 'no-store' } },
    )
  }

  return oauthError(400, 'unsupported_grant_type', 'Use authorization_code or refresh_token')
}
