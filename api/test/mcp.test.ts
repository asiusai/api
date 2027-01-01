import { describe, expect, test } from 'bun:test'
import * as capnp from 'capnp-ts'
import { fromBase64Url, toBase64Url } from '../../auth/crypto.ts'
import { xwing } from '../../auth/pqc.ts'
import { registryFetch } from '../../auth/registration.ts'
import { relayChallenge } from '../../auth/relay-auth.ts'
import { canonicalJSON } from '../../schema/request-proof.ts'
import { DATA_ENCRYPTION_MAGIC, STORAGE_PROTOCOL } from '../../schema/storage.ts'
import { sha256Base64Url } from '../../storage/src/crypto.ts'
import * as Log from '../src/mcp/capnp/log.capnp.ts'
import { RelayConnectError, type RelaySocket } from '../src/mcp/device-client.ts'
import { analyzeLogSegment, listLogServices, queryCan, queryLog } from '../src/mcp/log-parser.ts'
import { mcpRequest } from '../src/mcp/server.ts'
import { AgentStorageClient, resolveStorageOrigin } from '../src/mcp/storage-client.ts'
import { decodeAgentToken, deriveAgentIdentity, encodeAgentToken, signAgentMessage } from '../src/mcp/token.ts'
import worker from '../src/worker.ts'
import type { Env } from '../src/env.ts'
import { registerTestDevice, testEnv } from './env.ts'

async function setDeviceStorage(env: Env, device: string, storage: string) {
  await registerTestDevice(env, device)
  const response = await registryFetch(env.REGISTRY, 'storage', device, {
    method: 'PUT',
    body: JSON.stringify({ storage, issuedAt: Math.floor(Date.now() / 1000) }),
  })
  if (!response.ok) throw new Error(`Cannot set storage for ${device}: ${response.status}`)
}

const encoder = new TextEncoder()
const toBuffer = (bytes: Uint8Array) => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer

async function pkceChallenge(verifier: string) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(verifier))
  return toBase64Url(new Uint8Array(digest))
}

function buildSampleLog(): Uint8Array {
  const chunks: Uint8Array[] = []
  const push = (build: (ev: Log.Event) => void, monoNs: bigint) => {
    const msg = new capnp.Message()
    const ev = msg.initRoot(Log.Event)
    ev.setLogMonoTime(capnp.Uint64.fromNumber(Number(monoNs)))
    ev.setValid(true)
    build(ev)
    chunks.push(new Uint8Array(msg.toArrayBuffer()))
  }

  push((ev) => {
    const cs = ev.initCarState()
    cs.setVEgo(12.5)
    cs.setSteeringTorque(1.8)
  }, 1_000_000_000n)

  push((ev) => {
    const sd = ev.initSelfdriveState()
    sd.setEnabled(true)
    sd.setAlertText1('Cruise Engaged')
    sd.setAlertText2('')
  }, 2_000_000_000n)

  push((ev) => {
    const cs = ev.initCarState()
    cs.setVEgo(20.0)
    cs.setSteeringTorque(-2.5)
  }, 3_000_000_000n)

  push((ev) => {
    const ds = ev.initDeviceState()
    ds.setMaxTempC(62.5)
    ds.setMemoryUsagePercent(55)
    const cpus = ds.initCpuUsagePercent(2)
    cpus.set(0, 42)
    cpus.set(1, 78)
  }, 3_500_000_000n)

  push((ev) => {
    const can = ev.initCan(2)
    const c0 = can.get(0)
    c0.setSrc(0)
    c0.setAddress(0x201)
    const d0 = c0.initDat(4)
    d0.copyBuffer(new Uint8Array([0xde, 0xad, 0xbe, 0xef]))
    const c1 = can.get(1)
    c1.setSrc(1)
    c1.setAddress(0x300)
    const d1 = c1.initDat(2)
    d1.copyBuffer(new Uint8Array([0x01, 0x02]))
  }, 4_000_000_000n)

  push((ev) => {
    ev.setErrorLogMessage('RuntimeError: test fault')
  }, 4_500_000_000n)

  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.byteLength
  }
  return out
}

/** Minimal encrypted Wire v7 device simulator for testing AgentDeviceClient + MCP tools end-to-end. */
function fakeEncryptedDevice(deviceSeed: string, rpcHandler: (method: string, params: Record<string, unknown>) => unknown) {
  const device = deriveAgentIdentity(deviceSeed)
  return async (targetDevice: string, callerIdentity: string): Promise<RelaySocket> => {
    expect(targetDevice).toBe(device.publicKey)
    let onMsg: (data: string) => void = () => {}
    let onClose: (reason?: string) => void = () => {}
    const challenge = crypto.randomUUID()
    let authenticated = false
    let sendKey!: CryptoKey
    let recvKey!: CryptoKey
    let sid = ''
    let tx = 0

    const emit = (obj: unknown) => queueMicrotask(() => onMsg(JSON.stringify(obj)))

    const socket: RelaySocket = {
      send: (raw: string) => {
        void (async () => {
          const msg = JSON.parse(raw) as Record<string, unknown>
          if (!authenticated) {
            if (msg.type === 'authenticate') {
              authenticated = true
              emit({ type: 'ready', session: challenge })
            }
            return
          }
          if (msg.type === 'peer' && typeof msg.payload === 'string') {
            const wire = JSON.parse(msg.payload) as Record<string, unknown>
            if (wire.type === 'hello') {
              const { cipherText, sharedSecret } = xwing.encapsulate(fromBase64Url(String(wire.kem)))
              const unsignedHello = Object.fromEntries(Object.entries(wire).filter(([k]) => k !== 'sig'))
              const helloDigest = new Uint8Array(await crypto.subtle.digest('SHA-384', toBuffer(encoder.encode(canonicalJSON(unsignedHello)))))
              const base = {
                v: 7,
                type: 'welcome',
                from: device.publicKey,
                to: callerIdentity,
                transport: 'web',
                hello: toBase64Url(helloDigest),
                nonce: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
                kem: toBase64Url(cipherText),
                key: device.signingPublicKey,
              }
              const sig = toBase64Url(signAgentMessage(device, encoder.encode(`asius-session-xwing-v1\n${canonicalJSON(base)}`)))
              const welcome = { ...base, sig }
              const salt = new Uint8Array(await crypto.subtle.digest('SHA-384', toBuffer(encoder.encode(canonicalJSON([unsignedHello, base])))))
              sid = toBase64Url(salt)
              const material = await crypto.subtle.importKey('raw', toBuffer(sharedSecret), 'HKDF', false, ['deriveKey'])
              recvKey = await crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-384', salt: toBuffer(salt), info: encoder.encode('asius-session-xwing-v1:initiator') },
                material,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt'],
              )
              sendKey = await crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-384', salt: toBuffer(salt), info: encoder.encode('asius-session-xwing-v1:responder') },
                material,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt'],
              )
              emit({ type: 'peer', from: device.publicKey, to: callerIdentity, payload: JSON.stringify(welcome) })
              // Push an initial liveState event in the exact vamosd status_stream.py baseline shape.
              const liveBody = JSON.stringify({
                type: 'event',
                name: 'liveState',
                payload: { stream: 'test', sequence: 1, base: null, full: true, changes: { deviceName: 'Bench Dragon', busy: null, os: { version: '0.1' } } },
              })
              const n = ++tx
              const hdr = { v: 7, type: 'data', from: device.publicKey, to: callerIdentity, transport: 'web', sid, n }
              const iv = new Uint8Array(12)
              new DataView(iv.buffer).setUint32(8, n)
              const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: toBuffer(encoder.encode(canonicalJSON(hdr))) }, sendKey, toBuffer(encoder.encode(liveBody)))
              emit({ type: 'peer', from: device.publicKey, to: callerIdentity, payload: JSON.stringify({ ...hdr, ciphertext: toBase64Url(new Uint8Array(ct)) }) })
              return
            }
            if (wire.type === 'data') {
              const hdr = Object.fromEntries(['v', 'type', 'from', 'to', 'transport', 'sid', 'n'].map((k) => [k, wire[k]]))
              const iv = new Uint8Array(12)
              new DataView(iv.buffer).setUint32(8, Number(wire.n))
              const plain = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: toBuffer(encoder.encode(canonicalJSON(hdr))) },
                recvKey,
                toBuffer(fromBase64Url(String(wire.ciphertext))),
              )
              const rpc = JSON.parse(new TextDecoder().decode(plain)) as { id: number; method: string; params?: Record<string, unknown> }
              const result = rpcHandler(rpc.method, rpc.params ?? {})
              const replyText = JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result })
              const n = ++tx
              const rHdr = { v: 7, type: 'data', from: device.publicKey, to: callerIdentity, transport: 'web', sid, n }
              const rIv = new Uint8Array(12)
              new DataView(rIv.buffer).setUint32(8, n)
              const rCt = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: rIv, additionalData: toBuffer(encoder.encode(canonicalJSON(rHdr))) }, sendKey, toBuffer(encoder.encode(replyText)))
              emit({ type: 'peer', from: device.publicKey, to: callerIdentity, payload: JSON.stringify({ ...rHdr, ciphertext: toBase64Url(new Uint8Array(rCt)) }) })
            }
          }
        })()
      },
      close: () => onClose('closed'),
      onMessage: (handler) => {
        onMsg = handler
        emit({ type: 'challenge', challenge })
      },
      onClose: (handler) => {
        onClose = handler
      },
    }
    return socket
  }
}

describe('MCP OAuth 2.1 + Streamable HTTP + Log Parser', () => {
  test('OAuth 2.1 discovery, DCR, PKCE code exchange, QR status polling, and stateless refresh', async () => {
    const { env } = testEnv()
    const deviceSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const device = deriveAgentIdentity(deviceSeed).publicKey
    const agentSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))

    // 1. Discovery metadata
    const prm = await worker.fetch(new Request('https://api.asius.ai/.well-known/oauth-protected-resource'), env)
    expect(prm.status).toBe(200)
    expect(await prm.json()).toMatchObject({ resource: 'https://api.asius.ai/mcp', authorization_servers: ['https://api.asius.ai'] })

    const asm = await worker.fetch(new Request('https://api.asius.ai/.well-known/oauth-authorization-server'), env)
    expect(asm.status).toBe(200)
    expect(await asm.json()).toMatchObject({
      issuer: 'https://api.asius.ai',
      authorization_endpoint: 'https://api.asius.ai/oauth/authorize',
      token_endpoint: 'https://api.asius.ai/oauth/token',
      registration_endpoint: 'https://api.asius.ai/oauth/register',
      client_id_metadata_document_supported: true,
    })

    // 2. DCR registration
    const reg = await worker.fetch(
      new Request('https://api.asius.ai/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_name: 'Gemini', redirect_uris: ['https://vertexaisearch.cloud.google.com/oauth-redirect'] }),
      }),
      env,
    )
    expect(reg.status).toBe(201)
    const client = (await reg.json()) as { client_id: string }
    expect(client.client_id.startsWith('dcr_')).toBe(true)

    // 3. /oauth/authorize redirects to app.asius.ai/authorize
    const verifier = 'v'.repeat(48)
    const challenge = await pkceChallenge(verifier)
    const authRes = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent('https://vertexaisearch.cloud.google.com/oauth-redirect')}&code_challenge=${challenge}&code_challenge_method=S256&state=xyz123`,
      ),
      env,
    )
    expect(authRes.status).toBe(302)
    const location = new URL(authRes.headers.get('location')!)
    expect(location.origin).toBe('https://app.asius.ai')
    expect(location.pathname).toBe('/authorize')
    const reqId = location.searchParams.get('request')!
    expect(reqId).toMatch(/^[a-f0-9]{48}$/)

    // 4. Consent page fetches metadata
    const infoRes = await worker.fetch(new Request(`https://api.asius.ai/oauth/request?request=${reqId}`), env)
    expect(infoRes.status).toBe(200)
    expect(await infoRes.json()).toMatchObject({ clientName: 'Gemini', redirectHost: 'vertexaisearch.cloud.google.com', completed: false })

    // 5. Consent page completes authorization with browser-generated seed
    const completeRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/complete', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ request: reqId, seed: agentSeed, device }),
      }),
      env,
    )
    expect(completeRes.status).toBe(200)
    const { redirectUrl } = (await completeRes.json()) as { redirectUrl: string }
    const callback = new URL(redirectUrl)
    expect(callback.origin).toBe('https://vertexaisearch.cloud.google.com')
    expect(callback.searchParams.get('state')).toBe('xyz123')
    const code = callback.searchParams.get('code')!

    // 6. Status endpoint returns redirectUrl once (for QR phone-approval handoff), then expires
    const status1 = await worker.fetch(new Request(`https://api.asius.ai/oauth/status?request=${reqId}`), env)
    expect(await status1.json()).toEqual({ status: 'completed', redirectUrl })
    const status2 = await worker.fetch(new Request(`https://api.asius.ai/oauth/status?request=${reqId}`), env)
    expect(await status2.json()).toEqual({ status: 'expired' })

    // 7. Wrong PKCE verifier fails and consumes the single-use code
    const badVerifier = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          code_verifier: 'wrong'.repeat(12),
          client_id: client.client_id,
          redirect_uri: 'https://vertexaisearch.cloud.google.com/oauth-redirect',
        }),
      }),
      env,
    )
    expect(badVerifier.status).toBe(400)

    // Repeat authorize + complete with valid PKCE verifier
    const authRes2 = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent('https://vertexaisearch.cloud.google.com/oauth-redirect')}&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    const reqId2 = new URL(authRes2.headers.get('location')!).searchParams.get('request')!
    const complete2 = await worker.fetch(
      new Request('https://api.asius.ai/oauth/complete', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ request: reqId2, seed: agentSeed, device }),
      }),
      env,
    )
    const code2 = new URL(((await complete2.json()) as { redirectUrl: string }).redirectUrl).searchParams.get('code')!
    const tokenRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code: code2,
          code_verifier: verifier,
          client_id: client.client_id,
          redirect_uri: 'https://vertexaisearch.cloud.google.com/oauth-redirect',
        }),
      }),
      env,
    )
    expect(tokenRes.status).toBe(200)
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string; token_type: string; expires_in: number }
    expect(tokens.token_type).toBe('Bearer')
    expect(decodeAgentToken(tokens.access_token)).toMatchObject({ seed: agentSeed, device, clientId: client.client_id })

    // 8. Stateless refresh works without DB entry
    const refreshRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: client.client_id }),
      }),
      env,
    )
    expect(refreshRes.status).toBe(200)
    const refreshed = (await refreshRes.json()) as { access_token: string }
    expect(decodeAgentToken(refreshed.access_token)).toMatchObject({ seed: agentSeed, device })

    // 9. Gemini registering as "Google" on oauth-redirect.googleusercontent.com displays as "Gemini"
    const geminiReg = await worker.fetch(
      new Request('https://api.asius.ai/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_name: 'Google', redirect_uris: ['https://oauth-redirect.googleusercontent.com/r/asius'] }),
      }),
      env,
    )
    expect(geminiReg.status).toBe(201)
    const geminiClient = (await geminiReg.json()) as { client_id: string; client_name: string }
    expect(geminiClient.client_name).toBe('Gemini')
    const geminiAuth = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(geminiClient.client_id)}&redirect_uri=${encodeURIComponent('https://oauth-redirect.googleusercontent.com/r/asius')}&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    expect(geminiAuth.status).toBe(302)
    const geminiReqId = new URL(geminiAuth.headers.get('location')!).searchParams.get('request')!
    const geminiInfo = (await (await worker.fetch(new Request(`https://api.asius.ai/oauth/request?request=${geminiReqId}`), env)).json()) as { clientName: string }
    expect(geminiInfo.clientName).toBe('Gemini')

    // 10. ChatGPT CIMD succeeds on same-provider host even if upstream blocks Worker fetch, and rejects mismatched hosts
    const origFetch = globalThis.fetch
    globalThis.fetch = (async () => new Response('blocked', { status: 403 })) as unknown as typeof fetch
    try {
      const chatgptAuth = await worker.fetch(
        new Request(
          `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent('https://chatgpt.com/oauth/uM0h1EIwgsEt/client.json')}&redirect_uri=${encodeURIComponent('https://chatgpt.com/connector/oauth/uM0h1EIwgsEt')}&scope=storage+read+write&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('https://api.asius.ai/mcp')}&state=oauth_s_123`,
        ),
        env,
      )
      expect(chatgptAuth.status).toBe(302)
      const chatgptReqId = new URL(chatgptAuth.headers.get('location')!).searchParams.get('request')!
      const chatgptInfo = (await (await worker.fetch(new Request(`https://api.asius.ai/oauth/request?request=${chatgptReqId}`), env)).json()) as { clientName: string }
      expect(chatgptInfo.clientName).toBe('ChatGPT')

      const badHostAuth = await worker.fetch(
        new Request(
          `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent('https://chatgpt.com/oauth/uM0h1EIwgsEt/client.json')}&redirect_uri=${encodeURIComponent('https://evil.example/cb')}&code_challenge=${challenge}&code_challenge_method=S256`,
        ),
        env,
      )
      expect(badHostAuth.status).toBe(400)
    } finally {
      globalThis.fetch = origFetch
    }

    // 11. API icon routes return full-bleed SVG and ICO
    const svgRes = await worker.fetch(new Request('https://api.asius.ai/icon.svg'), env)
    expect(svgRes.status).toBe(200)
    expect(svgRes.headers.get('content-type')).toContain('image/svg+xml')
    expect(await svgRes.text()).not.toContain('rx=')
    const icoRes = await worker.fetch(new Request('https://api.asius.ai/favicon.ico'), env)
    expect(icoRes.status).toBe(200)
    expect(icoRes.headers.get('content-type')).toBe('image/x-icon')

    // 12. GET /mcp serves browser setup instructions for text/html, while keeping 405 for MCP SSE probes
    const htmlRes = await worker.fetch(
      new Request('https://api.asius.ai/mcp', {
        headers: { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
      }),
      env,
    )
    expect(htmlRes.status).toBe(200)
    expect(htmlRes.headers.get('content-type')).toContain('text/html')
    expect(htmlRes.headers.get('vary')).toBe('Accept')
    const html = await htmlRes.text()
    expect(html).toContain('https://api.asius.ai/mcp')
    expect(html).toContain('OAuth 2.1')
    expect(html).toContain('Create agent key')
    expect(html).toContain('list_routes')
    expect(html).toContain('run_command')

    const sseProbe = await worker.fetch(new Request('https://api.asius.ai/mcp', { headers: { accept: 'text/event-stream' } }), env)
    expect(sseProbe.status).toBe(405)
    const authGet = await worker.fetch(
      new Request('https://api.asius.ai/mcp', { headers: { accept: 'text/html', authorization: 'Bearer test' } }),
      env,
    )
    expect(authGet.status).toBe(405)
    const plainGet = await worker.fetch(new Request('https://api.asius.ai/mcp'), env)
    expect(plainGet.status).toBe(405)
  })

  test('Capnp log parser lists services, queries logs, queries CAN, and analyzes segments', () => {
    const raw = buildSampleLog()
    const services = listLogServices(raw)
    expect(services.totalEvents).toBe(6)
    expect(services.services.carState).toBe(2)
    expect(services.services.can).toBe(1)

    const queried = queryLog(raw, { services: ['carState'], fields: ['vEgo'] })
    expect(queried.count).toBe(2)
    expect(queried.records[0].data).toEqual({ vEgo: 12.5 })
    expect(queried.records[1].data).toEqual({ vEgo: 20 })

    const can = queryCan(raw, { addresses: [0x201] })
    expect(can.count).toBe(1)
    expect(can.frames[0]).toMatchObject({ bus: 0, address: 0x201, addressHex: '0x201', dataHex: 'deadbeef', length: 4 })

    const analysis = analyzeLogSegment(raw)
    expect(analysis.speedMps).toEqual({ min: 12.5, avg: 16.25, max: 20 })
    expect(analysis.maxAbsSteeringTorque).toBe(2.5)
    expect(analysis.maxTempC).toBe(62.5)
    expect(analysis.maxCpuUsagePct).toBe(78)
    expect(analysis.alerts[0]?.text1).toBe('Cruise Engaged')
    expect(analysis.errors[0]?.message).toContain('RuntimeError: test fault')
  })

  test('MCP Streamable HTTP: 401 challenge, permission-filtered tools, encrypted device RPC, and encrypted storage routes/logs', async () => {
    const { env } = testEnv()
    const deviceSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const deviceId = deriveAgentIdentity(deviceSeed)
    const agentSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const agentId = deriveAgentIdentity(agentSeed)
    await setDeviceStorage(env, deviceId.publicKey, 'https://storage.test')
    const token = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey, storageHost: 'https://storage.test' })

    // Unauthenticated request gets RFC 9728 WWW-Authenticate 401
    const unauth = await mcpRequest(new Request('https://api.asius.ai/mcp', { method: 'POST', body: '{}' }), env)
    expect(unauth.status).toBe(401)
    expect(unauth.headers.get('www-authenticate')).toContain('resource_metadata="https://api.asius.ai/.well-known/oauth-protected-resource"')

    // Build an encrypted storage fixture (access.json + summary.json + 0/qlog.zst)
    const folderKey = crypto.getRandomValues(new Uint8Array(32))
    const keyId = 'k_testkey1'
    const wrapGrant = async (recipient: { publicKey: string; storagePublicKey: string }) => {
      const { cipherText, sharedSecret } = xwing.encapsulate(fromBase64Url(recipient.storagePublicKey))
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const header = {
        v: STORAGE_PROTOCOL,
        alg: 'XWING-HKDF-SHA384-A256GCM' as const,
        from: deviceId.publicKey,
        to: recipient.publicKey,
        owner: deviceId.publicKey,
        keyId,
        kem: toBase64Url(cipherText),
        iv: toBase64Url(iv),
      }
      const hkdfKey = await crypto.subtle.importKey('raw', toBuffer(sharedSecret), 'HKDF', false, ['deriveKey'])
      const wrapKey = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-384', salt: encoder.encode(`asius-data-access-xwing-v1:${deviceId.publicKey}:${keyId}`), info: encoder.encode(`${deviceId.publicKey}:${recipient.publicKey}`) },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt'],
      )
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: toBuffer(encoder.encode(canonicalJSON(header))) }, wrapKey, toBuffer(folderKey))
      const { owner: _, ...grant } = header
      return { ...grant, ciphertext: toBase64Url(new Uint8Array(ct)) }
    }
    const unsignedAccess = {
      v: STORAGE_PROTOCOL,
      owner: deviceId.publicKey,
      signingKey: deviceId.signingPublicKey,
      version: 1,
      updatedAt: Date.now(),
      activeKey: keyId,
      authorizedApps: [agentId.publicKey],
      keys: [{ id: keyId, createdAt: Date.now(), grants: [await wrapGrant(deviceId), await wrapGrant(agentId)] }],
    }
    const accessDoc = { ...unsignedAccess, signature: toBase64Url(signAgentMessage(deviceId, encoder.encode(canonicalJSON(unsignedAccess)))) }

    const encryptObj = async (path: string, plaintext: Uint8Array) => {
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const header = { v: STORAGE_PROTOCOL, alg: 'HKDF-SHA256-A256GCM' as const, owner: deviceId.publicKey, path, keyId, iv: toBase64Url(iv), plaintextLength: plaintext.byteLength }
      const hkdfKey = await crypto.subtle.importKey('raw', toBuffer(folderKey), 'HKDF', false, ['deriveKey'])
      const objKey = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(`asius-data-object-v1:${deviceId.publicKey}:${keyId}`), info: encoder.encode(path) },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt'],
      )
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: toBuffer(encoder.encode(canonicalJSON(header))) }, objKey, toBuffer(plaintext)))
      const magic = encoder.encode(DATA_ENCRYPTION_MAGIC)
      const hdrBytes = encoder.encode(JSON.stringify(header))
      const out = new Uint8Array(magic.byteLength + 4 + hdrBytes.byteLength + ct.byteLength)
      out.set(magic, 0)
      new DataView(out.buffer).setUint32(magic.byteLength, hdrBytes.byteLength, false)
      out.set(hdrBytes, magic.byteLength + 4)
      out.set(ct, magic.byteLength + 4 + hdrBytes.byteLength)
      return out
    }

    const summaryJson = encoder.encode(
      JSON.stringify({
        v: 1,
        recordingId: 'route_1',
        program: 'openpilot',
        status: 'complete',
        startTime: 1700000000000,
        durationSeconds: 60,
        data: { distanceMeters: 1234, coords: [[0, 59.4, 24.7], [10, 59.41, 24.71]], startLocation: 'Tallinn' },
      }),
    )
    const encryptedSummary = toBase64Url(await encryptObj('recordings/route_1/summary.json', summaryJson))
    const encryptedLog = await encryptObj('recordings/route_1/files/0/qlog', buildSampleLog())
    const encryptedLogSha = await sha256Base64Url(encryptedLog)
    let logPayloadOverride: Uint8Array | undefined

    const fakeFetch = async (input: RequestInfo | URL) => {
      const url = new URL(String(input))
      if (url.pathname === `/v1/${deviceId.publicKey}/access`) return Response.json(accessDoc)
      if (url.pathname === `/v1/${deviceId.publicKey}/recordings`) {
        return Response.json({ recordings: [{ recordingId: 'route_1', createdAt: 1, updatedAt: 1, etag: 'e1', deleted: false, expired: false }], cursor: null })
      }
      if (url.pathname === `/v1/${deviceId.publicKey}/recordings/route_1`) {
        return Response.json({ recordingId: 'route_1', createdAt: 1, updatedAt: 1, etag: 'e1', deleted: false, expired: false, encryptedSummary })
      }
      if (url.pathname === `/v1/${deviceId.publicKey}/recordings/route_1/files`) {
        return Response.json({
          files: [{ path: 'recordings/route_1/files/0/qlog', file: '0/qlog', contentType: 'application/octet-stream', plaintextLength: 100, storedLength: encryptedLog.byteLength, checksumSha256: encryptedLogSha, uploadedAt: 1 }],
          cursor: null,
        })
      }
      if (url.pathname === `/v1/${deviceId.publicKey}/downloads/presign`) {
        return Response.json({ urls: [{ method: 'GET', url: 'https://storage.test/blob/0/qlog', headers: {}, expiresAt: Date.now() + 60_000, path: 'recordings/route_1/files/0/qlog' }] })
      }
      if (url.pathname === '/blob/0/qlog') return new Response((logPayloadOverride ?? encryptedLog) as BodyInit)
      return new Response('not found', { status: 404 })
    }

    const deps = {
      fetchImpl: fakeFetch as typeof fetch,
      relayConnector: () =>
        fakeEncryptedDevice(deviceSeed, (method, params) => {
          if (method === 'getCapabilities') {
            return { permissions: { storage: true, read: true, write: true }, os: { version: '0.1', methods: ['getCapabilities', 'execCommand'] }, stack: null }
          }
          if (method === 'execCommand') {
            return { exitCode: 0, stdout: `ran:${String(params.command)}`, stderr: '', timedOut: false, truncated: false }
          }
          throw new Error(`unexpected method ${method}`)
        }),
    }

    const callMcp = async (rpc: Record<string, unknown>) => {
      const res = await mcpRequest(
        new Request('https://api.asius.ai/mcp', {
          method: 'POST',
          headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...rpc }),
        }),
        env,
        deps,
      )
      expect(res.status).toBe(200)
      return (await res.json()) as { result?: any; error?: any }
    }

    const init = await callMcp({ method: 'initialize', params: { protocolVersion: '2025-11-25' } })
    expect(init.result.serverInfo.name).toBe('asius-device')

    const list = await callMcp({ method: 'tools/list' })
    const toolNames = list.result.tools.map((t: { name: string }) => t.name)
    expect(toolNames).toContain('run_command')
    expect(toolNames).toContain('analyze_route')

    const parseTool = (rpcRes: { result?: any }) => {
      expect(rpcRes.result.structuredContent).toBeUndefined()
      return JSON.parse(rpcRes.result.content[0].text)
    }

    const state = await callMcp({ method: 'tools/call', params: { name: 'get_device_state', arguments: {} } })
    expect(state.result.isError).toBe(false)
    expect(parseTool(state).liveState.deviceName).toBe('Bench Dragon')

    // Strict schema rejects unrecognized keys with a concise error string (not raw Zod JSON array).
    const badArgs = await callMcp({ method: 'tools/call', params: { name: 'get_params', arguments: { keys: ['GitBranch'] } } })
    expect(badArgs.result.isError).toBe(true)
    expect(badArgs.result.content[0].text).toContain('Unrecognized argument(s): keys')

    const exec = await callMcp({ method: 'tools/call', params: { name: 'run_command', arguments: { command: 'uname -a' } } })
    expect(parseTool(exec).stdout).toBe('ran:uname -a')

    const routes = await callMcp({ method: 'tools/call', params: { name: 'list_routes', arguments: {} } })
    const routesData = parseTool(routes)
    expect(routesData.routes[0].recordingId).toBe('route_1')
    expect(routesData.routes[0].summary.distanceMeters).toBe(1234)
    expect(routesData.routes[0].summary.startLocation).toBe('Tallinn')
    expect(routesData.routes[0].summary.coordsCount).toBe(2)

    const analysis = await callMcp({ method: 'tools/call', params: { name: 'analyze_route', arguments: { route_id: 'route_1' } } })
    const analysisData = parseTool(analysis)
    expect(analysisData.summary.data.coords).toBeUndefined()
    expect(analysisData.summary.data.coordsCount).toBe(2)
    expect(analysisData.segments[0].speedMps.max).toBe(20)
    expect(analysisData.segments[0].errors[0].message).toContain('test fault')

    // Tampered blob fails checksum verification rather than silently downgrading to plaintext.
    logPayloadOverride = buildSampleLog()
    const tampered = await callMcp({ method: 'tools/call', params: { name: 'analyze_route', arguments: { route_id: 'route_1' } } })
    expect(tampered.result.isError).toBe(true)
    expect(tampered.result.content[0].text).toContain('Checksum mismatch')
    logPayloadOverride = undefined

    // Segment 1 log where initData is at t=0 and segment events start at t=60s reports segment-relative t=0..2 and routeOffsetSec=60.
    const seg1Init = new capnp.Message()
    const seg1InitRoot = seg1Init.initRoot(Log.Event)
    seg1InitRoot.setLogMonoTime(capnp.Uint64.fromNumber(1_000_000_000))
    seg1InitRoot.setValid(true)
    seg1InitRoot.initInitData()
    const seg1Car = new capnp.Message()
    const seg1CarRoot = seg1Car.initRoot(Log.Event)
    seg1CarRoot.setLogMonoTime(capnp.Uint64.fromNumber(61_500_000_000))
    seg1CarRoot.setValid(true)
    seg1CarRoot.initCarState().setVEgo(15)
    const seg1Bytes = new Uint8Array([
      ...new Uint8Array(seg1Init.toArrayBuffer()),
      ...new Uint8Array(seg1Car.toArrayBuffer()),
    ])
    const seg1Query = queryLog(seg1Bytes, { services: ['carState', 'notAService'], startSec: 0, endSec: 2, fields: ['vEgo'] })
    expect(seg1Query.count).toBe(1)
    expect(seg1Query.routeOffsetSec).toBe(60.5)
    expect(seg1Query.records[0].t).toBe(0)
    expect(seg1Query.unknownServices).toEqual(['notAService'])
  })

  test('analyze_route batches presign requests across multiple segments into a single call', async () => {
    const { env } = testEnv()
    const deviceSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const deviceId = deriveAgentIdentity(deviceSeed)
    const agentSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    await setDeviceStorage(env, deviceId.publicKey, 'https://storage.test')
    const token = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey, storageHost: 'https://storage.test' })
    const logBytes = buildSampleLog()
    const logSha = await sha256Base64Url(logBytes)
    const presignBatches: string[][] = []

    const fakeFetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(String(input))
      if (url.pathname === `/v1/${deviceId.publicKey}/recordings/route_multi`) {
        return Response.json({
          recordingId: 'route_multi',
          createdAt: 1,
          updatedAt: 1,
          etag: 'e1',
          deleted: false,
          expired: false,
          encryption: 'none',
          summary: { v: 1, recordingId: 'route_multi', program: 'openpilot', status: 'complete', startTime: 1700000000000, durationSeconds: 180 },
        })
      }
      if (url.pathname === `/v1/${deviceId.publicKey}/recordings/route_multi/files`) {
        return Response.json({
          files: [0, 1, 2].map((seg) => ({
            path: `recordings/route_multi/files/${seg}/qlog`,
            file: `${seg}/qlog`,
            contentType: 'application/octet-stream',
            plaintextLength: logBytes.byteLength,
            storedLength: logBytes.byteLength,
            checksumSha256: logSha,
            uploadedAt: 1,
            encryption: 'none',
          })),
          cursor: null,
        })
      }
      if (url.pathname === `/v1/${deviceId.publicKey}/downloads/presign`) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { paths: string[] }
        presignBatches.push(body.paths)
        return Response.json({
          urls: body.paths.map((path) => ({ method: 'GET', url: `https://storage.test/blob/${path}`, headers: {}, expiresAt: Date.now() + 60_000, path })),
        })
      }
      if (url.pathname.startsWith('/blob/')) return new Response(logBytes as BodyInit)
      return new Response('not found', { status: 404 })
    }

    const res = await mcpRequest(
      new Request('https://api.asius.ai/mcp', {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'analyze_route', arguments: { route_id: 'route_multi' } } }),
      }),
      env,
      { fetchImpl: fakeFetch as typeof fetch },
    )
    expect(res.status).toBe(200)
    const body = (await res.json()) as { result: { isError: boolean; content: { text: string }[] } }
    expect(body.result.isError).toBe(false)
    const parsed = JSON.parse(body.result.content[0].text) as { analyzedSegments: number }
    expect(parsed.analyzedSegments).toBe(3)
    expect(presignBatches).toEqual([
      [
        'recordings/route_multi/files/0/qlog',
        'recordings/route_multi/files/1/qlog',
        'recordings/route_multi/files/2/qlog',
      ],
    ])
  })

  test('OAuth binds granted scopes into access/refresh tokens and enforces scope intersection in tools/list and tools/call', async () => {
    const { env } = testEnv()
    const deviceSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const deviceId = deriveAgentIdentity(deviceSeed)
    const agentSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const agentId = deriveAgentIdentity(agentSeed)
    const verifier = 's'.repeat(48)
    const challenge = await pkceChallenge(verifier)
    const redirectUri = 'https://vertexaisearch.cloud.google.com/oauth-redirect'

    // Register DCR client
    const reg = await worker.fetch(
      new Request('https://api.asius.ai/oauth/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ client_name: 'ScopedClient', redirect_uris: [redirectUri] }),
      }),
      env,
    )
    const { client_id: clientId } = (await reg.json()) as { client_id: string }

    // Reject unknown-only or overlong scopes
    const badScope = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=admin+unknown&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    expect(badScope.status).toBe(400)
    expect(((await badScope.json()) as { error: string }).error).toBe('invalid_scope')

    const hugeScope = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=${encodeURIComponent(`storage ${'x'.repeat(300)}`)}&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    expect(hugeScope.status).toBe(400)

    // Authorize with narrowed scope "storage read"
    const authRes = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&scope=read+storage+offline_access&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    expect(authRes.status).toBe(302)
    const reqId = new URL(authRes.headers.get('location')!).searchParams.get('request')!
    const completeRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/complete', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ request: reqId, seed: agentSeed, device: deviceId.publicKey }),
      }),
      env,
    )
    const code = new URL(((await completeRes.json()) as { redirectUrl: string }).redirectUrl).searchParams.get('code')!
    const tokenRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          code_verifier: verifier,
          client_id: clientId,
          redirect_uri: redirectUri,
        }),
      }),
      env,
    )
    expect(tokenRes.status).toBe(200)
    const tokens = (await tokenRes.json()) as { access_token: string; refresh_token: string; scope: string }
    expect(tokens.scope).toBe('storage read')
    expect(decodeAgentToken(tokens.access_token)?.scopes).toEqual(['storage', 'read'])

    // Refresh preserves scope, allows narrowing, and rejects widening
    const widenRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'storage read write' }),
      }),
      env,
    )
    expect(widenRes.status).toBe(400)
    expect(((await widenRes.json()) as { error: string }).error).toBe('invalid_scope')

    const narrowRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, scope: 'storage' }),
      }),
      env,
    )
    expect(narrowRes.status).toBe(200)
    const narrowed = (await narrowRes.json()) as { access_token: string; refresh_token: string; scope: string }
    expect(narrowed.scope).toBe('storage')
    expect(decodeAgentToken(narrowed.access_token)?.scopes).toEqual(['storage'])

    const keepRes = await worker.fetch(
      new Request('https://api.asius.ai/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: narrowed.refresh_token }),
      }),
      env,
    )
    expect(keepRes.status).toBe(200)
    const kept = (await keepRes.json()) as { access_token: string; scope: string }
    expect(kept.scope).toBe('storage read')
    expect(decodeAgentToken(kept.access_token)?.scopes).toEqual(['storage', 'read'])

    // Build signed access doc granting device + agent storage access
    const folderKey = crypto.getRandomValues(new Uint8Array(32))
    const makeGrant = async (recipient: { publicKey: string; storagePublicKey: string }) => {
      const { cipherText, sharedSecret } = xwing.encapsulate(fromBase64Url(recipient.storagePublicKey))
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const grantHeader = {
        v: STORAGE_PROTOCOL,
        alg: 'XWING-HKDF-SHA384-A256GCM' as const,
        from: deviceId.publicKey,
        to: recipient.publicKey,
        owner: deviceId.publicKey,
        keyId: 'k1',
        kem: toBase64Url(cipherText),
        iv: toBase64Url(iv),
      }
      const hkdfKey = await crypto.subtle.importKey('raw', toBuffer(sharedSecret), 'HKDF', false, ['deriveKey'])
      const wrapKey = await crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-384', salt: encoder.encode(`asius-data-access-xwing-v1:${deviceId.publicKey}:k1`), info: encoder.encode(`${deviceId.publicKey}:${recipient.publicKey}`) },
        hkdfKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt'],
      )
      const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: toBuffer(encoder.encode(canonicalJSON(grantHeader))) }, wrapKey, toBuffer(folderKey)))
      const { owner: _o, ...grant } = grantHeader
      return { ...grant, ciphertext: toBase64Url(wrapped) }
    }
    const unsignedAccess = {
      v: STORAGE_PROTOCOL,
      owner: deviceId.publicKey,
      signingKey: deviceId.signingPublicKey,
      version: 1,
      updatedAt: Date.now(),
      activeKey: 'k1',
      keys: [{ id: 'k1', createdAt: Date.now(), grants: [await makeGrant(deviceId), await makeGrant(agentId)] }],
    }
    const accessDoc = { ...unsignedAccess, signature: toBase64Url(signAgentMessage(deviceId, encoder.encode(canonicalJSON(unsignedAccess)))) }

    let deviceConnects = 0
    const deviceRpcCalls: string[] = []
    const onlineDeps = {
      fetchImpl: async (input: RequestInfo | URL) => {
        const url = new URL(String(input))
        if (url.pathname === `/v1/${deviceId.publicKey}/access`) return Response.json(accessDoc)
        return new Response('not found', { status: 404 })
      },
      relayConnector: () => {
        const base = fakeEncryptedDevice(deviceSeed, (method) => {
          deviceRpcCalls.push(method)
          if (method === 'getCapabilities') return { permissions: { storage: true, read: true, write: true }, os: { version: '0.1', methods: [] }, stack: null }
          return {}
        })
        return async (target: string, caller: string) => {
          deviceConnects++
          return base(target, caller)
        }
      },
    }

    const callWith = async (bearer: string, rpc: Record<string, unknown>, deps = onlineDeps) => {
      const res = await mcpRequest(
        new Request('https://api.asius.ai/mcp', {
          method: 'POST',
          headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...rpc }),
        }),
        env,
        deps,
      )
      expect(res.status).toBe(200)
      return (await res.json()) as { result?: any; error?: any }
    }

    // Online device has write=true, but token only has "storage read": write tools hidden and blocked
    const listReadStorage = await callWith(tokens.access_token, { method: 'tools/list' })
    const readStorageNames = listReadStorage.result.tools.map((t: { name: string }) => t.name)
    expect(readStorageNames).toContain('list_routes')
    expect(readStorageNames).toContain('get_device_state')
    expect(readStorageNames).not.toContain('run_command')
    expect(readStorageNames).not.toContain('write_file')

    deviceRpcCalls.length = 0
    const blockedWrite = await callWith(tokens.access_token, { method: 'tools/call', params: { name: 'run_command', arguments: { command: 'id' } } })
    expect(blockedWrite.result.isError).toBe(true)
    expect(blockedWrite.result.content[0].text).toContain("requires 'write' scope")
    expect(deviceRpcCalls).toEqual([])

    // Storage-only token skips device connect completely and exposes only storage tools (even offline)
    deviceConnects = 0
    const listStorageOnly = await callWith(narrowed.access_token, { method: 'tools/list' })
    const storageOnlyNames = listStorageOnly.result.tools.map((t: { name: string }) => t.name)
    expect(deviceConnects).toBe(0)
    expect(storageOnlyNames).toContain('list_routes')
    expect(storageOnlyNames).not.toContain('get_device_state')
    expect(storageOnlyNames).not.toContain('run_command')

    const blockedRead = await callWith(narrowed.access_token, { method: 'tools/call', params: { name: 'get_device_state', arguments: {} } })
    expect(blockedRead.result.isError).toBe(true)
    expect(blockedRead.result.content[0].text).toContain("requires 'read' scope")
    expect(deviceConnects).toBe(0)

    // Offline device with storage-only token never falls back to exposing read/write tools
    const offlineDeps = {
      fetchImpl: onlineDeps.fetchImpl,
      relayConnector: () => async () => {
        throw new RelayConnectError('device_offline', 'Device is offline')
      },
    }
    const listOfflineStorage = await callWith(narrowed.access_token, { method: 'tools/list' }, offlineDeps)
    expect(listOfflineStorage.result.tools.map((t: { name: string }) => t.name)).not.toContain('get_device_state')
    expect(listOfflineStorage.result.tools.map((t: { name: string }) => t.name)).not.toContain('run_command')

    // Online device rejecting peer with 403 forbidden (storage-only/revoked) hides read/write even for unscoped manual token
    const unscopedToken = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey })
    const forbiddenDeps = {
      fetchImpl: onlineDeps.fetchImpl,
      relayConnector: () => async () => {
        throw new RelayConnectError('forbidden', 'Access denied')
      },
    }
    const listForbidden = await callWith(unscopedToken, { method: 'tools/list' }, forbiddenDeps)
    const forbiddenNames = listForbidden.result.tools.map((t: { name: string }) => t.name)
    expect(forbiddenNames).toContain('list_routes')
    expect(forbiddenNames).not.toContain('get_device_state')
    expect(forbiddenNames).not.toContain('run_command')
  })

  test('SSRF hardening blocks untrusted apiHost/storageHost overrides, private IPs, and bad presigned URLs while preserving registered self-hosted storage', async () => {
    const { env } = testEnv()
    const deviceSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const deviceId = deriveAgentIdentity(deviceSeed)
    const agentSeed = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
    const agentId = deriveAgentIdentity(agentSeed)

    // 1. Forged apiHost mismatch returns 401 and never invokes relay
    const forgedApiToken = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey, apiHost: 'https://evil.example' })
    let relayDialed = false
    const badApiRes = await mcpRequest(
      new Request('https://api.asius.ai/mcp', {
        method: 'POST',
        headers: { authorization: `Bearer ${forgedApiToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      }),
      env,
      {
        relayConnector: () => async () => {
          relayDialed = true
          throw new Error('should not connect')
        },
      },
    )
    expect(badApiRes.status).toBe(401)
    expect(relayDialed).toBe(false)

    // Self-hosted API origin matching requestOrigin is accepted
    const selfHostApiToken = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey, apiHost: 'https://api.selfhost.example' })
    const goodApiRes = await mcpRequest(
      new Request('https://api.selfhost.example/mcp', {
        method: 'POST',
        headers: { authorization: `Bearer ${selfHostApiToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      }),
      env,
    )
    expect(goodApiRes.status).toBe(200)

    // 2. /oauth/complete rejects mismatched apiHost and private/non-https storageHost
    const challenge = await pkceChallenge('c'.repeat(48))
    const redirectUri = 'https://vertexaisearch.cloud.google.com/oauth-redirect'
    const authRes = await worker.fetch(
      new Request(
        `https://api.asius.ai/oauth/authorize?response_type=code&client_id=test-client&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      env,
    )
    const reqId = new URL(authRes.headers.get('location')!).searchParams.get('request')!
    const badCompleteApi = await worker.fetch(
      new Request('https://api.asius.ai/oauth/complete', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ request: reqId, seed: agentSeed, device: deviceId.publicKey, apiHost: 'https://evil.example' }),
      }),
      env,
    )
    expect(badCompleteApi.status).toBe(400)
    for (const badStorage of ['http://127.0.0.1:8081', 'https://169.254.169.254', 'https://10.0.0.1', 'https://metadata.google.internal']) {
      const res = await worker.fetch(
        new Request('https://api.asius.ai/oauth/complete', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ request: reqId, seed: agentSeed, device: deviceId.publicKey, storageHost: badStorage }),
        }),
        env,
      )
      expect(res.status).toBe(400)
    }

    // 3. TokenPayload itself rejects private/loopback storageHost
    const rawPrivateToken =
      'asius_mcp_v1.' +
      toBase64Url(canonicalJSON({ v: 1, s: agentSeed, d: deviceId.publicKey, t: 'https://169.254.169.254' }))
    expect(decodeAgentToken(rawPrivateToken)).toBeUndefined()

    // 4. Untrusted storageHost for an unregistered/default device is rejected and never fetched
    const untrustedStorageToken = encodeAgentToken({ seed: agentSeed, device: deviceId.publicKey, storageHost: 'https://attacker.example' })
    let fetchCalled = false
    const ssrfRes = await mcpRequest(
      new Request('https://api.asius.ai/mcp', {
        method: 'POST',
        headers: { authorization: `Bearer ${untrustedStorageToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_routes', arguments: {} } }),
      }),
      env,
      {
        fetchImpl: async () => {
          fetchCalled = true
          return new Response('should not reach', { status: 500 })
        },
      },
    )
    expect(ssrfRes.status).toBe(200)
    const ssrfBody = (await ssrfRes.json()) as { result: { isError: boolean; content: { text: string }[] } }
    expect(ssrfBody.result.isError).toBe(true)
    expect(ssrfBody.result.content[0].text).toContain('Untrusted storageHost')
    expect(fetchCalled).toBe(false)

    // 5. Device with registered self-hosted storage works (with or without matching token storageHost) and rejects mismatches
    await setDeviceStorage(env, deviceId.publicKey, 'https://storage.selfhost.example')
    expect(await resolveStorageOrigin(deviceId.publicKey, env.REGISTRY)).toBe('https://storage.selfhost.example')
    expect(await resolveStorageOrigin(deviceId.publicKey, env.REGISTRY, 'https://STORAGE.SELFHOST.EXAMPLE:443/')).toBe('https://storage.selfhost.example')
    await expect(resolveStorageOrigin(deviceId.publicKey, env.REGISTRY, 'https://attacker.example')).rejects.toThrow('does not match')

    // 6. Disabled storage in registry cannot be bypassed by a token storageHost override
    const disabledDevice = deriveAgentIdentity(toBase64Url(crypto.getRandomValues(new Uint8Array(64)))).publicKey
    await setDeviceStorage(env, disabledDevice, '')
    await expect(resolveStorageOrigin(disabledDevice, env.REGISTRY, 'https://storage.asius.ai')).rejects.toThrow('Storage is disabled')

    // 7. Private/internal host in registry storage pointer is refused before fetch
    const privateDevice = deriveAgentIdentity(toBase64Url(crypto.getRandomValues(new Uint8Array(64)))).publicKey
    await setDeviceStorage(env, privateDevice, 'https://10.0.0.1')
    await expect(resolveStorageOrigin(privateDevice, env.REGISTRY)).rejects.toThrow('public https origin')

    // 8. AgentStorageClient passes redirect:'error' and rejects unsafe presigned download URLs/methods
    const seenRedirects: (RequestRedirect | undefined)[] = []
    const client = new AgentStorageClient('https://storage.selfhost.example', deviceId.publicKey, agentId, async (input, init) => {
      seenRedirects.push(init?.redirect)
      const url = new URL(String(input))
      if (url.pathname.endsWith('/downloads/presign')) {
        return Response.json({ urls: [{ method: 'GET', url: 'https://169.254.169.254/latest/meta-data/', headers: {}, expiresAt: Date.now() + 60_000, path: 'recordings/r1/files/0/qlog' }] })
      }
      throw new Error(`unexpected fetch to ${String(input)}`)
    })
    await expect(client.downloadFile('r1', '0/qlog')).rejects.toThrow('Invalid presigned download URL')
    expect(seenRedirects).toEqual(['error'])

    await expect(
      client.downloadFile('r1', '0/qlog', undefined, {
        method: 'PUT',
        url: 'https://storage.selfhost.example/blob/0/qlog',
        headers: {},
        expiresAt: Date.now() + 60_000,
        path: 'recordings/r1/files/0/qlog',
      }),
    ).rejects.toThrow('Invalid presigned download URL')
  })
})

export { relayChallenge }
