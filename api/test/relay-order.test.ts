import { signingPublicKeyFromPrivateKey } from '../../auth/crypto'
import { expect, test, spyOn } from 'bun:test'
import type { DurableObjectState, WebSocket as Socket } from '@cloudflare/workers-types'
import { Peer, utf8ByteLength } from '../src/relay'
import { generateKeypair } from '../../auth/crypto'
import { signRelayChallenge } from '../../auth/relay-auth'

async function harness(handoffUntil?: number) {
  const owner = await generateKeypair(),
    app = await generateKeypair()
  const sockets: { ws: Socket }[] = []
  const socket = (id: string, admitted = true, ownerSession?: string, allowlist?: { peers: string[]; admissions: string[] }) => {
    let state = {
      id,
      room: owner.publicKey,
      challenge: crypto.randomUUID(),
      owner: ownerSession,
      authenticated: admitted,
      admitted,
      expires: Date.now() + 15000,
      sequence: 0,
      sent: 0,
      pending: [] as [number, number][],
      window: Date.now(),
      messages: 0,
      bytes: 0,
      handoffUntil,
      ...(allowlist ? { allowlist } : {}),
    }
    const messages: any[] = [],
      reasons: string[] = []
    const ws = {
      readyState: 1,
      deserializeAttachment: () => structuredClone(state),
      serializeAttachment: (s: typeof state) => {
        state = structuredClone(s)
      },
      send: (text: string) => {
        messages.push(JSON.parse(text))
      },
      close: (_code: number, reason: string) => {
        ws.readyState = 3
        reasons.push(reason)
      },
    }
    const item = { ws: ws as unknown as Socket, messages, reasons, state: () => state }
    sockets.push(item)
    return item
  }
  let alarm: number | null = null
  const accepted: { ws: Socket; messages: any[]; reasons: string[]; state: () => any }[] = []
  const ctx = {
    getWebSockets: () => [...sockets.map((s) => s.ws), ...accepted.map((s) => s.ws)],
    acceptWebSocket: (ws: Socket) => {
      accepted.push((ws as any).__item)
    },
    storage: {
      getAlarm: async () => alarm,
      setAlarm: async (time: number) => {
        alarm = time
      },
    },
  } as unknown as DurableObjectState
  let peer = new Peer(ctx)
  const host = socket(owner.publicKey, true, undefined, handoffUntil ? undefined : { peers: [app.publicKey], admissions: [] })
  const member = () => socket(app.publicKey, true, host.state().challenge)
  const send = (s: ReturnType<typeof socket>, body: object) => peer.webSocketMessage(s.ws, JSON.stringify({ sequence: s.state().sequence + 1, ...body }))
  const broadcast = () => send(host, { type: 'broadcast', from: owner.publicKey, payload: 'same ciphertext' })
  return {
    owner,
    app,
    socket,
    accepted,
    get alarm() {
      return alarm
    },
    set alarm(value: number | null) {
      alarm = value
    },
    host,
    member,
    send,
    broadcast,
    get peer() {
      return peer
    },
    restart: () => {
      peer = new Peer(ctx)
    },
  }
}

test('handoff expires through hibernation and closes both apps', async () => {
  const deadline = Date.now() + 300000
  const h = await harness(deadline),
    guest = h.member()
  h.restart()
  const clock = spyOn(Date, 'now').mockReturnValue(deadline)
  try {
    await h.peer.alarm()
    expect(h.host.reasons).toContain('Pairing code expired')
    expect(guest.ws.readyState).toBe(3)
  } finally {
    clock.mockRestore()
  }
})

test('handoff enforces its deadline before forwarding a message', async () => {
  const h = await harness(Date.now() - 1),
    guest = h.member()
  await h.send(guest, { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: 'late' })
  expect(guest.reasons).toContain('Pairing code expired')
  expect(h.host.messages.filter((message) => message.type === 'peer')).toHaveLength(0)
})

test('handoff limits payload size, traffic, broadcasts, and room membership', async () => {
  for (const kind of ['size', 'rate', 'broadcast', 'membership']) {
    const h = await harness(Date.now() + 300000),
      guest = h.member()
    if (kind === 'broadcast') {
      await h.broadcast()
      expect(h.host.reasons).toContain('Invalid private message')
    } else if (kind === 'membership') {
      const response = await h.peer.fetch(new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': h.owner.publicKey, 'X-Identity': h.app.publicKey, 'X-Handoff': '1' } }))
      expect(response.status).toBe(429)
    } else {
      for (let i = 0; i < (kind === 'rate' ? 17 : 1); i++) await h.send(guest, { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: kind === 'size' ? 'x'.repeat(16384) : 'small' })
      expect(guest.reasons).toContain(kind === 'size' ? 'Pairing message too large' : 'Rate limit')
    }
  }
})

test('status and replies target exactly one connection, including after hibernation', async () => {
  const h = await harness(),
    a = h.member(),
    b = h.member()
  const status = () => h.send(h.host, { type: 'peer', from: h.owner.publicKey, to: h.app.publicKey, connection: a.state().challenge, payload: 'private status' })
  await status()
  expect(a.messages[0].payload).toBe('private status')
  expect(b.messages).toHaveLength(0)
  await h.send(a, { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: 'request' })
  expect(h.host.messages[0].connection).toBe(a.state().challenge)
  h.restart()
  await status()
  expect(a.messages[1].delivery).toBe(2)
  expect(b.messages).toHaveLength(0)
})

test('apps cannot broadcast, impersonate the device, or send to another app', async () => {
  for (const body of [
    { type: 'broadcast', payload: 'forged' },
    { type: 'status', payload: {}, auth: {} },
    { type: 'peer', from: 'forged', payload: 'forged' },
    { type: 'peer', to: 'other app', payload: 'forged' },
  ]) {
    const h = await harness(),
      app = h.member()
    await h.send(app, { from: h.app.publicKey, to: h.owner.publicKey, ...body })
    expect(app.ws.readyState).toBe(3)
    expect(h.host.ws.readyState).toBe(1)
  }
})

test('one owner status reaches selected connections with separate tags and slow-app isolation', async () => {
  const h = await harness(),
    slow = h.member(),
    fast = h.member(),
    excluded = h.member()
  const auth = { [slow.state().challenge]: 'a'.repeat(43), [fast.state().challenge]: 'b'.repeat(43) }
  for (let n = 1; n <= 33; n++) {
    await h.send(h.host, { type: 'status', from: h.owner.publicKey, payload: { ciphertext: 'shared', n }, auth })
    expect(JSON.parse(fast.messages.at(-1).payload)).toEqual({ ciphertext: 'shared', n, tag: 'b'.repeat(43) })
    await h.send(fast, { type: 'ack', delivery: fast.messages.at(-1).delivery })
    if (n === 10) h.restart()
  }
  expect(excluded.messages).toHaveLength(0)
  expect(slow.reasons).toContain('Receiver is too slow')
  expect(fast.ws.readyState).toBe(1)
  expect(h.host.ws.readyState).toBe(1)
})

test('authentication binds the room, identity, challenge, and admission capability', async () => {
  const h = await harness(),
    app = h.socket(h.app.publicKey, false, h.host.state().challenge)
  const admission = 'ab'.repeat(32)
  await h.send(h.host, { type: 'allowlist', peers: [h.app.publicKey], admissions: [admission] })
  const signature = await signRelayChallenge(h.owner.publicKey, h.app.publicKey, app.state().challenge, admission, h.app.privateKey)
  await h.send(app, { type: 'authenticate', key: signingPublicKeyFromPrivateKey(h.app.privateKey), signature, admission })
  expect(app.state().admitted).toBe(false)
  expect(h.host.messages[0]).toMatchObject({ type: 'join', admission, from: h.app.publicKey })
  await h.send(h.host, { type: 'admit', connection: app.state().challenge })
  expect(app.messages[0].type).toBe('ready')
  const wrong = h.socket(h.app.publicKey, false, h.host.state().challenge)
  await h.send(wrong, { type: 'authenticate', key: signingPublicKeyFromPrivateKey(h.app.privateKey), signature, admission })
  expect(wrong.ws.readyState).toBe(3)
})

test('volatile allowlist blocks strangers before upgrade and before waking the device', async () => {
  const restore = mockWebSocketPair()
  try {
    const h = await harness()
    const stranger = await generateKeypair()
    const connect = (id: string, ip = '192.0.2.7') =>
      h.peer.fetch(new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': h.owner.publicKey, 'X-Identity': id, 'X-Client-Ip': ip } }))
    // With empty admissions, unknown peer is rejected at HTTP upgrade (403) without creating a socket.
    expect((await connect(stranger.publicKey)).status).toBe(403)
    // Authorized peer is allowed to upgrade.
    expect((await connect(h.app.publicKey)).status).toBe(101)
    // When an admission hash is published, stranger can upgrade, but wrong admission is dropped at edge without sending join.
    const validAdmission = 'cd'.repeat(32)
    await h.send(h.host, { type: 'allowlist', peers: [h.app.publicKey], admissions: [validAdmission] })
    expect((await connect(stranger.publicKey, '192.0.2.8')).status).toBe(101)
    const sock = h.accepted.at(-1)!
    const badAdmission = 'ef'.repeat(32)
    await h.send(sock, {
      type: 'authenticate',
      key: signingPublicKeyFromPrivateKey(stranger.privateKey),
      signature: await signRelayChallenge(h.owner.publicKey, stranger.publicKey, sock.state().challenge, badAdmission, stranger.privateKey),
      admission: badAdmission,
    })
    expect(sock.ws.readyState).toBe(3)
    expect(h.host.messages).toHaveLength(0)
    // Matching admission forwards join to the device.
    expect((await connect(stranger.publicKey, '192.0.2.9')).status).toBe(101)
    const invited = h.accepted.at(-1)!
    await h.send(invited, {
      type: 'authenticate',
      key: signingPublicKeyFromPrivateKey(stranger.privateKey),
      signature: await signRelayChallenge(h.owner.publicKey, stranger.publicKey, invited.state().challenge, validAdmission, stranger.privateKey),
      admission: validAdmission,
    })
    expect(invited.ws.readyState).toBe(1)
    expect(h.host.messages.at(-1)).toMatchObject({ type: 'join', from: stranger.publicKey, admission: validAdmission })
  } finally {
    restore()
  }
})

test('replayed app traffic and traffic before admission are rejected', async () => {
  const h = await harness(),
    app = h.member()
  const body = { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: 'encrypted', sequence: 1 }
  await h.send(app, body)
  await h.send(app, body)
  expect(app.ws.readyState).toBe(3)
  const waiting = h.socket(h.app.publicKey, false, h.host.state().challenge)
  await h.send(waiting, body)
  expect(waiting.ws.readyState).toBe(3)
})

test('slow app is removed without closing healthy apps or the device', async () => {
  const h = await harness(),
    slow = h.member(),
    fast = h.member()
  for (let i = 0; i < 33; i++) {
    for (const target of [slow, fast]) await h.send(h.host, { type: 'peer', from: h.owner.publicKey, to: h.app.publicKey, connection: target.state().challenge, payload: 'private status' })
    await h.send(fast, { type: 'ack', delivery: fast.messages.at(-1).delivery })
  }
  expect(slow.reasons).toEqual(['Receiver is too slow'])
  expect(fast.ws.readyState).toBe(1)
  expect(h.host.ws.readyState).toBe(1)
  expect(fast.state().pending).toEqual([])
})

test('owner replacement closes old apps; late callbacks cannot close the replacement', async () => {
  const h = await harness(),
    app = h.member(),
    replacement = h.socket(h.owner.publicKey, false)
  await h.send(replacement, { type: 'authenticate', key: signingPublicKeyFromPrivateKey(h.owner.privateKey), signature: await signRelayChallenge(h.owner.publicKey, h.owner.publicKey, replacement.state().challenge, '', h.owner.privateKey) })
  expect(app.ws.readyState).toBe(3)
  expect(h.host.ws.readyState).toBe(3)
  h.peer.webSocketClose(h.host.ws, 1006, 'late callback')
  expect(replacement.ws.readyState).toBe(1)
})

test('apps cannot join an offline device', async () => {
  const h = await harness()
  h.peer.webSocketClose(h.host.ws, 1000, '')
  const response = await h.peer.fetch(new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': h.owner.publicKey, 'X-Identity': h.app.publicKey } }))
  expect(response.status).toBe(503)
})

test('an app flooding the owner receive queue cannot disconnect the device', async () => {
  const h = await harness(),
    noisy = h.member(),
    healthy = h.member()
  for (let n = 0; n < 33; n++) await h.send(noisy, { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: 'request' })
  expect(noisy.ws.readyState).toBe(3)
  expect(h.host.ws.readyState).toBe(1)
  expect(healthy.ws.readyState).toBe(1)
  await h.send(h.host, { type: 'ack', delivery: 32 })
  await h.send(healthy, { type: 'peer', from: h.app.publicKey, to: h.owner.publicKey, payload: 'healthy request' })
  expect(h.host.messages.at(-1).payload).toBe('healthy request')
})

function mockWebSocketPair() {
  const original = (globalThis as any).WebSocketPair
  ;(globalThis as any).WebSocketPair = class {
    0: any
    1: any
    constructor() {
      let state: any = null
      const messages: any[] = [],
        reasons: string[] = []
      const server: any = {
        readyState: 1,
        deserializeAttachment: () => structuredClone(state),
        serializeAttachment: (s: any) => {
          state = structuredClone(s)
        },
        send: (text: string) => {
          messages.push(JSON.parse(text))
        },
        close: (_code: number, reason: string) => {
          server.readyState = 3
          reasons.push(reason)
        },
      }
      server.__item = { ws: server as Socket, messages, reasons, state: () => state }
      this[0] = {}
      this[1] = server
    }
  }
  return () => {
    ;(globalThis as any).WebSocketPair = original
  }
}

test('owner reconnection through Peer.fetch replaces old owner without closing itself', async () => {
  const restore = mockWebSocketPair()
  try {
    const h = await harness(),
      app = h.member()
    const response = await h.peer.fetch(new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': h.owner.publicKey, 'X-Identity': h.owner.publicKey, 'X-Client-Ip': '192.0.2.1' } }))
    expect(response.status).toBe(101)
    const replacement = h.accepted.at(-1)!
    expect(replacement.state().owner).toBeUndefined()
    await h.send(replacement, {
      type: 'authenticate',
      key: signingPublicKeyFromPrivateKey(h.owner.privateKey),
      signature: await signRelayChallenge(h.owner.publicKey, h.owner.publicKey, replacement.state().challenge, '', h.owner.privateKey),
    })
    expect(h.host.ws.readyState).toBe(3)
    expect(app.ws.readyState).toBe(3)
    expect(replacement.ws.readyState).toBe(1)
    expect(replacement.messages.at(-1).type).toBe('ready')
  } finally {
    restore()
  }
})

test('allowlisted guests open parallel sessions, owner slot stays reserved, and handoff alarm pulls forward', async () => {
  const restore = mockWebSocketPair()
  try {
    const h = await harness()
    const connect = (id: string, ip: string) =>
      h.peer.fetch(new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': h.owner.publicKey, 'X-Identity': id, 'X-Client-Ip': ip } }))
    // One IP can open many unadmitted guest sessions at once (parallel scp), up to the room cap.
    for (let i = 0; i < 12; i++) expect((await connect(h.app.publicKey, '192.0.2.10')).status).toBe(101)
    // Owner still gets its reserved reconnect slot.
    expect((await connect(h.owner.publicKey, '192.0.2.99')).status).toBe(101)

    // Handoff alarm must pull forward from handoffUntil (+300s) to the new guest's 5s auth deadline.
    const future = Date.now() + 300_000
    const handoff = await harness(future)
    handoff.alarm = future
    const guestRes = await handoff.peer.fetch(
      new Request('https://room/connect', { headers: { Upgrade: 'websocket', 'X-Room': handoff.owner.publicKey, 'X-Identity': handoff.app.publicKey, 'X-Handoff': '1', 'X-Client-Ip': '192.0.2.5' } }),
    )
    expect(guestRes.status).toBe(101)
    expect(handoff.alarm!).toBeLessThan(Date.now() + 10_000)
  } finally {
    restore()
  }
})

test('unresponsive dead owner socket is evicted when an allowlisted peer times out waiting for admission', async () => {
  const h = await harness()
  const guest = h.socket(h.app.publicKey, false, h.host.state().challenge)
  const signature = await signRelayChallenge(h.owner.publicKey, h.app.publicKey, guest.state().challenge, '', h.app.privateKey)
  await h.send(guest, { type: 'authenticate', key: signingPublicKeyFromPrivateKey(h.app.privateKey), signature })
  expect(guest.state().authenticated).toBe(true)
  expect(guest.state().admitted).toBe(false)
  const deadline = guest.state().expires
  const clock = spyOn(Date, 'now').mockReturnValue(deadline + 1)
  try {
    await h.peer.alarm()
    expect(h.host.ws.readyState).toBe(3)
    expect(h.host.reasons).toContain('Owner unresponsive')
    expect(guest.ws.readyState).toBe(3)
  } finally {
    clock.mockRestore()
  }
})

test('utf8ByteLength matches TextEncoder across ASCII, BMP, surrogate pairs, and lone surrogates', () => {
  const enc = new TextEncoder()
  const samples = [
    '',
    '{"type":"peer","payload":"hello world 123"}',
    'café naïve résumé',
    '日本語テスト €100',
    '🚗🚀🛰️😀',
    '\uD800',
    '\uDBFF',
    '\uDC00',
    '\uDFFF',
    'a\uD800b',
    '\uDC00\uD800',
    '\uD83D\uD83D\uDE00',
    '\u007F\u0080\u07FF\u0800\uFFFF',
  ]
  for (const sample of samples) {
    expect(utf8ByteLength(sample)).toBe(enc.encode(sample).byteLength)
  }
})
