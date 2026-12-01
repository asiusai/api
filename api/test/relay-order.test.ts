import { signingPublicKeyFromPrivateKey } from '../../auth/crypto'
import { expect, test, spyOn } from 'bun:test'
import type { DurableObjectState, WebSocket as Socket } from '@cloudflare/workers-types'
import { Peer } from '../src/relay'
import { generateKeypair } from '../../auth/crypto'
import { signRelayChallenge } from '../../auth/relay-auth'

async function harness(handoffUntil?: number) {
  const owner = await generateKeypair(),
    app = await generateKeypair()
  const sockets: { ws: Socket }[] = []
  const socket = (id: string, admitted = true, ownerSession?: string) => {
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
  const ctx = { getWebSockets: () => sockets.map((s) => s.ws), storage: { setAlarm: async () => {} } } as unknown as DurableObjectState
  let peer = new Peer(ctx)
  const host = socket(owner.publicKey)
  const member = () => socket(app.publicKey, true, host.state().challenge)
  const send = (s: ReturnType<typeof socket>, body: object) => peer.webSocketMessage(s.ws, JSON.stringify({ sequence: s.state().sequence + 1, ...body }))
  const broadcast = () => send(host, { type: 'broadcast', from: owner.publicKey, payload: 'same ciphertext' })
  return {
    owner,
    app,
    socket,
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
