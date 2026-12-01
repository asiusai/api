import { generateKeypair } from '../auth/crypto'

// Production smoke checks must never enroll disposable keys or bypass Turnstile.
const origin = (process.argv[2] ?? 'https://api.asius.ai').replace(/^ws/, 'http')

async function check() {
  const { publicKey } = await generateKeypair()
  const health = await fetch(`${origin}/health`)
  if (!health.ok) throw new Error('API health check failed')
  const status = await fetch(`${origin}/v1/registration/${publicKey}`)
  if (!status.ok || (await status.json()).registered !== false) throw new Error('Unexpected registration state')
  const response = await fetch(`${origin}/v1/room/${publicKey}/${publicKey}`, {
    headers: { Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': btoa(crypto.randomUUID().slice(0, 16)) },
  })
  if (response.status !== 403) throw new Error(`Unknown device was not rejected: ${response.status}`)
}

// A new deployment can take a short time to reach every edge location.
for (let attempt = 1; ; attempt++) {
  try {
    await check()
    break
  } catch (error) {
    if (attempt === 6) throw error
    console.log(`Retrying smoke check: ${error instanceof Error ? error.message : error}`)
    await Bun.sleep(10_000)
  }
}
console.log('PASS API health, registration status, and rejection of unregistered devices')
