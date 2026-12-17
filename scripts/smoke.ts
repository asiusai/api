import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { generateKeypair } from '../auth/crypto.ts'
import { ErrorBody, GNSS_EPHEMERIS_PATH, Health, RegistrationConfig, RegistrationStatus, StorageConfig, UBX_MGA_GPS_EPH_BYTES } from '../schema/index.ts'

// Production smoke checks. They never enroll keys or write data.
// Usage: bun scripts/smoke.ts [api origin] [storage origin] [dist origin]
const api = (process.argv[2] ?? 'https://api.asius.ai').replace(/^ws/, 'http')
const storage = process.argv[3] ?? 'https://storage.asius.ai'
const dist = process.argv[4] ?? 'https://dist.asius.ai'
// VamOS release signing key (vamos userspace/root/usr/share/vamos/update-public.pem), SPKI DER.
const RELEASE_KEY = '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'

const ok = async (url: string, init?: RequestInit) => {
  const response = await fetch(url, init)
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`)
  if (!response.headers.get('x-request-id') && !url.startsWith(dist)) throw new Error(`${url}: no request ID`)
  return response
}

async function check() {
  const { publicKey } = await generateKeypair()
  Health.parse(await (await ok(`${api}/health`)).json())
  if (!RegistrationConfig.parse(await (await ok(`${api}/v1/registration/config`)).json()).configured) throw new Error('Registration is not configured')
  if (RegistrationStatus.parse(await (await ok(`${api}/v1/devices/${publicKey}/registration`)).json()).registered) throw new Error('Unexpected registration state')
  // New registrations need the Turnstile frame for the device.
  const frame = await (await ok(`${api}/v1/registration/verify?device=${publicKey}`)).text()
  if (!frame.includes(`cData:"${publicKey}"`) || !frame.includes("action:'register-device'")) throw new Error('Registration verification frame is wrong')
  const { publicKey: guestKey } = await generateKeypair()
  const room = await fetch(`${api}/v1/devices/${publicKey}/relay/${guestKey}`, {
    headers: { Upgrade: 'websocket', Connection: 'Upgrade', 'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': btoa(crypto.randomUUID().slice(0, 16)) },
  })
  if (room.status !== 503 || ErrorBody.parse(await room.json()).error.code !== 'device_offline') throw new Error(`Offline device relay did not return 503: ${room.status}`)
  const gnss = await ok(`${api}${GNSS_EPHEMERIS_PATH}`)
  const ephemeris = new Uint8Array(await gnss.arrayBuffer())
  if (ephemeris.length % UBX_MGA_GPS_EPH_BYTES || ephemeris.length < 8 * UBX_MGA_GPS_EPH_BYTES) throw new Error(`GNSS data has ${ephemeris.length} bytes`)

  Health.parse(await (await ok(`${storage}/health`)).json())
  const config = StorageConfig.parse(await (await ok(`${storage}/v1/config`)).json())
  if (!config.sharingPublicKey || !config.sharingStoragePublicKey) throw new Error('Storage sharing keys are missing')
  const unsigned = await fetch(`${storage}/v1/${publicKey}/storage`)
  if (unsigned.status !== 401 || ErrorBody.parse(await unsigned.json()).error.code !== 'unauthorized') throw new Error('Storage accepted an unsigned request')

  const key = Uint8Array.from(atob(RELEASE_KEY), (char) => char.charCodeAt(0)).slice(-1952)
  for (const path of ['vamos/vamos.json', 'vamos/flash-ufs.json', 'bootloader/uboot.json']) {
    const [manifest, signature] = await Promise.all([ok(`${dist}/${path}`), ok(`${dist}/${path}.sig`)].map(async (response) => new Uint8Array(await (await response).arrayBuffer())))
    if (!ml_dsa65.verify(signature, manifest, key)) throw new Error(`${path}: invalid release signature`)
  }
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
console.log('PASS API, storage, GNSS data, registration, and release signatures')
