import type { Env } from './env.ts'
import { handleRequest } from './app.ts'
import { isRelayPath, relayRequest } from './relay.ts'
import { registrationRequest } from './registration.ts'
import { STORAGE_HOME_PATH, storageHomeRequest } from './storage-home.ts'
export { Peer } from './relay.ts'
export { DeviceRegistry } from './registration.ts'

// The API Worker serves device rooms, registration, storage pointers, navigation and TURN on api.asius.ai.
export default {
  async fetch(request: Request, env: Env) {
    const { pathname } = new URL(request.url)
    if (pathname.startsWith('/v1/registration')) {
      try {
        return await registrationRequest(request, env)
      } catch {
        return Response.json({ error: 'Service activation is unavailable. Please retry.' }, { status: 503, headers: { 'access-control-allow-origin': '*', 'cache-control': 'no-store' } })
      }
    }
    if (STORAGE_HOME_PATH.test(pathname)) {
      try {
        return await storageHomeRequest(request, env)
      } catch {
        return Response.json({ error: 'Device storage lookup is unavailable' }, { status: 503, headers: { 'access-control-allow-origin': '*', 'cache-control': 'no-store' } })
      }
    }
    if (pathname === '/') return Response.redirect('https://app.asius.ai/relay-demo/', 302)
    if (pathname === '/health') return Response.json({ service: 'asius-api', runtime: 'cloudflare', protocol: 'v1/room' })
    if (isRelayPath(pathname)) return relayRequest(request, env)
    return handleRequest(request, env)
  },
}
