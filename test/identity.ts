import { generateKeypair, signMLDSA65, signingPublicKeyFromPrivateKey } from '../auth/crypto.ts'
import { signRequest, type RequestSigner } from '../schema/request-proof.ts'

export type TestIdentity = { publicKey: string; privateKey: string; signer: RequestSigner }

export async function testIdentity(): Promise<TestIdentity> {
  const { publicKey, privateKey } = await generateKeypair()
  return { publicKey, privateKey, signer: { identity: publicKey, signingKey: signingPublicKeyFromPrivateKey(privateKey), sign: (message) => signMLDSA65(message, privateKey) } }
}

/** A request signed for `url` (its origin is the audience). `value` becomes the JSON body. */
export async function signedRequest(identity: TestIdentity, url: string, method: 'GET' | 'POST' | 'PUT' | 'DELETE' = 'GET', value?: unknown, options: { now?: number; aud?: string; headers?: Record<string, string> } = {}) {
  const target = new URL(url)
  const body = value === undefined ? '' : JSON.stringify(value)
  const authorization = await signRequest(identity.signer, { aud: options.aud ?? target.origin, method, path: target.pathname + target.search, body, now: options.now })
  return new Request(url, {
    method,
    ...(method === 'GET' ? {} : { body }),
    headers: { authorization, 'content-length': String(new TextEncoder().encode(body).length), ...(body ? { 'content-type': 'application/json' } : {}), ...options.headers },
  })
}

/** A plain recording summary. */
export const testSummary = (recordingId: string, status: 'recording' | 'complete' | 'deleted' = 'complete') => ({
  v: 1 as const,
  recordingId,
  program: 'test',
  status,
  startTime: 1000,
  durationSeconds: 60,
  data: { distanceMeters: 200 },
})
