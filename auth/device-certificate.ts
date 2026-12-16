import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { z } from 'zod'
import { fromBase64Url } from './crypto.ts'
import { Address } from './helpers.ts'
import { ml_dsa65 } from './pqc.ts'

/**
 * Factory device certificate, format v1.
 *
 * `<base64url(payload JSON)>.<base64url(ML-DSA-65 signature)>`. The Ops factory key signs the UTF-8 bytes of
 * `asius-device-certificate-v1\n<payload segment>`. The payload binds the device address (the hash of the device
 * ML-DSA-65 public key) to the SoC serial. `kid` is the first 16 hex digits of SHA-256 of the factory public key.
 */
export const DEVICE_CERTIFICATE_SCOPE = 'asius-device-certificate-v1'
export const DEVICE_CERTIFICATE_MAX_LENGTH = 8192
const SIGNATURE_BYTES = 3309
const PUBLIC_KEY_BYTES = 1952

export const DeviceCertificatePayload = z
  .object({
    type: z.literal('asius-device-certificate'),
    v: z.literal(1),
    kid: z.string().regex(/^[a-f0-9]{16}$/),
    device: Address,
    serial: z.string().regex(/^[A-Za-z0-9._-]{1,64}$/),
    iat: z.number().int().positive(),
  })
  .strict()
export type DeviceCertificatePayload = z.infer<typeof DeviceCertificatePayload>

export const factoryKeyId = (publicKey: Uint8Array) => bytesToHex(sha256(publicKey)).slice(0, 16)

export const deviceCertificateMessage = (payloadSegment: string) => new TextEncoder().encode(`${DEVICE_CERTIFICATE_SCOPE}\n${payloadSegment}`)

/** Parse the comma-separated base64 factory public keys of the `FACTORY_PUBLIC_KEYS` setting into a key ID map. */
export function factoryPublicKeys(setting: string | undefined): Map<string, Uint8Array> {
  const keys = new Map<string, Uint8Array>()
  for (const value of (setting ?? '').split(',')) {
    const text = value.trim()
    if (!text) continue
    const key = Uint8Array.from(atob(text), (char) => char.charCodeAt(0))
    if (key.length !== PUBLIC_KEY_BYTES) throw new Error('Invalid factory public key')
    keys.set(factoryKeyId(key), key)
  }
  return keys
}

/** The verified payload, or null when the certificate is malformed, from an unknown key, or has a bad signature. */
export function verifyDeviceCertificate(certificate: string, keys: Map<string, Uint8Array>): DeviceCertificatePayload | null {
  try {
    if (certificate.length > DEVICE_CERTIFICATE_MAX_LENGTH) return null
    const parts = certificate.split('.')
    if (parts.length !== 2) return null
    const [payloadSegment, signatureSegment] = parts
    const payload = DeviceCertificatePayload.parse(JSON.parse(new TextDecoder().decode(fromBase64Url(payloadSegment))))
    const key = keys.get(payload.kid)
    if (!key) return null
    const signature = fromBase64Url(signatureSegment)
    if (signature.length !== SIGNATURE_BYTES) return null
    return ml_dsa65.verify(signature, deviceCertificateMessage(payloadSegment), key) ? payload : null
  } catch {
    return null
  }
}
