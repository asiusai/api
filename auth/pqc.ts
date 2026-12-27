import { hkdf } from '@noble/hashes/hkdf.js'
import { sha256, sha384 } from '@noble/hashes/sha2.js'
import { concatBytes } from '@noble/hashes/utils.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js'

const utf8 = new TextEncoder()
const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const rootSalt = utf8.encode('asius-root-keys-v1')
const identityContext = utf8.encode('asius-identity-v1\0ML-DSA-65\0')
export const ROOT_BYTES = 64
export const SIGNING_PUBLIC_BYTES = 1952
export const SIGNATURE_BYTES = 3309
export const KEM_PUBLIC_BYTES = xwing.lengths.publicKey
export const KEM_CIPHERTEXT_BYTES = xwing.lengths.cipherText

export function identityFromPublic(publicKey: Uint8Array): string {
  if (publicKey.length !== SIGNING_PUBLIC_BYTES) throw new Error('Invalid ML-DSA-65 public key length')
  const hash = sha256(concatBytes(identityContext, publicKey))
  let value = BigInt(`0x${Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')}`)
  let encoded = ''
  while (value) {
    encoded = alphabet[Number(value % 58n)] + encoded
    value /= 58n
  }
  return encoded.padStart(44, alphabet[0])
}

function deriveRootSeed(root: Uint8Array, context: string, length: number): Uint8Array {
  if (root.length !== ROOT_BYTES) throw new Error('Identity requires a 64-byte root secret')
  return hkdf(sha384, root, rootSalt, utf8.encode(context), length)
}

export function signingKeyFromRoot(root: Uint8Array) {
  const seed = deriveRootSeed(root, 'identity:ML-DSA-65', 32)
  try {
    return ml_dsa65.keygen(seed)
  } finally {
    seed.fill(0)
  }
}

export function recordingKeyFromRoot(root: Uint8Array) {
  const seed = deriveRootSeed(root, 'recording:X-Wing', 32)
  try {
    return xwing.keygen(seed)
  } finally {
    seed.fill(0)
  }
}

export function verifyPqSignature(identity: string, publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): boolean {
  try {
    return signature.length === SIGNATURE_BYTES && identityFromPublic(publicKey) === identity && ml_dsa65.verify(signature, message, publicKey)
  } catch {
    return false
  }
}

export { ml_dsa65, xwing }
