import { identityFromPublic, ml_dsa65, signingKeyFromRoot, verifyPqSignature } from './pqc.ts'

const textEncoder = new TextEncoder()

const bytesToBinary = (bytes: Uint8Array) => {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return binary
}

const binaryToBytes = (binary: string) => Uint8Array.from(binary, (char) => char.charCodeAt(0))

export const toBase64Url = (data: Uint8Array | string) => {
  const bytes = typeof data === 'string' ? textEncoder.encode(data) : data

  return btoa(bytesToBinary(bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

export const fromBase64Url = (data: string) => {
  const base64 = data
    .replaceAll('-', '+')
    .replaceAll('_', '/')
    .padEnd(Math.ceil(data.length / 4) * 4, '=')
  return binaryToBytes(atob(base64))
}

export const generateKeypair = async () => {
  const privateKey = toBase64Url(crypto.getRandomValues(new Uint8Array(64)))
  const publicKey = await publicKeyFromPrivateKey(privateKey)
  if (!publicKey) throw new Error('Failed to derive identity')
  return { publicKey, privateKey }
}

export const signingPublicKeyFromPrivateKey = (privateKey: string) => {
  const key = signingKeyFromRoot(fromBase64Url(privateKey))
  try { return toBase64Url(key.publicKey) } finally { key.secretKey.fill(0) }
}
export const publicKeyFromPrivateKey = async (privateKey: string) => {
  try { return identityFromPublic(fromBase64Url(signingPublicKeyFromPrivateKey(privateKey))) } catch { return undefined }
}

export const signMLDSA65 = async (message: Uint8Array, privateKey: string) => {
  const key = signingKeyFromRoot(fromBase64Url(privateKey))
  try { return ml_dsa65.sign(message, key.secretKey) } finally { key.secretKey.fill(0) }
}

export const verifyMLDSA65 = async (signature: Uint8Array, message: Uint8Array, identity: string, publicKey: string) =>
  verifyPqSignature(identity, fromBase64Url(publicKey), signature, message)
