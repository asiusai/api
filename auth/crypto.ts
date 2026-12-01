import { identityFromPublic, ml_dsa65, signingKeyFromRoot, verifyPqSignature } from './pqc.ts'
const IDENTITY_BYTES = 32
const IDENTITY_LENGTH = 44
const JWT_LEEWAY_SECONDS = 30
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const BASE58 = new Map([...BASE58_ALPHABET].map((char, index) => [char, index]))

const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

type SignJWTOptions = {
  expiresInSeconds?: number
  notBeforeOffsetSeconds?: number
  issuedAtSeconds?: number
}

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

export const base58ToBytes = (base58: string) => {
  if (base58.length !== IDENTITY_LENGTH) throw new Error(`Expected ${IDENTITY_LENGTH} char Base58 identity`)

  let value = 0n
  for (const char of base58) {
    const digit = BASE58.get(char)
    if (digit === undefined) throw new Error(`Invalid base58 character: ${char}`)
    value = value * 58n + BigInt(digit)
  }

  if (value >= 1n << BigInt(IDENTITY_BYTES * 8)) throw new Error('Invalid base58 value for byte length')

  const bytes = new Uint8Array(IDENTITY_BYTES)
  for (let i = bytes.length - 1; i >= 0; i--) {
    bytes[i] = Number(value & 255n)
    value >>= 8n
  }

  return bytes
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

export const signJWT = async (data: object, privateKey: string, options: number | SignJWTOptions = 3600) => {
  try {
    const expiresInSeconds = typeof options === 'number' ? options : (options.expiresInSeconds ?? 3600)
    const notBeforeOffsetSeconds = typeof options === 'number' ? 0 : (options.notBeforeOffsetSeconds ?? 0)
    const now = typeof options === 'number' ? Math.floor(Date.now() / 1000) : (options.issuedAtSeconds ?? Math.floor(Date.now() / 1000))
    const header = { alg: 'ML-DSA-65', typ: 'JWT', key: signingPublicKeyFromPrivateKey(privateKey) }
    const payload = { ...data, iat: now, nbf: now + notBeforeOffsetSeconds, exp: now + expiresInSeconds }
    const signingInput = `${toBase64Url(JSON.stringify(header))}.${toBase64Url(JSON.stringify(payload))}`
    const signature = await signMLDSA65(textEncoder.encode(signingInput), privateKey)

    return `${signingInput}.${toBase64Url(signature)}`
  } catch {
    return undefined
  }
}

export const decodeJWT = (token: string) => {
  try {
    const parts = token.split('.')
    const [_, payload] = parts

    return JSON.parse(textDecoder.decode(fromBase64Url(payload)))
  } catch {
    return undefined
  }
}

export const verifyJWT = async (token: string, publicKey: string) => {
  try {
    const parts = token.split('.')
    if (parts.length !== 3) return undefined
    const [header, payload, signature] = parts

    const decodedHeader = JSON.parse(textDecoder.decode(fromBase64Url(header)))
    const decoded = decodeJWT(token)
    if (!decoded || decodedHeader.alg !== 'ML-DSA-65' || typeof decodedHeader.key !== 'string') return undefined

    const now = Math.floor(Date.now() / 1000)
    if (typeof decoded.exp !== 'number' || typeof decoded.nbf !== 'number') return undefined
    if (decoded.exp + JWT_LEEWAY_SECONDS < now) return undefined
    if (decoded.nbf - JWT_LEEWAY_SECONDS > now) return undefined

    return (await verifyMLDSA65(fromBase64Url(signature), textEncoder.encode(`${header}.${payload}`), publicKey, decodedHeader.key)) ? decoded : undefined
  } catch {
    return undefined
  }
}

export const parseJSON = (json: string) => {
  try {
    return JSON.parse(json)
  } catch {
    return undefined
  }
}

export const signMLDSA65 = async (message: Uint8Array, privateKey: string) => {
  const key = signingKeyFromRoot(fromBase64Url(privateKey))
  try { return ml_dsa65.sign(message, key.secretKey) } finally { key.secretKey.fill(0) }
}

export const verifyMLDSA65 = async (signature: Uint8Array, message: Uint8Array, identity: string, publicKey: string) =>
  verifyPqSignature(identity, fromBase64Url(publicKey), signature, message)
