import { fromBase64Url, toBase64Url, verifyMLDSA65 } from '../../auth/crypto.ts'
import { AccessDocument, DATA_ENCRYPTION_MAGIC, EncryptedObjectHeader } from '../../schema/storage.ts'
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()
const DATA_ENCRYPTION_MAGIC_BYTES = textEncoder.encode(DATA_ENCRYPTION_MAGIC)

const arrayBuffer = (bytes: Uint8Array): ArrayBuffer =>
  bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
    ? bytes.buffer
    : (bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer)
const cryptoBytes = (data: Uint8Array | string) => arrayBuffer(typeof data === 'string' ? textEncoder.encode(data) : data)

export const canonicalJSON = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.entries(value)
      .filter(([, val]) => val !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, val]) => `${JSON.stringify(key)}:${canonicalJSON(val)}`)
      .join(',')}}`
  }
  return JSON.stringify(value)
}

export const sha256Bytes = async (data: Uint8Array | string) => {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', cryptoBytes(data)))
}

export const sha256Base64Url = async (data: Uint8Array | string) => toBase64Url(await sha256Bytes(data))

const signedBytes = (value: unknown) => textEncoder.encode(canonicalJSON(value))

export const verifyCanonical = async (value: unknown, signature: string, publicKey: string, signingKey: string) => {
  try {
    return await verifyMLDSA65(fromBase64Url(signature), signedBytes(value), publicKey, signingKey)
  } catch {
    return false
  }
}

const unique = (values: string[]) => [...new Set(values)]

export const accessReaders = (document: AccessDocument) => unique(document.keys.flatMap((key) => key.grants.map((grant) => grant.to)))

export const accessAllowsReader = (document: AccessDocument, reader: string) => document.owner === reader || accessReaders(document).includes(reader)

export const accessAllowsPublication = (document: AccessDocument, identity: string) => document.owner === identity || !!document.authorizedApps?.includes(identity)

export const verifyParsedAccessDocument = async (data: AccessDocument) => {
  const { signature, ...unsigned } = data
  if (!(await verifyCanonical(unsigned, signature, data.owner, unsigned.signingKey))) return false
  if (!data.keys.some((key) => key.id === data.activeKey)) return false
  if (data.authorizedApps?.some((app) => !accessAllowsReader(data, app))) return false

  const keyIds = new Set<string>()

  for (const key of data.keys) {
    if (keyIds.has(key.id)) return false
    keyIds.add(key.id)
    const recipients = new Set<string>()
    for (const grant of key.grants) {
      if (grant.from !== data.owner || grant.keyId !== key.id) return false
      if (recipients.has(grant.to)) return false
      recipients.add(grant.to)
    }
    if (!recipients.has(data.owner)) return false
  }

  return true
}

export const verifyAccessDocument = async (document: AccessDocument) => {
  const parsed = AccessDocument.safeParse(document)
  if (!parsed.success) return false
  return verifyParsedAccessDocument(parsed.data)
}

export const decodeEncryptedObject = (bytes: Uint8Array) => {
  const magic = DATA_ENCRYPTION_MAGIC_BYTES
  if (bytes.length < magic.length + 4) throw new Error('encrypted object is too short')

  for (let i = 0; i < magic.length; i++) {
    if (bytes[i] !== magic[i]) throw new Error('invalid encrypted object magic')
  }

  const headerLength = new DataView(bytes.buffer, bytes.byteOffset + magic.length, 4).getUint32(0)
  const headerStart = magic.length + 4
  const headerEnd = headerStart + headerLength
  if (headerEnd > bytes.length) throw new Error('invalid encrypted object header length')

  const header = EncryptedObjectHeader.parse(JSON.parse(textDecoder.decode(bytes.subarray(headerStart, headerEnd))))
  const ciphertext = bytes.subarray(headerEnd)

  return { header, ciphertext }
}
