import { base58ToBytes } from './crypto.ts'
import { z } from 'zod'

export {
  base58ToBytes,
  decodeJWT,
  fromBase64Url,
  generateKeypair,
  parseJSON,
  signJWT,
  toBase64Url,
  verifyJWT,
} from './crypto.ts'

export const Address = z.string().refine((value) => {
  try {
    base58ToBytes(value)
    return true
  } catch {
    return false
  }
}, 'Invalid identity fingerprint')

const PeerMessage = z.object({
  type: z.literal('peer'),
  from: Address,
  to: Address,
  payload: z.string(),
})

const ErrorMessage = z.object({
  type: z.literal('error'),
  error: z.string(),
})

export const Message = z.discriminatedUnion('type', [PeerMessage, ErrorMessage])
