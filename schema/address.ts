import { z } from 'zod'

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

/** A 44-character Base58 identity address: the hash of an ML-DSA-65 public key (32 bytes). */
export function isAddress(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== 44) return false
  let number = 0n
  for (const char of value) {
    const digit = ALPHABET.indexOf(char)
    if (digit < 0) return false
    number = number * 58n + BigInt(digit)
  }
  return number < 1n << 256n
}

export const Address = z.string().refine(isAddress, 'Invalid identity address')
