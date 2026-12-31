import { createHash } from 'node:crypto'
import { expect, test } from 'bun:test'
import { md5Base64, md5Bytes } from './md5.ts'

const hex = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')

test('pure-JS MD5 matches RFC 1321 test vectors and node:crypto for S3 payloads', () => {
  const vectors: [string, string][] = [
    ['', 'd41d8cd98f00b204e9800998ecf8427e'],
    ['a', '0cc175b9c0f1b6a831c399e269772661'],
    ['abc', '900150983cd24fb0d6963f7d28e17f72'],
    ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
    ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
    ['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 'd174ab98d277d9f5a5611c2c9f419d9f'],
    ['12345678901234567890123456789012345678901234567890123456789012345678901234567890', '57edf4a22be3c955ac49da2e2107b67a'],
  ]
  for (const [input, expected] of vectors) {
    expect(hex(md5Bytes(input))).toBe(expected)
    expect(md5Base64(input)).toBe(createHash('md5').update(input).digest('base64'))
  }
  const xml = `<Delete><Quiet>true</Quiet>${Array.from({ length: 50 }, (_, i) => `<Object><Key>owner/recordings/rec-${i}/files/seg--${i}/fcamera.mp4</Key></Object>`).join('')}</Delete>`
  expect(md5Base64(xml)).toBe(createHash('md5').update(xml).digest('base64'))
  // Boundary lengths around 55/56/63/64/65/128 bytes + non-ASCII UTF-8
  for (const sample of ['x'.repeat(55), 'x'.repeat(56), 'x'.repeat(63), 'x'.repeat(64), 'x'.repeat(65), 'x'.repeat(128), 'Tere maailm! 🚗']) {
    expect(md5Base64(sample)).toBe(createHash('md5').update(sample).digest('base64'))
  }
})
