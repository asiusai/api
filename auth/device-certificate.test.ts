import { describe, expect, test } from 'bun:test'
import { toBase64Url } from './crypto.ts'
import { checkDeviceCertificate, deviceCertificateMessage, factoryKeyId, factoryPublicKeys, verifyDeviceCertificate } from './device-certificate.ts'
import { ml_dsa65 } from './pqc.ts'

const factory = ml_dsa65.keygen(new Uint8Array(32).fill(7))
const other = ml_dsa65.keygen(new Uint8Array(32).fill(9))
const keys = factoryPublicKeys(btoa(String.fromCharCode(...factory.publicKey)))
const device = '7Ldm3H8sV1sBnqXx2qQyTBdgBDLnUC8d7rWgXo9wJbfD'

const issue = (payload: object, secretKey = factory.secretKey) => {
  const segment = toBase64Url(JSON.stringify(payload))
  return `${segment}.${toBase64Url(ml_dsa65.sign(deviceCertificateMessage(segment), secretKey))}`
}
const payload = { type: 'asius-device-certificate', v: 1, kid: factoryKeyId(factory.publicKey), device, serial: '3615161049', iat: 1_800_000_000 } as const

describe('device certificate', () => {
  test('accepts a certificate from the factory key', () => {
    expect(verifyDeviceCertificate(issue(payload), keys)).toEqual(payload)
  })
  test('rejects a certificate from another key with the same key ID', () => {
    expect(verifyDeviceCertificate(issue(payload, other.secretKey), keys)).toBeNull()
  })
  test('rejects an unknown key ID', () => {
    expect(verifyDeviceCertificate(issue({ ...payload, kid: factoryKeyId(other.publicKey) }, other.secretKey), keys)).toBeNull()
  })
  test('rejects a changed payload', () => {
    const [, signature] = issue(payload).split('.')
    expect(verifyDeviceCertificate(`${toBase64Url(JSON.stringify({ ...payload, serial: '1' }))}.${signature}`, keys)).toBeNull()
  })
  test('rejects extra fields and malformed input', () => {
    expect(verifyDeviceCertificate(issue({ ...payload, extra: 1 }), keys)).toBeNull()
    expect(verifyDeviceCertificate('x', keys)).toBeNull()
    expect(verifyDeviceCertificate('a.b.c', keys)).toBeNull()
  })
  test('rejects without configured keys', () => {
    expect(verifyDeviceCertificate(issue(payload), factoryPublicKeys(''))).toBeNull()
  })
})

describe('registration check', () => {
  const setting = btoa(String.fromCharCode(...factory.publicKey))
  test('codes for missing, invalid, and another device', () => {
    expect(checkDeviceCertificate(undefined, device, setting)).toMatchObject({ ok: false, code: 'factory_certificate_required' })
    expect(checkDeviceCertificate('x.y', device, setting)).toMatchObject({ ok: false, code: 'factory_certificate_invalid' })
    expect(checkDeviceCertificate(issue(payload), device, '')).toMatchObject({ ok: false, code: 'factory_certificate_invalid' })
    expect(checkDeviceCertificate(issue(payload), '8Mem4J9tW2tCorYy3rRzUCehCEMoVD9e8sXhYp1xKcgE', setting)).toMatchObject({ ok: false, code: 'factory_certificate_mismatch' })
    expect(checkDeviceCertificate(issue(payload), device, setting)).toEqual({ ok: true, serial: '3615161049', kid: factoryKeyId(factory.publicKey) })
  })
})
