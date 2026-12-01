import { fromBase64Url, signMLDSA65, toBase64Url, verifyMLDSA65 } from './crypto'

export const relayChallenge = (room: string, identity: string, challenge: string, admission = '') => new TextEncoder().encode(`asius-room-auth-pq-v1\n${room}\n${identity}\n${challenge}\n${admission}`)
export const signRelayChallenge = async (room: string, identity: string, challenge: string, admission: string, privateKey: string) => toBase64Url(await signMLDSA65(relayChallenge(room, identity, challenge, admission), privateKey))
export async function verifyRelayChallenge(room: string, identity: string, challenge: string, admission: string, signature: string, signingKey: string) {
  try {
    return await verifyMLDSA65(fromBase64Url(signature), relayChallenge(room, identity, challenge, admission), identity, signingKey)
  } catch {
    return false
  }
}
