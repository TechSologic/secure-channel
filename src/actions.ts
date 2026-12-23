import { openBytes, sealBytes } from './common.js';

/** The host serializes and bounds callback actions, including its nonce and timestamp. */
export async function encryptAction(key: CryptoKey, plaintext: string): Promise<string> {
  return sealBytes(key, new TextEncoder().encode(plaintext));
}

/** Authenticate a G2 packet. Reject any other framing. The host validates the plaintext. */
export async function decryptAction(key: CryptoKey, packet: string): Promise<string> {
  if (!packet.startsWith('G2:')) throw new Error('Unsupported action');
  const bytes = Uint8Array.from(atob(packet.slice(3)), c => c.charCodeAt(0));
  const plaintext = await openBytes(key, bytes);
  try { return new TextDecoder().decode(plaintext); }
  finally { plaintext.fill(0); }
}
