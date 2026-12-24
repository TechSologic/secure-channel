import { importKey, openBytes, sealBytes } from './common.js';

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

/** Accept only a non-exportable session handle with both callback operations. */
export function isSessionKey(value: unknown): value is CryptoKey {
  return typeof CryptoKey !== 'undefined' && value instanceof CryptoKey && value.type === 'secret'
    && !value.extractable && value.algorithm.name === 'AES-GCM' && (value.algorithm as AesKeyAlgorithm).length === 256
    && value.usages.includes('encrypt') && value.usages.includes('decrypt');
}

/** Receive a structured clone or consume a transferred callback key. */
export async function receiveSessionKey(material: ArrayBuffer | CryptoKey): Promise<CryptoKey> {
  if (material instanceof ArrayBuffer) {
    try { return await importKey(new Uint8Array(material)); }
    finally { new Uint8Array(material).fill(0); }
  }
  if (!isSessionKey(material)) throw new Error('Invalid session key handle');
  return material;
}

/** Only a session negotiated for raw-copy transport can be exported. The caller owns the copy. */
export function exportSessionKeyCopy(key: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.exportKey('raw', key);
}
