import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { base64, importKey } from './common.js';

/** Each client verifies its own offer before handing over the public key. */
export async function encapsulateSession(publicKey: Uint8Array, transfer: 'handle' | 'raw-copy' = 'handle') {
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
  try {
    const key = await importKey(sharedSecret, transfer === 'raw-copy');
    return { key, cipherText: base64(cipherText) };
  } finally { sharedSecret.fill(0); }
}
