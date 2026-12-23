import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { base64, decode, failure, type Result } from './common.js';
import type { CallbackOffer } from './callback-client.js';
export type { CallbackOffer } from './callback-client.js';
export type { Failure, Result } from './common.js';

export interface CallbackProvider {
  /** Sign the supplied bytes with the ML-DSA-65 identity for this endpoint. */
  sign(publicKey: Uint8Array): Uint8Array | Promise<Uint8Array>;
  /** Copy into protected, expiring state before returning. The input is then erased. */
  store(secret: Uint8Array): string;
}

export interface PendingCallback {
  readonly offer: CallbackOffer;
  /** Keep this inside protected server state. Only the offer goes on the wire. */
  readonly pending: string;
}

export async function createCallbackOffer(provider: CallbackProvider): Promise<Result<PendingCallback>> {
  try {
    const { publicKey, secretKey } = ml_kem1024.keygen();
    try {
      const signature = await provider.sign(publicKey);
      const offer = { pk: base64(publicKey), sig: base64(signature) };
      const pending = provider.store(secretKey);
      if (!pending) return failure('unavailable');
      return { ok: true, value: { offer, pending } };
    } finally { secretKey.fill(0); }
  } catch { return failure('unavailable'); }
}

/**
 * Takes ownership of the single-use private key. Keep the returned Base64 AES key
 * inside protected server state. Require a valid protected action before trusting data.
 */
export function finishCallbackExchange(cipherText: string, secretKey: Uint8Array): Result<string> {
  try {
    const reply = decode(cipherText, ml_kem1024.lengths.cipherText);
    const sharedSecret = ml_kem1024.decapsulate(reply, secretKey);
    try { return { ok: true, value: base64(sharedSecret) }; }
    finally { sharedSecret.fill(0); }
  } catch { return failure('rejected'); }
  finally { secretKey.fill(0); }
}
