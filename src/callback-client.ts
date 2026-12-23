import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { base64, decode, failure, importKey, type Result } from './common.js';
export type { Failure, Result } from './common.js';

export interface CallbackOffer {
  readonly pk: string;
  readonly sig: string;
}

export interface CallbackSession {
  /** Send only this field to the server. */
  readonly cipherText: string;
  readonly key: CryptoKey;
}

/**
 * Verify a signature over the raw ephemeral public key using a locally pinned identity.
 * Choose this protocol before connecting. Never retry a failed scoped exchange here.
 */
export async function acceptCallbackOffer(
  offer: CallbackOffer, verificationKey: Uint8Array,
  transfer: 'handle' | 'raw-copy' = 'handle'
): Promise<Result<CallbackSession>> {
  let pk: Uint8Array;
  try {
    pk = decode(offer.pk, ml_kem1024.lengths.publicKey);
    const signature = decode(offer.sig, ml_dsa65.lengths.signature);
    if (!ml_dsa65.verify(signature, pk, verificationKey)) return failure('untrusted-server');
  } catch { return failure('untrusted-server'); }

  try {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pk);
    try {
      const key = await importKey(sharedSecret, transfer === 'raw-copy');
      return { ok: true, value: { key, cipherText: base64(cipherText) } };
    } finally { sharedSecret.fill(0); }
  } catch { return failure('unavailable'); }
}
