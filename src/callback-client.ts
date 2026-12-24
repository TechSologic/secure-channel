import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { encapsulateSession } from './encapsulate.js';
import { decode, failure, type Result } from './common.js';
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
    return { ok: true, value: await encapsulateSession(pk, transfer) };
  } catch { return failure('unavailable'); }
}
