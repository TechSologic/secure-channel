/** Chosen by trusted application configuration for one service and use. */
export interface ChannelScope {
  readonly serviceId: string;
  readonly purpose: string;
}

export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: Failure };

export type Failure =
  | 'cancelled' | 'unavailable' | 'busy' | 'closed' | 'expired'
  | 'untrusted-server' | 'rejected' | 'outcome-unknown';

export const handshake = 'PQ_KEY_EXCHANGE';
export type Expiry = 'fixed' | 'idle';
export const lifetime = 300_000;
export const maxRequestField = 192 * 1024;
export const maxRequestBytes = 256 * 1024;
const maxBytes = 1024 * 1024;
export const maxAction = 256 * 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
export type Fields = Record<string, unknown>;

export function failure(reason: Failure): Result<never> {
  return { ok: false, reason };
}

export function fields(value: unknown): Fields {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected object');
  return value as Fields;
}

export function text(value: unknown, limit = 256): string {
  if (typeof value !== 'string' || !value.trim() || value.length > limit) throw new Error('Invalid field');
  return value;
}

// Snapshot the local identity before any transport or provider can run.
export function offerContext({ serviceId, purpose }: ChannelScope) {
  return ['@techsologic/secure-channel/offer/v2', text(serviceId), text(purpose)] as const;
}

export function offerMessage(context: ReturnType<typeof offerContext>, publicKey: Uint8Array) {
  return encoder.encode(JSON.stringify([...context, base64(publicKey)]));
}

export function encode(value: Fields, limit = maxBytes): Uint8Array<ArrayBuffer> {
  const bytes = encoder.encode(JSON.stringify(value));
  if (bytes.byteLength > limit) throw new Error('Frame too large');
  return bytes;
}

export function parse(bytes: Uint8Array, limit = maxBytes): Fields {
  if (!(bytes instanceof Uint8Array) || bytes.length > limit) throw new Error('Invalid frame');
  return fields(JSON.parse(decoder.decode(bytes), (_key, value) => {
    // Reserializing an overflow would produce null. Large integer IDs need strings.
    if (typeof value === 'number' && (!Number.isFinite(value)
      || (Number.isInteger(value) && !Number.isSafeInteger(value)))) throw new Error('Unsupported number');
    return value;
  }));
}

export function base64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
}

export function decode(value: unknown, size?: number): Uint8Array<ArrayBuffer> {
  const s = text(value, maxBytes);
  const bytes = Uint8Array.from(atob(s), c => c.charCodeAt(0));
  if ((size !== undefined && bytes.length !== size) || base64(bytes) !== s) throw new Error('Invalid encoding');
  return bytes;
}

export function readFrame(bytes: Uint8Array, direction: 'request' | 'response') {
  const dto = parse(bytes, direction === 'request' ? maxRequestBytes : maxBytes);
  // A response token must fit back into the next request.
  const state = text(dto.state, maxRequestField);
  if (('u' in dto) === ('e' in dto)) throw new Error('Expected one action');
  return 'u' in dto
    ? { state, u: fields(dto.u) }
    : { state, e: text(dto.e, direction === 'request' ? maxRequestField : maxBytes) };
}

export function appPayload(value: Fields): Uint8Array<ArrayBuffer> {
  const type = text(value.type, 128);
  if ([handshake, 'FAILED', 'Captcha', 'ECDHE'].includes(type) || 'nonce' in value || 'time' in value) {
    throw new Error('Reserved action');
  }
  return encode(value, maxAction);
}

export function readPayload(data: Uint8Array): Fields {
  const value = parse(data, maxAction);
  appPayload(value);
  return value;
}

export async function importKey(raw: Uint8Array, extractable = false): Promise<CryptoKey> {
  const copy = Uint8Array.from(raw);
  try {
    if (copy.length !== 32) throw new Error('Invalid session key');
    return await crypto.subtle.importKey('raw', copy, 'AES-GCM', extractable, ['encrypt', 'decrypt']);
  } finally { copy.fill(0); }
}

export async function seal(key: CryptoKey, action: Fields): Promise<string> {
  return sealBytes(key, encode(action, maxAction + 1024));
}

export async function sealBytes(key: CryptoKey, bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const body = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
    const packet = new Uint8Array(iv.length + body.byteLength);
    packet.set(iv);
    packet.set(new Uint8Array(body), iv.length);
    return 'G2:' + base64(packet);
  } finally { bytes.fill(0); }
}

export async function open(key: CryptoKey, encrypted: string): Promise<Fields> {
  if (!encrypted.startsWith('G2:')) throw new Error('Unsupported action');
  const bytes = decode(encrypted.slice(3));
  const plain = await openBytes(key, bytes);
  try { return parse(plain, maxAction + 1024); } finally { plain.fill(0); }
}

export async function openBytes(key: CryptoKey, bytes: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(0, 12) }, key, bytes.subarray(12)
  ));
}
