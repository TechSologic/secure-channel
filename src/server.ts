import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { base64, decode, encode, failure, fields, handshake, importKey, lifetime, open, parse, readFrame, readPayload, appPayload, seal, text } from "./common.js";
import type { ChannelScope, Result } from './common.js';
export type { ChannelScope, Failure, Result } from './common.js';

/** Bound to the configured signing identity. The service keeps its private key. */
export interface ServerIdentity extends ChannelScope {
  signOffer(offer: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
}

/** Privileged storage adapter. Only the opaque token may leave the service. */
export interface StateProtection {
  protect(state: Uint8Array, expiresAtMs: number): Promise<string>;
  restore(token: string): Promise<Uint8Array | null>;
}

/** Atomically accept an unused, scoped replay identifier until its absolute deadline. */
export interface ReplayStore {
  consume(id: string, expiresAtMs: number): Promise<boolean>;
}

const verified = Symbol('channel');
/** Server-assigned binding. The caller has no account authority from this alone. */
export interface ChannelContext {
  readonly [verified]: true;
  readonly channelId: string;
  readonly signal: AbortSignal;
}

/** Return application bytes for the protected reply. */
export interface Application {
  onOpen(context: ChannelContext): Promise<Uint8Array>;
  onRequest(context: ChannelContext, payload: Uint8Array): Promise<Uint8Array>;
}

export interface ServerOptions {
  readonly identity: ServerIdentity;
  readonly state: StateProtection;
  readonly replay: ReplayStore;
  readonly application: Application;
}

/** Use one configured instance per service and purpose. Share state or route continuations to the owning instance. */
export interface ChannelServer {
  /** Produce the signed opening frame. No application handler runs here. */
  start(signal?: AbortSignal): Promise<Result<Uint8Array>>;
  /** Accept a handshake reply or protected request. Return a complete outbound frame. */
  receive(frame: Uint8Array, signal?: AbortSignal): Promise<Result<Uint8Array>>;
}

type Phase = 'opening' | 'active';

function current(signal: AbortSignal, expires: number) {
  signal.throwIfAborted();
  if (Date.now() >= expires) throw new Error('Expired');
}

export function createChannelServer(options: ServerOptions): ChannelServer {
  return new Server(options);
}

class Server implements ChannelServer {
  readonly #plugins: ServerOptions;
  readonly #scope: string;

  constructor(options: ServerOptions) {
    this.#plugins = { ...options };
    const { serviceId, purpose } = options.identity;
    this.#scope = JSON.stringify([text(serviceId), text(purpose)]);
  }

  async #protect(phase: Phase, id: string, secret: Uint8Array, expires: number) {
    const state = encode({
      scope: this.#scope, phase, id, expires, step: crypto.randomUUID(), secret: base64(secret),
    });
    try { return text(await this.#plugins.state.protect(state, expires), 512 * 1024); }
    finally { state.fill(0); }
  }

  async start(signal = new AbortController().signal): Promise<Result<Uint8Array>> {
    if (signal.aborted) return failure('cancelled');
    const expires = Date.now() + lifetime;
    try {
      const { publicKey, secretKey } = ml_kem1024.keygen();
      try {
        const sig = base64(await this.#plugins.identity.signOffer(publicKey.slice(), signal));
        current(signal, expires);
        const state = await this.#protect('opening', crypto.randomUUID(), secretKey, expires);
        current(signal, expires);
        const u = { type: handshake, request: { pk: base64(publicKey), sig }, result: {}, message: [], reason: '' };
        return { ok: true, value: encode({ state, exp: Math.floor(expires / 1000), u }) };
      } finally { secretKey.fill(0); }
    } catch { return failure(signal.aborted ? 'cancelled' : 'unavailable'); }
  }

  async receive(frame: Uint8Array, signal = new AbortController().signal): Promise<Result<Uint8Array>> {
    let dispatched = false;
    let expires = Infinity;
    try {
      signal.throwIfAborted();
      const dto = readFrame(frame);
      const restored = await this.#plugins.state.restore(dto.state);
      if (!restored) return failure('rejected');
      let state;
      try { state = parse(restored); } finally { restored.fill(0); }
      if (state.scope !== this.#scope || typeof state.expires !== 'number'
        || !Number.isSafeInteger(state.expires)) return failure('rejected');
      expires = state.expires;
      current(signal, expires);
      const id = text(state.id);
      const step = text(state.step);
      const opening = state.phase === 'opening';
      let action;
      let secret: Uint8Array;
      if (opening) {
        if (dto.u?.type !== handshake) return failure('rejected');
        action = dto.u;
        const reply = decode(fields(action.result).cipherText, ml_kem1024.lengths.cipherText);
        const privateKey = decode(state.secret, ml_kem1024.lengths.secretKey);
        try { secret = ml_kem1024.decapsulate(reply, privateKey); }
        finally { privateKey.fill(0); }
      } else {
        if (state.phase !== 'active' || !dto.e) return failure('rejected');
        secret = decode(state.secret, 32);
      }
      try {
        const key = await importKey(secret);
        if (!opening) action = await open(key, dto.e!);
        const { nonce, time, ...data } = fields(action);
        const requestId = text(nonce);
        if (typeof time !== 'number' || !Number.isSafeInteger(time)
          || Math.abs(Math.floor(Date.now() / 1000) - time) > 60) return failure('rejected');
        const payload = opening ? null : appPayload(data);
        const { replay, application } = this.#plugins;
        current(signal, expires);
        const once = (kind: string, value: string) =>
          replay.consume(JSON.stringify([this.#scope, id, kind, value]), expires);
        if (await once('state', step) !== true || await once('nonce', requestId) !== true) {
          return failure('rejected');
        }
        current(signal, expires);
        const context: ChannelContext = Object.freeze({ [verified]: true as const, channelId: id, signal });
        dispatched = true;
        const reply = payload === null
          ? await application.onOpen(context)
          : await application.onRequest(context, payload);
        current(signal, expires);
        const e = await seal(key, { ...readPayload(reply), nonce: requestId });
        const token = await this.#protect('active', id, secret, expires);
        current(signal, expires);
        return { ok: true, value: encode({ state: token, exp: Math.floor(expires / 1000), e }) };
      } finally { secret.fill(0); }
    } catch {
      if (dispatched) return failure('outcome-unknown');
      if (signal.aborted) return failure('cancelled');
      return failure(Date.now() >= expires ? 'expired' : 'rejected');
    }
  }
}
