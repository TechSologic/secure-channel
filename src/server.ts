import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { base64, decode, encode, failure, fields, handshake, importKey, lifetime, maxRequestField, offerContext, offerMessage, open, parse, readFrame, readPayload, appPayload, seal, text } from "./common.js";
import type { ChannelScope, Expiry, Result } from './common.js';
export type { ChannelScope, Expiry, Failure, Result } from './common.js';

/** Bound to the configured signing identity. The service keeps its private key. */
export interface ServerIdentity extends ChannelScope {
  /** Sign the supplied v2 transcript bytes exactly as provided, using ML-DSA-65. */
  signOffer(offer: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
}

/** Privileged storage adapter. Only the opaque token may leave the service. */
export interface StateProtection {
  protect(state: Uint8Array, expiresAtMs: number, phase: 'opening' | 'active'): Promise<string>;
  restore(token: string): Promise<Uint8Array | null>;
}

/** Atomically accept an unused, scoped replay identifier until its absolute deadline. */
export interface ReplayStore {
  consume(id: string, expiresAtMs: number): Promise<boolean>;
}

const maxStateBytes = 16 * 1024;

/** A snapshot for one handler. Changes travel only in its next protected continuation. */
export interface ApplicationState {
  /** A fresh copy, or null on opening and after a clear. */
  read(): Uint8Array | null;
  /** Copy 1 through 16384 bytes, or pass null to clear. */
  replace(value: Uint8Array | null): void;
}

function applicationState(saved: unknown) {
  let encoded = saved === undefined ? undefined : text(saved, 4 * Math.ceil(maxStateBytes / 3));
  let active = true;
  const check = () => { if (!active) throw new Error('Handler finished'); };
  const state: ApplicationState = Object.freeze({
    read() {
      check();
      if (!encoded) return null;
      const bytes = decode(encoded);
      if (bytes.length > maxStateBytes) throw new RangeError('State too large');
      return bytes;
    },
    replace(value: Uint8Array | null) {
      check();
      if (value === null) { encoded = undefined; return; }
      if (!(value instanceof Uint8Array) || !value.length || value.length > maxStateBytes) {
        throw new RangeError('Invalid application state');
      }
      encoded = base64(value);
    },
  });
  return {
    state,
    finish() {
      active = false;
      const result = encoded;
      encoded = undefined;
      return result;
    },
  };
}

const verified = Symbol('channel');
/** Server-assigned binding. The caller has no account authority from this alone. */
export interface ChannelContext {
  readonly [verified]: true;
  readonly channelId: string;
  readonly state: ApplicationState;
  readonly signal: AbortSignal;
}

/** Return application bytes for the protected reply. */
export interface Application {
  onOpen(context: ChannelContext): Promise<Uint8Array>;
  onRequest(context: ChannelContext, payload: Uint8Array): Promise<Uint8Array>;
}

export interface ServerOptions {
  /** Fixed by default. Idle mode renews only the channel, never an application grant. */
  readonly expiry?: Expiry;
  /** Oldest accepted request in seconds, 1 through 330. Defaults to 60. */
  readonly maxRequestAgeSeconds?: number;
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
  readonly #offerContext: ReturnType<typeof offerContext>;
  readonly #scope: string;
  readonly #maxAge: number;

  constructor(options: ServerOptions) {
    this.#plugins = { ...options };
    this.#maxAge = options.maxRequestAgeSeconds ?? 60;
    if (!Number.isSafeInteger(this.#maxAge) || this.#maxAge < 1 || this.#maxAge > 330) {
      throw new RangeError('Invalid maximum request age');
    }
    this.#offerContext = offerContext(options.identity);
    this.#scope = JSON.stringify([...this.#offerContext, options.expiry ?? 'fixed', this.#maxAge]);
  }

  async #protect(phase: Phase, id: string, secret: Uint8Array, expires: number, app?: string) {
    const state = encode({
      scope: this.#scope, phase, id, expires, step: crypto.randomUUID(), secret: base64(secret), app,
    });
    try { return text(await this.#plugins.state.protect(state, expires, phase), maxRequestField); }
    finally { state.fill(0); }
  }

  async start(signal = new AbortController().signal): Promise<Result<Uint8Array>> {
    if (signal.aborted) return failure('cancelled');
    const expires = Date.now() + lifetime;
    try {
      const { publicKey, secretKey } = ml_kem1024.keygen();
      try {
        const message = offerMessage(this.#offerContext, publicKey);
        const sig = base64(await this.#plugins.identity.signOffer(message, signal));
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
      const dto = readFrame(frame, 'request');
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
        if (requestId.length < 8) return failure('rejected');
        const now = Math.floor(Date.now() / 1000);
        if (typeof time !== 'number' || !Number.isSafeInteger(time)
          || time > now + 30 || time < now - this.#maxAge) return failure('rejected');
        const payload = opening ? null : appPayload(data);
        const { replay, application } = this.#plugins;
        current(signal, expires);
        const once = (kind: string, value: string, until: number) =>
          replay.consume(JSON.stringify([this.#scope, id, kind, value]), until);
        // A new state can outlive this one. Keep the nonce through its last valid second.
        const nonceExpiry = this.#plugins.expiry === 'idle'
          ? Math.max(expires, (time + this.#maxAge + 1) * 1000) : expires;
        if (await once('state', step, expires) !== true || await once('nonce', requestId, nonceExpiry) !== true) {
          return failure('rejected');
        }
        current(signal, expires);
        const continuation = applicationState(opening ? undefined : state.app);
        const context: ChannelContext = Object.freeze({
          [verified]: true as const, channelId: id, signal, state: continuation.state,
        });
        dispatched = true;
        let reply: Uint8Array;
        let nextState: string | undefined;
        try {
          reply = payload === null
            ? await application.onOpen(context)
            : await application.onRequest(context, payload);
        } finally { nextState = continuation.finish(); }
        current(signal, expires);
        const e = await seal(key, { ...readPayload(reply), nonce: requestId });
        current(signal, expires);
        const nextExpiry = this.#plugins.expiry === 'idle' ? Date.now() + lifetime : expires;
        const token = await this.#protect('active', id, secret, nextExpiry, nextState);
        current(signal, expires);
        return { ok: true, value: encode({ state: token, exp: Math.floor(nextExpiry / 1000), e }) };
      } finally { secret.fill(0); }
    } catch {
      if (dispatched) return failure('outcome-unknown');
      if (signal.aborted) return failure('cancelled');
      return failure(Date.now() >= expires ? 'expired' : 'rejected');
    }
  }
}
