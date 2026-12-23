import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { appPayload, base64, decode, encode, failure, fields, handshake, importKey, lifetime, maxRequestBytes, maxRequestField, offerContext, offerMessage, open, readFrame, readPayload, seal, text } from "./common.js";
import type { ChannelScope, Expiry, Result } from './common.js';
export type { ChannelScope, Expiry, Failure, Result } from './common.js';

/** Snapshot the expected identity before starting the exchange. */
export interface TrustedServer extends ChannelScope {
  /** Fixed by default. Idle mode renews after each matching protected reply. */
  readonly expiry?: Expiry;
  readonly verificationKey: Uint8Array;
}

/** One connection to a host-selected endpoint. Forward complete frames unchanged. */
export interface Transport {
  start(signal: AbortSignal): Promise<Uint8Array>;
  exchange(frame: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
  close(): void;
}

export interface ClientChannel {
  /** Aborted with the failure code. A close during dispatch reports outcome-unknown. */
  readonly closed: AbortSignal;
  /** One outstanding request. Return only the authenticated matching reply. */
  exchange(payload: Uint8Array, signal?: AbortSignal): Promise<Result<Uint8Array>>;
  /** Immediately disable further use, including late completions. Idempotent. */
  close(): void;
}

export interface OpenedChannel {
  readonly channel: ClientChannel;
  /** The first authenticated application message returned during connection. */
  readonly firstReply: Uint8Array;
}

/** Takes ownership of a fresh transport. A failed attempt closes it. */
export async function connect(
  server: TrustedServer, transport: Transport, signal?: AbortSignal
): Promise<Result<OpenedChannel>> {
  const session = new Session(transport, server.expiry === 'idle');
  return session.start(server, signal);
}

class Session implements ClientChannel {
  readonly #lifetime = new AbortController();
  readonly #transport: Transport;
  #expires = Date.now() + lifetime;
  #timer: ReturnType<typeof setTimeout>;
  #key?: CryptoKey | undefined;
  #state = '';
  #pending = false;
  #dispatched = false;

  readonly #idle: boolean;

  constructor(transport: Transport, idle: boolean) {
    this.#idle = idle;
    this.#transport = transport;
    this.#timer = setTimeout(() => this.close(), lifetime);
  }

  get closed() { return this.#lifetime.signal; }

  close() {
    this.#retire(this.#dispatched ? 'outcome-unknown' : Date.now() >= this.#expires ? 'expired' : 'closed');
  }

  #retire(reason: 'closed' | 'expired' | 'cancelled' | 'rejected' | 'outcome-unknown') {
    if (this.closed.aborted) return;
    clearTimeout(this.#timer);
    this.#key = undefined;
    this.#state = '';
    this.#lifetime.abort(reason);
    try { this.#transport.close(); } catch { /* Local access has ended. */ }
  }

  async #run<T>(signal: AbortSignal | undefined, fn: (active: AbortSignal) => Promise<T>): Promise<T> {
    const active = signal ? AbortSignal.any([signal, this.closed]) : this.closed;
    active.throwIfAborted();
    let stop!: () => void;
    const cancelled = new Promise<never>((_, reject) => { stop = () => reject(new Error('Cancelled')); });
    active.addEventListener('abort', stop, { once: true });
    try { return await Promise.race([fn(active), cancelled]); }
    finally { active.removeEventListener('abort', stop); }
  }

  #check(active: AbortSignal) {
    active.throwIfAborted();
    if (Date.now() >= this.#expires) throw new Error('Expired');
  }

  async start(server: TrustedServer, signal?: AbortSignal): Promise<Result<OpenedChannel>> {
    let dispatched = false;
    let reason: 'untrusted-server' | 'unavailable' | 'rejected' = 'unavailable';
    try {
      const firstReply = await this.#run(signal, async active => {
        const context = offerContext(server);
        const pinned = Uint8Array.from(server.verificationKey);
        const incoming = await this.#transport.start(active);
        this.#check(active);
        reason = 'untrusted-server';
        const frame = readFrame(incoming, 'response');
        if (frame.u?.type !== handshake) throw new Error('Expected offer');
        const offer = fields(frame.u.request);
        const pk = decode(offer.pk, ml_kem1024.lengths.publicKey);
        const signature = decode(offer.sig, ml_dsa65.lengths.signature);
        if (!ml_dsa65.verify(signature, offerMessage(context, pk), pinned)) throw new Error('Untrusted offer');
        reason = 'rejected';
        const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pk);
        let key: CryptoKey;
        try { key = await importKey(sharedSecret); } finally { sharedSecret.fill(0); }
        this.#check(active);
        this.#key = key;
        const nonce = crypto.randomUUID();
        const outgoing = encode({ state: frame.state, u: {
          type: handshake, request: {}, result: { cipherText: base64(cipherText) },
          message: [], reason: '', nonce, time: Math.floor(Date.now() / 1000),
        } }, maxRequestBytes);
        dispatched = true;
        return this.#reply(await this.#transport.exchange(outgoing, active), nonce, active);
      });
      this.#check(signal ?? this.closed);
      this.closed.throwIfAborted();
      const channel: ClientChannel = Object.freeze({
        closed: this.closed, exchange: this.exchange.bind(this), close: this.close.bind(this),
      });
      return { ok: true, value: { channel, firstReply } };
    } catch {
      this.close();
      if (dispatched) return failure('outcome-unknown');
      if (Date.now() >= this.#expires) return failure('expired');
      return failure(signal?.aborted ? 'cancelled' : reason);
    }
  }

  async exchange(payload: Uint8Array, signal?: AbortSignal): Promise<Result<Uint8Array>> {
    if (Date.now() >= this.#expires) { this.close(); return failure('expired'); }
    if (this.closed.aborted || !this.#key) return failure('closed');
    if (this.#pending) return failure('busy');
    this.#pending = true;
    try {
      const key = this.#key;
      const reply = await this.#run(signal, async active => {
        const action = readPayload(payload);
        const nonce = crypto.randomUUID();
        const e = await seal(key, { ...action, nonce, time: Math.floor(Date.now() / 1000) });
        this.#check(active);
        // Bound the actual encoded field, including nonce, timestamp, IV and tag.
        const frame = encode({ state: this.#state, e: text(e, maxRequestField) }, maxRequestBytes);
        this.#dispatched = true;
        return this.#reply(await this.#transport.exchange(frame, active), nonce, active);
      });
      this.#check(this.closed);
      signal?.throwIfAborted();
      return { ok: true, value: reply };
    } catch {
      // Decide before cleanup, which itself closes the channel.
      const reason = this.#dispatched ? 'outcome-unknown'
        : Date.now() >= this.#expires ? 'expired'
        : this.closed.aborted ? 'closed'
        : signal?.aborted ? 'cancelled' : 'rejected';
      this.#retire(reason);
      return failure(reason);
    } finally {
      this.#pending = false;
      this.#dispatched = false;
    }
  }

  async #reply(bytes: Uint8Array, expected: string, active: AbortSignal) {
    this.#check(active);
    const frame = readFrame(bytes, 'response');
    if (!frame.e || !this.#key) throw new Error('Missing protected response');
    const { nonce, ...payload } = await open(this.#key, frame.e);
    this.#check(active);
    if (nonce !== expected) throw new Error('Unexpected reply');
    const reply = appPayload(payload);
    this.#state = frame.state;
    if (this.#idle) {
      this.#expires = Date.now() + lifetime;
      clearTimeout(this.#timer);
      this.#timer = setTimeout(() => this.close(), lifetime);
    }
    return reply;
  }
}
