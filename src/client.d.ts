import type { ChannelScope, Result } from './common.js';
export type { ChannelScope, Failure, Result } from './common.js';

/** Snapshot the expected identity before starting the exchange. */
export interface TrustedServer extends ChannelScope {
  readonly verificationKey: Uint8Array;
}

/** One connection to a host-selected endpoint. Forward complete frames unchanged. */
export interface Transport {
  start(signal: AbortSignal): Promise<Uint8Array>;
  exchange(frame: Uint8Array, signal: AbortSignal): Promise<Uint8Array>;
  close(): void;
}

export interface ClientChannel {
  /** Aborted on local close, invalidation or expiry. */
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
export declare function connect(
  server: TrustedServer,
  transport: Transport,
  signal?: AbortSignal
): Promise<Result<OpenedChannel>>;
