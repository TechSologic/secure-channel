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

declare const verified: unique symbol;
/** Authentic channel binding. Account authentication and access decisions belong to the app. */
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

export declare function createChannelServer(options: ServerOptions): ChannelServer;
