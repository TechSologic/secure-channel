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
