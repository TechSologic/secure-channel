import type { ClientChannel } from './client.js';
import { failure, lifetime, maxAction, readPayload, type Result } from './common.js';

/** Grant one dedicated port access to selected actions on the owner's channel. */
export function exposeWorker(
  owner: ClientChannel, port: MessagePort, allow: (action: Readonly<Record<string, unknown>>) => boolean
): { revoke(): void } {
  const grant = new AbortController();
  let pending = false;

  function revoke() {
    if (grant.signal.aborted) return;
    grant.abort();
    owner.closed.removeEventListener('abort', revoke);
    port.onmessage = port.onmessageerror = null;
    try { port.postMessage(null); } finally { port.close(); }
  }

  port.onmessageerror = revoke;
  port.onmessage = async ({ data }) => {
    if (data === null || pending || grant.signal.aborted) return revoke();
    pending = true;
    try {
      // Copy before policy evaluation so the checked bytes are the bytes sent.
      if (!(data instanceof Uint8Array) || data.byteLength > maxAction) return revoke();
      const payload = Uint8Array.from(data);
      const result = allow(readPayload(payload)) === true
        ? await owner.exchange(payload, grant.signal)
        : failure('rejected');
      if (!grant.signal.aborted) port.postMessage(result);
    } catch { revoke(); }
    finally { pending = false; }
  };
  owner.closed.addEventListener('abort', revoke, { once: true });
  if (owner.closed.aborted) revoke();
  return Object.freeze({ revoke });
}

/** Use the other end of a fresh, trusted port. No transport, key or continuation crosses it. */
export function connectWorker(port: MessagePort): ClientChannel {
  const end = new AbortController();
  let pending: ((result: Result<Uint8Array>) => void) | undefined;

  function close() {
    if (end.signal.aborted) return;
    const reason = pending ? 'outcome-unknown' : 'closed';
    end.abort(reason);
    pending?.(failure(reason));
    port.onmessage = port.onmessageerror = null;
    try { port.postMessage(null); } finally { port.close(); }
  }

  port.onmessageerror = close;
  port.onmessage = ({ data }) => {
    if (!pending || !data) return close();
    if (data.ok === true && data.value instanceof Uint8Array) pending({ ok: true, value: data.value });
    else if (data.ok === false && (data.reason === 'busy' || data.reason === 'rejected')) {
      pending(failure(data.reason));
    } else close();
  };

  async function exchange(payload: Uint8Array, signal?: AbortSignal): Promise<Result<Uint8Array>> {
    if (end.signal.aborted) return failure('closed');
    if (pending) return failure('busy');
    if (signal?.aborted) return failure('cancelled');
    try { readPayload(payload); } catch { return failure('rejected'); }
    return new Promise(resolve => {
      const timeout = setTimeout(close, lifetime);
      pending = result => {
        clearTimeout(timeout);
        signal?.removeEventListener('abort', close);
        pending = undefined;
        resolve(result);
      };
      signal?.addEventListener('abort', close, { once: true });
      try { port.postMessage(payload); } catch { close(); }
    });
  }

  return Object.freeze({ closed: end.signal, exchange, close });
}
