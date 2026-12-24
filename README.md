# @techsologic/secure-channel

A server-authenticated channel for applications that exchange requests and replies.
The application chooses the service it trusts and decides what a connected caller
may do. The channel authenticates the service and protects the conversation.

Choose the protocol in trusted configuration before opening a connection.
The **scoped channel** manages a complete sequential conversation. The
[callback interface](#host-managed-callbacks) handles key exchange and encrypted
actions for applications that manage their own envelopes, concurrency and replay
checks. Keep the selection fixed for the session.

Read the [security model](SECURITY.md) and [protocol guide](PROTOCOL.md)
before integrating either interface. Use synthetic data for beta evaluation.
The software is [AGPL-3.0-only](LICENSE). See the [branding and official-release
policy](TRADEMARKS.md). Each public release has a matching source tag named
`v<package version>` in the [source repository](https://github.com/TechSologic/secure-channel/tags).

## Scoped channel

Application payloads are UTF-8 JSON objects up to 256 KiB with a nonempty
`type` of at most 128 UTF-16 code units. For example, send
`new TextEncoder().encode(JSON.stringify({ type: 'question', id: 1 }))`.
The codec parses and reserializes JSON. It rejects nonfinite numbers and
integers outside the JavaScript safe range, including nested values. Fractions
use JavaScript precision. Use strings for exact numbers and binary data.
Reserve `time` and `nonce` for the channel and avoid the action types
`PQ_KEY_EXCHANGE`, `FAILED`, `Captcha` and `ECDHE`.

Each complete request must fit 256 KiB of UTF-8 JSON, including the escaped
state token and envelope. The encrypted field must also fit 192 KiB of
Base64 text including its prefix. At most 147,425 UTF-8 bytes fit after adding
the nonce and timestamp to the JSON object. A larger request returns
`rejected` locally before transmission. Replies may use the full 256 KiB
application limit. Stream large objects through a separate data transport.

## Client

Configure `serviceId`, `purpose` and the verification key from a trusted source
before connecting. Bind the transport to that endpoint for its lifetime.
Both peers must use the same exact labels. A signature for a different
service or purpose fails with `untrusted-server` before the client sends
its opening answer.

The [v2 offer](PROTOCOL.md#signed-offer-v2) signs the service ID, purpose
and ephemeral key. Configure both peers for v2 before connecting. Start a fresh
channel when changing the bound request age or expiry policy.

```ts
import { connect, type TrustedServer, type Transport } from '@techsologic/secure-channel/client';

async function submit(
  server: TrustedServer,
  transport: Transport,
  answerPrompt: (question: Uint8Array, closed: AbortSignal) => Promise<Uint8Array>,
  signal: AbortSignal
) {
  const opened = await connect(server, transport, signal);
  if (!opened.ok) return opened;

  const { channel, firstReply } = opened.value;
  try {
    const answer = await answerPrompt(firstReply, channel.closed);
    return await channel.exchange(answer, signal);
  } finally {
    channel.close();
  }
}
```

`@techsologic/secure-channel/client` · [Typed example](test/examples.ts)

`connect` owns one fresh transport. It checks the signed offer, completes the
exchange and waits for the first protected reply before returning. A failed
connection retires its transport. A successful result means the application
can begin its own sign-in flow. It conveys no account or data access.

Allow one outstanding request. Return `busy` for overlap. Copy mutable input
before awaiting I/O. Accept a response only if it matches the outstanding
request and current channel. Adopt any continuation token only after validation.
Closing the channel invalidates outstanding work immediately. The
`closed` signal carries the failure code in `reason`. After dispatch, losing
a reply, closing or timing out reports `outcome-unknown`. The host closes the
channel on logout, endpoint change or replacement.
Local close cannot reverse an operation the server already performed.

## Server

Create a server for a single service and purpose. Select that configuration
from a trusted endpoint policy. Expose `start` on the opening route and
`receive` on the continuation route. The transport forwards complete frames.

```ts
import { createChannelServer, type ServerOptions } from '@techsologic/secure-channel/server';

function serve(
  plugins: Omit<ServerOptions, 'application'>,
  signIn: {
    start(channelId: string): Promise<Uint8Array>;
    answer(channelId: string, bytes: Uint8Array): Promise<Uint8Array>;
  }
) {
  return createChannelServer({
    ...plugins,
    application: {
      onOpen: ({ channelId }) => signIn.start(channelId),
      onRequest: ({ channelId }, bytes) => signIn.answer(channelId, bytes),
    },
  });
}
```

`@techsologic/secure-channel/server` · [Compile-time boundaries](test/boundaries.ts)

1. `start` creates the signed opening frame and protects pending state.
2. `receive` restores that state, checks its scope and lifetime and consumes
   the one-use opening attempt. Only a completed exchange may call `onOpen`.
   Its return value becomes the first protected application reply.
3. Further `receive` calls verify the action, its expected phase and time,
   and consume its replay identifier before calling `onRequest`. The server
   assigns the channel ID. A body field cannot set it. Recheck live application
   authorization for each privileged operation.
4. Return a protected reply with the matching request identifier and updated
   state. Reject unexpected phases. A cancelled or superseded handler must
   never publish state into another channel.

## Choosing the channel lifetime

The default `expiry: 'fixed'` ends a channel after five minutes. To support a
five-minute inactivity timeout, set `expiry: 'idle'` on both `TrustedServer`
and `ServerOptions`. Each peer uses its own clock. A matching protected reply
restarts the client timer. The server issues a new deadline for the next state
after handling a valid request. Reconnect when changing modes.

The server accepts requests up to 60 seconds old by default. Set
`maxRequestAgeSeconds` on `ServerOptions` to an integer from 1 to 330 for the
required delivery window. Invalid configuration throws a `RangeError` when
constructing the server. All instances that serve one channel must use the same
limit. A changed limit rejects existing continuations, so clients reconnect.
Each application enforces its own deadlines for user
authorization, challenges and operations independently of the channel timer.

## Responsibility and lifetime

| Owner | Contract |
| --- | --- |
| Transport | Forward complete frames unchanged. Own networking, routing and cancellation. Never retry an application action implicitly. |
| Server identity | Sign the exact transcript bytes passed to `signOffer` through a trusted provider. Keep the private signing key within that provider. |
| State protection | Protect confidential server state and restore it with authenticated integrity. Only the opaque token crosses the network. Bind storage to service and purpose. Keep secret-bearing buffers out of logs. |
| Replay store | Atomically consume scoped identifiers across all serving instances. Retain them through their absolute expiry in Unix milliseconds. A missing or unavailable store must stop dispatch. |
| Channel | Own the handshake, frame encoding, message protection, phase transitions, freshness, reply matching and cleanup. Use established cryptographic providers. |
| Application | Choose trust anchors, decide user access, persist outcomes and reconcile uncertain writes. Own file encryption, user credentials and recovery. |

State protection and signing are privileged plugins. Select them in trusted
application configuration. A TypeScript interface cannot enforce that trust,
prove atomic storage or establish the authenticity of network input.

## Failure contract

The public operations return typed `Result<T>` outcomes. Keep provider
errors, stack traces and internal reasons local. Translate them into bounded
outcomes before returning control to an application. An application denial
can be a valid protected reply.

| Outcome | Caller action |
| --- | --- |
| `busy` | Wait for the outstanding operation. |
| `cancelled`, `closed`, `expired` | End local use. Open a fresh channel if appropriate. |
| `untrusted-server`, `rejected` | Stop. Keep the trusted endpoint configuration unchanged. |
| `unavailable` | No action was dispatched. A new connection may be attempted. |
| `outcome-unknown` | An action may have reached the service. Reconcile its authoritative result before any retry, including after cancellation. |

## Host-managed callbacks

Use this interface for a protocol that signs the raw ephemeral key. The host
must already provide a trusted endpoint, dedicated verification key, protected
continuation state, replay checks, request correlation and session expiry.
Never select this interface in response to an error from `connect`.

| Location | Entry point | Operation |
| --- | --- | --- |
| Server | `@techsologic/secure-channel/callback-server` | `createCallbackOffer({ sign, store })` signs the public key and stores a disposable secret. Send only `value.offer`. Protect `value.pending` on the server. |
| Client | `@techsologic/secure-channel/callback-client` | `acceptCallbackOffer(offer, verificationKey)` checks the signature against locally pinned bytes. Retain `value.key` and return only `value.cipherText`. |
| Server | `@techsologic/secure-channel/callback-server` | Consume the pending state once, then call `finishCallbackExchange(cipherText, secretKey)`. The returned Base64 session key belongs in protected server state. |
| Either peer or a worker | `@techsologic/secure-channel/actions` | `encryptAction(key, text)` and `decryptAction(key, packet)` take a Web Crypto key. A framing or authentication error rejects the promise. |

Check `result.ok` before using any exchange result. If it fails, stop the
attempt. The client key is non-extractable by default. Only select the third
argument `'raw-copy'` for a trusted worker bridge that requires exported bytes.
Prefer structured cloning of the handle. The host must validate the first
authenticated response and its nonce before accepting the session. See
[callback ownership and framing](PROTOCOL.md#host-managed-callbacks) and
[executable examples](test/callback.test.mjs).

## Run the checks

```sh
npm ci --ignore-scripts
npm test
node --test scripts/check-release.test.mjs
node scripts/pack-release.mjs
```

The source checkout includes a working in-memory transport, signing provider
and storage example in `test/channel.test.mjs`. It exercises both endpoints.
The test stores live in one process and assume a short test lifetime. The
packaging check installs the archive in a fresh directory and loads all six public
entry points.

## Application state

Each server handler receives a fresh `context.state`. Use `replace(bytes)`
to save 1 through 16,384 bytes, `read()` to get a copy, and `replace(null)`
to clear it. Opening starts with null. For example, a catalogue can remember a
cursor for the next page. An unchanged cursor carries forward automatically.
The object retires when the handler finishes. Write durable records separately
and recheck permissions before every operation.

The storage plugin receives `protect(bytes, expiresAtMs, phase)`. It may keep
`opening` records in process and protect `active` records with authenticated
storage shared by a cluster. Route each continuation to a host able to restore
it. Treat all bytes as private and let the channel interpret their layout.

## Dedicated workers

Use a fresh MessageChannel for one trusted worker and one channel. On the owner
side, restrict actions to the smallest useful set. Check the full request when
permissions depend on fields such as resource IDs.

```ts
import { exposeWorker } from '@techsologic/secure-channel/worker';

const { port1, port2 } = new MessageChannel();
const grant = exposeWorker(channel, port1, action => action.type === 'catalogue');
worker.postMessage({ port: port2 }, [port2]);
// Call grant.revoke() before replacing the worker or its account.
```

The worker calls `connectWorker(port)` from the same entry point and uses
`exchange(payload, signal)`. Both sides share the owner's one outstanding
request slot. The worker receives approved application replies only. Closing an
idle worker leaves the owner usable. Revoking during an exchange cancels that
exchange and can retire the owner. A lost port or a cancellation after posting
a request can yield `outcome-unknown`. Reconcile writes before retrying.

### Callback key transfer

The `/actions` entry point supports opaque key handles and explicit raw-copy transport. Prefer a structured clone of a non-extractable handle. `isSessionKey` checks the handle shape. `receiveSessionKey` accepts that handle or consumes a transferred 32-byte buffer, clearing the buffer even on failure. `exportSessionKeyCopy` requires an exportable key negotiated for that purpose. Protect and clear any copy in transit. Check session ownership after asynchronous operations and discard late results.
