# @techsologic/secure-channel

A server-authenticated channel for applications that exchange requests and replies.
The application chooses the service it trusts and decides what a connected caller
may do. The channel authenticates the service and protects the conversation.

**Interface draft.** This private package contains TypeScript declarations and
compile checks only. There is no executable handshake, verified implementation
or published artifact. Use synthetic examples for design work.

## Client

Configure the service identity from a trusted source before connecting. Bind
the transport to that endpoint for its lifetime. The network response cannot
select its own verification key.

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

[Client declarations](src/client.d.ts) · [Typed example](test/examples.ts)

`connect` owns one fresh transport. It checks the signed offer, completes the
exchange and waits for the first protected reply before returning. A failed
connection retires its transport. A successful result means the application
can begin its own sign-in flow. It conveys no account or data access.

Allow one outstanding request. Return `busy` for overlap. Copy mutable input
before awaiting I/O. Accept a response only if it matches the outstanding
request and current channel. Adopt any continuation token only after validation.
Closing the channel invalidates outstanding work immediately and signals
`closed`. The host closes it on logout, endpoint change or replacement.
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

[Server declarations](src/server.d.ts) · [Compile-time boundaries](test/boundaries.ts)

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

## Responsibility and lifetime

| Owner | Contract |
| --- | --- |
| Transport | Forward complete frames unchanged. Own networking, routing and cancellation. Never retry an application action implicitly. |
| Server identity | Sign the exact offer through a trusted provider. Keep the private signing key within that provider. |
| State protection | Protect confidential server state and restore it with authenticated integrity. Only the opaque token crosses the network. Bind storage to service and purpose. Keep secret-bearing buffers out of logs. |
| Replay store | Atomically consume scoped identifiers across all serving instances. Retain them through their absolute expiry in Unix milliseconds. A missing or unavailable store must stop dispatch. |
| Channel | Own the handshake, frame encoding, message protection, phase transitions, freshness, reply matching and cleanup. Use established cryptographic providers. |
| Application | Choose trust anchors, decide user access, persist outcomes and reconcile uncertain writes. Own file encryption, user credentials and recovery. |

State protection and signing are privileged plugins. Select them in trusted
application configuration. A TypeScript interface cannot enforce that trust,
prove atomic storage or establish the authenticity of network input.

## Failure contract

The public operations return [typed outcomes](src/common.d.ts). Keep provider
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

## Check the proposal

```sh
npm ci --ignore-scripts
npm test
```

The tests compile calls to both public entry points and require invalid uses
to remain type errors. Before building a runtime, agree on the exact wire
contract, how state and replay records survive a change of server instance,
and how a privileged worker can participate without a general key export.
