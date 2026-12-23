# Channel protocol and review guide

The client chooses a trusted service configuration and owns a single transport.
The server chooses the signing provider, storage and application. See
[SECURITY.md](SECURITY.md) for the assumptions each host must satisfy.

The following sections describe scoped v2. [Host-managed callbacks](#host-managed-callbacks)
have a distinct signature input and leave the envelope with the host.

## One conversation

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant A as Application
    C->>S: Start
    S-->>C: Signed offer u and opening state
    C->>S: Answer u with nonce and time
    S->>A: onOpen with server-assigned channel ID
    A-->>S: First application reply
    S-->>C: Protected e echoing nonce and fresh state
    loop One request at a time
        C->>S: State and protected e with new nonce and time
        S->>A: onRequest with channel ID and payload
        A-->>S: Application reply
        S-->>C: Protected e echoing nonce and fresh state
    end
```

## Frame layout

All frames are UTF-8 JSON objects with a nonblank opaque `state` and exactly
one of `u` or `e`. The server also sends an informational `exp` in Unix seconds.
These examples show field shapes. Angle brackets stand for generated values.

```json
{"state":"<opening>","exp":1800000300,"u":{"type":"PQ_KEY_EXCHANGE","request":{"pk":"<base64>","sig":"<base64>"},"result":{},"message":[],"reason":""}}
```

```json
{"state":"<opening>","u":{"type":"PQ_KEY_EXCHANGE","request":{},"result":{"cipherText":"<base64>"},"message":[],"reason":"","nonce":"<uuid>","time":1800000000}}
```

```json
{"state":"<active>","exp":1800000300,"e":"G2:<base64>"}
```

```json
{"state":"<active>","e":"G2:<base64>"}
```

## Signed offer v2

Both peers construct the ML-DSA-65 message as the UTF-8 bytes of this
compact JSON array, using JavaScript `JSON.stringify` with no extra whitespace.

```json
["@techsologic/secure-channel/offer/v2","books.example","catalog","<pk>"]
```

The first string is fixed. The next two strings are the exact, case-sensitive
`serviceId` and `purpose` from local configuration. The final string is the
canonical padded standard Base64 encoding of the ML-KEM-1024 public key.
The server snapshots its labels at construction. The client snapshots its
labels and verification key before calling the transport. Neither peer
takes labels or a protocol selection from the frame.

The server passes these bytes to `signOffer`. The client checks `request.sig`
against the same transcript before encapsulating or answering. There is no
retry with a key-only signature. The server also scopes protected state and
replay claims by protocol, service, purpose, expiry mode and maximum request
age. A policy change invalidates existing continuations. Old state cannot
resume on v2. Route earlier clients to their original handlers during rollout
and start a fresh channel when both peers support v2.

## Protected actions

An opening callback is anonymous. The application supplies any user authorization.

The protected action contains application fields and a nonce. Requests add
integer Unix seconds in `time`. Replies echo the request nonce and omit
`time`. The client validates the reply before replacing its state token.
The token remains opaque to the client. The server's state provider checks
the token on its next use.

| Boundary | Limit |
| --- | --- |
| Complete request, including JSON escaping and state | 262,144 UTF-8 bytes |
| Complete response | 1,048,576 UTF-8 bytes |
| State in either direction and request `e` including prefix | 196,608 UTF-16 code units each |
| Application JSON before channel fields | 262,144 UTF-8 bytes |
| Application `type` | 128 UTF-16 code units |

All applicable limits must hold. A large continuation can reduce the remaining
request budget. JSON numbers use JavaScript precision. Encode exact values as
strings. Nonfinite numbers and unsafe integers are rejected.

## State and failure decisions

| Decision | Code in the source checkout | Regression in `test/channel.test.mjs` |
| --- | --- | --- |
| Which service, purpose and key authenticate the offer? | `common.ts` · `offerContext` and `offerMessage`, `client.ts` · `Session.start`, `server.ts` · `Server.start` | Different trusted identity, shared signing key, v2 transcript, legacy signature and state |
| Which action may reach the application? | `server.ts` · `Server.receive` | Ordered replies, replay store across instances, clock policy |
| Does this reply match the outstanding request? | `client.ts` · `Session.#reply` | Ordered replies, overlapping request and late response |
| Can the request fit before dispatch? | `common.ts` · `encode`, `readFrame` and `parse` | Encoded field, escaped state, oversized opening, nested numbers |
| Which operation can renew the channel? | `client.ts` · `Session.#reply` and `server.ts` · `Server.receive` | Idle and fixed expiry |
| Can a caller infer whether a write completed? | `client.ts` · `Session.exchange` and `Session.close` | Closure while sealing, lost replies and closure after dispatch |

A busy call leaves its predecessor running. Before dispatch, local closure,
expiry and caller cancellation have distinct results. Once the transport
has received a request, a missing validated reply leaves its outcome unknown.
The channel retires and the application must reconcile any possible write
with its authoritative store before retrying. A channel timeout cannot
reverse work in an application handler. The host supplies the server's
cancellation signal and enforces its own commit deadline.

## Handler state and worker messages

An active protected record may carry an `app` field containing canonical
Base64 for up to 16 KiB of host bytes. Omission represents null. The next
record includes the value at handler completion. This field belongs inside
the state plugin's protection. It adds no application fields to the wire.
The handler receives access only after replay claims succeed.

The optional dedicated port carries one outstanding application request
(Uint8Array), its Result, or null to end the grant. Only the owner assigns
the nonce, holds the channel key and advances the continuation. A worker
waits up to five minutes for a reply before retiring pending work as unknown.
The worker protocol is local to a trusted application.

## Host-managed callbacks

1. `createCallbackOffer` generates a fresh ML-KEM-1024 pair. The provider signs the
   **raw public key bytes** with ML-DSA-65. Its synchronous `store` function must
   copy the pending private key into protected storage before returning a handle.
   The library clears the provided byte array on return. Protect the handle as
   secret state, including when it contains the encoded key itself.
2. Send `{ pk, sig }` in the host's request. Both fields and the returned
   `cipherText` use standard padded Base64. `acceptCallbackOffer` verifies the
   signature under the configured key before encapsulation. Neither peer signs
   service or purpose labels in this mode. Scope the signing identity externally.
3. Consume the pending state exactly once and pass the private key in an owned
   byte array to `finishCallbackExchange`. That array is cleared on success and
   failure. Both peers use the 32 shared bytes as the AES-256-GCM key. The host
   confirms the key through an authenticated response to the opening nonce.
4. `encryptAction` encodes a string as UTF-8. A packet is `G2:` followed by
   standard Base64 of a fresh 12-byte IV, ciphertext and a 16-byte tag in that
   order. `decryptAction` accepts only G2. Hosts serialize and bound the full
   action, including nonce and time. They enforce freshness, atomic replay
   checks, authorization and reply matching even when requests overlap.

The callback interface does not apply v2 size, JSON, ordering or expiry rules.
See `test/callback.test.mjs` for an independent G2 codec and callback fixtures.
