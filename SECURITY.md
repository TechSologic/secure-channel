# Security model

The scoped channel manages a short, ordered conversation with one service. Use synthetic data for evaluation. Independent review, production storage
qualification and integration tests on each supported platform remain open.

## Host-managed callbacks

The [callback interface](PROTOCOL.md#host-managed-callbacks) verifies a
signature over the public key alone. It does not authenticate a service label,
purpose, user or host-managed continuation. Pin a dedicated signing identity to
each trust boundary and choose the protocol before starting. Never retry a
rejected v2 offer through the callback interface.

The host protects pending secrets and session keys, consumes pending state
once, limits sizes, correlates replies by nonce, validates timestamps and
enforces expiry and replay policy. Treat an accepted offer as provisional
until a protected reply matches the opening request. On cancellation or
replacement, discard late results. Never send the complete exchange result or
log protected state. A raw worker copy makes the key exportable. Use it only
within the trusted boundary and erase temporary bytes after import. Immutable
Base64 strings cannot be reliably erased.

## What a successful scoped connection establishes

1. The host selects a trusted endpoint, service ID, purpose and ML-DSA-65
   verification key. The signing plugin signs a [v2 transcript](PROTOCOL.md#signed-offer-v2)
   containing the configured service ID and purpose and a fresh ML-KEM-1024
   public key. The client reconstructs the transcript with its own trusted
   labels and verifies it before encapsulating. The implementation delegates
   these operations to `@noble/post-quantum`.
2. The client and server import the shared secret into Web Crypto as an
   AES-256-GCM key with extraction disabled. The client waits for a protected
   response matching the opening nonce before returning the channel.
3. The server assigns a random channel ID. Any caller can initiate a channel.
   Treat `onOpen` as anonymous. Establish user identity and check live
   authorization in the application, including on subsequent requests.

Use a dedicated key per security context and bind routing to that same
configuration. Signing the labels prevents a valid offer for one purpose
from being accepted for another. Anyone with unrestricted use of a shared
signing key could still sign for either purpose. Keep authenticated HTTPS,
endpoint policy, request limits and rate limits in place.

## Frames and timing

Frames are UTF-8 JSON objects of at most 256 KiB per request and 1 MiB
per response. Each includes an opaque
`state` and either an opening action `u` or a protected action `e`. The `exp`
hint uses Unix seconds. Each `state` and inbound `e` field is limited
to 196,608 characters. A server must issue a token that fits the next request.
The client starts a five-minute timer when connecting. The server protects
each state's absolute deadline. Fixed mode preserves the opening deadline.
Idle mode issues a new five-minute deadline only for the next state. The
previous state remains single-use. Enforce independent challenge expiry,
revocation and any maximum session lifetime in the application.

The opening action type is `PQ_KEY_EXCHANGE`. The offer carries Base64
`request.pk` and `request.sig`. The answer sets `request` to an empty object and
carries Base64 `result.cipherText`.
Protected actions use `G2:` followed by standard Base64 of a fresh 12-byte
random IV, ciphertext and 16-byte authentication tag. Each request supplies
a random UUID nonce and Unix time in seconds. The server accepts requests up to 30 seconds
ahead and up to `maxRequestAgeSeconds` behind its clock (default 60). A peer
nonce must be a nonblank string of 8 to 256 UTF-16 code units. Protected replies echo the nonce and omit time.
The outer token is authenticated by the server's state plugin. The client
treats it as opaque. Frame length and routing metadata remain visible.

## Deployment obligations

- Keep signing credentials in a trusted provider. Configure key rotation and
  distribute verification keys through an independently trusted mechanism.
- `protect` receives sensitive state including an ephemeral private key or
  session secret. Use confidential, integrity-protected storage with opaque
  unpredictable handles or authenticated encryption under a separate key.
  Copy input before returning if retaining it. `restore` must return a fresh
  disposable buffer. The library clears both buffers. JavaScript strings and
  provider-internal copies cannot be reliably erased.
- Share state across serving instances or route to its owner. Retire records
  at the absolute expiry supplied in milliseconds. `consume` must atomically
  record each previously unused identifier until that deadline, across all
  instances and restarts. For idle expiry a nonce claim may outlive the state
  that carried the request. Two independent claims cover step and nonce. A
  partial claim can end a conversation. Never roll one back to retry a write.
  Keep `maxRequestAgeSeconds` consistent across serving instances. A change to
  this policy invalidates old continuations, which must start a new channel.
- Enforce frame limits before buffering. Keep state, raw messages and key
  material out of telemetry. Return bounded failures and apply local timeouts.
- Local close signals cancellation. Server-side revocation and reconciliation
  of uncertain operations remain application responsibilities. A dispatch
  can finish after disconnection. Use application operation IDs for writes.

Report issues privately to the repository maintainers. Include the package
version, environment and a synthetic reproduction. Omit credentials and real
user data.

## Delegated access and application state

Treat a transferred port as authority to request the allowed operations.
Authenticate the worker and its route before transferring it. Use a new port
for each grant, validate the complete action in the owner policy, and revoke
on logout, navigation, worker termination or identity change. The policy
must return true synchronously. Continue checking permissions on the server.
Worker messages contain plaintext application data. Keep the channel owner
alive while waiting for replies. Revoke explicitly even if a worker disappears.

Application state shares the continuation's protection and lifetime. It can
include a workflow reference or expected revision. Compare with authoritative
records before acting. Idle renewal never extends a grant or revives a revoked
session. A lost continuation can also lose a handler's state changes.
