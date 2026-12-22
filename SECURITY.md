# Security model

This private alpha supports a short, ordered conversation with one service.
Use synthetic data for evaluation. Independent review, production storage
qualification and integration tests on each supported platform remain open.

## What a successful connection establishes

1. The host selects a trusted endpoint, purpose and ML-DSA-65 verification key.
   The signing plugin signs the exact bytes of a fresh ML-KEM-1024 public key.
   The client verifies that signature before encapsulating. The implementation
   delegates these operations to `@noble/post-quantum`.
2. The client and server import the shared secret into Web Crypto as an
   AES-256-GCM key with extraction disabled. The client waits for a protected
   response matching the opening nonce before returning the channel.
3. The server assigns a random channel ID. Any caller can initiate a channel.
   Treat `onOpen` as anonymous. Establish user identity and check live
   authorization in the application, including on subsequent requests.

The signature covers only the offered public key. Service and purpose are
server-side state checks. The client checks that the two labels are present,
but cannot verify those labels from the signature. Use a dedicated trusted
key per security context and bind routing to the same configuration. Keep
authenticated HTTPS, endpoint policy, request limits and rate limits in place.

## Frames and timing

Frames are UTF-8 JSON objects of at most 1 MiB. Each includes an opaque
`state` and either an opening action `u` or a protected action `e`. The `exp`
hint uses Unix seconds. Each `state` and inbound `e` field is limited
to 196,608 characters. A server must issue a token that fits the next request.
The client starts a five-minute timer when connecting. The server protects
each state's absolute deadline. Fixed mode preserves the opening deadline.
Idle mode issues a new five-minute deadline only for the next state. The
previous state remains single-use. Enforce independent challenge expiry,
revocation and any maximum session lifetime in the application.

The opening action type is `PQ_KEY_EXCHANGE`. The offer carries Base64
`request.pk` and `request.sig`. The answer carries Base64 `result.cipherText`.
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
- Enforce frame limits before buffering. Keep state, raw messages and key
  material out of telemetry. Return bounded failures and apply local timeouts.
- Local close signals cancellation. Server-side revocation and reconciliation
  of uncertain operations remain application responsibilities. A dispatch
  can finish after disconnection. Use application operation IDs for writes.

Report issues privately to the repository maintainers. Include the package
version, environment and a synthetic reproduction. Omit credentials and real
user data.
