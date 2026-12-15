# Threat model: `laravel-rust-webpush`

This package encrypts and delivers Web Push notifications (RFC 8030, RFC 8291, RFC 8292) and stores browser-supplied push subscriptions for Laravel for Rust applications. It is marked `security_sensitive = true` in `kit.toml`.

## Assets to protect

1. **VAPID private key** (`VAPID_PRIVATE_KEY` / `VAPID_PEM_FILE`) — authenticates the application server to push services. Compromise allows impersonation of the application server.
2. **Subscription authentication secret** (`auth_token`) and **notification payload plaintext** — browser-generated shared secret and user-facing notification contents that may contain sensitive information.
3. **Internal network reachability** — push subscription endpoints come directly from untrusted user agents (browsers) and are later called over HTTP POST by the server.
4. **Subscription ownership integrity** — mapping endpoints to authenticated application entities (`subscribable_type`, `subscribable_id`).

## Trust boundaries

| Input / Interface | Trust level | Risks |
| --- | --- | --- |
| Subscription `endpoint` URL | Untrusted (browser-supplied) | SSRF into internal/loopback/cloud-metadata services, cleartext HTTP leakage, credentialed URLs, redirect-based SSRF, DNS rebinding, oversized DB keys |
| Subscription `p256dh` public key & `auth` token | Untrusted (browser-supplied) | Invalid curve points, weak/small-subgroup points, malformed base64, invalid lengths, panics on untrusted bytes |
| Subscription `content_encoding` | Untrusted (browser-supplied) | Unsupported or malformed encoding values |
| VAPID configuration (`subject`, `public_key`, `private_key`, `pem_file`) | Operator-supplied secret | Secret leakage in logs/`Debug`/errors, keypair mismatch, invalid PEM, invalid `sub` URI, `exp` exceeding RFC 8292 24h limit |
| Push service HTTP response | Untrusted remote server | Unbounded response bodies (memory exhaustion), 3xx redirects to private networks, malformed status/headers |
| Notification payload & options | Application-supplied | Exceeding 4078-octet limit, negative/oversized padding, header injection via `Topic`/`Urgency` |

## Controls and invariants

### 1. Cryptography (RFC 8291 / RFC 8292)
- All cryptographic primitives come from well-maintained RustCrypto crates (`p256`, `aes-gcm`, `hkdf`, `sha2`, `hmac`). Zero hand-rolled primitives and `#![forbid(unsafe_code)]`.
- Ephemeral P-256 ECDH keypairs and 16-byte salts are generated from OS CSPRNG (`getrandom`) per encrypted message; deterministic salt/key injection is restricted to explicit test hooks (`#[cfg(test)]` or `test-hooks` feature / explicit deterministic helper).
- Browser `p256dh` keys are validated as strict 65-byte uncompressed SEC1 points (`0x04 || x || y`) on NIST P-256 via `p256::PublicKey::from_sec1_bytes` (rejecting off-curve points, identity point, and compressed points).
- Browser `auth_token` must decode to 16 bytes for RFC 8291 encryption or 1 to 64 bytes for legacy `aesgcm`. Base64 inputs longer than 512 bytes are rejected before decoding.
- VAPID key validation checks both key lengths (65-byte uncompressed P-256 public key, 32-byte non-zero scalar private key) and verifies that the public key matches the point derived from the private key.
- VAPID JWT claims enforce:
  - `alg = "ES256"`, `typ = "JWT"`
  - `aud` derived strictly from the validated endpoint's `scheme://host[:port]` origin (no path, query, fragment, or userinfo)
  - `sub` validated as `mailto:` or `https:` URI (strict by default; rejects CRLF/control characters)
  - `exp` strictly bounded to `<= now + 86400` (RFC 8292 24-hour maximum), defaulting and clamping to `now + 43200` (12 hours) like upstream `minishlink/web-push`, and rejecting expired timestamps when checked against clock.
- VAPID header cache keys include the origin, content encoding, and a cryptographic SHA-256 fingerprint of the VAPID credentials, and entries are discarded on expiration or after flush.

### 2. Secret handling, zeroization, and redaction
- Secret material (`VapidKeyPair` private scalar, PEM buffers, `auth_token`, ECDH shared secret, HKDF IKM, CEK, nonce) is zeroized on drop using `zeroize::Zeroize` / `ZeroizeOnDrop`.
- Diagnostics strip endpoint paths and queries because they convey delivery authority. Request debug output allows only the standard delivery header values. [RFC 8030 §8.3](https://www.rfc-editor.org/rfc/rfc8030.html#section-8.3)
- Database writes encrypt authentication secrets using `laravel::crypt` and `APP_KEY` with an `enc:v1:` marker. Reads use `APP_PREVIOUS_KEYS` for rotation. Imported plaintext remains readable and is encrypted on re-save. Public serialization omits the authentication secret.
- Error messages name the failing field or reason and never echo secret key material, tokens, or raw PEM contents.
- `MessageSentReport` redacts the capability URL in `Debug` and JSON. Access to the full endpoint and response body is explicit.

### 3. Endpoint validation and SSRF protection
- Default `EndpointPolicy` (`strict()`):
  - Requires `https` scheme only (rejects `http`, `file`, `data`, etc.).
  - Rejects URLs with embedded `username`/`password` userinfo, fragments, control characters, or length > `1024` ASCII bytes (`ENDPOINT_MAX_LENGTH`).
  - Rejects literal IP hosts and DNS-resolved IP addresses that fall in loopback (`127.0.0.0/8`, `::1`), private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0`, `::`), multicast, broadcast, CGNAT (`100.64.0.0/10`), documentation/benchmark/reserved ranges, or IPv4-mapped IPv6 equivalents (`::ffff:127.0.0.1`, etc.).
  - Resolves DNS once and connects directly to the validated resolved IP addresses (preventing TOCTOU DNS rebinding) via custom `reqwest::dns::Resolve` / validated resolution.
  - Disables HTTP redirects (`reqwest::redirect::Policy::none()`) so push services cannot redirect POST requests or VAPID headers to internal hosts.
  - Bounds response body reads (e.g., 64 KiB cap) and enforces connect/request timeouts (default 30s).
- Explicit opt-in (`EndpointPolicy::allow_insecure_for_testing()`) exists only for local mock servers and test environments; applications cannot accidentally enable it via default config.

### 4. Payload size, padding, and header hygiene
- Rejects plaintext payloads larger than `MAX_PAYLOAD_LENGTH` (4,078 bytes). For a 4,096-byte HTTP body, unpadded `aes128gcm` fits up to 3,993 bytes of plaintext. [RFC 8291 §4](https://www.rfc-editor.org/rfc/rfc8291.html#section-4)
- Rejects negative padding or `automatic_padding > 4078`. When `payload.len() > max_padding` in legacy `aesgcm`, clamps `pad_len` to `0` rather than underflowing.
- Validates HTTP header values (`Topic` <= 32 URL-safe base64 characters per RFC 8030, `Urgency` in `very-low | low | normal | high`, `Content-Type` without CR/LF) to prevent header injection.
- Classifies only HTTP 2xx responses as delivery success (3xx redirects are rejected as failures).

### 5. Subscription expiry and ownership
- A same-owner renewal increments the generation without changing the row ID. A transfer creates a new row with a new ID and generation 1.
- Serialized routes encrypt the endpoint with `APP_KEY` and omit browser credentials. The worker rechecks that the endpoint, row ID, owner, and generation match before sending and uses the current credentials. A transfer after this check can still race with a request already being prepared or sent.
- A 404 or 410 response triggers an atomic compare-and-delete against the revision used for delivery, then a failure event. A later renewal or transfer survives.
- The live and fake transports share preparation. An invalid endpoint, malformed or missing credentials, unknown stored encoding, or failed decryption produces a per-subscription report while delivery continues for the remaining rows.
- Non-expiry failures (`429`, `5xx`, transport errors) preserve the subscription and dispatch `NotificationFailed`.
- `update_push_subscription` enforces unique endpoints: if an endpoint already belongs to another `subscribable`, the previous owner's record is deleted before associating it with the new owner.

### 6. Fuzzing
- Fuzz targets under `fuzz/` exercise all untrusted-input parsers:
  - `fuzz_subscription_parse` — `Subscription` JSON/struct parsing, endpoint URL validation, and base64/SEC1 key decoding
  - `fuzz_vapid_parse` — `VapidConfig` / PEM parsing and validation
  - `fuzz_encrypt_payload` — `pad_payload` and RFC 8291 / `aesgcm` encryption with untrusted keys, auth tokens, and payloads

## Residual responsibilities for applications

Applications using this package must still:
- Authenticate and authorize HTTP routes that create or delete push subscriptions (verify the authenticated user owns the target `subscribable`).
- Store `VAPID_PRIVATE_KEY` or `VAPID_PEM_FILE` securely (secret manager or restricted file permissions) and never expose it to browsers (only `VAPID_PUBLIC_KEY` is public).
- Rate-limit subscription registration and notification dispatch endpoints.
- Report vulnerabilities privately following [`SECURITY.md`](../SECURITY.md).
