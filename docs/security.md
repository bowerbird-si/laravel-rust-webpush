# Security

Security controls, trust boundaries, secret handling, SSRF guards, and application responsibilities for `laravel-rust-webpush`.

## Cryptographic primitives

- Payload encryption (`aes128gcm` per RFC 8291 and legacy `aesgcm`) and VAPID JWT signing (`ES256` per RFC 8292) use well-maintained RustCrypto crates (`p256`, `aes-gcm`, `hkdf`, `sha2`, `getrandom`).
- Both crates compile with `#![forbid(unsafe_code)]`.
- Ephemeral P-256 key pairs and 16-byte salts come from the operating system CSPRNG (`getrandom`) on every send. Deterministic key/salt injection is compiled only under `cfg(test)` or the opt-in `test-hooks` feature.
- Browser `p256dh` keys are validated as strict 65-byte uncompressed SEC1 points on NIST P-256 (`0x04 || x || y`), rejecting compressed, truncated, or off-curve inputs.

## Key handling, zeroization, and redaction

- VAPID private scalars, PEM file buffers, subscription `auth_token` values, ECDH shared secrets, HKDF intermediate keying material, content encryption keys, and nonces are zeroized on drop via `zeroize`.
- Diagnostic output redacts endpoint paths and queries. Request debug output limits header values to standard delivery metadata. Treat endpoint accessors, SQL rows, and raw response bodies as sensitive. [RFC 8030 §8.3](https://www.rfc-editor.org/rfc/rfc8030.html#section-8.3)
- SQL stores new auth tokens as authenticated ciphertext using `APP_KEY`. Re-save imported PHP rows to encrypt legacy plaintext. Public subscription serialization omits the token, and queued routes carry an encrypted endpoint and the row identity, owner, and revision.
- Workers check ownership and revision before sending. The expiry handler atomically compares the revision on 404 or 410 before deleting. Unreadable rows produce individual failure reports and healthy subscriptions in the batch continue.
- `webpush:vapid` writes `.env` updates atomically via a temporary file with mode `0600` on Unix and prompts before overwriting existing keys unless `--force` is passed.
- Error variants report the failing field or reason without echoing secret material.

## VAPID JWT claims

- `aud` is derived strictly from the validated endpoint origin (`scheme://host[:port]`) without paths, queries, fragments, or credentials.
- `sub` must be a valid `mailto:` or `https:` URI with no control characters.
- `exp` defaults to and is clamped at 12 hours (`43200` seconds), strictly within RFC 8292's 24-hour maximum, and already-expired timestamps are rejected.
- Cached VAPID headers are keyed by `(origin, content_encoding, sha256(subject, public_key, private_key))`, discarded if expired, and cleared at the end of every flush.

## Endpoint validation and SSRF protection

Browser-supplied push endpoints are untrusted input. Under the default `EndpointPolicy::strict()`:

- Only `https://` URLs of at most 1024 ASCII bytes with no userinfo, fragment, or control characters are accepted.
- Literal IP hosts and every IP returned by DNS resolution are checked before connecting; loopback, RFC 1918 private, RFC 4193 ULA, link-local, CGNAT (`100.64.0.0/10`), multicast, broadcast, unspecified, documentation/reserved ranges, and IPv4-mapped IPv6 equivalents are rejected. If any address in a DNS answer is blocked, the entire lookup fails.
- `ReqwestTransport` disables HTTP redirects (`redirect::Policy::none()`), automatic retries, and environment proxies, enforces connect and request timeouts (default 30s), and caps retained response bodies at 64 KiB (`MAX_RESPONSE_BYTES`).
- Delivery succeeds only on HTTP `200..=299`.

## Push body size

Limit unpadded `aes128gcm` plaintext to 3,993 bytes for services that accept 4,096-byte bodies. Encryption uses 103 bytes for the header, delimiter, and authentication tag. [RFC 8291 §4](https://www.rfc-editor.org/rfc/rfc8291.html#section-4)

## Fuzzing and threat model

Three libFuzzer targets under `fuzz/` exercise the untrusted-input parsers (`fuzz_subscription_parse`, `fuzz_vapid_parse`, `fuzz_encrypt_payload`) with committed seed corpora. The full threat model lives in [design/threat-model.md](../design/threat-model.md).

## What your application must still do

- Authenticate and authorize every HTTP route that creates, lists, or deletes push subscriptions so users can only manage their own `Subscribable` records.
- Protect `VAPID_PRIVATE_KEY` and `VAPID_PEM_FILE` in a secret manager or restricted environment store; expose only `VAPID_PUBLIC_KEY` to browsers.
- Rate-limit subscription endpoints and notification triggers.
- Avoid placing secrets in notification payloads unless your client threat model allows browser notification display.

## Reporting vulnerabilities

Report security issues privately through GitHub's private vulnerability reporting channel as described in [SECURITY.md](../SECURITY.md).
