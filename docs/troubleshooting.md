# Troubleshooting

Diagnose and fix common VAPID configuration, endpoint validation, encryption, storage, and testing failures in `laravel-rust-webpush`.

## VAPID and configuration errors

### Application fails to boot in production with `ConfigError`

- **Symptom:** Startup aborts with HTTP 500 and a `ConfigError` naming missing VAPID credentials or an invalid setting.
- **Cause:** `WebPushServiceProvider::boot()` requires valid VAPID credentials when `APP_ENV=production`.
- **Fix:** Set `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` (or `VAPID_PEM_FILE`) and an `https:` or `mailto:` `VAPID_SUBJECT` (or `https:` `APP_URL`). Generate a fresh pair with `cargo run -- webpush:vapid --show`.

### `WebPushError::MismatchedKeys`

- **Symptom:** `VapidConfig::from_keys` or boot validation fails with `MismatchedKeys`.
- **Cause:** `VAPID_PUBLIC_KEY` does not match the public point derived from `VAPID_PRIVATE_KEY`.
- **Fix:** Regenerate a matching pair or load both keys from a single PEM file via `VAPID_PEM_FILE`.

### `WebPushError::InvalidSubject`

- **Symptom:** VAPID setup rejects `VAPID_SUBJECT` or the `APP_URL` fallback.
- **Cause:** RFC 8292 requires an `https:` or `mailto:` URI without control characters. Local `http://localhost` values in `APP_URL` are rejected when used as the fallback subject.
- **Fix:** Set `VAPID_SUBJECT` explicitly to an `https:` origin or `mailto:` contact URI.

### `ConfigError` on `WEBPUSH_DB_TABLE`

- **Symptom:** Boot fails rejecting the configured table name.
- **Cause:** `WEBPUSH_DB_TABLE` contains characters outside `^[a-zA-Z_][a-zA-Z0-9_]*$` or is empty.
- **Fix:** Use a plain SQL identifier such as `push_subscriptions`. If you use a non-default table name, call `WebPushServiceProvider::new().without_migrations()` and run your own migration creating that table.

## Endpoint and delivery errors

### `WebPushError::InvalidEndpoint` or `TransportError::BlockedEndpoint`

- **Symptom:** Sending fails before or during DNS resolution for a push endpoint.
- **Cause:** `EndpointPolicy::strict()` blocks `http://` URLs, URLs with embedded userinfo or fragments, URLs over 1024 ASCII bytes, and hosts that are or resolve to loopback, private, link-local, or special-purpose IP addresses.
- **Fix:** In production, only accept real browser-issued `https://` push endpoints. In local integration tests against a mock server, build a client with `EndpointPolicy::allow_insecure_for_testing()` or use `testing::fake()`.

### Redirects reported as failed deliveries

- **Symptom:** A push endpoint returning HTTP `301`, `302`, or `307` produces `report.is_success() == false`.
- **Cause:** `ReqwestTransport` disables HTTP redirects to prevent SSRF bypasses and VAPID header leakage, and `MessageSentReport::is_success()` accepts only `200..=299`.
- **Fix:** Verify the browser subscription endpoint is up to date; valid Web Push services do not redirect push delivery POSTs.

### `WebPushError::PayloadTooLarge`

- **Symptom:** `WebPushChannel::check()` or `queue_notification()` rejects the notification before sending.
- **Cause:** The serialized JSON payload exceeds `MAX_PAYLOAD_LENGTH` (`4078` bytes).
- **Fix:** Trim large fields from `data`. Use a 3,993-byte unpadded plaintext limit for `aes128gcm` when the push service accepts up to 4,096-byte HTTP bodies. [RFC 8291 §4](https://www.rfc-editor.org/rfc/rfc8291.html#section-4)

### `WebPushError::MissingTitle` or `WebPushError::MissingNavigate`

- **Symptom:** `DeclarativeWebPushMessage::to_json()` or `WebPushChannel::check()` fails.
- **Cause:** `title` or `navigate` is missing or contains only whitespace.
- **Fix:** Provide non-blank `.title(...)` and `.navigate(...)` values on every `DeclarativeWebPushMessage`.

## Storage and testing

### Subscriptions disappear after a send

- **Symptom:** Rows vanish from `push_subscriptions` after sending a notification.
- **Cause:** The push service replied with HTTP `404` or `410`, indicating the subscription expired. `DefaultReportHandler` deletes the matching subscription revision before dispatching `NotificationFailed`.
- **Fix:** This is expected Web Push lifecycle behaviour; re-subscribe the user on their next browser visit.

### A queued notification reports a stale subscription

- **Cause:** The subscription was removed, transferred, or renewed since the route was queued.
- **Fix:** Resolve a fresh route when scheduling the next notification. Stale routes produce a failure report without a network request.

### Database registration or route serialization fails

- **Cause:** Laravel could not encrypt the token or endpoint with `APP_KEY`, or a custom table lacks the current schema.
- **Fix:** Configure a valid application key and check that your table has the `generation` column and a nullable text `auth_token` column. When rotating the application key, configure `APP_PREVIOUS_KEYS` so old ciphertext can still be read.

### `testing::fake()` returns an error

- **Symptom:** Calling `testing::fake().await` fails immediately.
- **Cause:** `APP_ENV` is not set to `testing`. The fake refuses to install outside tests so production code cannot silently drop notifications.
- **Fix:** Configure `APP_ENV=testing` in your test harness before booting the application.
