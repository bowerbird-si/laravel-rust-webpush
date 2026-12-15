# Configuration

Configure VAPID credentials, automatic payload padding, HTTP timeouts, database storage, Cargo features, and standalone core usage.

## Environment variables

`WebPushServiceProvider` discovers `WebPushConfig` from your environment. VAPID settings follow the PHP package’s names. Storage encryption and queue endpoints use Laravel’s application key.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VAPID_SUBJECT` | `APP_URL` | RFC 8292 `sub` claim. Must be an `https:` or `mailto:` URI without control characters. |
| `VAPID_PUBLIC_KEY` | none | Base64url or standard base64 uncompressed P-256 public key (65 raw bytes). |
| `VAPID_PRIVATE_KEY` | none | Base64url or standard base64 P-256 private scalar (32 raw bytes). |
| `VAPID_PEM_FILE` | none | Path to a SEC1 (`BEGIN EC PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`) P-256 private key file. Paths starting with `storage` resolve relative to `base_path`. |
| `APP_KEY` | none | Encrypts SQL authentication tokens and serialized queue endpoints. Configure it for both the application and workers. |
| `APP_PREVIOUS_KEYS` | none | Allows decryption with the previous Laravel keys during rotation. |
| `WEBPUSH_DB_TABLE` | `push_subscriptions` | Subscription table name. Must match `^[a-zA-Z_][a-zA-Z0-9_]*$`. |
| `WEBPUSH_DB_CONNECTION` | app default | Named Laravel database connection for subscription storage. |
| `WEBPUSH_AUTOMATIC_PADDING` | `true` (`2820`) | Target payload padding length in bytes (`true` = `2820`, `false` = `0`, or an integer `0..=4078`). |
| `WEBPUSH_TIMEOUT` | `30` | Connect and request timeout in seconds for push service HTTP requests. |

## Credential validation on boot

- In production (`APP_ENV=production`), `WebPushServiceProvider::boot()` fails startup if credentials are missing or invalid.
- Outside production, the application boots when no VAPID credentials are set so you can run `webpush:vapid` first. Partial credentials (for example `VAPID_PUBLIC_KEY` without `VAPID_PRIVATE_KEY`), mismatched public/private keys, invalid PEM files, or an invalid `VAPID_SUBJECT` always fail boot.
- When `VAPID_PEM_FILE` is set, the adapter derives the public key from the PEM private key and uses it even if `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` are unset.

## Programmatic configuration

Override config values during application setup with `with_config`:

```rust
use laravel::Application;
use laravel_rust_webpush::{AutomaticPadding, WebPushConfig, WebPushServiceProvider};

fn configure_app() {
    let _builder = Application::configure()
        .with_config(|config, _env| {
            let webpush = config.section_mut::<WebPushConfig>();
            webpush.automatic_padding = AutomaticPadding::Disabled;
            webpush.timeout = 15;
        })
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider::new());
        });
}
```

## Payload sizing

A service that accepts 4,096-byte HTTP bodies can carry up to 3,993 bytes of unpadded `aes128gcm` plaintext. Budget for message JSON and keep the padding target within the same limit. [RFC 8291 §4](https://www.rfc-editor.org/rfc/rfc8291.html#section-4)

## Cargo features

### `laravel-rust-webpush`

| Feature | Default | Enables |
| --- | --- | --- |
| `postgres` | yes | `DatabaseSubscriptionStore` and bundled `migrations()` for PostgreSQL |
| `mysql` | no | `DatabaseSubscriptionStore` and bundled `migrations()` for MySQL / MariaDB |
| `sqlite` | no | `DatabaseSubscriptionStore` and bundled `migrations()` for SQLite |

When all database features are disabled (`default-features = false`), the provider registers `InMemorySubscriptionStore` unless you supply a custom `SubscriptionStore` with `WebPushServiceProvider::new().with_store(...)`. Call `WebPushServiceProvider::new().without_migrations()` if your application manages its own schema or uses a custom table name.

### `laravel-rust-webpush-core`

| Feature | Default | Enables |
| --- | --- | --- |
| `reqwest` | yes | Built-in `ReqwestTransport` with SSRF-validating DNS resolver and disabled redirects |
| `test-hooks` | no | Deterministic encryption and fixed-clock VAPID helpers for test suites only |

With `default-features = false`, `laravel-rust-webpush-core` compiles without `reqwest`, `tokio`, or `rustls`, allowing you to plug in any custom `Transport` implementation.
