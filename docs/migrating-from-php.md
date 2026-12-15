# Migrating from PHP

Map PHP's `laravel-notification-channels/webpush` and `minishlink/web-push` APIs, configuration keys, and edge cases to their Laravel for Rust equivalents.

## API and configuration mapping

| PHP | Rust |
| --- | --- |
| `WebPushServiceProvider` auto-discovery | `providers.add(WebPushServiceProvider::new())` in `Application::configure()` |
| `config('webpush.vapid.*')` | `WebPushConfig` (`VAPID_SUBJECT`, `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_PEM_FILE`) |
| `config('webpush.table_name')` / `database_connection` | `WEBPUSH_DB_TABLE` (default `push_subscriptions`) and `WEBPUSH_DB_CONNECTION` |
| `config('webpush.automatic_padding')` | `WEBPUSH_AUTOMATIC_PADDING` (`true` = 2820, `false` = 0, or `0..=4078`) |
| `config('webpush.client_options.timeout')` | `WEBPUSH_TIMEOUT` (default `30` seconds) |
| `config('webpush.model')` | Custom `SubscriptionStore` via `WebPushServiceProvider::new().with_store(...)` |
| `routeNotificationForWebPush()` | Implement `Receives<WebPushChannel>` returning `Option<PushSubscriptions>` |
| `toWebPush($notifiable, $notification)` | Implement `ToChannel<WebPushChannel, User>` returning `MessagePayload` |
| `WebPushMessage` / `DeclarativeWebPushMessage` | `WebPushMessage` / `DeclarativeWebPushMessage` wrapped in `MessagePayload` |
| `HasPushSubscriptions` trait | Implement `Subscribable` and call `HasPushSubscriptions` methods with a `SubscriptionStore` |
| `PushSubscription::findByEndpoint()` | `SubscriptionStore::find_by_endpoint()` |
| `NotificationSent` / `NotificationFailed` | Laravel event listeners on `NotificationSent` and `NotificationFailed` |
| `ReportHandlerInterface` | `ReportHandler` trait via `WebPushServiceProvider::new().with_report_handler(...)` |
| `php artisan webpush:vapid [--show] [--force]` | `webpush:vapid [--show] [--force]` registered by `WebPushServiceProvider` |
| `Minishlink\WebPush\WebPush` | `laravel_rust_webpush_core::WebPushClient` |
| `Minishlink\WebPush\VAPID::createVapidKeys()` | `generate_vapid_keys()` |
| `Minishlink\WebPush\Encryption::encrypt()` | `laravel_rust_webpush_core::encrypt()` |

## Before and after

PHP builds a message in `toWebPush()`:

```php
use NotificationChannels\WebPush\WebPushMessage;

public function toWebPush(object $notifiable, object $notification): WebPushMessage
{
    return (new WebPushMessage())
        ->title('Order ready')
        ->body('Pickup is available.')
        ->action('View', 'view_order')
        ->options(['TTL' => 3600]);
}
```

Rust returns `MessagePayload` from `ToChannel<WebPushChannel, User>`:

```rust
use laravel_rust_webpush::{MessagePayload, SendOptions, WebPushMessage};

let message = MessagePayload::Standard(
    WebPushMessage::new()
        .title("Order ready")
        .body("Pickup is available.")
        .action("View", "view_order")
        .options(SendOptions::new().ttl(3600)),
);
```

## Deliberate differences from PHP

Every `diverged` row in [`parity.toml`](../parity.toml) is listed here:

1. **Strict endpoint validation and SSRF protection (`delivery.endpoint_validation`):**
   PHP passes endpoints through `parse_url()` without checking schemes or resolved IP addresses. Rust enforces `EndpointPolicy::strict()` by default: only `https://` endpoints are accepted, credentials and fragments are rejected, URLs over 1024 ASCII bytes are rejected, private/loopback/link-local/multicast/special-purpose IPs are blocked both as literal hosts and in DNS answers, redirects are disabled, and only HTTP 2xx responses count as success. Use `EndpointPolicy::allow_insecure_for_testing()` only with local test servers.
2. **No PHP runtime extension checks (`utils.requirements`):**
   `Minishlink\WebPush\Utils::checkRequirement*()` checks `ext-curl`, `ext-mbstring`, and `ext-openssl` at runtime. Rust links audited RustCrypto crates and its HTTP transport at compile time, so no runtime extension probe is needed.
3. **Typed configuration and embedded migrations (`provider.publish_assets`):**
   Instead of `php artisan vendor:publish`, `WebPushServiceProvider` discovers `WebPushConfig` from environment variables and registers bundled migrations directly. Call `WebPushServiceProvider::new().without_migrations()` to use a custom schema.

## Migration traps to watch for

- **Falsy filtering on messages:** Matching PHP's `array_filter(get_object_vars($this))`, `WebPushMessage` omits `false`, empty strings, and empty arrays from serialized JSON. On `DeclarativeWebPushMessage`, top-level `mutable(false)` is preserved while falsy fields inside `notification` (such as `silent(false)` or `timestamp(0)`) are omitted.
- **Content encoding defaults:** Just like PHP, `Subscription::from_json` / `Subscription::new` defaults a keyed subscription with no explicit encoding to `aesgcm`, while `WebPushChannel` defaults a stored subscription whose `content_encoding` column is `NULL` to `aes128gcm`.
- **Strict VAPID subjects:** Rust enforces RFC 8292 `mailto:` or `https:` subjects and rejects `http:` subjects and keypair mismatches during `VapidConfig` validation.
- **Legacy `aesgcm` padding overflow:** When `payload.len() > max_length_to_pad` under `aesgcm`, Rust clamps padding to `0` bytes instead of wrapping an unsigned 16-bit integer.
- **Database driver features:** `laravel-rust-webpush` defaults to `postgres`. For SQLite or MySQL, set `default-features = false` and enable `sqlite` or `mysql`.
