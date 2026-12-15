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

fn order_ready() -> MessagePayload {
    MessagePayload::Standard(
        WebPushMessage::new()
            .title("Order ready")
            .body("Pickup is available.")
            .action("View", "view_order", None)
            .with_options(SendOptions {
                ttl: Some(3600),
                ..SendOptions::default()
            }),
    )
}
```

## Deliberate differences from PHP

- `encryption.pad_aesgcm` — Legacy `aesgcm` adds zero padding bytes when the plaintext exceeds the configured padding target.
- `encryption.aesgcm` — Legacy `aesgcm` accepts decoded auth tokens from 1 through 64 bytes. Key and auth-token decoding reject base64 input longer than 512 bytes.
- `vapid.validate_keys` — VAPID credentials require a `mailto:` or `https:` subject and a matching public/private key pair.
- `delivery.endpoint_validation` — The strict endpoint policy requires HTTPS and blocks special-purpose IPs in URLs and DNS answers. The built-in transport disables redirects, environment proxies, and automatic retries.
- `delivery.queue_and_flush` — VAPID credentials apply to the client. `send_one_notification` leaves other queued notifications pending.
- `report.status_and_expiry` — Only 2xx responses count as success. Report JSON includes `status_code` and an origin-only endpoint with a redaction marker. Raw requests, responses, and payloads stay out of JSON.
- `utils.requirements` — Cargo builds the encryption and HTTP dependencies. Applications skip PHP runtime extension checks.
- `config.vapid` — `VAPID_PEM_FILE` can supply both VAPID keys. Production boot requires valid credentials.
- `config.storage_and_client` — The subscription store inherits the app’s default DB connection. Use `WEBPUSH_TIMEOUT` for HTTP timeouts and a custom transport for other client settings.
- `channel.send` — Queued routes use `APP_KEY` to encrypt the endpoint and carry the row identity, owner, and generation. Workers load credentials from the store and skip stale routes. Invalid subscriptions fail individually in route order.
- `channel.report_handler` — Expiry cleanup on HTTP 404 or 410 deletes only the revision used for the send. Renewals and ownership transfers survive delayed responses.
- `storage.subscriptions` — Registration validates endpoints and supplied keys before any write. New SQL writes encrypt auth tokens with `APP_KEY`. Re-saving imported plaintext subscriptions encrypts them. Corrupt rows fail delivery individually.
- `storage.migrations` — The bundled migration creates a unique 1,024-character endpoint, binary collations on MySQL and MariaDB, a `generation` column, and a text `auth_token` column. Existing PHP tables need an application migration in place of PHP’s separate 500-to-1,024 upgrade.
- `command.vapid_generate` — Updates `.env` atomically with Unix mode `0600`, preserves unrelated multiline dotenv entries, and exits with status `1` when overwrite confirmation is declined.
- `provider.publish_assets` — Laravel for Rust discovers typed configuration and registers embedded migrations. Use `without_migrations()` for an application-managed schema.

## Migration traps to watch for

- **Falsy filtering on messages:** Matching PHP's `array_filter(get_object_vars($this))`, `WebPushMessage` omits `false`, empty strings, and empty arrays from serialized JSON. On `DeclarativeWebPushMessage`, top-level `mutable(false)` is preserved while falsy fields inside `notification` (such as `silent(false)` or `timestamp(0)`) are omitted.
- **Content encoding defaults:** Just like PHP, `Subscription::from_json` / `Subscription::new` defaults a keyed subscription with no explicit encoding to `aesgcm`, while `WebPushChannel` defaults a stored subscription whose `content_encoding` column is `NULL` to `aes128gcm`.
- **Database driver features:** `laravel-rust-webpush` defaults to `postgres`. For SQLite or MySQL, set `default-features = false` and enable `sqlite` or `mysql`.
- **Existing subscription tables:** Widen `auth_token` to nullable text and add `generation` as a non-null signed big integer with default `1`. Keep endpoint uniqueness and use case-sensitive equality for endpoint and owner values. Register the provider with `without_migrations()` if your application manages the table.
