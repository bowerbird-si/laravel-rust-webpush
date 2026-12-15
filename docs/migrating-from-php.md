# Migrating from PHP

Map Laravel's PHP Web Push configuration, subscriptions, notification routes, and VAPID command to their Laravel for Rust equivalents.

| PHP | Rust |
| --- | --- |
| Register the WebPush service provider | Add `WebPushServiceProvider::new()` through `with_providers`. |
| `config('webpush.vapid')` | `WebPushConfig` reads `VAPID_SUBJECT`, `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, and `VAPID_PEM_FILE`. |
| `table_name` and `database_connection` | Set `WEBPUSH_DB_TABLE` and `WEBPUSH_DB_CONNECTION`. The latter defaults to the application's database connection. |
| `automatic_padding` and `client_options.timeout` | Set `WEBPUSH_AUTOMATIC_PADDING` and `WEBPUSH_TIMEOUT`. Padding defaults to 2820 bytes and the timeout to 30 seconds. |
| `routeNotificationForWebPush()` | Implement `Receives<WebPushChannel>` and return `PushSubscriptions`. |
| `toWebPush()` | Implement `ToChannel<WebPushChannel, User>` and return a standard or declarative `MessagePayload`. |
| `HasPushSubscriptions` | Implement `Subscribable` and call the `HasPushSubscriptions` methods with a `SubscriptionStore`. |
| `NotificationSent` and `NotificationFailed` | Register Laravel listeners for the adapter events. The default report handler deletes subscriptions on 404 and 410 before dispatching failures. |
| `php artisan webpush:vapid` | Run `webpush:vapid` through the application's CLI. `--show` prints a key pair and `--force` skips overwrite confirmation. |

PHP builds a message in `toWebPush()`.

```php
return (new WebPushMessage())->title('Order ready')->body('Pickup is available.');
```

Return the equivalent payload from `ToChannel::message()` in Rust.

```rust
use laravel_rust_webpush::{MessagePayload, WebPushMessage};

let message = MessagePayload::Standard(
    WebPushMessage::new().title("Order ready").body("Pickup is available."),
);
```

## Configuration and migrations

The provider discovers the typed configuration and registers its embedded migration with Laravel. Run the application's `migrate` command for the default `push_subscriptions` table. For a custom table, call `without_migrations()` and register your own schema. For a named connection, run `migrate --database=<connection>` against that connection. Select the `postgres`, `mysql`, or `sqlite` Cargo feature for your database. The default feature enables PostgreSQL. With database features disabled, the provider uses an in-memory store unless you supply one with `with_store`.

Set `VAPID_SUBJECT` or use an HTTPS `APP_URL` as its fallback. The provider requires valid credentials in production and permits missing credentials in development so you can generate your first key pair. A `VAPID_PEM_FILE` beginning with `storage` resolves relative to the application base path. Use the application's dotenv file or a secret manager for private credentials.

## Differences in the core crate

The default endpoint policy requires HTTPS and blocks local and special-purpose IP addresses
in URL hosts and DNS answers. The built-in HTTP transport disables redirects and
reports success only for 2xx responses.

Cargo builds the core's cryptography and HTTP dependencies. Applications skip PHP's extension checks.
