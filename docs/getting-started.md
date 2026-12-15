# Getting started

Install `laravel-rust-webpush`, generate a VAPID key pair, run the subscription migration, and send your first encrypted Web Push notification.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- A Laravel for Rust 0.3 application (or use `laravel-rust-webpush-core` without a framework).
- A PostgreSQL, MySQL, or SQLite database if you use the bundled subscription store.

## Install

Add the crate to your `Cargo.toml`. By default, `laravel-rust-webpush` enables the `postgres` database feature.

```toml
[dependencies]
laravel-rust = { version = "0.3", default-features = false }
laravel-rust-webpush = { git = "https://github.com/bowerbird-si/laravel-rust-webpush" }
```

To use SQLite or MySQL instead of PostgreSQL, disable default features and select your driver:

```toml
[dependencies]
laravel-rust = { version = "0.3", default-features = false }
laravel-rust-webpush = { git = "https://github.com/bowerbird-si/laravel-rust-webpush", default-features = false, features = ["sqlite"] }
```

If you only need RFC 8030, RFC 8291, and RFC 8292 primitives without Laravel, depend on `laravel-rust-webpush-core` directly.

## Register the service provider

Add `WebPushServiceProvider` to your application bootstrap. It discovers `WebPushConfig`, registers the `WebPush` service singleton, installs the `webpush:vapid` console command, and registers the bundled `push_subscriptions` migration.

```rust
use laravel::Application;
use laravel_rust_webpush::{
    DeclarativeWebPushMessage, MessagePayload, WebPushMessage, WebPushServiceProvider,
};

fn main() -> laravel::Result<()> {
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider::new());
        })
        .create();

    let standard = MessagePayload::Standard(
        WebPushMessage::new()
            .title("Order ready")
            .body("Pickup is available."),
    );
    let declarative = MessagePayload::Declarative(
        DeclarativeWebPushMessage::new()
            .title("Order ready")
            .navigate("https://example.com/orders"),
    );

    println!("{}", standard.to_json()?);
    println!("{}", declarative.to_json()?);
    Ok(())
}
```

## Generate VAPID keys and migrate

Run the bundled console command to create an EC P-256 VAPID key pair and write `VAPID_PUBLIC_KEY` and `VAPID_PRIVATE_KEY` to `.env`:

```shellscript
cargo run -- webpush:vapid
```

Pass `--show` to print keys without editing `.env`, or `--force` to overwrite existing keys without a confirmation prompt. Set `VAPID_SUBJECT` to your application's `https:` URL or `mailto:` contact URI in `.env`:

```shellscript
VAPID_SUBJECT=https://example.com
```

Configure Laravel's `APP_KEY` before storing browser authentication secrets or queueing Web Push notifications. Use the same key configuration in the application and its workers.

Then run your application's database migrations to create the `push_subscriptions` table:

```shellscript
cargo run -- migrate
```

## Next

- Read [Configuration](configuration.md) for every environment variable, PEM loading, and Cargo feature flag.
- Read the [Cookbook](cookbook.md) for end-to-end channel, storage, event, and testing recipes.
- Read [Security](security.md) before exposing subscription registration routes to browsers.
