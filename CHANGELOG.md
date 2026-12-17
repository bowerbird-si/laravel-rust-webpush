# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.2.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-webpush = "0.1"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-webpush = "0.2"
```

If you use only `laravel-rust-webpush-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

Requires `laravel-rust` 0.3 (or use `laravel-rust-webpush-core` without a framework).

### Added

- Standalone RFC 8291 (`aes128gcm`) and legacy (`aesgcm`) payload encryption, RFC 8292 VAPID ES256 signing, and RFC 8030 batched and pooled delivery in `laravel-rust-webpush-core`.
- Strict HTTPS endpoint validation, SSRF-filtering DNS resolution, disabled redirects, and 2xx-only delivery classification.
- Laravel for Rust 0.3 adapter (`laravel-rust-webpush`) with `WebPushChannel`, `WebPushMessage`, `DeclarativeWebPushMessage`, `WebPushServiceProvider`, `NotificationSent`/`NotificationFailed` events, `testing::fake()`, and the `webpush:vapid` command.
- Polymorphic subscription storage with encrypted SQL authentication tokens (`laravel::crypt`), generation-checked queued routes, atomic revision-conditional expiry cleanup on HTTP 404/410, and per-subscription batch fault isolation.
- 77 PHP conformance fixtures (`laravel-notification-channels/webpush` 13.0.1 and `minishlink/web-push` v11.0.1), RFC 8291/8292 test vectors, and three seeded libFuzzer targets.
