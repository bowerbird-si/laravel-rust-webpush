# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- Add standalone RFC 8291 and legacy Web Push encryption, RFC 8292 VAPID signing, and batched delivery.
- Add the Laravel Web Push channel, standard and declarative messages, delivery events, an offline fake, and the `webpush:vapid` command.
- Add validated subscription storage with encrypted SQL authentication tokens, generation-checked queue routes, and atomic expiry cleanup.
- Isolate invalid subscriptions in delivery batches and redact capability URLs and credentials in public diagnostics.
