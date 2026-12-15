# Migrating from PHP

This page lists each laravel-notification-channels/webpush call and its Rust equivalent, for code moving from PHP.

| PHP | Rust |
| --- | --- |

## Differences in the core crate

The default endpoint policy requires HTTPS and blocks local and special-purpose IP addresses
in URL hosts and DNS answers. The built-in HTTP transport does not follow redirects and
reports success only for 2xx responses.

Cargo builds the core's cryptography and HTTP dependencies. Applications do not need to
run PHP's extension checks.
