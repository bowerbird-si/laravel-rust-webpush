//! Rust port of laravel-notification-channels/webpush: and minishlink/web-push: RFC 8030/8291/8292 Web Push delivery, encryption, VAPID auth, and Laravel notification channel.
//!
//! Upstream: <https://github.com/laravel-notification-channels/webpush>
//!
//! ```
//! assert_eq!(laravel_rust_webpush::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_webpush::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
