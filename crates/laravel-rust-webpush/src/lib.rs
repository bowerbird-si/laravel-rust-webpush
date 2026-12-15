//! Web Push notifications for Laravel for Rust, compatible with PHP's WebPush channel.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod channel;
mod command;
mod config;
mod events;
mod provider;
mod service;
mod storage;
pub mod testing;

pub use channel::{DefaultReportHandler, PushSubscriptions, ReportHandler, WebPushChannel};
pub use command::VapidKeysGenerateCommand;
pub use config::{ConfigError, SecretValue, WebPushConfig};
pub use events::{NotificationFailed, NotificationSent};
pub use laravel::notification::Receives;
pub use laravel_rust_webpush_core::{
    AutomaticPadding, ContentEncoding, DeclarativeWebPushMessage, ENDPOINT_MAX_LENGTH, EndpointPolicy,
    GeneratedVapidKeys, MAX_COMPATIBILITY_PAYLOAD_LENGTH, MAX_PAYLOAD_LENGTH, MessagePayload,
    MessageSentReport, SendOptions, Subscription, Urgency, VapidConfig, WebPushClient, WebPushError,
    WebPushMessage, generate_vapid_keys,
};
pub use provider::WebPushServiceProvider;
pub use service::WebPush;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
pub use storage::{DatabaseSubscriptionStore, migrations};
pub use storage::{
    HasPushSubscriptions, InMemorySubscriptionStore, StoreFuture, StoredSubscription, Subscribable,
    SubscriptionStore,
};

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
