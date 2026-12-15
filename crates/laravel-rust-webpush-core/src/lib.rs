//! Framework-free Web Push encryption, identification, and delivery.
//!
//! ```
//! use laravel_rust_webpush_core::WebPushMessage;
//!
//! let message = WebPushMessage::new().title("Order ready").body("Pickup is available.");
//! assert_eq!(message.to_json_value()["title"], "Order ready");
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod client;
mod encoding;
mod encryption;
mod endpoint;
mod error;
mod message;
mod report;
mod subscription;
mod transport;
mod vapid;

pub use client::WebPushClient;
pub use encoding::{AutomaticPadding, ContentEncoding, Urgency};
#[cfg(any(test, feature = "test-hooks"))]
pub use encryption::encrypt_deterministic;
pub use encryption::{
    EncryptedPayload, MAX_COMPATIBILITY_PAYLOAD_LENGTH, MAX_PAYLOAD_LENGTH, RECORD_SIZE,
    content_coding_header, encrypt, pad_payload, serialize_public_key, unserialize_public_key,
};
pub use endpoint::{ENDPOINT_MAX_LENGTH, EndpointPolicy, extract_audience, is_blocked_ip, redact_endpoint};
pub use error::WebPushError;
pub use message::{DeclarativeWebPushMessage, MessagePayload, SendOptions, WebPushMessage};
pub use report::MessageSentReport;
pub use subscription::Subscription;
#[cfg(feature = "reqwest")]
pub use transport::ReqwestTransport;
pub use transport::{HttpRequest, HttpResponse, MAX_RESPONSE_BYTES, Transport, TransportError};
pub use vapid::{
    GeneratedVapidKeys, VapidClaims, VapidConfig, VapidHeaders, VapidKeyPair, generate_vapid_keys,
    verify_vapid_jwt,
};

// Exercise the deterministic vectors even without exposing test hooks in the library build.
#[cfg(all(test, not(feature = "test-hooks")))]
#[path = "../tests/support/deterministic.rs"]
mod deterministic_tests;
