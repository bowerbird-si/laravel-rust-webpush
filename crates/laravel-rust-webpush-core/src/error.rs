/// A Web Push configuration, input, or cryptography error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WebPushError {
    /// An endpoint violates the URL or IP policy.
    #[error("Invalid or blocked push endpoint")]
    InvalidEndpoint,
    /// The subscription JSON has invalid fields or syntax.
    #[error("Invalid subscription JSON")]
    InvalidSubscription,
    /// A persisted route no longer names the same subscription revision.
    #[error("Push subscription changed or was removed before delivery")]
    StaleSubscription,
    /// The requested content encoding is unsupported.
    #[error("Unsupported content encoding")]
    InvalidEncoding,
    /// A P-256 point is invalid or fails the strict SEC1 format check.
    #[error("Expected a valid uncompressed P-256 public key")]
    InvalidPublicKey,
    /// A P-256 private key is missing or invalid.
    #[error("Expected a valid 32-byte P-256 private key")]
    InvalidPrivateKey,
    /// The private key generates a different public key.
    #[error("The VAPID public and private keys do not match")]
    MismatchedKeys,
    /// The PEM could not be read or decoded.
    #[error("Unable to load the VAPID PEM key")]
    InvalidPem,
    /// The browser auth secret is missing or invalid for the encoding.
    #[error("Invalid subscription authentication secret")]
    InvalidAuthToken,
    /// Payload encryption requires a subscription with encryption keys.
    #[error("The subscription needs an encoding, public key and authentication secret to send a payload")]
    MissingEncryptionKeys,
    /// The payload exceeds PHP's Encryption::MAX_PAYLOAD_LENGTH.
    #[error("Size of payload must not be greater than 4078 octets.")]
    PayloadTooLarge,
    /// The requested padding exceeds PHP's Encryption::MAX_PAYLOAD_LENGTH.
    #[error(
        "Automatic padding is too large. Max is 4078. Recommended max is 2820 for compatibility reasons (see README)."
    )]
    PaddingTooLarge,
    /// OS randomness was unavailable.
    #[error("Unable to obtain OS randomness")]
    Randomness,
    /// The cryptographic operation failed.
    #[error("Web Push cryptographic operation failed")]
    Cryptography,
    /// The contact URI is missing or invalid.
    #[error("Expected a valid mailto: or https: VAPID subject")]
    InvalidSubject,
    /// The audience is not an HTTP origin.
    #[error("Expected an HTTP or HTTPS origin for the VAPID audience")]
    InvalidAudience,
    /// The expiration is invalid for the current time.
    #[error("Invalid VAPID expiration")]
    InvalidExpiration,
    /// The VAPID token or its signature is invalid.
    #[error("Invalid VAPID JWT")]
    InvalidJwt,
    /// The topic is invalid per RFC 8030.
    #[error("Topic must contain 1 to 32 base64url characters")]
    InvalidTopic,
    /// The content type is not a valid header value.
    #[error("Invalid Content-Type header value")]
    InvalidContentType,
    /// Batch size and request concurrency must both be positive.
    #[error("Batch size and request concurrency must be greater than zero")]
    InvalidBatchOptions,
    /// PHP's declarative message validation error for a blank title.
    #[error("\"title\" must be set for Declarative Web Push messages")]
    MissingTitle,
    /// PHP's declarative message validation error for a blank navigation URL.
    #[error("\"navigate\" must be set for Declarative Web Push messages")]
    MissingNavigate,
    /// The message could not be encoded as JSON.
    #[error("Unable to serialize Web Push message")]
    InvalidMessage,
}
