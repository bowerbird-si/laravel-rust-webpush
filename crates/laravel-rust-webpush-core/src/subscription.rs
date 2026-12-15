use std::fmt;

use serde::{Deserialize, Deserializer, de::Error};
use zeroize::Zeroizing;

use crate::{
    ContentEncoding, EndpointPolicy, WebPushError,
    encryption::{decode_auth_token, decode_public_key},
};

/// A browser endpoint and its optional encryption credentials, like PHP's Subscription.
#[derive(Clone)]
pub struct Subscription {
    endpoint: String,
    public_key: Option<String>,
    auth_token: Option<Zeroizing<String>>,
    content_encoding: Option<ContentEncoding>,
}

impl Subscription {
    /// Validate a subscription. Keyed subscriptions default to aesgcm, like PHP's Subscription constructor.
    pub fn new(
        endpoint: impl Into<String>,
        public_key: Option<String>,
        auth_token: Option<String>,
        content_encoding: Option<ContentEncoding>,
    ) -> Result<Self, WebPushError> {
        Self::new_with_policy(
            endpoint,
            public_key,
            auth_token,
            content_encoding,
            EndpointPolicy::strict(),
        )
    }

    /// Validate a subscription with an explicit endpoint policy.
    pub fn new_with_policy(
        endpoint: impl Into<String>,
        public_key: Option<String>,
        auth_token: Option<String>,
        content_encoding: Option<ContentEncoding>,
        policy: EndpointPolicy,
    ) -> Result<Self, WebPushError> {
        Self::validated(
            endpoint.into(),
            public_key,
            auth_token.map(Zeroizing::new),
            content_encoding,
            policy,
        )
    }

    fn validated(
        endpoint: String,
        public_key: Option<String>,
        auth_token: Option<Zeroizing<String>>,
        content_encoding: Option<ContentEncoding>,
        policy: EndpointPolicy,
    ) -> Result<Self, WebPushError> {
        policy.validate(&endpoint)?;
        let content_encoding = content_encoding
            .or_else(|| (public_key.is_some() || auth_token.is_some()).then_some(ContentEncoding::AesGcm));
        if let Some(key) = &public_key {
            decode_public_key(key)?;
        }
        if let (Some(token), Some(encoding)) = (&auth_token, content_encoding) {
            decode_auth_token(token, encoding)?;
        }
        Ok(Self {
            endpoint,
            public_key,
            auth_token,
            content_encoding,
        })
    }

    /// Parse nested browser keys or flat keys, like PHP's Subscription::create().
    pub fn from_json(json: &str) -> Result<Self, WebPushError> {
        Self::from_json_with_policy(json, EndpointPolicy::strict())
    }

    /// Parse subscription JSON using an explicit endpoint policy.
    pub fn from_json_with_policy(json: &str, policy: EndpointPolicy) -> Result<Self, WebPushError> {
        let wire: WireSubscription =
            serde_json::from_str(json).map_err(|_| WebPushError::InvalidSubscription)?;
        wire.into_subscription(policy)
    }

    /// Return the original endpoint, like PHP's Subscription::getEndpoint().
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Return the browser public key, like PHP's Subscription::getPublicKey().
    pub fn public_key(&self) -> Option<&str> {
        self.public_key.as_deref()
    }

    /// Return the browser auth secret, like PHP's Subscription::getAuthToken().
    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_ref().map(|token| token.as_str())
    }

    /// Return the encoding, like PHP's Subscription::getContentEncodingTyped().
    pub fn content_encoding(&self) -> Option<ContentEncoding> {
        self.content_encoding
    }
}

impl fmt::Debug for Subscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Subscription")
            .field("endpoint", &crate::redact_endpoint(&self.endpoint))
            .field("auth_token", &self.auth_token.as_ref().map(|_| "[REDACTED]"))
            .field("content_encoding", &self.content_encoding)
            .finish_non_exhaustive()
    }
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

struct SecretToken(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|token| Self(Zeroizing::new(token)))
    }
}

#[derive(Deserialize)]
struct BrowserKeys {
    p256dh: Option<String>,
    auth: Option<SecretToken>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireSubscription {
    endpoint: String,
    keys: Option<BrowserKeys>,
    #[serde(default, deserialize_with = "deserialize_present")]
    public_key: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_present")]
    auth_token: Option<Option<SecretToken>>,
    #[serde(default, deserialize_with = "deserialize_present")]
    content_encoding: Option<Option<String>>,
}

impl WireSubscription {
    fn into_subscription(self, policy: EndpointPolicy) -> Result<Subscription, WebPushError> {
        let has_credentials = self.keys.is_some()
            || self.public_key.is_some()
            || self.auth_token.is_some()
            || self.content_encoding.is_some();
        let (public, auth) = match self.keys {
            Some(keys) => (keys.p256dh, keys.auth),
            None => (self.public_key.flatten(), self.auth_token.flatten()),
        };
        let encoding = match self.content_encoding.flatten().as_deref() {
            Some("" | "0") => (public.is_some() || auth.is_some()).then_some(ContentEncoding::AesGcm),
            Some(value) => Some(value.parse()?),
            None => has_credentials.then_some(ContentEncoding::AesGcm),
        };
        Subscription::validated(self.endpoint, public, auth.map(|token| token.0), encoding, policy)
    }
}

impl<'de> Deserialize<'de> for Subscription {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        WireSubscription::deserialize(deserializer)
            .map_err(|_| D::Error::custom(WebPushError::InvalidSubscription))?
            .into_subscription(EndpointPolicy::strict())
            .map_err(D::Error::custom)
    }
}
