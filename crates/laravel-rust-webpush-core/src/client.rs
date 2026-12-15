use std::collections::{BTreeMap, HashMap, VecDeque};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{StreamExt, stream};
use zeroize::Zeroizing;

use crate::{
    AutomaticPadding, ContentEncoding, EndpointPolicy, HttpRequest, MAX_PAYLOAD_LENGTH, MessagePayload,
    MessageSentReport, SendOptions, Subscription, Transport, VapidConfig, VapidHeaders, WebPushError,
    encrypt, extract_audience, pad_payload, vapid::unix_time,
};

struct Notification {
    subscription: Subscription,
    padded_payload: Option<Zeroizing<Vec<u8>>>,
    options: SendOptions,
}

#[derive(Default)]
struct Delivery {
    policy: EndpointPolicy,
    vapid: Option<VapidConfig>,
    reuse_vapid_headers: bool,
}

type HeaderCache = HashMap<(String, ContentEncoding, [u8; 32]), VapidHeaders>;

/// Notification queue and sender, equivalent to PHP's Minishlink WebPush.
pub struct WebPushClient<T: Transport> {
    transport: T,
    delivery: Delivery,
    defaults: SendOptions,
    automatic_padding: AutomaticPadding,
    queue: VecDeque<Notification>,
}

impl<T: Transport> WebPushClient<T> {
    /// Start a client with PHP WebPush defaults and the strict endpoint policy.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            delivery: Delivery::default(),
            defaults: SendOptions::web_push_defaults(),
            automatic_padding: AutomaticPadding::default(),
            queue: VecDeque::new(),
        }
    }

    /// Set the VAPID credentials used during delivery.
    pub fn with_vapid(mut self, vapid: VapidConfig) -> Self {
        self.delivery.vapid = Some(vapid);
        self
    }

    /// Set defaults, like PHP's WebPush::setDefaultOptions().
    pub fn with_default_options(mut self, options: SendOptions) -> Result<Self, WebPushError> {
        options.validate()?;
        self.defaults = options.over(&SendOptions::web_push_defaults());
        Ok(self)
    }

    /// Read the effective defaults, like PHP's WebPush::getDefaultOptions().
    pub fn default_options(&self) -> &SendOptions {
        &self.defaults
    }

    /// Configure padding, like PHP's WebPush::setAutomaticPadding().
    pub fn with_automatic_padding(mut self, padding: AutomaticPadding) -> Result<Self, WebPushError> {
        padding.length()?;
        self.automatic_padding = padding;
        Ok(self)
    }

    /// Read the padding mode, like PHP's WebPush::getAutomaticPadding().
    pub fn automatic_padding(&self) -> AutomaticPadding {
        self.automatic_padding
    }

    /// Enable VAPID header reuse within each flush, like PHP's WebPush::setReuseVAPIDHeaders().
    pub fn with_reuse_vapid_headers(mut self, reuse: bool) -> Self {
        self.delivery.reuse_vapid_headers = reuse;
        self
    }

    /// Read the VAPID header reuse setting, like PHP's WebPush::getReuseVAPIDHeaders().
    pub fn reuse_vapid_headers(&self) -> bool {
        self.delivery.reuse_vapid_headers
    }

    /// Set the endpoint validation policy. Configure custom transports with the same policy.
    pub fn with_endpoint_policy(mut self, policy: EndpointPolicy) -> Self {
        self.delivery.policy = policy;
        self
    }

    /// Queue a raw payload or a payloadless push, like PHP's WebPush::queueNotification().
    pub fn queue_notification(
        &mut self,
        subscription: Subscription,
        payload: Option<&[u8]>,
        options: SendOptions,
    ) -> Result<(), WebPushError> {
        let notification = self.notification(subscription, payload, options)?;
        self.queue.push_back(notification);
        Ok(())
    }

    /// Build and queue a notification using PHP's WebPushMessage or DeclarativeWebPushMessage builder.
    pub fn queue_message(
        &mut self,
        subscription: Subscription,
        message: &MessagePayload,
    ) -> Result<(), WebPushError> {
        let payload = Zeroizing::new(message.to_json()?);
        self.queue_notification(subscription, Some(payload.as_bytes()), message.options().clone())
    }

    /// Count queued notifications, like PHP's WebPush::countPendingNotifications().
    pub fn count_pending_notifications(&self) -> usize {
        self.queue.len()
    }

    /// Send one notification immediately, like PHP's WebPush::sendOneNotification().
    pub async fn send_one_notification(
        &self,
        subscription: Subscription,
        payload: Option<&[u8]>,
        options: SendOptions,
    ) -> Result<MessageSentReport, WebPushError> {
        let notification = self.notification(subscription, payload, options)?;
        Ok(deliver(
            &self.transport,
            &self.delivery,
            notification,
            &mut HeaderCache::new(),
        )
        .await)
    }

    /// Send all queued notifications in batches, like PHP's WebPush::flush().
    ///
    /// Reports are returned in queue order. If canceled, requests already
    /// taken from the queue have an unknown delivery outcome.
    pub async fn flush(&mut self, batch_size: Option<usize>) -> Result<Vec<MessageSentReport>, WebPushError> {
        self.flush_pooled(batch_size, Some(1)).await
    }

    /// Send queued notifications with bounded concurrency, like PHP's WebPush::flushPooled().
    ///
    /// Reports are returned in completion order within each batch. If canceled,
    /// requests already taken from the queue have an unknown delivery outcome.
    pub async fn flush_pooled(
        &mut self,
        batch_size: Option<usize>,
        concurrency: Option<usize>,
    ) -> Result<Vec<MessageSentReport>, WebPushError> {
        let batch_size = batch_size
            .or(self.defaults.batch_size)
            .filter(|&size| size > 0)
            .ok_or(WebPushError::InvalidBatchOptions)?;
        let concurrency = concurrency
            .or(self.defaults.request_concurrency)
            .filter(|&size| size > 0)
            .ok_or(WebPushError::InvalidBatchOptions)?;
        let mut reports = Vec::with_capacity(self.queue.len());
        let mut cache = HeaderCache::new();
        let transport = &self.transport;
        let delivery = &self.delivery;

        while !self.queue.is_empty() {
            let notifications = std::iter::from_fn(|| self.queue.pop_front()).take(batch_size);
            let mut in_flight = stream::iter(notifications)
                .map(|notification| {
                    let endpoint = notification.subscription.endpoint().to_owned();
                    let prepared = delivery.prepare(notification, &mut cache);
                    send_prepared(transport, endpoint, prepared)
                })
                .buffer_unordered(concurrency.min(batch_size));
            while let Some(report) = in_flight.next().await {
                reports.push(report);
            }
        }
        Ok(reports)
    }

    fn notification(
        &self,
        subscription: Subscription,
        payload: Option<&[u8]>,
        options: SendOptions,
    ) -> Result<Notification, WebPushError> {
        self.delivery.policy.validate(subscription.endpoint())?;
        let options = options.over(&self.defaults);
        options.validate()?;
        let padded_payload = if let Some(payload) = payload {
            if payload.len() > MAX_PAYLOAD_LENGTH {
                return Err(WebPushError::PayloadTooLarge);
            }
            let encoding = subscription
                .content_encoding()
                .filter(|_| subscription.public_key().is_some() && subscription.auth_token().is_some())
                .ok_or(WebPushError::MissingEncryptionKeys)?;
            Some(Zeroizing::new(pad_payload(
                payload,
                self.automatic_padding.length()?,
                encoding,
            )?))
        } else {
            None
        };
        Ok(Notification {
            subscription,
            padded_payload,
            options,
        })
    }
}

async fn deliver<T: Transport>(
    transport: &T,
    delivery: &Delivery,
    notification: Notification,
    cache: &mut HeaderCache,
) -> MessageSentReport {
    let endpoint = notification.subscription.endpoint().to_owned();
    send_prepared(transport, endpoint, delivery.prepare(notification, cache)).await
}

async fn send_prepared<T: Transport>(
    transport: &T,
    endpoint: String,
    request: Result<HttpRequest, WebPushError>,
) -> MessageSentReport {
    match request {
        Ok(request) => MessageSentReport::from_response(endpoint, transport.send(request).await),
        Err(error) => MessageSentReport::preparation_failed(endpoint, error),
    }
}

impl Delivery {
    fn prepare(
        &self,
        notification: Notification,
        cache: &mut HeaderCache,
    ) -> Result<HttpRequest, WebPushError> {
        let Notification {
            subscription,
            padded_payload,
            options,
        } = notification;
        self.policy.validate(subscription.endpoint())?;
        let mut headers = BTreeMap::new();
        let mut body = Vec::new();
        if let Some(payload) = padded_payload {
            let (Some(encoding), Some(public_key), Some(auth_token)) = (
                subscription.content_encoding(),
                subscription.public_key(),
                subscription.auth_token(),
            ) else {
                return Err(WebPushError::MissingEncryptionKeys);
            };
            let encrypted = encrypt(&payload, public_key, auth_token, encoding)?;
            headers.insert("Content-Encoding".to_owned(), encoding.to_string());
            if let Some(content_type) = options.content_type {
                headers.insert("Content-Type".to_owned(), content_type);
            }
            if encoding == ContentEncoding::AesGcm {
                headers.insert(
                    "Encryption".to_owned(),
                    format!("salt={}", URL_SAFE_NO_PAD.encode(encrypted.salt)),
                );
                headers.insert(
                    "Crypto-Key".to_owned(),
                    format!("dh={}", URL_SAFE_NO_PAD.encode(encrypted.local_public_key)),
                );
            }
            body = encrypted.into_body(encoding);
        }
        headers.insert("Content-Length".to_owned(), body.len().to_string());
        if let Some(ttl) = options.ttl {
            headers.insert("TTL".to_owned(), ttl.to_string());
        }
        if let Some(urgency) = options.urgency {
            headers.insert("Urgency".to_owned(), urgency.as_str().to_owned());
        }
        if let Some(topic) = options.topic {
            headers.insert("Topic".to_owned(), topic);
        }
        if let (Some(vapid), Some(encoding)) = (&self.vapid, subscription.content_encoding()) {
            let audience = extract_audience(subscription.endpoint())?;
            let auth = self.vapid_headers(vapid, audience, encoding, cache)?;
            headers.insert("Authorization".to_owned(), auth.authorization.to_string());
            if let Some(key) = auth.crypto_key {
                headers
                    .entry("Crypto-Key".to_owned())
                    .and_modify(|existing| {
                        existing.push(';');
                        existing.push_str(&key);
                    })
                    .or_insert(key);
            }
        }
        Ok(HttpRequest {
            endpoint: subscription.endpoint().to_owned(),
            headers,
            body,
        })
    }

    fn vapid_headers(
        &self,
        vapid: &VapidConfig,
        audience: String,
        encoding: ContentEncoding,
        cache: &mut HeaderCache,
    ) -> Result<VapidHeaders, WebPushError> {
        if !self.reuse_vapid_headers {
            return vapid.vapid_headers(&audience, encoding, None);
        }
        let key = (audience, encoding, vapid.fingerprint());
        let now = unix_time()?;
        if let Some(headers) = cache.get(&key).filter(|headers| headers.expiration > now) {
            return Ok(headers.clone());
        }

        let headers = vapid.vapid_headers(&key.0, encoding, None)?;
        cache.insert(key, headers.clone());
        Ok(headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate_vapid_keys;

    #[test]
    fn vapid_cache_separates_credentials_origins_and_encodings_and_replaces_expired_headers()
    -> Result<(), WebPushError> {
        fn config(subject: &str) -> Result<VapidConfig, WebPushError> {
            let keys = generate_vapid_keys()?;
            VapidConfig::from_keys(subject, &keys.public_key, &keys.private_key)
        }

        let first = config("https://example.com")?;
        let second = config("https://example.com")?;
        let origin = "https://push.example.com";
        let encoding = ContentEncoding::Aes128Gcm;
        let key = (origin.to_owned(), encoding, first.fingerprint());
        let mut expired = first.vapid_headers(origin, encoding, None)?;
        expired.expiration = unix_time()?;
        let mut cache = HeaderCache::from([(key.clone(), expired)]);
        let delivery = Delivery {
            reuse_vapid_headers: true,
            ..Delivery::default()
        };
        let fresh = delivery.vapid_headers(&first, origin.to_owned(), encoding, &mut cache)?;
        assert!(fresh.expiration > unix_time()?);
        assert_eq!(cache[&key].expiration, fresh.expiration);
        // Keep a recognizable live cache entry so the test distinguishes cache
        // reuse from an identical, deterministic signature.
        cache.get_mut(&key).ok_or(WebPushError::InvalidJwt)?.expiration = u64::MAX;
        assert_eq!(
            delivery
                .vapid_headers(&first, origin.to_owned(), encoding, &mut cache)?
                .expiration,
            u64::MAX
        );
        delivery.vapid_headers(&second, origin.to_owned(), encoding, &mut cache)?;
        delivery.vapid_headers(&first, origin.to_owned(), ContentEncoding::AesGcm, &mut cache)?;
        delivery.vapid_headers(
            &first,
            "https://push.example.net".to_owned(),
            encoding,
            &mut cache,
        )?;
        assert_eq!(cache.len(), 4);
        Ok(())
    }
}
