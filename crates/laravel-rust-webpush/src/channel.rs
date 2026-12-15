use laravel::notification;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};
use zeroize::Zeroizing;

use crate::{
    MAX_PAYLOAD_LENGTH, MessagePayload, MessageSentReport, NotificationFailed, NotificationSent, StoreFuture,
    StoredSubscription, SubscriptionStore, WebPush, WebPushError,
};

/// Routes PHP WebPushChannel notifications to one or more subscriptions.
///
/// Serialize persisted routes inside an application scope with an `APP_KEY`.
/// The worker decrypts the endpoint and loads credentials from the store.
///
/// ```
/// use laravel_rust_webpush::{PushSubscriptions, StoredSubscription};
/// let route = PushSubscriptions::from(StoredSubscription::default());
/// assert_eq!(route.subscriptions().len(), 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct PushSubscriptions(Vec<StoredSubscription>);

// The worker needs the exact endpoint for its lookup, but the queue record
// must not expose a capability URL. The application key protects that field.
#[derive(Serialize, Deserialize)]
struct RouteReference<'a> {
    id: Option<i64>,
    generation: Option<i64>,
    subscribable_type: std::borrow::Cow<'a, str>,
    subscribable_id: std::borrow::Cow<'a, str>,
    endpoint: String,
}

impl Serialize for PushSubscriptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.0.is_empty() && laravel::context::Context::current().is_none() {
            return Err(serde::ser::Error::custom(
                "push routes require an application scope",
            ));
        }
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for subscription in &self.0 {
            let endpoint = laravel::crypt::encrypt_string(&subscription.endpoint)
                .map_err(|_| serde::ser::Error::custom("unable to encrypt push route endpoint"))?;
            sequence.serialize_element(&RouteReference {
                id: subscription.id,
                generation: subscription.generation,
                subscribable_type: subscription.subscribable_type.as_str().into(),
                subscribable_id: subscription.subscribable_id.as_str().into(),
                endpoint,
            })?;
        }
        sequence.end()
    }
}

impl<'de> Deserialize<'de> for PushSubscriptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let routes = Vec::<RouteReference<'_>>::deserialize(deserializer)?;
        if !routes.is_empty() && laravel::context::Context::current().is_none() {
            return Err(serde::de::Error::custom(
                "push routes require an application scope",
            ));
        }
        routes
            .into_iter()
            .map(|route| {
                let endpoint = laravel::crypt::decrypt_string(&route.endpoint)
                    .map_err(|_| serde::de::Error::custom("unable to decrypt push route endpoint"))?;
                Ok(StoredSubscription {
                    id: route.id,
                    generation: route.generation,
                    subscribable_type: route.subscribable_type.into_owned(),
                    subscribable_id: route.subscribable_id.into_owned(),
                    endpoint,
                    ..StoredSubscription::default()
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }
}

impl PushSubscriptions {
    /// Read the PHP pushSubscriptions relation supplied to the channel.
    pub fn subscriptions(&self) -> &[StoredSubscription] {
        &self.0
    }
}

impl From<StoredSubscription> for PushSubscriptions {
    fn from(subscription: StoredSubscription) -> Self {
        Self(vec![subscription])
    }
}

impl From<Vec<StoredSubscription>> for PushSubscriptions {
    fn from(subscriptions: Vec<StoredSubscription>) -> Self {
        Self(subscriptions)
    }
}

/// Customizes PHP ReportHandler behavior for each delivery.
pub trait ReportHandler: Send + Sync {
    /// Handle one outcome with its original subscription and message.
    fn handle_report<'a>(
        &'a self,
        store: &'a dyn SubscriptionStore,
        report: &'a MessageSentReport,
        subscription: &'a StoredSubscription,
        message: &'a MessagePayload,
    ) -> StoreFuture<'a, ()>;
}

/// PHP's ReportHandler, deleting expired endpoints before publishing failure events.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultReportHandler;

impl ReportHandler for DefaultReportHandler {
    fn handle_report<'a>(
        &'a self,
        store: &'a dyn SubscriptionStore,
        report: &'a MessageSentReport,
        subscription: &'a StoredSubscription,
        message: &'a MessagePayload,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            if report.is_success() {
                NotificationSent {
                    report: report.clone(),
                    subscription: subscription.clone(),
                    message: message.clone(),
                }
                .dispatch()
                .await?;
            } else {
                if report.is_subscription_expired() && subscription.is_persisted() {
                    store.delete_if_matches(subscription).await?;
                }
                NotificationFailed {
                    report: report.clone(),
                    subscription: subscription.clone(),
                    message: message.clone(),
                }
                .dispatch()
                .await?;
            }
            Ok(())
        })
    }
}

/// Laravel's typed channel corresponding to PHP's WebPushChannel.
#[derive(Debug, Clone, Copy)]
pub struct WebPushChannel;

#[notification::channel(name = "webpush")]
impl WebPushChannel {
    async fn send(subscriptions: PushSubscriptions, message: MessagePayload) -> laravel::Result<()> {
        if subscriptions.0.is_empty() {
            return Ok(());
        }
        laravel::resolve::<WebPush>()
            .await?
            .send_to_subscriptions(&subscriptions.0, &message)
            .await?;
        Ok(())
    }

    fn check(message: &MessagePayload) -> laravel::Result<()> {
        checked_payload(message)?;
        Ok(())
    }
}

pub(crate) fn checked_payload(message: &MessagePayload) -> Result<Zeroizing<String>, WebPushError> {
    message.options().validate()?;
    let payload = Zeroizing::new(message.to_json()?);
    if payload.len() > MAX_PAYLOAD_LENGTH {
        return Err(WebPushError::PayloadTooLarge);
    }
    Ok(payload)
}
