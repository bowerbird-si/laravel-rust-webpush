use laravel::notification;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    MAX_PAYLOAD_LENGTH, MessagePayload, MessageSentReport, NotificationFailed, NotificationSent, StoreFuture,
    StoredSubscription, SubscriptionStore, WebPush, WebPushError,
};

/// Routes PHP WebPushChannel notifications to one or more subscriptions.
///
/// ```
/// use laravel_rust_webpush::{PushSubscriptions, StoredSubscription};
/// let route = PushSubscriptions::from(StoredSubscription::default());
/// assert_eq!(route.subscriptions().len(), 1);
/// ```
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct PushSubscriptions(Vec<StoredSubscription>);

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
                if report.is_subscription_expired() {
                    store.delete_by_endpoint(&subscription.endpoint).await?;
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
