use laravel::event::Event;

use crate::{MessagePayload, MessageSentReport, StoredSubscription};

/// PHP's NotificationSent event for a successful push service response.
#[derive(Debug, Clone, Event)]
pub struct NotificationSent {
    /// The delivery outcome.
    pub report: MessageSentReport,
    /// The targeted subscription.
    pub subscription: StoredSubscription,
    /// The notification message.
    pub message: MessagePayload,
}

/// PHP's NotificationFailed event for a refused or undeliverable push.
#[derive(Debug, Clone, Event)]
pub struct NotificationFailed {
    /// The delivery outcome, including whether the subscription expired.
    pub report: MessageSentReport,
    /// The targeted subscription.
    pub subscription: StoredSubscription,
    /// The notification message.
    pub message: MessagePayload,
}
