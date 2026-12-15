//! An application-scoped substitute for mocking PHP's WebPush client.

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::{Arc, Mutex},
};

use laravel::config::app::Environment;
use laravel_rust_webpush_core::{HttpResponse, TransportError, redact_endpoint};

use crate::{MessagePayload, StoredSubscription, WebPush};

/// Install an HTTP-free sender in an application with APP_ENV=testing.
///
/// ```no_run
/// # async fn example() -> laravel::Result<()> {
/// let fake = laravel_rust_webpush::testing::fake().await?;
/// fake.assert_nothing_sent();
/// # Ok(())
/// # }
/// ```
pub async fn fake() -> laravel::Result<WebPushFake> {
    if !matches!(laravel::config().app.env, Environment::Testing) {
        return Err(laravel::Error::msg("the Web Push fake requires APP_ENV=testing"));
    }
    Ok(laravel::resolve::<WebPush>().await?.install_fake())
}

/// Recorded PHP WebPushChannel send.
#[derive(Clone, Debug)]
pub struct SentPush {
    /// The original routed subscription.
    pub subscription: StoredSubscription,
    /// The notification message.
    pub message: MessagePayload,
    /// The scripted response status.
    pub status_code: u16,
}

#[derive(Default)]
struct Record {
    statuses: HashMap<String, u16>,
    sent: Vec<SentPush>,
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let statuses: BTreeMap<_, _> = self
            .statuses
            .iter()
            .map(|(endpoint, status)| (redact_endpoint(endpoint), *status))
            .collect();
        f.debug_struct("Record")
            .field("statuses", &statuses)
            .field("sent", &self.sent)
            .finish()
    }
}

/// A fake transport for PHP-style WebPush delivery tests. It exercises report
/// handling and expiry cleanup with scripted responses.
#[derive(Clone, Debug, Default)]
pub struct WebPushFake(Arc<Mutex<Record>>);

impl WebPushFake {
    /// Script the response for an endpoint. Unscripted endpoints return 201.
    pub fn respond_with(&self, endpoint: impl Into<String>, status_code: u16) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .statuses
            .insert(endpoint.into(), status_code);
    }

    /// Read the recorded sends in route order.
    pub fn sent(&self) -> Vec<SentPush> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sent
            .clone()
    }

    /// Assert that a recorded send matches the predicate.
    pub fn assert_sent(&self, matches: impl FnMut(&SentPush) -> bool) {
        assert!(self.sent().iter().any(matches), "no matching Web Push send");
    }

    /// Assert the number of attempts across all subscriptions.
    pub fn assert_sent_times(&self, count: usize) {
        assert_eq!(self.sent().len(), count);
    }

    /// Assert that the sender received no attempts.
    pub fn assert_nothing_sent(&self) {
        self.assert_sent_times(0);
    }

    pub(crate) fn respond(&self, endpoint: &str) -> Result<HttpResponse, TransportError> {
        let record = self.0.lock().map_err(|_| TransportError::Request)?;
        Ok(HttpResponse {
            status_code: record.statuses.get(endpoint).copied().unwrap_or(201),
            body: Vec::new(),
        })
    }

    pub(crate) fn record(
        &self,
        subscription: &StoredSubscription,
        message: &MessagePayload,
        status_code: u16,
    ) -> laravel::Result<()> {
        self.0
            .lock()
            .map_err(|_| laravel::Error::msg("Web Push fake lock failed"))?
            .sent
            .push(SentPush {
                subscription: subscription.clone(),
                message: message.clone(),
                status_code,
            });
        Ok(())
    }
}
