use std::{
    future::Future,
    path::Path,
    pin::Pin,
    sync::{Arc, OnceLock},
    time::Duration,
};

use laravel_rust_webpush_core::{HttpRequest, HttpResponse, ReqwestTransport, Transport, TransportError};

use crate::{
    AutomaticPadding, DefaultReportHandler, EndpointPolicy, MessagePayload, MessageSentReport, ReportHandler,
    StoredSubscription, SubscriptionStore, VapidConfig, WebPushClient, WebPushConfig, WebPushError,
    channel::checked_payload, testing::WebPushFake,
};

type ResponseFuture<'a> = Pin<Box<dyn Future<Output = Result<HttpResponse, TransportError>> + Send + 'a>>;

trait SharedTransport: Send + Sync {
    fn send(&self, request: HttpRequest) -> ResponseFuture<'_>;
}

impl<T: Transport + Send> SharedTransport for T {
    fn send(&self, request: HttpRequest) -> ResponseFuture<'_> {
        Box::pin(Transport::send(self, request))
    }
}

struct TransportRef<'a> {
    transport: &'a dyn SharedTransport,
    fake: Option<&'a WebPushFake>,
}

impl Transport for TransportRef<'_> {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        match self.fake {
            Some(fake) => fake.respond(&request.endpoint),
            None => self.transport.send(request).await,
        }
    }
}

/// Application-scoped sender equivalent to PHP's shared Minishlink WebPush service.
///
/// Each send owns its batch, so concurrent calls cannot consume each other's queue.
pub struct WebPush {
    transport: Arc<dyn SharedTransport>,
    store: Arc<dyn SubscriptionStore>,
    handler: Arc<dyn ReportHandler>,
    vapid: Option<VapidConfig>,
    padding: AutomaticPadding,
    fake: OnceLock<WebPushFake>,
}

impl WebPush {
    /// Build PHP's WebPush sender with strict endpoints and configured timeouts.
    pub fn from_config(
        config: &WebPushConfig,
        app_url: Option<&str>,
        base_path: Option<&Path>,
        store: Arc<dyn SubscriptionStore>,
    ) -> laravel::Result<Self> {
        config.validate_settings()?;
        let vapid = config.resolve_vapid(app_url, base_path)?;
        let timeout = Duration::from_secs(config.timeout);
        let transport = ReqwestTransport::with_timeouts(EndpointPolicy::strict(), timeout, timeout)?;
        Ok(Self {
            transport: Arc::new(transport),
            store,
            handler: Arc::new(DefaultReportHandler),
            vapid,
            padding: config.automatic_padding,
            fake: OnceLock::new(),
        })
    }

    /// Replace the HTTP client used by PHP's WebPush, for example to test delivery.
    /// Custom transports must enforce the core Transport security contract in production.
    pub fn with_transport(mut self, transport: impl Transport + Send + 'static) -> Self {
        self.transport = Arc::new(transport);
        self
    }

    /// Replace PHP's default ReportHandler.
    pub fn with_report_handler(mut self, handler: Arc<dyn ReportHandler>) -> Self {
        self.handler = handler;
        self
    }

    /// Send a batch as PHP's WebPushChannel does and return the reports in route order.
    pub async fn send_to_subscriptions(
        &self,
        subscriptions: &[StoredSubscription],
        message: &MessagePayload,
    ) -> laravel::Result<Vec<MessageSentReport>> {
        if subscriptions.is_empty() {
            return Ok(Vec::new());
        }

        let payload = checked_payload(message)?;
        let fake = self.fake.get();
        let mut client = WebPushClient::new(TransportRef {
            transport: self.transport.as_ref(),
            fake,
        })
        .with_reuse_vapid_headers(true)
        .with_automatic_padding(self.padding)?;
        if let Some(vapid) = &self.vapid {
            client = client.with_vapid(vapid.clone());
        }

        enum Slot {
            Queued(StoredSubscription),
            Failed(StoredSubscription, MessageSentReport),
        }

        let mut slots = Vec::with_capacity(subscriptions.len());
        for routed in subscriptions {
            let current = if routed.is_persisted() {
                self.store
                    .find_by_endpoint(&routed.endpoint)
                    .await?
                    .filter(|row| row.matches_revision(routed))
            } else {
                Some(routed.clone())
            };
            let subscription = current.as_ref().unwrap_or(routed);
            let queued = match &current {
                Some(active) => active.to_core_subscription().and_then(|core| {
                    client.queue_notification(core, Some(payload.as_bytes()), message.options().clone())
                }),
                None => Err(WebPushError::StaleSubscription),
            };
            match queued {
                Ok(()) => slots.push(Slot::Queued(subscription.clone())),
                Err(error) => slots.push(Slot::Failed(
                    subscription.clone(),
                    MessageSentReport::preparation_failed(&subscription.endpoint, error),
                )),
            }
        }

        let mut flushed = client.flush(None).await?.into_iter();
        let mut reports = Vec::with_capacity(slots.len());
        let mut result = Ok(());
        for slot in slots {
            let (subscription, report) = match slot {
                Slot::Queued(subscription) => {
                    let report = flushed.next().unwrap_or_else(|| {
                        MessageSentReport::from_response(&subscription.endpoint, Err(TransportError::Request))
                    });
                    (subscription, report)
                }
                Slot::Failed(subscription, report) => (subscription, report),
            };
            if let (Some(fake), Some(status_code)) = (fake, report.status_code()) {
                result = result.and(fake.record(&subscription, message, status_code));
            }
            let handled = self
                .handler
                .handle_report(self.store.as_ref(), &report, &subscription, message)
                .await;
            result = result.and(handled);
            reports.push(report);
        }
        result?;
        Ok(reports)
    }

    pub(crate) fn install_fake(&self) -> WebPushFake {
        self.fake.get_or_init(WebPushFake::default).clone()
    }
}
