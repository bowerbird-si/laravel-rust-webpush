use std::fmt;

use serde::{Serialize, Serializer, ser::SerializeStruct};

use crate::{HttpResponse, MAX_RESPONSE_BYTES, TransportError, WebPushError};

/// A safe delivery outcome, like PHP's MessageSentReport.
#[derive(Clone)]
pub struct MessageSentReport {
    endpoint: String,
    status_code: Option<u16>,
    reason: String,
    response: Option<Vec<u8>>,
}

impl MessageSentReport {
    /// Classify a transport result for the specified endpoint.
    pub fn from_response(endpoint: impl Into<String>, result: Result<HttpResponse, TransportError>) -> Self {
        let endpoint = endpoint.into();
        match result {
            Ok(HttpResponse {
                status_code,
                mut body,
            }) => {
                body.truncate(MAX_RESPONSE_BYTES);
                Self {
                    endpoint,
                    status_code: Some(status_code),
                    reason: status_reason(status_code),
                    response: Some(body),
                }
            }
            Err(error) => Self {
                endpoint,
                status_code: None,
                reason: error.to_string(),
                response: None,
            },
        }
    }

    /// Build a failure report for a notification that could not be prepared for delivery.
    ///
    /// ```
    /// use laravel_rust_webpush_core::{MessageSentReport, WebPushError};
    /// let report = MessageSentReport::preparation_failed("https://push.example.com/sub", WebPushError::InvalidSubscription);
    /// assert!(!report.is_success());
    /// ```
    pub fn preparation_failed(endpoint: impl Into<String>, error: WebPushError) -> Self {
        let endpoint = endpoint.into();
        Self {
            endpoint,
            status_code: None,
            reason: error.to_string(),
            response: None,
        }
    }

    /// Return true for a 2xx reply, like PHP's MessageSentReport::isSuccess().
    pub fn is_success(&self) -> bool {
        self.status_code.is_some_and(|code| (200..=299).contains(&code))
    }

    /// Return true for 404 or 410, like PHP's MessageSentReport::isSubscriptionExpired().
    pub fn is_subscription_expired(&self) -> bool {
        matches!(self.status_code, Some(404 | 410))
    }

    /// Return the response status when one was received.
    pub fn status_code(&self) -> Option<u16> {
        self.status_code
    }

    /// Return the push endpoint, like PHP's MessageSentReport::getEndpoint().
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Return the delivery reason, like PHP's MessageSentReport::getReason().
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Return response bytes, like PHP's MessageSentReport::getResponseContent().
    pub fn response_content(&self) -> Option<&[u8]> {
        self.response.as_deref()
    }
}

impl fmt::Debug for MessageSentReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageSentReport")
            .field("endpoint", &crate::redact_endpoint(&self.endpoint))
            .field("status_code", &self.status_code)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl Serialize for MessageSentReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut report = serializer.serialize_struct("MessageSentReport", 5)?;
        report.serialize_field("success", &self.is_success())?;
        report.serialize_field("expired", &self.is_subscription_expired())?;
        report.serialize_field("reason", self.reason())?;
        report.serialize_field("endpoint", &crate::redact_endpoint(self.endpoint()))?;
        report.serialize_field("status_code", &self.status_code)?;
        report.end()
    }
}

fn status_reason(status: u16) -> String {
    let reason = match status {
        200..=299 => "OK",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => return format!("Push service responded with status code {status}"),
    };
    reason.to_owned()
}
