use std::{collections::BTreeMap, fmt, future::Future};

/// Maximum response body size retained by the transport.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// A Web Push POST, equivalent to PHP's PSR-7 request.
pub struct HttpRequest {
    /// The push endpoint.
    pub endpoint: String,
    /// HTTP header names and values.
    pub headers: BTreeMap<String, String>,
    /// The encoded record, or an empty body for a payloadless push.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: BTreeMap<_, _> = self
            .headers
            .iter()
            .filter(|(name, _)| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "content-encoding" | "content-length" | "content-type" | "ttl" | "urgency" | "topic"
                )
            })
            .collect();
        f.debug_struct("HttpRequest")
            .field("endpoint", &crate::redact_endpoint(&self.endpoint))
            .field("headers", &headers)
            .field("body_len", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// A push service reply, equivalent to PHP's PSR-7 response.
pub struct HttpResponse {
    /// The HTTP status code.
    pub status_code: u16,
    /// The response body.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status_code", &self.status_code)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Safe transport failure reasons for PHP's MessageSentReport.
#[derive(Clone, Copy, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// The endpoint failed the transport's URL or IP policy.
    #[error("Invalid or blocked push endpoint")]
    BlockedEndpoint,
    /// The transport configuration or request format was invalid.
    #[error("Invalid transport configuration or request")]
    InvalidRequest,
    /// The request exceeded its deadline.
    #[error("request timed out")]
    Timeout,
    /// A connection to the push service could not be established.
    #[error("connection refused")]
    Connection,
    /// The push service response could not be read completely.
    #[error("unable to read push service response")]
    Response,
    /// The HTTP exchange failed.
    #[error("push request failed")]
    Request,
}

/// A replacement for the PSR-18 client used by PHP's WebPush.
///
/// For untrusted endpoints, implementations must validate every resolved address
/// before connecting and disable redirects, proxies, and automatic retries.
pub trait Transport: Sync {
    /// Send one POST and return its response or transport error.
    fn send(&self, request: HttpRequest)
    -> impl Future<Output = Result<HttpResponse, TransportError>> + Send;
}

#[cfg(feature = "reqwest")]
mod reqwest_transport {
    use std::{io, net::SocketAddr, sync::Arc, time::Duration};

    use reqwest::{
        Client,
        dns::{Addrs, Name, Resolve, Resolving},
        header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, PROXY_AUTHORIZATION},
        redirect, retry,
    };

    use super::*;
    use crate::EndpointPolicy;

    /// A reqwest-based replacement for the HTTP client used by PHP's WebPush.
    #[derive(Clone)]
    pub struct ReqwestTransport {
        client: Client,
        policy: EndpointPolicy,
    }

    impl ReqwestTransport {
        /// Make a strict transport with 30-second connect and request deadlines.
        pub fn new() -> Result<Self, TransportError> {
            Self::with_policy(EndpointPolicy::strict())
        }

        /// Make a transport using an explicit endpoint policy.
        pub fn with_policy(policy: EndpointPolicy) -> Result<Self, TransportError> {
            Self::with_timeouts(policy, Duration::from_secs(30), Duration::from_secs(30))
        }

        /// Configure connect and total request deadlines.
        pub fn with_timeouts(
            policy: EndpointPolicy,
            connect_timeout: Duration,
            request_timeout: Duration,
        ) -> Result<Self, TransportError> {
            if rustls::crypto::CryptoProvider::get_default().is_none() {
                #[allow(deprecated, reason = "use the same ring provider as the framework")]
                let _ = rustls::crypto::ring::default_provider().install_default();
            }
            let client = Client::builder()
                .dns_resolver(Arc::new(EndpointResolver(policy)))
                .no_proxy()
                .redirect(redirect::Policy::none())
                .retry(retry::never())
                .connect_timeout(connect_timeout)
                .timeout(request_timeout)
                .build()
                .map_err(|_| TransportError::InvalidRequest)?;
            Ok(Self { client, policy })
        }
    }

    struct EndpointResolver(EndpointPolicy);

    impl Resolve for EndpointResolver {
        fn resolve(&self, name: Name) -> Resolving {
            let policy = self.0;
            Box::pin(async move {
                let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
                validate_addresses(policy, &addresses)?;
                Ok(Box::new(addresses.into_iter()) as Addrs)
            })
        }
    }

    fn validate_addresses(policy: EndpointPolicy, addresses: &[SocketAddr]) -> io::Result<()> {
        if addresses.is_empty() || addresses.iter().any(|address| !policy.permits_ip(address.ip())) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked DNS resolution",
            ));
        }
        Ok(())
    }

    impl Transport for ReqwestTransport {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            let url = self
                .policy
                .validate(&request.endpoint)
                .map_err(|_| TransportError::BlockedEndpoint)?;
            let mut headers = HeaderMap::try_with_capacity(request.headers.len())
                .map_err(|_| TransportError::InvalidRequest)?;
            for (name, value) in request.headers {
                let name =
                    HeaderName::from_bytes(name.as_bytes()).map_err(|_| TransportError::InvalidRequest)?;
                let mut value = HeaderValue::from_str(&value).map_err(|_| TransportError::InvalidRequest)?;
                if name == AUTHORIZATION || name == PROXY_AUTHORIZATION || name == "crypto-key" {
                    value.set_sensitive(true);
                }
                headers.insert(name, value);
            }
            let mut response = self
                .client
                .post(url)
                .headers(headers)
                .body(request.body)
                .send()
                .await
                .map_err(|error| {
                    if error.is_timeout() {
                        TransportError::Timeout
                    } else if error.is_connect() {
                        TransportError::Connection
                    } else {
                        TransportError::Request
                    }
                })?;
            let status_code = response.status().as_u16();
            let mut body = Vec::new();
            while body.len() < MAX_RESPONSE_BYTES {
                let Some(chunk) = response.chunk().await.map_err(|error| {
                    if error.is_timeout() {
                        TransportError::Timeout
                    } else {
                        TransportError::Response
                    }
                })?
                else {
                    break;
                };
                let keep = chunk.len().min(MAX_RESPONSE_BYTES - body.len());
                body.extend_from_slice(&chunk[..keep]);
            }
            Ok(HttpResponse { status_code, body })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rejects_entire_dns_answer_when_any_address_is_blocked() -> Result<(), Box<dyn std::error::Error>> {
            let public = "8.8.8.8:0".parse()?;
            let private = "[::ffff:127.0.0.1]:0".parse()?;
            assert!(validate_addresses(EndpointPolicy::strict(), &[public, private]).is_err());
            assert!(validate_addresses(EndpointPolicy::strict(), &[]).is_err());
            validate_addresses(EndpointPolicy::strict(), &[public])?;
            validate_addresses(EndpointPolicy::allow_insecure_for_testing(), &[public, private])?;
            Ok(())
        }
    }
}

#[cfg(feature = "reqwest")]
pub use reqwest_transport::ReqwestTransport;
