use std::net::IpAddr;

use url::{Host, Url};

use crate::WebPushError;

/// Maximum length of a push endpoint in ASCII bytes.
pub const ENDPOINT_MAX_LENGTH: usize = 1024;

/// Policy for push endpoints and the addresses the built-in transport resolves.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EndpointPolicy {
    allow_insecure: bool,
}

impl EndpointPolicy {
    /// Require HTTPS and globally reachable IP addresses.
    pub const fn strict() -> Self {
        Self {
            allow_insecure: false,
        }
    }

    /// Allow HTTP and private IP addresses for local mock servers.
    pub const fn allow_insecure_for_testing() -> Self {
        Self { allow_insecure: true }
    }

    /// Parse and validate a push endpoint, including any literal IP address.
    ///
    /// ```
    /// use laravel_rust_webpush_core::EndpointPolicy;
    /// assert!(EndpointPolicy::strict().validate("https://127.0.0.1/push").is_err());
    /// ```
    pub fn validate(self, endpoint: &str) -> Result<Url, WebPushError> {
        let url = parse_http_url(endpoint)?;
        let blocked = match url.host() {
            Some(Host::Ipv4(ip)) => !self.permits_ip(ip.into()),
            Some(Host::Ipv6(ip)) => !self.permits_ip(ip.into()),
            _ => false,
        };
        if (!self.allow_insecure && url.scheme() != "https") || blocked {
            return Err(WebPushError::InvalidEndpoint);
        }
        Ok(url)
    }

    /// Test an IP address using the same policy as the built-in DNS resolver.
    pub fn permits_ip(self, address: IpAddr) -> bool {
        self.allow_insecure || !is_blocked_ip(address)
    }
}

fn parse_http_url(value: &str) -> Result<Url, WebPushError> {
    if value.len() > ENDPOINT_MAX_LENGTH
        || !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || matches!(byte, b' ' | b'\\'))
    {
        return Err(WebPushError::InvalidEndpoint);
    }

    let (_, after_scheme) = value.split_once("://").ok_or(WebPushError::InvalidEndpoint)?;
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(WebPushError::InvalidEndpoint);
    }
    let url = Url::parse(value).map_err(|_| WebPushError::InvalidEndpoint)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(WebPushError::InvalidEndpoint);
    }
    Ok(url)
}

/// Extract the VAPID audience (RFC 8292 origin) from an HTTP or HTTPS URL.
///
/// ```
/// use laravel_rust_webpush_core::extract_audience;
/// assert_eq!(extract_audience("https://push.example.com:443/sub")?, "https://push.example.com");
/// # Ok::<(), laravel_rust_webpush_core::WebPushError>(())
/// ```
pub fn extract_audience(endpoint: &str) -> Result<String, WebPushError> {
    Ok(parse_http_url(endpoint)?.origin().ascii_serialization())
}

/// Remove the capability path, query, and other non-origin data from a push URL.
///
/// ```
/// use laravel_rust_webpush_core::redact_endpoint;
/// assert_eq!(redact_endpoint("https://push.example.com:8443/sub?key=secret"),
///     "https://push.example.com:8443/[REDACTED]");
/// ```
pub fn redact_endpoint(endpoint: &str) -> String {
    match extract_audience(endpoint) {
        Ok(origin) => format!("{origin}/[REDACTED]"),
        Err(_) => "[REDACTED]".to_owned(),
    }
}

/// Identify private, local, multicast, and special-purpose IP ranges.
pub fn is_blocked_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            matches!(
                ip.octets(),
                [0 | 10 | 127 | 224..=255, ..]
                    | [100, 64..=127, ..]
                    | [169, 254, ..]
                    | [172, 16..=31, ..]
                    | [192, 0, 0 | 2, _]
                    | [192, 88, 99, _]
                    | [192, 168, ..]
                    | [198, 18 | 19, ..]
                    | [198, 51, 100, _]
                    | [203, 0, 113, _]
            )
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_blocked_ip(mapped.into());
            }
            let [first, second, ..] = ip.segments();
            // Exclude special-purpose allocations, documentation and 6to4 from global unicast.
            !(0x2000..=0x3fff).contains(&first)
                || matches!(
                    (first, second),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}
