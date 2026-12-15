use std::{
    convert::Infallible,
    fmt,
    path::{Path, PathBuf},
    str::FromStr,
};

use laravel::config::{Env, Section};
use zeroize::Zeroizing;

use crate::{AutomaticPadding, VapidConfig};

/// Redacted value of PHP's `webpush.vapid.private_key`.
#[derive(Clone)]
pub struct SecretValue(Zeroizing<String>);

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl FromStr for SecretValue {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(value.to_owned().into())
    }
}

/// Environment-backed settings corresponding to PHP's `config/webpush.php`.
///
/// ```
/// use laravel_rust_webpush::WebPushConfig;
/// assert_eq!(WebPushConfig::default().timeout, 30);
/// ```
#[derive(Clone, Section)]
#[non_exhaustive]
pub struct WebPushConfig {
    /// VAPID contact URI (`VAPID_SUBJECT`), falling back to `APP_URL`.
    #[env("VAPID_SUBJECT")]
    pub vapid_subject: Option<String>,
    /// Base64url public key (`VAPID_PUBLIC_KEY`).
    #[env("VAPID_PUBLIC_KEY")]
    pub vapid_public_key: Option<String>,
    /// Base64url private key (`VAPID_PRIVATE_KEY`).
    #[env("VAPID_PRIVATE_KEY")]
    pub vapid_private_key: Option<SecretValue>,
    /// PEM file (`VAPID_PEM_FILE`), taking precedence over separate keys.
    #[env("VAPID_PEM_FILE")]
    pub vapid_pem_file: Option<PathBuf>,
    /// Table used by PHP's `PushSubscription` model.
    #[env("WEBPUSH_DB_TABLE", default = "push_subscriptions".into())]
    pub table_name: String,
    /// Optional Laravel database connection for subscriptions.
    #[env("WEBPUSH_DB_CONNECTION")]
    pub database_connection: Option<String>,
    /// Compatibility padding or an explicit byte count.
    #[env(with = read_padding)]
    pub automatic_padding: AutomaticPadding,
    /// Connect and request timeout in seconds.
    #[env("WEBPUSH_TIMEOUT", default = 30)]
    pub timeout: u64,
}

fn read_padding(env: &Env) -> Option<AutomaticPadding> {
    env.get::<String>("WEBPUSH_AUTOMATIC_PADDING").map(|value| {
        match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => AutomaticPadding::Enabled,
            "false" | "0" => AutomaticPadding::Disabled,
            number => AutomaticPadding::Custom(number.parse().unwrap_or(usize::MAX)),
        }
    })
}

impl fmt::Debug for WebPushConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebPushConfig")
            .field("vapid_subject", &self.vapid_subject)
            .field("vapid_public_key", &self.vapid_public_key)
            .field("vapid_private_key", &self.vapid_private_key)
            .field(
                "vapid_pem_file",
                &self.vapid_pem_file.as_ref().map(|_| "[REDACTED]"),
            )
            .field("table_name", &self.table_name)
            .field("database_connection", &self.database_connection)
            .field("automatic_padding", &self.automatic_padding)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Invalid PHP Web Push package settings. Credential values are redacted.
#[derive(Clone, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The table must be a plain SQL identifier.
    #[error("WEBPUSH_DB_TABLE must be a SQL identifier")]
    TableName,
    /// The timeout must be positive.
    #[error("WEBPUSH_TIMEOUT must be positive")]
    Timeout,
    /// The padding must be a boolean or a supported byte count.
    #[error("WEBPUSH_AUTOMATIC_PADDING must be a boolean or an integer from 0 to 4078")]
    Padding,
    /// Only one of the two separate keys was supplied.
    #[error("VAPID requires both public and private keys or a PEM file")]
    PartialVapid,
    /// The subject or credentials failed core validation.
    #[error("invalid VAPID subject or credentials")]
    InvalidVapid,
    /// Production requires credentials.
    #[error("VAPID credentials are required in production")]
    MissingVapid,
}

impl WebPushConfig {
    /// Validate PHP package settings. An omitted subject is checked against the
    /// application URL during provider boot.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_settings()?;
        self.resolve_vapid(Some("https://localhost"), None)?;
        Ok(())
    }

    pub(crate) fn validate_settings(&self) -> Result<(), ConfigError> {
        let mut bytes = self.table_name.bytes();
        if !bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(ConfigError::TableName);
        }
        if self.timeout == 0 {
            return Err(ConfigError::Timeout);
        }
        self.automatic_padding
            .length()
            .map_err(|_| ConfigError::Padding)?;
        Ok(())
    }

    /// Resolve PHP's VAPID settings against the application URL and base path.
    /// Returns `None` if no credentials were supplied.
    pub fn resolve_vapid(
        &self,
        app_url: Option<&str>,
        base_path: Option<&Path>,
    ) -> Result<Option<VapidConfig>, ConfigError> {
        let public = self.vapid_public_key.as_deref().filter(|value| !value.is_empty());
        let private = self
            .vapid_private_key
            .as_ref()
            .map(|value| value.0.as_str())
            .filter(|value| !value.is_empty());
        let pem = self
            .vapid_pem_file
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty());
        let subject = self
            .vapid_subject
            .as_deref()
            .filter(|value| !value.is_empty())
            .or(app_url)
            .unwrap_or_default();
        let vapid = match (pem, public, private) {
            (Some(path), _, _) => {
                let path = match base_path {
                    Some(base) if path.as_os_str().as_encoded_bytes().starts_with(b"storage") => {
                        base.join(path)
                    }
                    _ => path.to_path_buf(),
                };
                VapidConfig::from_pem_file(subject, path)
            }
            (None, Some(public), Some(private)) => VapidConfig::from_keys(subject, public, private),
            (None, None, None) => return Ok(None),
            _ => return Err(ConfigError::PartialVapid),
        };
        vapid.map(Some).map_err(|_| ConfigError::InvalidVapid)
    }
}
