use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::{MAX_COMPATIBILITY_PAYLOAD_LENGTH, MAX_PAYLOAD_LENGTH, WebPushError};

/// PHP's Minishlink WebPush ContentEncoding enum.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ContentEncoding {
    /// RFC 8291.
    Aes128Gcm,
    /// Legacy Web Push encryption.
    AesGcm,
}

impl ContentEncoding {
    /// Returns the HTTP Content-Encoding value, like PHP's enum value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes128gcm",
            Self::AesGcm => "aesgcm",
        }
    }
}

impl fmt::Display for ContentEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ContentEncoding {
    type Err = WebPushError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "aes128gcm" => Ok(Self::Aes128Gcm),
            "aesgcm" => Ok(Self::AesGcm),
            _ => Err(WebPushError::InvalidEncoding),
        }
    }
}

/// RFC 8030 urgency, as accepted by PHP's WebPush::setDefaultOptions().
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Urgency {
    /// The lowest delivery priority.
    VeryLow,
    /// Low delivery priority.
    Low,
    /// Normal delivery priority.
    Normal,
    /// High delivery priority.
    High,
}

impl Urgency {
    /// Returns the HTTP Urgency header value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VeryLow => "very-low",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
        }
    }
}

/// Padding as accepted by PHP's WebPush::setAutomaticPadding().
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum AutomaticPadding {
    /// Use the compatibility padding length.
    #[default]
    Enabled,
    /// Apply only the padding required by the content coding.
    Disabled,
    /// Pad to the specified target, up to 4078 bytes.
    Custom(usize),
}

impl AutomaticPadding {
    /// Return the padding target, like PHP's WebPush::getAutomaticPadding().
    pub fn length(self) -> Result<usize, WebPushError> {
        match self {
            Self::Enabled => Ok(MAX_COMPATIBILITY_PAYLOAD_LENGTH),
            Self::Disabled => Ok(0),
            Self::Custom(length) if length <= MAX_PAYLOAD_LENGTH => Ok(length),
            Self::Custom(_) => Err(WebPushError::PaddingTooLarge),
        }
    }
}
