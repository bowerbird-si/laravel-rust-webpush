use std::{
    fmt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::{
    SecretKey,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Signer, Verifier},
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    ContentEncoding, WebPushError,
    encryption::{decode_base64, decode_public_key, random_secret, serialize_public_key},
    extract_audience,
};

const MAX_HEADER_LIFETIME: u64 = 43_200;
const JWT_HEADER: &str = "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9";

/// The validated keypair from PHP's VAPID::validate().
#[derive(Clone)]
pub struct VapidKeyPair {
    public_key: [u8; 65],
    private_key: SecretKey,
}

impl VapidKeyPair {
    /// Return the uncompressed public key for browser subscriptions.
    pub fn public_key(&self) -> &[u8; 65] {
        &self.public_key
    }

    /// Export the private scalar in a buffer that is zeroized on drop.
    pub fn private_key(&self) -> Zeroizing<[u8; 32]> {
        let mut bytes = Zeroizing::new([0; 32]);
        let scalar = Zeroizing::new(self.private_key.to_bytes());
        bytes.copy_from_slice(&scalar[..]);
        bytes
    }
}

impl fmt::Debug for VapidKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidKeyPair")
            .field("public_key", &URL_SAFE_NO_PAD.encode(self.public_key))
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Validated credentials for PHP's VAPID::getVapidHeaders().
#[derive(Clone, Debug)]
pub struct VapidConfig {
    subject: String,
    key_pair: VapidKeyPair,
}

impl VapidConfig {
    /// Validate the contact URI and match the supplied keys, like PHP's VAPID::validate().
    pub fn from_keys(subject: &str, public_key: &str, private_key: &str) -> Result<Self, WebPushError> {
        validate_subject(subject)?;
        let public = decode_public_key(public_key)?;
        let private = decode_base64(private_key).map_err(|_| WebPushError::InvalidPrivateKey)?;
        if private.len() != 32 {
            return Err(WebPushError::InvalidPrivateKey);
        }
        let private = SecretKey::from_slice(&private).map_err(|_| WebPushError::InvalidPrivateKey)?;
        if public != private.public_key() {
            return Err(WebPushError::MismatchedKeys);
        }
        Ok(Self::with_key(subject, private))
    }

    /// Load a SEC1 or PKCS#8 private key, like PHP's VAPID::validate() with a PEM.
    pub fn from_pem(subject: &str, pem: &str) -> Result<Self, WebPushError> {
        validate_subject(subject)?;
        let private = SecretKey::from_pem(pem.trim()).map_err(|_| WebPushError::InvalidPem)?;
        Ok(Self::with_key(subject, private))
    }

    /// Read a private key file, like PHP's VAPID::validate() with pemFile.
    pub fn from_pem_file(subject: &str, path: impl AsRef<Path>) -> Result<Self, WebPushError> {
        let contents = Zeroizing::new(std::fs::read(path).map_err(|_| WebPushError::InvalidPem)?);
        let pem = std::str::from_utf8(&contents).map_err(|_| WebPushError::InvalidPem)?;
        Self::from_pem(subject, pem)
    }

    fn with_key(subject: &str, private_key: SecretKey) -> Self {
        Self {
            subject: subject.to_owned(),
            key_pair: VapidKeyPair {
                public_key: serialize_public_key(&private_key.public_key()),
                private_key,
            },
        }
    }

    /// Return the validated VAPID contact URI.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Return the validated VAPID keypair.
    pub fn key_pair(&self) -> &VapidKeyPair {
        &self.key_pair
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let private = self.key_pair.private_key();
        let mut hash = Sha256::new();
        hash.update(self.subject.as_bytes());
        hash.update(self.key_pair.public_key);
        hash.update(&private[..]);
        hash.finalize().into()
    }

    /// Sign VAPID headers with PHP's twelve-hour expiration default and cap.
    pub fn vapid_headers(
        &self,
        audience: &str,
        encoding: ContentEncoding,
        expiration: Option<u64>,
    ) -> Result<VapidHeaders, WebPushError> {
        self.sign_headers(audience, encoding, expiration, unix_time()?)
    }

    /// Sign VAPID headers with a fixed Unix timestamp for conformance tests.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn vapid_headers_at(
        &self,
        audience: &str,
        encoding: ContentEncoding,
        expiration: Option<u64>,
        now: u64,
    ) -> Result<VapidHeaders, WebPushError> {
        self.sign_headers(audience, encoding, expiration, now)
    }

    fn sign_headers(
        &self,
        audience: &str,
        encoding: ContentEncoding,
        expiration: Option<u64>,
        now: u64,
    ) -> Result<VapidHeaders, WebPushError> {
        validate_audience(audience)?;
        let limit = now.saturating_add(MAX_HEADER_LIFETIME);
        let exp = expiration.unwrap_or(limit).min(limit);
        if exp <= now {
            return Err(WebPushError::InvalidExpiration);
        }
        let claims = BorrowedClaims {
            aud: audience,
            exp,
            sub: &self.subject,
        };
        let payload = serde_json::to_vec(&claims).map_err(|_| WebPushError::InvalidJwt)?;
        let mut token = Zeroizing::new(format!("{JWT_HEADER}.{}", URL_SAFE_NO_PAD.encode(payload)));
        let signing_key = SigningKey::from(&self.key_pair.private_key);
        let signature: Signature = signing_key
            .try_sign(token.as_bytes())
            .map_err(|_| WebPushError::Cryptography)?;
        token.push('.');
        URL_SAFE_NO_PAD.encode_string(signature.to_bytes(), &mut token);
        let public = URL_SAFE_NO_PAD.encode(self.key_pair.public_key);
        let (authorization, crypto_key) = match encoding {
            ContentEncoding::Aes128Gcm => (format!("vapid t={}, k={public}", token.as_str()), None),
            ContentEncoding::AesGcm => (
                format!("WebPush {}", token.as_str()),
                Some(format!("p256ecdsa={public}")),
            ),
        };
        Ok(VapidHeaders {
            authorization: Zeroizing::new(authorization),
            crypto_key,
            expiration: exp,
        })
    }
}

pub(crate) fn unix_time() -> Result<u64, WebPushError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| WebPushError::InvalidExpiration)
}

fn validate_subject(subject: &str) -> Result<(), WebPushError> {
    if subject.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(WebPushError::InvalidSubject);
    }
    let url = Url::parse(subject).map_err(|_| WebPushError::InvalidSubject)?;
    let valid = match url.scheme() {
        "mailto" => {
            url.cannot_be_a_base()
                && url.fragment().is_none()
                && url.path().split(',').all(|address| {
                    address.rsplit_once('@').is_some_and(|(local, domain)| {
                        !local.is_empty()
                            && !domain.is_empty()
                            && !domain.contains(['/', '@', ':'])
                            && !address.to_ascii_lowercase().contains("%0d")
                            && !address.to_ascii_lowercase().contains("%0a")
                    })
                })
        }
        "https" => extract_audience(subject).is_ok(),
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(WebPushError::InvalidSubject)
    }
}

fn validate_audience(audience: &str) -> Result<(), WebPushError> {
    if extract_audience(audience).is_ok_and(|origin| audience == origin) {
        Ok(())
    } else {
        Err(WebPushError::InvalidAudience)
    }
}

/// Browser-ready credentials from PHP's VAPID::createVapidKeys().
pub struct GeneratedVapidKeys {
    /// Unpadded base64url public key.
    pub public_key: String,
    /// Unpadded base64url private scalar, zeroized on drop.
    pub private_key: Zeroizing<String>,
}

impl fmt::Debug for GeneratedVapidKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedVapidKeys")
            .field("public_key", &self.public_key)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Generate a P-256 keypair with OS randomness, like PHP's VAPID::createVapidKeys().
pub fn generate_vapid_keys() -> Result<GeneratedVapidKeys, WebPushError> {
    let secret = random_secret()?;
    let private = Zeroizing::new(secret.to_bytes());
    Ok(GeneratedVapidKeys {
        public_key: URL_SAFE_NO_PAD.encode(serialize_public_key(&secret.public_key())),
        private_key: Zeroizing::new(URL_SAFE_NO_PAD.encode(&private[..])),
    })
}

/// HTTP headers produced by PHP's VAPID::getVapidHeaders().
#[derive(Clone)]
pub struct VapidHeaders {
    /// The Authorization header containing the signed JWT.
    pub authorization: Zeroizing<String>,
    /// The legacy Crypto-Key header value, when applicable.
    pub crypto_key: Option<String>,
    /// The expiration timestamp in Unix seconds.
    pub expiration: u64,
}

impl fmt::Debug for VapidHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidHeaders")
            .field("authorization", &"[REDACTED]")
            .field("expiration", &self.expiration)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct BorrowedClaims<'a> {
    aud: &'a str,
    exp: u64,
    sub: &'a str,
}

/// The verified claims of an RFC 8292 JWT.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VapidClaims {
    /// The push service origin.
    pub aud: String,
    /// The expiration timestamp in Unix seconds.
    pub exp: u64,
    /// The application server's optional contact URI.
    pub sub: Option<String>,
}

/// Verify an RFC 8292 ES256 signature and decode its claims.
///
/// This works with historical vectors. Callers enforcing a live audience and
/// expiration must compare the returned claims with the expected origin and
/// enforce both the current time and RFC 8292's 24-hour expiration window.
/// The verifier validates claim syntax and the signature with a caller-provided
/// P-256 key; callers must obtain that key from a trusted source.
pub fn verify_vapid_jwt(jwt: &str, public_key_b64: &str) -> Result<VapidClaims, WebPushError> {
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        typ: Option<String>,
    }

    let (input, signature) = jwt.rsplit_once('.').ok_or(WebPushError::InvalidJwt)?;
    let (header, payload) = input.split_once('.').ok_or(WebPushError::InvalidJwt)?;
    let header = URL_SAFE_NO_PAD
        .decode(header)
        .map_err(|_| WebPushError::InvalidJwt)?;
    let header: Header = serde_json::from_slice(&header).map_err(|_| WebPushError::InvalidJwt)?;
    if header.alg != "ES256" || header.typ.as_deref().is_some_and(|typ| typ != "JWT") {
        return Err(WebPushError::InvalidJwt);
    }
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| WebPushError::InvalidJwt)?;
    let signature = Signature::from_slice(&signature).map_err(|_| WebPushError::InvalidJwt)?;
    let public = VerifyingKey::from(decode_public_key(public_key_b64)?);
    public
        .verify(input.as_bytes(), &signature)
        .map_err(|_| WebPushError::InvalidJwt)?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| WebPushError::InvalidJwt)?;
    let claims: VapidClaims = serde_json::from_slice(&payload).map_err(|_| WebPushError::InvalidJwt)?;
    validate_audience(&claims.aud)?;
    if let Some(subject) = &claims.sub {
        validate_subject(subject)?;
    }
    Ok(claims)
}
