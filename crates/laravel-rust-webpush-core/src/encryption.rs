use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use hkdf::Hkdf;
use p256::{
    PublicKey, SecretKey,
    elliptic_curve::{ecdh::diffie_hellman, sec1::ToSec1Point},
};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{ContentEncoding, WebPushError};

/// PHP's Encryption::MAX_PAYLOAD_LENGTH, in bytes before padding.
pub const MAX_PAYLOAD_LENGTH: usize = 4078;
/// PHP's Encryption::MAX_COMPATIBILITY_PAYLOAD_LENGTH.
pub const MAX_COMPATIBILITY_PAYLOAD_LENGTH: usize = 2820;
/// The RFC 8291 record size used by PHP's Encryption::getContentCodingHeader().
pub const RECORD_SIZE: u32 = 4096;

/// Apply the record padding from PHP's Encryption::padPayload().
pub fn pad_payload(
    payload: &[u8],
    max_length_to_pad: usize,
    encoding: ContentEncoding,
) -> Result<Vec<u8>, WebPushError> {
    if payload.len() > MAX_PAYLOAD_LENGTH {
        return Err(WebPushError::PayloadTooLarge);
    }
    if max_length_to_pad > MAX_PAYLOAD_LENGTH {
        return Err(WebPushError::PaddingTooLarge);
    }
    match encoding {
        ContentEncoding::Aes128Gcm => {
            let mut padded = Vec::with_capacity((payload.len() + 1).max(max_length_to_pad));
            padded.extend_from_slice(payload);
            padded.push(2);
            padded.resize(padded.len().max(max_length_to_pad), 0);
            Ok(padded)
        }
        ContentEncoding::AesGcm => {
            let padding = max_length_to_pad.saturating_sub(payload.len());
            let mut padded = vec![0; padding + 2];
            padded[..2].copy_from_slice(&(padding as u16).to_be_bytes());
            padded.extend_from_slice(payload);
            Ok(padded)
        }
    }
}

/// Write the header from PHP's Encryption::getContentCodingHeader().
pub fn content_coding_header(
    salt: &[u8; 16],
    local_public_key: &[u8; 65],
    encoding: ContentEncoding,
) -> Vec<u8> {
    match encoding {
        ContentEncoding::Aes128Gcm => {
            let mut header = Vec::with_capacity(86);
            header.extend_from_slice(salt);
            header.extend_from_slice(&RECORD_SIZE.to_be_bytes());
            header.push(65);
            header.extend_from_slice(local_public_key);
            header
        }
        ContentEncoding::AesGcm => Vec::new(),
    }
}

/// Write an uncompressed P-256 point, like PHP's Utils::serializePublicKey().
pub fn serialize_public_key(key: &PublicKey) -> [u8; 65] {
    let point = key.to_sec1_point(false);
    let mut bytes = [0; 65];
    bytes.copy_from_slice(point.as_bytes());
    bytes
}

/// Read and validate an uncompressed P-256 point, like PHP's Utils::unserializePublicKey().
pub fn unserialize_public_key(bytes: &[u8]) -> Result<PublicKey, WebPushError> {
    if bytes.len() != 65 || bytes.first() != Some(&4) {
        return Err(WebPushError::InvalidPublicKey);
    }
    PublicKey::from_sec1_bytes(bytes).map_err(|_| WebPushError::InvalidPublicKey)
}

pub(crate) fn decode_base64(value: &str) -> Result<Zeroizing<Vec<u8>>, base64::DecodeError> {
    if value.len() > 512 {
        return Err(base64::DecodeError::InvalidLength(value.len()));
    }
    let engine = match (
        value.bytes().any(|byte| matches!(byte, b'-' | b'_')),
        value.ends_with('='),
    ) {
        (true, true) => &URL_SAFE,
        (true, false) => &URL_SAFE_NO_PAD,
        (false, true) => &STANDARD,
        (false, false) => &STANDARD_NO_PAD,
    };
    let mut output = Zeroizing::new(Vec::new());
    engine.decode_vec(value, &mut output)?;
    Ok(output)
}

pub(crate) fn decode_public_key(value: &str) -> Result<PublicKey, WebPushError> {
    let bytes = decode_base64(value).map_err(|_| WebPushError::InvalidPublicKey)?;
    unserialize_public_key(&bytes)
}

pub(crate) fn decode_auth_token(
    value: &str,
    encoding: ContentEncoding,
) -> Result<Zeroizing<Vec<u8>>, WebPushError> {
    let bytes = decode_base64(value).map_err(|_| WebPushError::InvalidAuthToken)?;
    if !match encoding {
        ContentEncoding::Aes128Gcm => bytes.len() == 16,
        ContentEncoding::AesGcm => (1..=64).contains(&bytes.len()),
    } {
        return Err(WebPushError::InvalidAuthToken);
    }
    Ok(bytes)
}

pub(crate) fn random_secret() -> Result<SecretKey, WebPushError> {
    let mut scalar = Zeroizing::new([0; 32]);
    loop {
        getrandom::fill(&mut *scalar).map_err(|_| WebPushError::Randomness)?;
        if let Ok(key) = SecretKey::from_slice(&*scalar) {
            return Ok(key);
        }
    }
}

/// The result of PHP's Encryption::encrypt().
#[derive(Debug)]
pub struct EncryptedPayload {
    /// The 16-byte record salt.
    pub salt: [u8; 16],
    /// The uncompressed ephemeral public key.
    pub local_public_key: [u8; 65],
    /// The encrypted record including its authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedPayload {
    /// Prepend the encoding's content coding header to the ciphertext.
    pub fn into_body(self, encoding: ContentEncoding) -> Vec<u8> {
        let mut body = content_coding_header(&self.salt, &self.local_public_key, encoding);
        body.extend_from_slice(&self.ciphertext);
        body
    }
}

/// Encrypt a padded payload using OS randomness, like PHP's Encryption::encrypt().
pub fn encrypt(
    padded_payload: &[u8],
    user_public_key_b64: &str,
    user_auth_token_b64: &str,
    encoding: ContentEncoding,
) -> Result<EncryptedPayload, WebPushError> {
    let mut salt = [0; 16];
    getrandom::fill(&mut salt).map_err(|_| WebPushError::Randomness)?;
    encrypt_with_key(
        padded_payload,
        user_public_key_b64,
        user_auth_token_b64,
        encoding,
        &random_secret()?,
        salt,
    )
}

/// Encrypt with a fixed key and salt for conformance tests, like PHP's Encryption::deterministicEncrypt().
#[cfg(any(test, feature = "test-hooks"))]
pub fn encrypt_deterministic(
    padded_payload: &[u8],
    user_public_key_b64: &str,
    user_auth_token_b64: &str,
    encoding: ContentEncoding,
    local_private_key: &[u8; 32],
    salt: &[u8; 16],
) -> Result<EncryptedPayload, WebPushError> {
    let secret = SecretKey::from_slice(local_private_key).map_err(|_| WebPushError::InvalidPrivateKey)?;
    encrypt_with_key(
        padded_payload,
        user_public_key_b64,
        user_auth_token_b64,
        encoding,
        &secret,
        *salt,
    )
}

fn encrypt_with_key(
    padded_payload: &[u8],
    user_public_key_b64: &str,
    user_auth_token_b64: &str,
    encoding: ContentEncoding,
    secret: &SecretKey,
    salt: [u8; 16],
) -> Result<EncryptedPayload, WebPushError> {
    let overhead = if encoding == ContentEncoding::AesGcm { 2 } else { 1 };
    if padded_payload.len() > MAX_PAYLOAD_LENGTH + overhead {
        return Err(WebPushError::PayloadTooLarge);
    }
    let user_key = decode_public_key(user_public_key_b64)?;
    let auth = decode_auth_token(user_auth_token_b64, encoding)?;
    let user_public_key = serialize_public_key(&user_key);
    let local_public_key = serialize_public_key(&secret.public_key());
    let shared = diffie_hellman(secret.to_nonzero_scalar(), user_key.as_affine());

    let auth_info = match encoding {
        ContentEncoding::Aes128Gcm => {
            [b"WebPush: info\0".as_slice(), &user_public_key, &local_public_key].concat()
        }
        ContentEncoding::AesGcm => b"Content-Encoding: auth\0".to_vec(),
    };
    let mut ikm = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(&auth), shared.raw_secret_bytes())
        .expand(&auth_info, &mut *ikm)
        .map_err(|_| WebPushError::Cryptography)?;

    let (cek_info, nonce_info) = match encoding {
        ContentEncoding::Aes128Gcm => (
            b"Content-Encoding: aes128gcm\0".to_vec(),
            b"Content-Encoding: nonce\0".to_vec(),
        ),
        ContentEncoding::AesGcm => {
            let context = [
                b"P-256\0\0A".as_slice(),
                &user_public_key,
                b"\0A",
                &local_public_key,
            ]
            .concat();
            (
                [b"Content-Encoding: aesgcm\0".as_slice(), &context].concat(),
                [b"Content-Encoding: nonce\0".as_slice(), &context].concat(),
            )
        }
    };
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), &*ikm);
    let mut cek = Zeroizing::new([0; 16]);
    let mut nonce = Zeroizing::new(Nonce::default());
    hkdf.expand(&cek_info, &mut *cek)
        .map_err(|_| WebPushError::Cryptography)?;
    hkdf.expand(&nonce_info, &mut nonce[..])
        .map_err(|_| WebPushError::Cryptography)?;
    let ciphertext = Aes128Gcm::new_from_slice(&*cek)
        .map_err(|_| WebPushError::Cryptography)?
        .encrypt(&nonce, padded_payload)
        .map_err(|_| WebPushError::Cryptography)?;
    Ok(EncryptedPayload {
        salt,
        local_public_key,
        ciphertext,
    })
}
