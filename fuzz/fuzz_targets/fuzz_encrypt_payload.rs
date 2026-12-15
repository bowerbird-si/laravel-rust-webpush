#![no_main]

use laravel_rust_webpush_core::{ContentEncoding, encrypt_deterministic, pad_payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let Some((header, data)) = input.split_first_chunk::<3>() else {
        return;
    };
    let padding = u16::from_be_bytes([header[0], header[1]]) as usize;
    let encoding = if header[2] & 1 == 0 {
        ContentEncoding::Aes128Gcm
    } else {
        ContentEncoding::AesGcm
    };
    let mut fields = data.splitn(3, |byte| *byte == 0);
    let public = fields.next().unwrap_or_default();
    let auth = fields.next().unwrap_or_default();
    let payload = fields.next().unwrap_or_default();
    if let (Ok(padded), Ok(public), Ok(auth)) = (
        pad_payload(payload, padding, encoding),
        std::str::from_utf8(public),
        std::str::from_utf8(auth),
    ) {
        // Conformance-only ephemeral key and salt keep each fuzz iteration reproducible.
        let _ = encrypt_deterministic(&padded, public, auth, encoding, &[42; 32], &[0; 16]);
    }
});
