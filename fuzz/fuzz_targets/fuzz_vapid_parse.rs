#![no_main]

use laravel_rust_webpush_core::{VapidConfig, verify_vapid_jwt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let mut fields = input.splitn(3, '\0');
    let subject = fields.next().unwrap_or_default();
    let key = fields.next().unwrap_or_default();
    let private = fields.next().unwrap_or_default();
    let _ = VapidConfig::from_pem(subject, key);
    let _ = VapidConfig::from_keys(subject, key, private);
    let _ = verify_vapid_jwt(private, key);
});
