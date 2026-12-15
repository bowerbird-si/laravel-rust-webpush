#![allow(clippy::expect_used, reason = "test fixture diagnostics")]
#[cfg(not(feature = "test-hooks"))]
use crate::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
#[cfg(feature = "test-hooks")]
use laravel_rust_webpush_core::*;
use serde_json::Value;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture_cases(document: &str) -> Vec<Value> {
    let document: Value = serde_json::from_str(document).expect("valid fixture JSON");
    document["cases"].as_array().expect("fixture cases").clone()
}

fn text<'a>(input: &'a Value, key: &str) -> &'a str {
    input[key].as_str().unwrap_or_default()
}

#[test]
fn php_deterministic_encryption() {
    let cases = fixture_cases(include_str!("../../../../conformance/fixtures/encryption.json"));
    for case in cases
        .iter()
        .filter(|case| case["kind"] == "deterministic_encrypt")
    {
        assert_fixture(case, |input, expected| {
            let encoding = text(input, "content_encoding").parse()?;
            let padding = input["max_length_to_pad"].as_u64().expect("padding length") as usize;
            let padded = pad_payload(text(input, "plaintext").as_bytes(), padding, encoding)?;
            let secret = decode_array(text(input, "local_private_key"))?;
            let salt = decode_array(text(input, "salt"))?;
            let encrypted = encrypt_deterministic(
                &padded,
                text(input, "user_public_key"),
                text(input, "user_auth_token"),
                encoding,
                &secret,
                &salt,
            )?;
            let header = content_coding_header(&encrypted.salt, &encrypted.local_public_key, encoding);
            assert_eq!(
                BASE64.encode(encrypted.local_public_key),
                text(input, "local_public_key"),
                "{}",
                case["id"]
            );
            assert_eq!(
                BASE64.encode(header.as_slice()),
                expected["content_coding_header_b64"],
                "{}",
                case["id"]
            );
            assert_eq!(
                header.len(),
                expected["content_coding_header_len"],
                "{}",
                case["id"]
            );
            assert_eq!(
                BASE64.encode(&encrypted.ciphertext),
                expected["ciphertext_b64"],
                "{}",
                case["id"]
            );
            assert_eq!(
                encrypted.ciphertext.len(),
                expected["ciphertext_len"],
                "{}",
                case["id"]
            );
            let body = encrypted.into_body(encoding);
            assert_eq!(BASE64.encode(&body), expected["body_b64"], "{}", case["id"]);
            assert_eq!(body.len(), expected["body_len"], "{}", case["id"]);
            Ok(())
        });
    }
}

fn decode_array<const N: usize>(value: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
    BASE64
        .decode(value)?
        .try_into()
        .map_err(|_| "invalid vector length".into())
}

fn assert_fixture(case: &Value, check: impl FnOnce(&Value, &Value) -> TestResult) {
    if let Err(error) = check(&case["input"], &case["expected"]) {
        panic!("{}: {error}", case["id"]);
    }
}

#[test]
fn rfc8291_appendix_a() -> TestResult {
    // RFC 8291 Appendix A inputs and ciphertext, with the HTTP body from Section 5.
    let encoding = ContentEncoding::Aes128Gcm;
    let key = decode_array("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")?;
    let salt = decode_array("DGv6ra1nlYgDCS1FRnbzlw")?;
    let padded = pad_payload(b"When I grow up, I want to be a watermelon", 0, encoding)?;
    let encrypted = encrypt_deterministic(
        &padded,
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
        encoding,
        &key,
        &salt,
    )?;
    assert_eq!(
        BASE64.encode(&encrypted.ciphertext),
        "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ"
    );
    assert_eq!(
        BASE64.encode(encrypted.into_body(encoding)),
        concat!(
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml",
            "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT",
            "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN",
        )
    );
    Ok(())
}

#[test]
fn php_vapid_headers_and_expiration() {
    let cases = fixture_cases(include_str!("../../../../conformance/fixtures/vapid.json"));
    for case in &cases {
        let id = &case["id"];
        match text(case, "kind") {
            "headers" => assert_fixture(case, |input, expected| {
                let public = text(input, "public_key");
                let config =
                    VapidConfig::from_keys(text(input, "subject"), public, text(input, "private_key"))?;
                let encoding = text(input, "content_encoding").parse()?;
                let exp = input["expiration"].as_u64().expect("fixture expiration");
                let signed =
                    config.vapid_headers_at(text(input, "audience"), encoding, Some(exp), exp - 3600)?;
                assert_eq!(signed.expiration, exp, "{id}");
                assert_eq!(
                    signed.crypto_key.as_deref(),
                    expected["crypto_key"].as_str(),
                    "{id}"
                );
                let (scheme, parameters) = signed
                    .authorization
                    .split_once(' ')
                    .expect("authorization scheme");
                assert_eq!(scheme, expected["scheme"], "{id}");
                let jwt = if let Some(params) = parameters.strip_prefix("t=") {
                    let (token, key) = params.split_once(", k=").expect("VAPID parameters");
                    assert_eq!(key, expected["k_param"], "{id}");
                    token
                } else {
                    assert!(expected["k_param"].is_null(), "{id}");
                    parameters
                };
                let parts: Vec<_> = jwt.split('.').collect();
                assert_eq!(parts.len(), 3, "{id}");
                assert_eq!(parts[0], expected["jwt_header_b64"], "{id}");
                assert_eq!(parts[1], expected["jwt_payload_b64"], "{id}");
                assert_eq!(
                    serde_json::from_slice::<Value>(&BASE64.decode(parts[0])?)?,
                    expected["jwt_header"],
                    "{id}"
                );
                assert_eq!(
                    serde_json::from_slice::<Value>(&BASE64.decode(parts[1])?)?,
                    expected["jwt_payload"],
                    "{id}"
                );
                assert_eq!(
                    BASE64.decode(parts[2])?.len(),
                    expected["signature_raw_len"],
                    "{id}"
                );
                assert_eq!(
                    serde_json::to_value(verify_vapid_jwt(jwt, public)?)?,
                    expected["jwt_payload"],
                    "{id}"
                );
                Ok(())
            }),
            "expiration_clamp" => assert_fixture(case, |input, expected| {
                let keys = generate_vapid_keys()?;
                let config =
                    VapidConfig::from_keys("https://example.com", &keys.public_key, &keys.private_key)?;
                let now = 1_000_000;
                let maximum = config.vapid_headers_at(
                    "https://push.example.com",
                    ContentEncoding::Aes128Gcm,
                    input["requested_expiration"].as_u64(),
                    now,
                )?;
                assert_eq!(maximum.expiration - now, expected["exp_delta_seconds"], "{id}");
                assert!(
                    matches!(
                        config.vapid_headers_at(
                            "https://push.example.com",
                            ContentEncoding::Aes128Gcm,
                            Some(now),
                            now,
                        ),
                        Err(WebPushError::InvalidExpiration)
                    ),
                    "{id}"
                );
                Ok(())
            }),
            "validate" | "create_keys" => {}
            kind => panic!("{id}: untested case kind {kind}"),
        }
    }
}
