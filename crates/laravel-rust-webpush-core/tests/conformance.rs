//! PHP fixture parity and Web Push protocol conformance.
#![allow(clippy::expect_used, reason = "test fixture and assertion diagnostics")]

#[cfg(feature = "test-hooks")]
#[path = "support/deterministic.rs"]
mod deterministic;

use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as BASE64},
};
use laravel_rust_webpush_core::*;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const PUBLIC: &str =
    "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
const ENDPOINT: &str = "https://push.example.com/wpush/v2/sub-1";

fn fixture_cases(document: &str) -> Vec<Value> {
    let document: Value = serde_json::from_str(document).expect("valid fixture JSON");
    document["cases"].as_array().expect("fixture cases").clone()
}

fn text<'a>(input: &'a Value, key: &str) -> &'a str {
    input[key].as_str().unwrap_or_default()
}

fn assert_fixture(case: &Value, check: impl FnOnce(&Value, &Value) -> TestResult) {
    if let Err(error) = check(&case["input"], &case["expected"]) {
        panic!("{}: {error}", case["id"]);
    }
}

fn decode_hex(value: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    (0..value.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&value[start..start + 2], 16))
        .collect()
}

#[test]
fn php_padding_and_key_serialization() {
    let cases = fixture_cases(include_str!("../../../conformance/fixtures/encryption.json"));
    for case in &cases {
        let id = &case["id"];
        assert_fixture(case, |input, expected| {
            match text(case, "kind") {
                "constants" => {
                    assert_eq!(MAX_PAYLOAD_LENGTH, expected["max_payload_length"], "{id}");
                    assert_eq!(
                        MAX_COMPATIBILITY_PAYLOAD_LENGTH, expected["max_compatibility_payload_length"],
                        "{id}"
                    );
                }
                "pad_payload" => {
                    let encoding = text(input, "content_encoding").parse()?;
                    let target = input["max_length_to_pad"].as_u64().expect("padding length") as usize;
                    let padded = pad_payload(text(input, "payload").as_bytes(), target, encoding)?;
                    assert_eq!(padded.len(), expected["padded_length"], "{id}");
                    assert_eq!(BASE64.encode(&padded), expected["padded_b64"], "{id}");
                }
                "public_key" if expected["ok"] == true => {
                    let key = unserialize_public_key(&BASE64.decode(text(input, "public_key_b64"))?)?;
                    let serialized = serialize_public_key(&key);
                    assert_eq!(serialized[0], 4, "{id}");
                    assert_eq!(serialized[1..33], decode_hex(text(expected, "x_hex"))?, "{id}");
                    assert_eq!(serialized[33..], decode_hex(text(expected, "y_hex"))?, "{id}");
                }
                "public_key" => {
                    let key = decode_hex(text(input, "public_key_hex"))?;
                    let error = unserialize_public_key(&key).expect_err("compressed key rejected");
                    assert!(
                        error.to_string().contains(text(expected, "error_contains")),
                        "{id}"
                    );
                }
                "deterministic_encrypt" => {}
                kind => panic!("{id}: untested case kind {kind}"),
            }
            Ok(())
        });
    }
}

#[test]
fn php_vapid_credentials() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/vapid.json")) {
        let id = &case["id"];
        assert_fixture(&case, |input, expected| {
            match text(&case, "kind") {
                "validate" => {
                    let subject = text(input, "subject");
                    let result = if let Some(pem) = input["pem"].as_str() {
                        VapidConfig::from_pem(subject, pem)
                    } else {
                        VapidConfig::from_keys(subject, text(input, "publicKey"), text(input, "privateKey"))
                    };
                    assert_eq!(result.is_ok(), expected["ok"], "{id}");
                    if let Ok(config) = result {
                        assert_eq!(config.subject(), expected["subject"], "{id}");
                        assert_eq!(
                            config.key_pair().public_key().len(),
                            expected["public_key_len"],
                            "{id}"
                        );
                        assert_eq!(
                            config.key_pair().private_key().len(),
                            expected["private_key_len"],
                            "{id}"
                        );
                        assert_eq!(
                            BASE64.encode(config.key_pair().public_key()),
                            expected["public_key_b64"],
                            "{id}"
                        );
                        assert_eq!(
                            BASE64.encode(&config.key_pair().private_key()[..]),
                            expected["private_key_b64"],
                            "{id}"
                        );
                    }
                }
                "create_keys" => {
                    let keys = generate_vapid_keys()?;
                    let public = BASE64.decode(&keys.public_key)?;
                    assert_eq!(public.len(), expected["public_key_raw_len"], "{id}");
                    assert_eq!(
                        public[..1],
                        decode_hex(text(expected, "public_key_prefix_hex"))?,
                        "{id}"
                    );
                    assert_eq!(
                        BASE64.decode(keys.private_key.as_str())?.len(),
                        expected["private_key_raw_len"],
                        "{id}"
                    );
                    assert_eq!(keys.public_key.len(), 87, "{id}");
                    assert_eq!(keys.private_key.len(), 43, "{id}");
                    let has_padding = keys.public_key.contains('=') || keys.private_key.contains('=');
                    assert_eq!(has_padding, expected["has_padding_chars"], "{id}");
                    VapidConfig::from_keys("https://example.com", &keys.public_key, &keys.private_key)?;
                }
                "headers" | "expiration_clamp" => {}
                kind => panic!("{id}: untested case kind {kind}"),
            }
            Ok(())
        });
    }
}

#[test]
fn rfc8292_signature() -> TestResult {
    // The JWT from RFC 8292 Section 2.4 signed with the Section 4.1 subscription key.
    let jwt = concat!(
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.",
        "eyJhdWQiOiJodHRwczovL3B1c2guZXhhbXBsZS5uZXQiLCJleHAiOjE0NTM1MjM3NjgsInN1YiI6Im1haWx0bzpwdXNoQGV4YW1wbGUuY29tIn0.",
        "i3CYb7t4xfxCDquptFOepC9GAu_HLGkMlMuCGSK2rpiUfnK9ojFwDXb1JrErtmysazNjjvW2L9OkSSHzvoD1oA",
    );
    let key = "BA1Hxzyi1RUM1b5wjxsn7nGxAszw2u61m164i3MrAIxHF6YK5h4SDYic-dRuU_RCPCfA5aq9ojSwk5Y2EmClBPs";
    let claims = verify_vapid_jwt(jwt, key)?;
    assert_eq!(claims.aud, "https://push.example.net");
    assert_eq!(claims.exp, 1453523768);
    assert_eq!(claims.sub.as_deref(), Some("mailto:push@example.com"));
    assert!(matches!(
        verify_vapid_jwt(&jwt.replace("i3CY", "a3CY"), key),
        Err(WebPushError::InvalidJwt)
    ));
    Ok(())
}

fn make_subscription(endpoint: &str, encoding: ContentEncoding) -> Result<Subscription, WebPushError> {
    Subscription::new(
        endpoint,
        Some(PUBLIC.to_owned()),
        Some(AUTH.to_owned()),
        Some(encoding),
    )
}

fn make_vapid() -> Result<VapidConfig, WebPushError> {
    let keys = generate_vapid_keys()?;
    VapidConfig::from_keys("https://example.com", &keys.public_key, &keys.private_key)
}

struct CapturingTransport {
    requests: Mutex<Vec<HttpRequest>>,
    status: u16,
}

impl CapturingTransport {
    fn new(status: u16) -> Self {
        Self {
            requests: Mutex::default(),
            status,
        }
    }

    fn requests(&self) -> std::sync::MutexGuard<'_, Vec<HttpRequest>> {
        self.requests.lock().expect("request lock")
    }
}

impl Transport for CapturingTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests().push(request);
        Ok(HttpResponse {
            status_code: self.status,
            body: b"service response".to_vec(),
        })
    }
}

impl Transport for &CapturingTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        (*self).send(request).await
    }
}

#[test]
fn php_subscription_create() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/delivery.json"))
        .into_iter()
        .filter(|case| case["kind"] == "subscription_create")
    {
        let id = &case["id"];
        assert_fixture(&case, |input, expected| {
            let document = input.to_string();
            let subscription = Subscription::from_json(&document);
            assert_eq!(subscription.is_ok(), expected["ok"], "{id}");
            if let Ok(subscription) = subscription {
                assert_eq!(subscription.endpoint(), expected["endpoint"], "{id}");
                assert_eq!(subscription.public_key(), expected["public_key"].as_str(), "{id}");
                assert_eq!(subscription.auth_token(), expected["auth_token"].as_str(), "{id}");
                assert_eq!(
                    subscription.content_encoding().map(ContentEncoding::as_str),
                    expected["content_encoding"].as_str(),
                    "{id}"
                );
                let via_serde: Subscription = serde_json::from_str(&document)?;
                assert_eq!(via_serde.endpoint(), subscription.endpoint(), "{id}");
                assert_eq!(via_serde.public_key(), subscription.public_key(), "{id}");
                assert_eq!(via_serde.auth_token(), subscription.auth_token(), "{id}");
                assert_eq!(
                    via_serde.content_encoding(),
                    subscription.content_encoding(),
                    "{id}"
                );
            } else {
                assert!(matches!(subscription, Err(WebPushError::InvalidEncoding)), "{id}");
                assert!(serde_json::from_str::<Subscription>(&document).is_err(), "{id}");
            }
            Ok(())
        });
    }
    let empty_encoding = json!({ "endpoint": ENDPOINT, "contentEncoding": "" });
    let parsed = Subscription::from_json(&empty_encoding.to_string()).expect("endpoint-only subscription");
    assert_eq!(parsed.content_encoding(), None);
}

#[test]
fn php_default_options_and_padding() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/delivery.json")) {
        let id = &case["id"];
        assert_fixture(&case, |_, expected| {
            let transport = CapturingTransport::new(201);
            let client = WebPushClient::new(&transport);
            match text(&case, "kind") {
                "default_options" => {
                    let options = client.default_options();
                    let actual = json!({
                        "TTL": options.ttl, "urgency": options.urgency, "topic": options.topic,
                        "batchSize": options.batch_size, "requestConcurrency": options.request_concurrency,
                        "contentType": options.content_type,
                    });
                    assert_eq!(actual, expected["default_options"], "{id}");
                    let padding = client.automatic_padding().length()?;
                    assert_eq!(padding, expected["automatic_padding"], "{id}");
                    assert_eq!(padding > 0, expected["is_automatic_padding"], "{id}");
                    assert_eq!(
                        client.reuse_vapid_headers(),
                        expected["reuse_vapid_headers"],
                        "{id}"
                    );
                }
                "automatic_padding" => {
                    for (label, mode) in [
                        ("false", AutomaticPadding::Disabled),
                        ("true", AutomaticPadding::Enabled),
                        ("custom_512", AutomaticPadding::Custom(512)),
                    ] {
                        let length = mode.length()?;
                        assert_eq!(length, expected[label]["value"], "{id}/{label}");
                        assert_eq!(length > 0, expected[label]["enabled"], "{id}/{label}");
                    }
                    assert!(
                        usize::try_from(-1_i32).is_err(),
                        "{id}: {}",
                        expected["negative_error"]
                    );
                    let error = AutomaticPadding::Custom(4079)
                        .length()
                        .expect_err("padding limit");
                    assert_eq!(error.to_string(), expected["too_large_error"], "{id}");
                }
                _ => {}
            }
            Ok(())
        });
    }
}

#[tokio::test]
async fn php_delivery_requests() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/delivery.json"))
        .into_iter()
        .filter(|case| case["kind"] == "delivery_request")
    {
        let id = &case["id"];
        if let Err(error) = verify_delivery_request(&case).await {
            panic!("{id}: {error}");
        }
    }
}

async fn verify_delivery_request(case: &Value) -> TestResult {
    let id = &case["id"];
    let input = &case["input"];
    let expected = &case["expected"];
    let status = input["response_status"].as_u64().unwrap_or(201) as u16;
    let transport = CapturingTransport::new(status);
    let mut client = WebPushClient::new(&transport)
        .with_vapid(make_vapid()?)
        .with_automatic_padding(AutomaticPadding::Disabled)?;
    let report = if input.is_null() {
        let subscription = make_subscription(ENDPOINT, ContentEncoding::Aes128Gcm)?;
        let message = MessagePayload::Declarative(
            DeclarativeWebPushMessage::new()
                .title("News")
                .navigate("https://example.com"),
        );
        client.queue_message(subscription, &message)?;
        client.flush(None).await?.pop().expect("declarative report")
    } else {
        let subscription =
            make_subscription(text(input, "endpoint"), text(input, "content_encoding").parse()?)?;
        let options = if input["options"].is_object() {
            serde_json::from_value(input["options"].clone())?
        } else {
            SendOptions::default()
        };
        client
            .send_one_notification(
                subscription,
                input["payload"].as_str().map(str::as_bytes),
                options,
            )
            .await?
    };
    let requests = transport.requests();
    assert_eq!(requests.len(), 1, "{id}");
    let request = &requests[0];
    let h = |key| request.headers.get(key).map_or("", String::as_str);
    for (field, expected) in expected.as_object().expect("delivery expectation") {
        let actual = match field.as_str() {
            "method" => json!("POST"), // HttpRequest represents a POST.
            "uri" => json!(request.endpoint),
            "content_type" => json!(h("Content-Type")),
            "content_encoding" => json!(h("Content-Encoding")),
            "content_length" => json!(h("Content-Length")),
            "body_length" => json!(request.body.len()),
            "ttl" => json!(h("TTL")),
            "urgency" => json!(h("Urgency")),
            "topic" => json!(h("Topic")),
            "has_content_type" => json!(request.headers.contains_key("Content-Type")),
            "has_content_encoding" => json!(request.headers.contains_key("Content-Encoding")),
            "has_authorization_vapid" => json!(h("Authorization").starts_with("vapid t=")),
            "has_authorization_webpush" => json!(h("Authorization").starts_with("WebPush ")),
            "has_crypto_key" => json!(request.headers.contains_key("Crypto-Key")),
            "has_encryption_header" => json!(request.headers.contains_key("Encryption")),
            "has_encryption_salt_header" => json!(h("Encryption").starts_with("salt=")),
            "crypto_key_has_dh_and_p256ecdsa" => {
                json!(h("Crypto-Key").starts_with("dh=") && h("Crypto-Key").contains(";p256ecdsa="))
            }
            "report" => {
                let actual = serde_json::to_value(&report)?;
                for (field, value) in expected.as_object().expect("report fields") {
                    if field == "endpoint" {
                        assert_eq!(report.endpoint(), value, "{id}/{field}");
                        assert_eq!(
                            actual[field],
                            laravel_rust_webpush_core::redact_endpoint(report.endpoint())
                        );
                    } else {
                        assert_eq!(actual[field], *value, "{id}/{field}");
                    }
                }
                continue;
            }
            field => panic!("{id}: untested field {field}"),
        };
        assert_eq!(actual, *expected, "{id}/{field}");
    }
    assert_eq!(
        report.response_content(),
        Some(b"service response".as_slice()),
        "{id}"
    );
    Ok(())
}

#[test]
fn php_report_classification() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/delivery.json"))
        .into_iter()
        .filter(|case| case["kind"] == "report_classification")
    {
        assert_fixture(&case, |_, expected| {
            let result = expected["status_code"].as_u64().map_or_else(
                || Err(TransportError::Connection),
                |code| {
                    Ok(HttpResponse {
                        status_code: code as u16,
                        body: Vec::new(),
                    })
                },
            );
            let report = MessageSentReport::from_response(ENDPOINT, result);
            assert_eq!(report.endpoint(), expected["endpoint"]);
            let mut expected = expected.clone();
            expected["endpoint"] = json!(laravel_rust_webpush_core::redact_endpoint(report.endpoint()));
            assert_eq!(serde_json::to_value(report)?, expected, "{}", case["id"]);
            Ok(())
        });
    }
}

#[tokio::test]
async fn php_queue_limits_batching_and_header_reuse() -> TestResult {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/delivery.json")) {
        let id = &case["id"];
        let expected = &case["expected"];
        let transport = CapturingTransport::new(201);
        let mut client = WebPushClient::new(&transport)
            .with_vapid(make_vapid()?)
            .with_automatic_padding(AutomaticPadding::Disabled)?
            .with_reuse_vapid_headers(true);
        let subscription = make_subscription(ENDPOINT, ContentEncoding::Aes128Gcm)?;
        match text(&case, "kind") {
            "payload_limit" => {
                let length = case["input"]["payload_length"].as_u64().expect("payload length") as usize;
                let result = client.queue_notification(
                    subscription,
                    Some(&vec![b'a'; length]),
                    SendOptions::default(),
                );
                assert_eq!(result.is_err(), expected["rejected"], "{id}");
                assert_eq!(
                    result.expect_err("oversize payload").to_string(),
                    expected["php_error"],
                    "{id}"
                );
                assert_eq!(client.count_pending_notifications(), 0, "{id}");
            }
            "batch_and_reuse" => {
                for payload in [b"msg-1", b"msg-2", b"msg-3"] {
                    client
                        .queue_notification(subscription.clone(), Some(payload), SendOptions::default())
                        .unwrap_or_else(|error| panic!("{id}: {error}"));
                }
                let pending = client.count_pending_notifications();
                let reports = client
                    .flush(Some(2))
                    .await
                    .unwrap_or_else(|error| panic!("{id}: {error}"));
                let requests = transport.requests();
                assert_eq!(requests.len(), 3, "{id}");
                let first_header = requests[0].headers.get("Authorization");
                assert!(first_header.is_some(), "{id}");
                let actual = json!({
                    "pending_before_flush": pending,
                    "pending_after_flush": client.count_pending_notifications(),
                    "report_count": reports.len(),
                    "all_succeeded": reports.iter().all(MessageSentReport::is_success),
                    "reused_same_authorization_header": requests.iter().all(|request| request.headers.get("Authorization") == first_header),
                });
                assert_eq!(actual, *expected, "{id}");
            }
            _ => {}
        }
    }
    Ok(())
}

#[test]
fn php_message_builders() {
    for case in fixture_cases(include_str!("../../../conformance/fixtures/messages.json")) {
        let id = text(&case, "id");
        assert_fixture(&case, |_, expected| {
            let message = match id {
                "message-webpush-empty" => MessagePayload::Standard(WebPushMessage::new()),
                "message-webpush-full" => MessagePayload::Standard(
                    WebPushMessage::new()
                        .title("New order")
                        .icon("/icons/order.png")
                        .badge("/icons/badge.png")
                        .image("/images/preview.jpg")
                        .body("Order #42 is ready")
                        .dir("ltr")
                        .lang("en")
                        .tag("order-42")
                        .renotify(true)
                        .require_interaction(true)
                        .vibrate(vec![100, 50, 100])
                        .action("View", "view_order", None)
                        .action("Dismiss", "dismiss_order", Some("/icons/close.png"))
                        .data(json!({ "order_id": 42 }))
                        .with_options(SendOptions {
                            ttl: Some(300),
                            urgency: Some(Urgency::High),
                            topic: Some("orders".to_owned()),
                            ..SendOptions::default()
                        }),
                ),
                "message-webpush-falsy-filtering" => MessagePayload::Standard(
                    WebPushMessage::new()
                        .title("Filter check")
                        .body("")
                        .renotify(false)
                        .require_interaction(false)
                        .vibrate(Vec::new())
                        .data(json!({ "count": 0 })),
                ),
                "message-declarative-minimal" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new()
                        .title("Minimal alert")
                        .navigate("https://example.com/alerts/1"),
                ),
                "message-declarative-full" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new()
                        .title("System update")
                        .navigate("https://example.com/updates/9")
                        .body("Version 2 is live")
                        .badge("/badge.png")
                        .icon("/icon.png")
                        .image("/banner.png")
                        .dir("rtl")
                        .lang("ar")
                        .tag("sys-update")
                        .renotify(true)
                        .require_interaction(true)
                        .silent(true)
                        .mutable(true)
                        .timestamp(1763059844)
                        .vibrate(vec![200, 100])
                        .action("Open", "open_update", "https://example.com/updates/9", None)
                        .action(
                            "Later",
                            "snooze",
                            "https://example.com/snooze",
                            Some("/snooze.png"),
                        )
                        .data(json!({ "release": "2.0" }))
                        .with_options(SendOptions {
                            ttl: Some(600),
                            content_type: Some("application/json".to_owned()),
                            ..SendOptions::default()
                        }),
                ),
                "message-declarative-mutable-false-and-falsy" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new()
                        .title("Immutable alert")
                        .navigate("https://example.com")
                        .mutable(false)
                        .silent(false)
                        .timestamp(0),
                ),
                "message-declarative-missing-title" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new().navigate("https://example.com"),
                ),
                "message-declarative-blank-title" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new()
                        .title("   \t ")
                        .navigate("https://example.com"),
                ),
                "message-declarative-missing-navigate" => {
                    MessagePayload::Declarative(DeclarativeWebPushMessage::new().title("Hello"))
                }
                "message-declarative-blank-navigate" => MessagePayload::Declarative(
                    DeclarativeWebPushMessage::new().title("Hello").navigate("   "),
                ),
                _ => panic!("{id}: untested fixture"),
            };
            let encoded = message.to_json();
            if expected["failed"] == true {
                assert_eq!(
                    encoded.expect_err("declarative validation").to_string(),
                    expected["php_error"],
                    "{id}"
                );
            } else {
                let actual: Value = serde_json::from_str(&encoded?)?;
                assert_eq!(actual, expected["array"], "{id}");
                let value = match &message {
                    MessagePayload::Standard(message) => message.to_json_value(),
                    MessagePayload::Declarative(message) => message.to_json_value()?,
                    _ => panic!("{id}: untested payload type"),
                };
                assert_eq!(value, expected["array"], "{id}");
                let options = if message.options() == &SendOptions::default() {
                    json!([])
                } else {
                    serde_json::to_value(message.options())?
                };
                assert_eq!(options, expected["options"], "{id}");
            }
            Ok(())
        });
    }
}

#[test]
fn endpoint_validation_blocks_ssrf() -> TestResult {
    let policy = EndpointPolicy::strict();
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.10.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.1.1.1",
        "255.255.255.255",
        "240.0.0.1",
        "100.64.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff01::1",
        "2001:db8::1",
        "3fff:123::1",
        "2002:7f00:1::1",
        "::ffff:127.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:192.0.2.1",
    ] {
        let address: std::net::IpAddr = ip.parse()?;
        assert!(is_blocked_ip(address), "{ip}");
        let url = if address.is_ipv6() {
            format!("https://[{ip}]/push")
        } else {
            format!("https://{ip}/push")
        };
        assert!(policy.validate(&url).is_err(), "{url}");
    }
    for endpoint in [
        "https://2130706433/",
        "https://0x7f000001/",
        "http://push.example.com/",
        "file://push.example.com/",
        "https://user:token@push.example.com/",
        "https://@push.example.com/",
        "https://push.example.com/#fragment",
        "https://push.example.com/#",
        "https://push.example.com/\r\n",
        "https://push.example.com/é",
        "https:///push.example.com",
        "https:\\\\push.example.com/",
        " https://push.example.com/",
    ] {
        assert!(policy.validate(endpoint).is_err(), "{endpoint:?}");
    }
    let prefix = "https://push.example.com/";
    let max = format!("{prefix}{}", "a".repeat(ENDPOINT_MAX_LENGTH - prefix.len()));
    policy.validate(&max)?;
    assert!(policy.validate(&format!("{max}a")).is_err());
    EndpointPolicy::allow_insecure_for_testing().validate("http://127.0.0.1/")?;
    policy.validate("https://8.8.8.8/sub")?;
    policy.validate("https://[2606:4700::1111]/sub")?;
    assert_eq!(
        extract_audience("https://push.example.com:8443/path?q=1")?,
        "https://push.example.com:8443"
    );
    assert_eq!(
        extract_audience("http://push.example.com:80/path")?,
        "http://push.example.com"
    );
    assert_eq!(
        extract_audience("https://[2606:4700::1111]:443/path")?,
        "https://[2606:4700::1111]"
    );
    Ok(())
}

#[test]
fn secrets_are_redacted() -> TestResult {
    let keys = generate_vapid_keys()?;
    let config = VapidConfig::from_keys("https://example.com", &keys.public_key, &keys.private_key)?;
    let vapid = config.vapid_headers("https://push.example.com", ContentEncoding::Aes128Gcm, None)?;
    let endpoint = "https://push.example.com/private-capability?token=private-query";
    let subscription = make_subscription(endpoint, ContentEncoding::Aes128Gcm)?;
    let request = HttpRequest {
        endpoint: endpoint.to_owned(),
        headers: [
            ("authorization".to_owned(), vapid.authorization.to_string()),
            ("CRYPTO-KEY".to_owned(), "sensitive-header".to_owned()),
            ("Proxy-Authorization".to_owned(), "proxy-credential".to_owned()),
        ]
        .into(),
        body: b"sensitive-body".to_vec(),
    };
    let report = MessageSentReport::from_response(
        endpoint,
        Ok(HttpResponse {
            status_code: 201,
            body: vapid.authorization.as_bytes().to_vec(),
        }),
    );
    let debug = format!("{keys:?} {config:?} {vapid:?} {subscription:?} {request:?} {report:?}");
    for secret in [
        keys.private_key.as_str(),
        vapid.authorization.as_str(),
        AUTH,
        "sensitive-header",
        "sensitive-body",
        "private-capability",
        "private-query",
        "proxy-credential",
    ] {
        assert!(!debug.contains(secret));
    }
    assert!(debug.contains("[REDACTED]"));
    assert!(!serde_json::to_string(&report)?.contains(vapid.authorization.as_str()));
    let invalid_secret = "an-invalid-secret";
    let key_err = VapidConfig::from_keys("https://example.com", &keys.public_key, invalid_secret)
        .expect_err("invalid scalar");
    let pem_err = VapidConfig::from_pem("https://example.com", invalid_secret).expect_err("invalid PEM");
    assert!(!format!("{key_err:?} {key_err} {pem_err:?} {pem_err}").contains(invalid_secret));
    let input = r#"{"endpoint":"https://push.example.com/","authToken":["an-invalid-secret"]}"#;
    let err = serde_json::from_str::<Subscription>(input).expect_err("invalid auth field");
    assert!(!format!("{err:?} {err}").contains(invalid_secret));
    Ok(())
}

#[test]
fn rejects_invalid_keys_options_and_expiration() -> TestResult {
    let config = make_vapid()?;
    let key = BASE64.encode(config.key_pair().public_key());
    let private = BASE64.encode(&config.key_pair().private_key()[..]);
    let other = generate_vapid_keys()?;
    assert!(matches!(
        VapidConfig::from_keys(config.subject(), &key, &other.private_key),
        Err(WebPushError::MismatchedKeys)
    ));
    assert!(matches!(
        VapidConfig::from_keys(config.subject(), &key, &BASE64.encode([0; 32])),
        Err(WebPushError::InvalidPrivateKey)
    ));
    for subject in [
        "http://example.com",
        "mailto:",
        "mailto:not-an-address",
        "mailto:a@example.com\r\n",
        "https://",
    ] {
        assert!(
            matches!(
                VapidConfig::from_keys(subject, &key, &private),
                Err(WebPushError::InvalidSubject)
            ),
            "{subject:?}"
        );
    }
    assert!(matches!(
        config.vapid_headers("https://push.example.com", ContentEncoding::Aes128Gcm, Some(1)),
        Err(WebPushError::InvalidExpiration)
    ));
    assert!(matches!(
        config.vapid_headers("https://push.example.com/sub", ContentEncoding::Aes128Gcm, None),
        Err(WebPushError::InvalidAudience)
    ));
    let mut invalid_point = [0; 65];
    invalid_point[0] = 4;
    assert!(unserialize_public_key(&invalid_point).is_err());
    let public = STANDARD.encode(BASE64.decode(PUBLIC)?);
    let auth = STANDARD.encode(BASE64.decode(AUTH)?);
    encrypt(b"\x02", &public, &auth, ContentEncoding::Aes128Gcm)?;
    for token in ["", "AA", "not-base64!"] {
        assert!(matches!(
            encrypt(b"\x02", PUBLIC, token, ContentEncoding::Aes128Gcm),
            Err(WebPushError::InvalidAuthToken)
        ));
    }
    assert!(encrypt(b"\0\0", PUBLIC, "", ContentEncoding::AesGcm).is_err());
    encrypt(b"\0\0", PUBLIC, "AA", ContentEncoding::AesGcm)?;
    assert_eq!(
        pad_payload(b"123", 1, ContentEncoding::AesGcm)?,
        b"\0\0\x31\x32\x33"
    );
    assert!(pad_payload(b"", MAX_PAYLOAD_LENGTH + 1, ContentEncoding::Aes128Gcm).is_err());
    for topic in ["", "bad topic", "bad=", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
        assert!(matches!(
            SendOptions {
                topic: Some(topic.to_owned()),
                ..SendOptions::default()
            }
            .validate(),
            Err(WebPushError::InvalidTopic)
        ));
    }
    assert!(matches!(
        SendOptions {
            content_type: Some("text/plain\r\nx-header: injected".to_owned()),
            ..SendOptions::default()
        }
        .validate(),
        Err(WebPushError::InvalidContentType)
    ));
    Ok(())
}

#[test]
fn pem_pkcs8_and_file() -> TestResult {
    use p256::{
        SecretKey,
        pkcs8::{EncodePrivateKey, LineEnding},
    };
    let config = make_vapid()?;
    let scalar = config.key_pair().private_key();
    let key = SecretKey::from_slice(&*scalar)?;
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    let parsed = VapidConfig::from_pem(config.subject(), &pem)?;
    assert_eq!(parsed.key_pair().public_key(), config.key_pair().public_key());
    let mut unique = [0_u8; 16];
    getrandom::fill(&mut unique).map_err(|_| "test filename randomness unavailable")?;
    let path = std::env::temp_dir().join(format!("webpush-test-{}.pem", BASE64.encode(unique)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let written = std::io::Write::write_all(&mut file, pem.as_bytes());
    drop(file);
    let loaded = written
        .map_err(|_| WebPushError::InvalidPem)
        .and_then(|_| VapidConfig::from_pem_file(config.subject(), &path));
    std::fs::remove_file(&path)?;
    assert_eq!(loaded?.key_pair().public_key(), config.key_pair().public_key());
    Ok(())
}

#[derive(Default)]
struct ConcurrentTransport {
    active: AtomicUsize,
    peak: AtomicUsize,
}

impl Transport for ConcurrentTransport {
    async fn send(&self, _: HttpRequest) -> Result<HttpResponse, TransportError> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(HttpResponse {
            status_code: 200,
            body: Vec::new(),
        })
    }
}

impl Transport for &ConcurrentTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        (*self).send(request).await
    }
}

#[tokio::test]
async fn flush_pooled_respects_batches_and_concurrency() -> TestResult {
    for (batch_size, concurrency, peak) in [(5, 2, 2), (2, 5, 2), (5, 1, 1)] {
        let transport = ConcurrentTransport::default();
        let mut client = WebPushClient::new(&transport);
        let subscription = make_subscription(ENDPOINT, ContentEncoding::Aes128Gcm)?;
        for _ in 0..7 {
            client.queue_notification(subscription.clone(), None, SendOptions::default())?;
        }
        assert!(client.flush_pooled(Some(0), Some(1)).await.is_err());
        assert!(client.flush_pooled(Some(1), Some(0)).await.is_err());
        assert_eq!(client.count_pending_notifications(), 7);
        let reports = client.flush_pooled(Some(batch_size), Some(concurrency)).await?;
        assert_eq!(reports.len(), 7);
        assert!(reports.iter().all(MessageSentReport::is_success));
        assert_eq!(client.count_pending_notifications(), 0);
        assert_eq!(transport.peak.load(Ordering::SeqCst), peak);
    }
    Ok(())
}

#[test]
fn rust_core_requires_no_php_runtime() -> TestResult {
    // This builds and encrypts through the framework-free API, without a PHP runtime check.
    let padded = pad_payload(b"ping", 0, ContentEncoding::Aes128Gcm)?;
    let body =
        encrypt(&padded, PUBLIC, AUTH, ContentEncoding::Aes128Gcm)?.into_body(ContentEncoding::Aes128Gcm);
    assert_eq!(body.len(), 86 + 5 + 16);
    Ok(())
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn reqwest_loopback_caps_response_and_disables_redirects() -> TestResult {
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let other = TcpListener::bind("127.0.0.1:0").await?;
    let redirect = format!("http://{}/redirected", other.local_addr()?);
    // Use localhost to exercise the resolver before connecting to the mock.
    let endpoint = format!("http://localhost:{}/push", listener.local_addr()?.port());
    let server = async move {
        let (mut socket, _) = listener.accept().await?;
        let mut request = Vec::new();
        let mut chunk = [0; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let length = socket.read(&mut chunk).await?;
            assert!(length > 0);
            request.extend_from_slice(&chunk[..length]);
        }
        let request = String::from_utf8_lossy(&request);
        assert!(request.starts_with("POST /push HTTP/1.1\r\n"), "{request}");
        assert!(
            request.to_ascii_lowercase().contains("\r\nttl: 2419200\r\n"),
            "{request}"
        );
        let body = vec![b'x'; MAX_RESPONSE_BYTES + 1024];
        socket.write_all(format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {redirect}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len(),
        ).as_bytes()).await?;
        match socket.write_all(&body).await {
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                Ok(())
            }
            result => result,
        }
    };
    let policy = EndpointPolicy::allow_insecure_for_testing();
    let subscription = Subscription::new_with_policy(&endpoint, None, None, None, policy)?;
    let strict = ReqwestTransport::new()?;
    assert!(matches!(
        strict
            .send(HttpRequest {
                endpoint: endpoint.clone(),
                headers: Default::default(),
                body: Vec::new(),
            })
            .await,
        Err(TransportError::BlockedEndpoint)
    ));

    let client = WebPushClient::new(ReqwestTransport::with_policy(policy)?).with_endpoint_policy(policy);
    let send = client.send_one_notification(subscription, None, SendOptions::default());
    let (result, server_result) =
        timeout(Duration::from_secs(5), async { tokio::join!(send, server) }).await?;
    server_result?;
    let report = result?;
    assert_eq!(report.status_code(), Some(307));
    assert!(!report.is_success());
    assert_eq!(
        report.response_content().map(<[u8]>::len),
        Some(MAX_RESPONSE_BYTES)
    );
    assert!(
        timeout(Duration::from_millis(40), other.accept()).await.is_err(),
        "followed redirect"
    );
    Ok(())
}

#[tokio::test]
async fn send_one_leaves_the_queue_pending() -> TestResult {
    let transport = CapturingTransport::new(201);
    let mut client = WebPushClient::new(transport);
    client.queue_notification(
        make_subscription("https://push.example.com/queued", ContentEncoding::Aes128Gcm)?,
        None,
        SendOptions::default(),
    )?;
    let immediate = "https://push.example.com/immediate";
    let report = client
        .send_one_notification(
            make_subscription(immediate, ContentEncoding::Aes128Gcm)?,
            None,
            SendOptions::default(),
        )
        .await?;
    assert_eq!(report.endpoint(), immediate);
    assert_eq!(client.count_pending_notifications(), 1);
    let reports = client.flush(None).await?;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].endpoint(), "https://push.example.com/queued");
    Ok(())
}

#[test]
fn legacy_auth_token_length_and_base64_bounds() -> TestResult {
    for size in [0, 1, 64, 65, 512] {
        let auth = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![1; size]);
        let result = Subscription::new(ENDPOINT, None, Some(auth), Some(ContentEncoding::AesGcm));
        assert_eq!(result.is_ok(), (1..=64).contains(&size));
    }
    Ok(())
}
