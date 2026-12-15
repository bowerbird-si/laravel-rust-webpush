//! Laravel adapter behavior compared with the PHP channel fixtures.
#![allow(
    clippy::unwrap_used,
    reason = "fixture and setup failures should fail the test directly"
)]

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use laravel::{
    Application,
    foundation::ApplicationBuilder,
    notification::{self, Channel, Notification, ToChannel},
    testing::MakesConsoleRequests,
};
use laravel_rust_webpush::{
    AutomaticPadding, ContentEncoding, DeclarativeWebPushMessage, DefaultReportHandler, ENDPOINT_MAX_LENGTH,
    InMemorySubscriptionStore, MessagePayload, MessageSentReport, NotificationFailed, NotificationSent,
    PushSubscriptions, Receives, ReportHandler, StoredSubscription, SubscriptionStore, VapidConfig, WebPush,
    WebPushChannel, WebPushConfig, WebPushMessage, WebPushServiceProvider, generate_vapid_keys, testing,
};
use laravel_rust_webpush_core::{HttpRequest, HttpResponse, Transport, TransportError};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const CONFIRM: &str = "Generate and overwrite VAPID keys?";
const TEST_URL: &str = "https://app.example.test";

fn fixture(raw: &str, id: &str) -> Value {
    let suite: Value = serde_json::from_str(raw).unwrap();
    suite["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .unwrap_or_else(|| panic!("missing fixture {id}"))
        .clone()
}

fn channel_case(id: &str) -> Value {
    fixture(include_str!("../../../conformance/fixtures/channel.json"), id)["expected"].clone()
}

fn app_builder(base: &Path, provider: WebPushServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(base)
        .with_env("APP_URL", TEST_URL)
        .with_env(
            "APP_KEY",
            laravel::crypt::Encrypter::generate_key(laravel::crypt::Cipher::Aes256Cbc),
        )
        .with_providers(move |providers| {
            providers.add(provider);
        })
}

fn test_app(provider: WebPushServiceProvider) -> Application {
    app_builder(Path::new(env!("CARGO_MANIFEST_DIR")), provider).create()
}

fn standard() -> MessagePayload {
    MessagePayload::Standard(WebPushMessage::new().title("Order ready"))
}

fn report(endpoint: &str, status_code: u16) -> MessageSentReport {
    MessageSentReport::from_response(
        endpoint,
        Ok(HttpResponse {
            status_code,
            body: Vec::new(),
        }),
    )
}

#[test]
fn config_defaults() {
    let expected = channel_case("config-webpush-defaults");
    let config = WebPushConfig::default();
    assert_eq!(
        json!({
            "subject": config.vapid_subject,
            "public_key": config.vapid_public_key,
            "private_key": config.vapid_private_key.is_some().then_some("configured"),
            "pem_file": config.vapid_pem_file,
        }),
        expected["vapid"],
    );
    assert_eq!(json!(config.table_name), expected["table_name"]);
    // PHP supplies mysql as its application fallback. Rust inherits the application's default DB.
    assert_eq!(expected["database_connection"], "mysql");
    assert_eq!(config.database_connection, None);
    assert_eq!(expected["client_options"], json!([]));
    assert_eq!(config.timeout, 30);
    assert_eq!(
        json!(config.automatic_padding == AutomaticPadding::Enabled),
        expected["automatic_padding"]
    );
    assert_eq!(json!(ENDPOINT_MAX_LENGTH), expected["endpoint_max_length"]);
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::test]
async fn sqlite_subscription_lifecycle() -> laravel::Result<()> {
    use laravel_rust_webpush::{ContentEncoding, HasPushSubscriptions, Subscribable, migrations};

    struct User(i32);
    impl Subscribable for User {
        fn subscribable_type(&self) -> &str {
            "users"
        }
        fn subscribable_id(&self) -> String {
            self.0.to_string()
        }
    }

    let expected = channel_case("storage-subscription-lifecycle");
    let app = app_builder(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        WebPushServiceProvider::new().without_migrations(),
    )
    .with_env("DATABASE_URL", "sqlite::memory:")
    .with_migrations(migrations())
    .create();
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let store = laravel::resolve::<dyn SubscriptionStore>().await?;
        let a = User(1);
        let b = User(2);
        let endpoint = "https://push.example.com/sub/lifecycle";
        let created = a
            .update_push_subscription(&*store, endpoint, None, None, Some(ContentEncoding::Aes128Gcm))
            .await?;
        let owns_true = a.owns_push_subscription(&created);
        let owns_false = b.owns_push_subscription(&created);
        let updated = a
            .update_push_subscription(&*store, endpoint, None, None, Some(ContentEncoding::AesGcm))
            .await?;
        let count_after_update = a.push_subscriptions(&*store).await?.len();
        let transferred = b
            .update_push_subscription(&*store, endpoint, None, None, None)
            .await?;
        let a_after = a.push_subscriptions(&*store).await?.len();
        let b_after = b.push_subscriptions(&*store).await?.len();
        assert_ne!(created.id, transferred.id);
        assert!(transferred.created_at.is_some());
        assert_eq!(
            store.find_by_endpoint(endpoint).await?.unwrap().id,
            transferred.id
        );
        assert!(!a.delete_push_subscription(&*store, endpoint).await?);
        assert!(b.delete_push_subscription(&*store, endpoint).await?);
        assert!(store.find_by_endpoint(endpoint).await?.is_none());
        assert!(
            a.update_push_subscription(&*store, &"a".repeat(1025), None, None, None)
                .await
                .is_err()
        );
        assert_eq!(
            json!({
                "created_encoding": created.content_encoding,
                "owns_true": owns_true,
                "owns_false": owns_false,
                "updated_same_id": created.id == updated.id,
                "updated_encoding": updated.content_encoding,
                "count_after_update": count_after_update,
                "user_a_count_after_transfer": a_after,
                "user_b_count_after_transfer": b_after,
                "transferred_owner_id": transferred.subscribable_id.parse::<i32>().unwrap(),
                "user_b_id": b.0,
                "user_b_count_after_delete": b.push_subscriptions(&*store).await?.len(),
            }),
            expected
        );
        Ok(())
    })
    .await
}

#[derive(Clone, Default)]
struct CaptureTransport(Arc<Mutex<Vec<HttpRequest>>>);

impl Transport for CaptureTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.0.lock().unwrap().push(request);
        Ok(HttpResponse {
            status_code: 201,
            body: Vec::new(),
        })
    }
}

fn captured_app(transport: CaptureTransport) -> Application {
    captured_app_with_store(transport, Arc::new(InMemorySubscriptionStore::default()))
}

fn captured_app_with_store(
    transport: CaptureTransport,
    store: Arc<InMemorySubscriptionStore>,
) -> Application {
    app_builder(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        WebPushServiceProvider::new().with_store(store.clone()),
    )
    .with_services(move |services| {
        services.singleton(move |_| {
            let store = store.clone();
            let transport = transport.clone();
            async move {
                Ok(
                    WebPush::from_config(&WebPushConfig::default(), None, None, store)?
                        .with_transport(transport),
                )
            }
        });
    })
    .create()
}

struct Recipient(PushSubscriptions);

impl Receives<WebPushChannel> for Recipient {
    fn route(&self) -> Option<PushSubscriptions> {
        Some(self.0.clone())
    }
}

struct Notice(MessagePayload);

impl Notification<Recipient> for Notice {
    type Channels = WebPushChannel;
}

impl ToChannel<WebPushChannel, Recipient> for Notice {
    fn message(&self, _: &Recipient) -> laravel::Result<impl Into<MessagePayload>> {
        Ok(self.0.clone())
    }
}

fn event_value(name: &str, report: &MessageSentReport) -> Value {
    let mut event = json!({ "event": name, "endpoint": report.endpoint(), "status": report.status_code() });
    if name == "NotificationFailed" {
        event["expired"] = json!(report.is_subscription_expired());
    }
    event
}

#[tokio::test]
async fn channel_empty_subscriptions() -> laravel::Result<()> {
    let expected = channel_case("channel-send-no-subscriptions");
    let transport = CaptureTransport::default();
    captured_app(transport.clone())
        .scope(async || {
            let events = laravel::event::fake();
            let service = laravel::resolve::<WebPush>().await?;
            let reports = service.send_to_subscriptions(&[], &standard()).await?;
            notification::to(&Recipient(PushSubscriptions::default()))
                .send(Notice(standard()))
                .await?;
            events.assert_nothing_dispatched();
            assert_eq!(
                json!({
                    "report_count": reports.len(),
                    "http_requests": transport.0.lock().unwrap().len(),
                    "events": [],
                }),
                expected
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn channel_mixed_outcomes_and_expiry() -> laravel::Result<()> {
    let expected = channel_case("channel-send-mixed-outcomes-and-expiry");
    let store = Arc::new(InMemorySubscriptionStore::default());
    test_app(WebPushServiceProvider::new().with_store(store.clone()))
        .scope(async || {
            let fake = testing::fake().await?;
            let events = laravel::event::fake();
            let service = laravel::resolve::<WebPush>().await?;
            let delivery = fixture(
                include_str!("../../../conformance/fixtures/delivery.json"),
                "subscription-create-nested-keys-default",
            );
            let keys = &delivery["input"]["keys"];
            let mut rows = Vec::new();
            for event in expected["events"].as_array().unwrap() {
                let endpoint = event["endpoint"].as_str().unwrap();
                fake.respond_with(endpoint, u16::try_from(event["status"].as_u64().unwrap())?);
                rows.push(
                    store
                        .upsert_for_subscribable(
                            "users",
                            "1",
                            endpoint,
                            keys["p256dh"].as_str(),
                            keys["auth"].as_str(),
                            None,
                        )
                        .await?,
                );
            }
            let encoding = rows[0].to_core_subscription()?.content_encoding();
            let reports = service.send_to_subscriptions(&rows, &standard()).await?;
            fake.assert_sent_times(4);
            fake.assert_sent(|sent| sent.status_code == 410);
            let dispatched: Vec<_> = events
                .dispatched::<NotificationSent>()
                .iter()
                .map(|event| event_value("NotificationSent", &event.report))
                .chain(
                    events
                        .dispatched::<NotificationFailed>()
                        .iter()
                        .map(|event| event_value("NotificationFailed", &event.report)),
                )
                .collect();
            let remaining: Vec<_> = store
                .for_subscribable("users", "1")
                .await?
                .into_iter()
                .map(|row| row.endpoint)
                .collect();
            assert_eq!(
                json!({
                    "report_count": reports.len(),
                    "null_encoding_defaulted_to": encoding,
                    "events": dispatched,
                    "remaining_endpoints": remaining,
                }),
                expected
            );
            Ok(())
        })
        .await
}

#[tokio::test]
async fn channel_declarative_notification() -> laravel::Result<()> {
    let expected = channel_case("channel-send-declarative");
    let transport = CaptureTransport::default();
    captured_app(transport.clone()).scope(async || {
        let events = laravel::event::fake();
        let delivery = fixture(include_str!("../../../conformance/fixtures/delivery.json"), "subscription-create-nested-keys-default");
        let keys = &delivery["input"]["keys"];
        let recipient = Recipient(StoredSubscription {
            endpoint: expected["events"][0]["endpoint"].as_str().unwrap().into(),
            public_key: keys["p256dh"].as_str().map(str::to_owned),
            auth_token: keys["auth"].as_str().map(|token| Zeroizing::new(token.to_owned())),
            ..StoredSubscription::default()
        }.into());
        let message = MessagePayload::Declarative(DeclarativeWebPushMessage::new()
            .title("Order ready").navigate(TEST_URL));
        notification::to(&recipient).send(Notice(message)).await?;
        let sent = events.dispatched::<NotificationSent>();
        let requests = transport.0.lock().unwrap();
        assert_eq!(json!({
            "report_count": requests.len(),
            "content_type": requests[0].headers["Content-Type"],
            "content_encoding": requests[0].headers["Content-Encoding"],
            "events": sent.iter().map(|event| event_value("NotificationSent", &event.report)).collect::<Vec<_>>(),
        }), expected);
        assert!(sent[0].message.to_json()?.contains("\"web_push\":8030"));
        Ok(())
    }).await
}

#[test]
fn channel_rejects_malformed_or_oversized_messages() {
    let blank = MessagePayload::Declarative(DeclarativeWebPushMessage::new());
    let large = MessagePayload::Standard(WebPushMessage::new().body("x".repeat(ENDPOINT_MAX_LENGTH * 4)));
    assert!(WebPushChannel::check(&blank).is_err());
    assert!(WebPushChannel::check(&large).is_err());
}

#[tokio::test]
async fn provider_boot_validation() -> laravel::Result<()> {
    let dir = tempfile::tempdir()?;
    let builder = || app_builder(dir.path(), WebPushServiceProvider::new());
    builder().create().boot().await?;
    assert!(
        builder()
            .with_env("APP_ENV", "production")
            .create()
            .boot()
            .await
            .is_err()
    );

    for (var, value) in [
        ("VAPID_PRIVATE_KEY", "synthetic-private-key"),
        ("WEBPUSH_DB_TABLE", "bad table"),
        ("WEBPUSH_AUTOMATIC_PADDING", "4079"),
        ("WEBPUSH_TIMEOUT", "0"),
    ] {
        let invalid = builder().with_env(var, value).create();
        let error = invalid.boot().await.unwrap_err().to_string();
        assert!(!error.contains("synthetic-private-key"));
    }

    let pem = fixture(
        include_str!("../../../conformance/fixtures/vapid.json"),
        "vapid-validate-pem",
    );
    std::fs::create_dir(dir.path().join("storage"))?;
    std::fs::write(
        dir.path().join("storage/test.pem"),
        pem["input"]["pem"].as_str().unwrap(),
    )?;
    let app = builder()
        .with_envs([
            ("VAPID_PEM_FILE", "storage/test.pem"),
            ("VAPID_SUBJECT", ""),
            ("APP_ENV", "production"),
        ])
        .create();
    app.boot().await?;
    let config = app.config().section::<WebPushConfig>();
    let vapid = config
        .resolve_vapid(Some(&app.config().app.url), Some(dir.path()))?
        .unwrap();
    assert_eq!(vapid.subject(), TEST_URL);
    let invalid = builder()
        .with_envs([
            ("VAPID_PEM_FILE", "storage/test.pem"),
            ("APP_URL", "http://example.test"),
        ])
        .create();
    assert!(invalid.boot().await.is_err());
    for (value, expected) in [
        ("true", 2820),
        ("1", 2820),
        ("false", 0),
        ("0", 0),
        ("4078", 4078),
    ] {
        let app = builder().with_env("WEBPUSH_AUTOMATIC_PADDING", value).create();
        app.boot().await?;
        assert_eq!(
            app.config()
                .section::<WebPushConfig>()
                .automatic_padding
                .length()?,
            expected
        );
    }
    Ok(())
}

#[tokio::test]
async fn vapid_console_show_write_confirm_and_force() -> laravel::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = app_builder(dir.path(), WebPushServiceProvider::new()).create();
    let path = dir.path().join(".env");
    let shown = app.command("webpush:vapid --show").await;
    shown
        .assert_successful()
        .assert_output_contains("VAPID_PUBLIC_KEY=")
        .assert_output_contains("VAPID_PRIVATE_KEY=");
    validate_console_keys(shown.output())?;
    assert!(!path.exists());
    app.command("webpush:vapid")
        .await
        .assert_successful()
        .assert_output_contains("VAPID keys set successfully.")
        .assert_output_missing("VAPID_PRIVATE_KEY=");
    let original = std::fs::read_to_string(&path)?;
    validate_console_keys(&original)?;
    std::fs::write(
        &path,
        format!("# keep\nUNRELATED=\"first\nVAPID_PRIVATE_KEY=still_inside_unrelated\"\n{original}"),
    )?;
    let before = std::fs::read_to_string(&path)?;
    app.command("webpush:vapid")
        .expects_confirmation(CONFIRM, false)
        .await
        .assert_exit_code(1);
    assert!(std::fs::read_to_string(&path)? == before);
    app.command("webpush:vapid")
        .expects_confirmation(CONFIRM, true)
        .await
        .assert_successful();
    let after = std::fs::read_to_string(&path)?;
    assert!(after != before);
    assert!(after.starts_with("# keep\nUNRELATED=\"first\nVAPID_PRIVATE_KEY=still_inside_unrelated\"\n"));
    app.command("webpush:vapid --force").await.assert_successful();
    let forced = std::fs::read_to_string(&path)?;
    assert!(forced != after);
    validate_console_keys(&forced)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

fn validate_console_keys(source: &str) -> laravel::Result<()> {
    let keys = dotenvy::from_read_iter(source.as_bytes())
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    VapidConfig::from_keys(TEST_URL, &keys["VAPID_PUBLIC_KEY"], &keys["VAPID_PRIVATE_KEY"])?;
    Ok(())
}

#[tokio::test]
async fn fake_is_testing_only() -> laravel::Result<()> {
    let dir = tempfile::tempdir()?;
    let keys = generate_vapid_keys()?;
    let app = app_builder(dir.path(), WebPushServiceProvider::new())
        .with_envs([
            ("APP_ENV", "production"),
            ("VAPID_PUBLIC_KEY", keys.public_key.as_str()),
            ("VAPID_PRIVATE_KEY", keys.private_key.as_str()),
        ])
        .create();
    app.scope(async || assert!(testing::fake().await.is_err())).await;
    app_builder(dir.path(), WebPushServiceProvider::new())
        .create()
        .scope(async || {
            testing::fake().await?.assert_nothing_sent();
            Ok(())
        })
        .await
}

#[tokio::test]
async fn secrets_are_redacted() -> laravel::Result<()> {
    let mut config = WebPushConfig::default();
    config.vapid_private_key = Some("synthetic-private-key".to_owned().into());
    config.vapid_pem_file = Some("synthetic-pem-path".into());
    let subscription = StoredSubscription {
        auth_token: Some(Zeroizing::new("synthetic-auth-secret".into())),
        endpoint: "https://push.example.com:8443/private-path?cap=private-query".into(),
        id: Some(1),
        generation: Some(1),
        ..StoredSubscription::default()
    };
    let message = MessagePayload::Standard(WebPushMessage::new().body("synthetic-notification"));
    let sent = NotificationSent {
        report: report(&subscription.endpoint, 201),
        subscription: subscription.clone(),
        message: message.clone(),
    };
    let failed = NotificationFailed {
        report: report(&subscription.endpoint, 500),
        subscription: subscription.clone(),
        message,
    };
    let request = HttpRequest {
        endpoint: subscription.endpoint.clone(),
        headers: [
            ("Authorization".into(), "synthetic-bearer".into()),
            ("pRoXy-AuThOrIzAtIoN".into(), "synthetic-proxy".into()),
            ("Crypto-Key".into(), "synthetic-crypto-header".into()),
        ]
        .into(),
        body: Vec::new(),
    };
    let fake = testing::WebPushFake::default();
    fake.respond_with(&subscription.endpoint, 201);
    let shown = format!("{config:?} {subscription:?} {sent:?} {failed:?} {request:?} {fake:?}");
    let report_json = serde_json::to_value(&sent.report)?;
    assert_eq!(
        report_json["endpoint"],
        "https://push.example.com:8443/[REDACTED]"
    );
    assert_eq!(sent.report.endpoint(), subscription.endpoint);
    let public_json = serde_json::to_value(&subscription)?;
    assert!(public_json.get("auth_token").is_none());
    let route = PushSubscriptions::from(subscription);
    let route_json = test_app(WebPushServiceProvider::new())
        .scope(async || serde_json::to_value(&route))
        .await?;
    assert_eq!(route_json[0].as_object().unwrap().len(), 5);
    assert!(route_json[0].get("auth_token").is_none());
    let shown = format!("{shown} {report_json} {public_json} {route_json}");
    assert!(shown.contains("[REDACTED]"));
    for secret in [
        "synthetic-private-key",
        "synthetic-pem-path",
        "synthetic-auth-secret",
        "synthetic-notification",
        "synthetic-bearer",
        "synthetic-proxy",
        "synthetic-crypto-header",
        "private-path",
        "private-query",
    ] {
        assert!(!shown.contains(secret));
    }
    Ok(())
}

#[tokio::test]
async fn provider_uses_native_registration_without_publishing_assets() -> laravel::Result<()> {
    let dir = tempfile::tempdir()?;
    let app = app_builder(dir.path(), WebPushServiceProvider::new().without_migrations()).create();
    app.boot().await?;
    app.command("webpush:vapid --help")
        .await
        .assert_successful()
        .assert_output_contains("Generate VAPID keys.");
    assert!(!dir.path().join("config/webpush.php").exists());
    assert!(!dir.path().join("database/migrations").exists());
    Ok(())
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::test]
async fn provider_migrates_named_connection() -> laravel::Result<()> {
    use laravel::config::database::{ConnectionConfig, Database, SqliteOptions};
    use laravel::db;

    let dir = tempfile::tempdir()?;
    let app = app_builder(dir.path(), WebPushServiceProvider::new())
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("WEBPUSH_DB_CONNECTION", "push")
        .with_config(|config, _| {
            config
                .section_mut::<Database>()
                .add_connection("push", ConnectionConfig::sqlite(SqliteOptions::new()));
        })
        .create();
    app.command("migrate --database=push --force")
        .await
        .assert_successful();
    app.scope(async || {
        let store = laravel::resolve::<dyn SubscriptionStore>().await?;
        let endpoint = "https://push.example.com/sub/named";
        store
            .upsert_for_subscribable("users", "1", endpoint, None, None, None)
            .await?;
        assert!(store.find_by_endpoint(endpoint).await?.is_some());
        assert!(
            !db::default_connection()?
                .schema()
                .has_table("push_subscriptions")
                .await?
        );
        Ok(())
    })
    .await
}

fn browser_keys() -> (String, String) {
    let delivery = fixture(
        include_str!("../../../conformance/fixtures/delivery.json"),
        "subscription-create-nested-keys-default",
    );
    let keys = &delivery["input"]["keys"];
    (
        keys["p256dh"].as_str().unwrap().to_owned(),
        keys["auth"].as_str().unwrap().to_owned(),
    )
}

async fn register(
    store: &dyn SubscriptionStore,
    endpoint: &str,
    owner: &str,
) -> laravel::Result<StoredSubscription> {
    let (key, token) = browser_keys();
    store
        .upsert_for_subscribable("users", owner, endpoint, Some(&key), Some(&token), None)
        .await
}

#[tokio::test]
async fn serialized_routes_recheck_ownership_and_hydrate_credentials() -> laravel::Result<()> {
    let store = Arc::new(InMemorySubscriptionStore::default());
    let transport = CaptureTransport::default();
    captured_app_with_store(transport.clone(), store.clone())
        .scope(async || {
            let events = laravel::event::fake();
            let endpoints = [
                "https://push.example.com/transferred?cap=one",
                "https://push.example.com/unsubscribed?cap=two",
                "https://push.example.com/active?cap=three",
                "https://push.example.com/renewed?cap=four",
            ];
            let mut rows = Vec::new();
            for endpoint in endpoints {
                rows.push(register(store.as_ref(), endpoint, "1").await?);
            }
            let recipient = Recipient(PushSubscriptions::from(rows));
            let queued = serde_json::to_string(&recipient.0)?;
            let route: PushSubscriptions = serde_json::from_str(&queued)?;
            assert!(
                route
                    .subscriptions()
                    .iter()
                    .all(|row| row.auth_token().is_none() && row.public_key.is_none())
            );
            let transferred = register(store.as_ref(), endpoints[0], "2").await?;
            store.delete_for_subscribable("users", "1", endpoints[1]).await?;
            let renewed = register(store.as_ref(), endpoints[3], "1").await?;
            notification::to(&recipient)
                .queue(Notice(standard()))
                .on_connection("sync")
                .await?;
            assert_eq!(events.dispatched::<NotificationSent>().len(), 1);
            assert_eq!(events.dispatched::<NotificationFailed>().len(), 3);
            {
                let requests = transport.0.lock().unwrap();
                assert_eq!(requests.len(), 1);
                assert_eq!(requests[0].endpoint, endpoints[2]);
                assert!(!requests[0].body.is_empty());
            }
            let current = store.find_by_endpoint(endpoints[0]).await?.unwrap();
            assert_eq!(current.id, transferred.id);
            assert_eq!(current.subscribable_id, "2");
            assert_eq!(
                store.find_by_endpoint(endpoints[3]).await?.unwrap().generation,
                renewed.generation
            );
            assert!(store.find_by_endpoint(endpoints[1]).await?.is_none());
            Ok(())
        })
        .await
}

async fn expiry_checks_revision(store: &dyn SubscriptionStore) -> laravel::Result<()> {
    let endpoint = "https://push.example.com/expiry";
    for status in [404, 410] {
        let original = register(store, endpoint, "1").await?;
        let renewed = register(store, endpoint, "1").await?;
        assert_eq!(original.id, renewed.id);
        assert_eq!(original.updated_at, renewed.updated_at);
        assert_eq!(
            renewed.generation,
            original.generation.map(|generation| generation + 1)
        );
        DefaultReportHandler
            .handle_report(store, &report(endpoint, status), &original, &standard())
            .await?;
        assert_eq!(
            store.find_by_endpoint(endpoint).await?.unwrap().generation,
            renewed.generation
        );
        let transferred = register(store, endpoint, "2").await?;
        assert_ne!(renewed.id, transferred.id);
        assert_eq!(transferred.generation, Some(1));
        DefaultReportHandler
            .handle_report(store, &report(endpoint, status), &renewed, &standard())
            .await?;
        assert_eq!(
            store.find_by_endpoint(endpoint).await?.unwrap().id,
            transferred.id
        );
        DefaultReportHandler
            .handle_report(store, &report(endpoint, status), &transferred, &standard())
            .await?;
        assert!(store.find_by_endpoint(endpoint).await?.is_none());
    }
    Ok(())
}

#[tokio::test]
async fn memory_expiry_checks_revision() -> laravel::Result<()> {
    test_app(WebPushServiceProvider::new())
        .freeze_time()
        .scope(async || {
            let _events = laravel::event::fake();
            expiry_checks_revision(&InMemorySubscriptionStore::default()).await
        })
        .await
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
async fn sqlite_app() -> Application {
    let app = app_builder(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        WebPushServiceProvider::new(),
    )
    .with_env("DATABASE_URL", "sqlite::memory:")
    .create();
    app.command("migrate --force").await.assert_successful();
    app
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::test]
async fn sqlite_expiry_checks_revision() -> laravel::Result<()> {
    sqlite_app()
        .await
        .freeze_time()
        .scope(async || {
            let _events = laravel::event::fake();
            expiry_checks_revision(&*laravel::resolve::<dyn SubscriptionStore>().await?).await
        })
        .await
}

#[tokio::test]
async fn invalid_subscriptions_are_isolated_by_live_and_fake_delivery() -> laravel::Result<()> {
    let (key, token) = browser_keys();
    let valid = StoredSubscription {
        endpoint: "https://push.example.com/first".into(),
        public_key: Some(key),
        auth_token: Some(Zeroizing::new(token)),
        ..StoredSubscription::default()
    };
    let rows = [
        valid.clone(),
        StoredSubscription {
            endpoint: "https://127.0.0.1/blocked".into(),
            ..valid.clone()
        },
        StoredSubscription {
            endpoint: "https://push.example.com/last".into(),
            ..valid.clone()
        },
        StoredSubscription {
            endpoint: "https://push.example.com/no-key".into(),
            public_key: None,
            ..valid
        },
    ];
    for use_fake in [false, true] {
        let transport = CaptureTransport::default();
        captured_app(transport.clone())
            .scope(async || {
                let events = laravel::event::fake();
                let fake = if use_fake {
                    Some(testing::fake().await?)
                } else {
                    None
                };
                let reports = laravel::resolve::<WebPush>()
                    .await?
                    .send_to_subscriptions(&rows, &standard())
                    .await?;
                assert_eq!(
                    reports
                        .iter()
                        .map(MessageSentReport::is_success)
                        .collect::<Vec<_>>(),
                    [true, false, true, false]
                );
                assert_eq!(
                    reports
                        .iter()
                        .map(MessageSentReport::endpoint)
                        .collect::<Vec<_>>(),
                    rows.iter().map(|row| row.endpoint.as_str()).collect::<Vec<_>>()
                );
                assert_eq!(
                    reports[3].reason(),
                    laravel_rust_webpush::WebPushError::MissingEncryptionKeys.to_string()
                );
                assert_eq!(events.dispatched::<NotificationSent>().len(), 2);
                assert_eq!(events.dispatched::<NotificationFailed>().len(), 2);
                if let Some(fake) = fake {
                    fake.assert_sent_times(2);
                    assert!(transport.0.lock().unwrap().is_empty());
                } else {
                    assert_eq!(transport.0.lock().unwrap().len(), 2);
                }
                Ok::<(), laravel::Error>(())
            })
            .await?;
    }
    Ok(())
}

async fn invalid_registration_preserves_existing_row(store: &dyn SubscriptionStore) -> laravel::Result<()> {
    let endpoint = "https://push.example.com/existing";
    let original = register(store, endpoint, "1").await?;
    let (valid_key, valid_token) = browser_keys();
    let oversized_legacy_token = "A".repeat(88);
    for (url, key, token, encoding) in [
        ("http://push.example.com/cleartext", None, None, None),
        (endpoint, Some("bad-key"), None, None),
        (endpoint, None, Some("not a token"), None),
        (endpoint, None, Some("AA"), None),
        (endpoint, Some(valid_key.as_str()), None, None),
        (endpoint, None, Some(valid_token.as_str()), None),
        (
            endpoint,
            Some(valid_key.as_str()),
            Some(oversized_legacy_token.as_str()),
            Some(ContentEncoding::AesGcm),
        ),
    ] {
        assert!(
            store
                .upsert_for_subscribable("users", "2", url, key, token, encoding)
                .await
                .is_err()
        );
    }
    let current = store.find_by_endpoint(endpoint).await?.unwrap();
    assert_eq!(current.id, original.id);
    assert_eq!(current.generation, original.generation);
    assert_eq!(current.subscribable_id, "1");
    assert_eq!(current.auth_token(), original.auth_token());
    Ok(())
}

#[tokio::test]
async fn memory_validates_registration_before_transfer() -> laravel::Result<()> {
    test_app(WebPushServiceProvider::new())
        .scope(async || {
            invalid_registration_preserves_existing_row(&InMemorySubscriptionStore::default()).await
        })
        .await
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::test]
async fn sqlite_validates_encrypts_and_isolates_bad_rows() -> laravel::Result<()> {
    use laravel::db::{self, col, values};

    sqlite_app()
        .await
        .scope(async || {
            let events = laravel::event::fake();
            let store: Arc<dyn SubscriptionStore> = laravel::resolve::<dyn SubscriptionStore>().await?.into();
            invalid_registration_preserves_existing_row(store.as_ref()).await?;
            let (_, token) = browser_keys();
            let table = db::default_connection()?.table("push_subscriptions");
            let endpoints = [
                "https://push.example.com/encrypted",
                "https://push.example.com/unknown-encoding",
                "https://push.example.com/tampered",
                "https://push.example.com/bad-timestamp",
                "https://push.example.com/legacy",
            ];
            for endpoint in endpoints {
                register(store.as_ref(), endpoint, "3").await?;
            }
            let encrypted = table
                .clone()
                .filter(col("endpoint").eq(endpoints[0]))
                .select(["auth_token"])
                .first::<(String,)>()
                .await?
                .unwrap()
                .0;
            assert!(encrypted.starts_with("enc:v1:"));
            assert!(!encrypted.contains(&token));
            let active = store.find_by_endpoint(endpoints[0]).await?.unwrap();
            assert_eq!(active.auth_token(), Some(token.as_str()));
            let mut missing_id = active.clone();
            missing_id.id = None;
            assert!(!store.delete_if_matches(&missing_id).await?);
            let mut missing_gen = active.clone();
            missing_gen.generation = None;
            assert!(!store.delete_if_matches(&missing_gen).await?);
            assert!(store.find_by_endpoint(endpoints[0]).await?.is_some());
            table
                .clone()
                .filter(col("endpoint").eq(endpoints[1]))
                .update(values! { "content_encoding": "unknown" })
                .await?;
            table
                .clone()
                .filter(col("endpoint").eq(endpoints[2]))
                .update(values! { "auth_token": "enc:v1:tampered" })
                .await?;
            table
                .clone()
                .filter(col("endpoint").eq(endpoints[3]))
                .update(values! { "created_at": "not-a-timestamp" })
                .await?;
            table
                .clone()
                .filter(col("endpoint").eq(endpoints[4]))
                .update(values! { "auth_token": token.as_str() })
                .await?;
            let duplicate = table
                .insert(values! {
                    "endpoint": endpoints[0], "subscribable_type": "users", "subscribable_id": "different",
                })
                .await
                .unwrap_err();
            assert!(db::is_unique_violation(&duplicate));

            let rows = store.for_subscribable("users", "3").await?;
            assert_eq!(rows.len(), 5);
            assert!(rows[1].invalid_reason.is_some());
            assert!(rows[2].invalid_reason.is_some());
            assert!(rows[2].auth_token().is_none());
            assert!(rows[3].invalid_reason.is_some());
            assert_eq!(rows[4].auth_token(), Some(token.as_str()));
            let transport = CaptureTransport::default();
            let service = WebPush::from_config(&WebPushConfig::default(), None, None, store.clone())?
                .with_transport(transport.clone());
            let reports = service.send_to_subscriptions(&rows, &standard()).await?;
            assert_eq!(
                reports
                    .iter()
                    .map(MessageSentReport::is_success)
                    .collect::<Vec<_>>(),
                [true, false, false, false, true]
            );
            assert_eq!(
                reports
                    .iter()
                    .map(MessageSentReport::endpoint)
                    .collect::<Vec<_>>(),
                endpoints
            );
            assert_eq!(transport.0.lock().unwrap().len(), 2);
            assert_eq!(events.dispatched::<NotificationFailed>().len(), 3);
            let fake = testing::fake().await?;
            let fake_service = laravel::resolve::<WebPush>().await?;
            let fake_reports = fake_service.send_to_subscriptions(&rows, &standard()).await?;
            assert_eq!(
                fake_reports
                    .iter()
                    .map(MessageSentReport::is_success)
                    .collect::<Vec<_>>(),
                [true, false, false, false, true]
            );
            fake.assert_sent_times(2);
            let refreshed = register(store.as_ref(), endpoints[4], "3").await?;
            assert_eq!(refreshed.id, rows[4].id);
            let migrated = table
                .filter(col("endpoint").eq(endpoints[4]))
                .select(["auth_token"])
                .first::<(String,)>()
                .await?
                .unwrap()
                .0;
            assert!(migrated.starts_with("enc:v1:"));
            Ok(())
        })
        .await
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
#[tokio::test]
async fn sqlite_rejects_token_writes_without_an_app_key() -> laravel::Result<()> {
    let app = app_builder(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        WebPushServiceProvider::new(),
    )
    .with_env("DATABASE_URL", "sqlite::memory:")
    .with_config(|config, _| config.app.key = None)
    .create();
    app.command("migrate --force").await.assert_successful();
    app.scope(async || {
        let store = laravel::resolve::<dyn SubscriptionStore>().await?;
        let endpoint = "https://push.example.com/no-app-key";
        let original = store
            .upsert_for_subscribable("users", "1", endpoint, None, None, None)
            .await?;
        assert!(register(&*store, endpoint, "2").await.is_err());
        let current = store.find_by_endpoint(endpoint).await?.unwrap();
        assert_eq!(current.id, original.id);
        assert_eq!(current.generation, original.generation);
        assert!(current.auth_token().is_none());
        Ok(())
    })
    .await
}
