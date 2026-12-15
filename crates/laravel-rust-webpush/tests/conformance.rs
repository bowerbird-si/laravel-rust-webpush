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
    AutomaticPadding, DeclarativeWebPushMessage, ENDPOINT_MAX_LENGTH, InMemorySubscriptionStore,
    MessagePayload, MessageSentReport, NotificationFailed, NotificationSent, PushSubscriptions, Receives,
    StoredSubscription, SubscriptionStore, WebPush, WebPushChannel, WebPushConfig, WebPushMessage,
    WebPushServiceProvider, generate_vapid_keys, testing,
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
    let store = Arc::new(InMemorySubscriptionStore::default());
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
    assert!(!path.exists());
    app.command("webpush:vapid")
        .await
        .assert_successful()
        .assert_output_contains("VAPID keys set successfully.")
        .assert_output_missing("VAPID_PRIVATE_KEY=");
    let original = std::fs::read_to_string(&path)?;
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
    assert!(std::fs::read_to_string(&path)? != after);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    }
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

#[test]
fn secrets_are_redacted() {
    let mut config = WebPushConfig::default();
    config.vapid_private_key = Some("synthetic-private-key".to_owned().into());
    config.vapid_pem_file = Some("synthetic-pem-path".into());
    let subscription = StoredSubscription {
        auth_token: Some(Zeroizing::new("synthetic-auth-secret".into())),
        endpoint: "https://push.example.com/sub/one".into(),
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
    let shown = format!("{config:?} {subscription:?} {sent:?} {failed:?}");
    assert!(shown.contains("[REDACTED]"));
    for secret in [
        "synthetic-private-key",
        "synthetic-pem-path",
        "synthetic-auth-secret",
        "synthetic-notification",
    ] {
        assert!(!shown.contains(secret));
    }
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
