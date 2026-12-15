# Cookbook

Complete recipes for sending standard and declarative Web Push notifications, managing browser subscriptions, handling delivery events, and testing offline.

## Send a notification through `WebPushChannel`

**Goal:** Deliver a classic Service Worker notification to all subscriptions belonging to a user.

Implement `Receives<WebPushChannel>` on your notifiable type and `ToChannel<WebPushChannel, User>` on your notification. Each send encrypts per subscription, attaches VAPID headers, and dispatches events in route order.

```rust
use laravel::notification::{self, Notification, Receives, ToChannel};
use laravel_rust_webpush::{
    MessagePayload, PushSubscriptions, StoredSubscription, WebPushChannel, WebPushMessage,
};

struct User {
    subscriptions: Vec<StoredSubscription>,
}

impl Receives<WebPushChannel> for User {
    fn route(&self) -> Option<PushSubscriptions> {
        Some(PushSubscriptions::from(self.subscriptions.clone()))
    }
}

struct OrderShipped {
    order_number: u64,
}

impl Notification<User> for OrderShipped {
    type Channels = WebPushChannel;
}

impl ToChannel<WebPushChannel, User> for OrderShipped {
    fn message(&self, _notifiable: &User) -> laravel::Result<impl Into<MessagePayload>> {
        Ok(MessagePayload::Standard(
            WebPushMessage::new()
                .title("Order shipped")
                .body(format!("Order #{} is on its way.", self.order_number))
                .icon("/icons/box.png")
                .tag(format!("order-{}", self.order_number))
                .action("Track", "track_order", None)
                .data(serde_json::json!({ "order_number": self.order_number })),
        ))
    }
}

async fn notify_user(user: &User) -> laravel::Result<()> {
    notification::to(user)
        .send(OrderShipped { order_number: 42 })
        .await
}
```

If `user.subscriptions` is empty, `WebPushChannel` returns `Ok(())` without encrypting or calling the push service.

## Send a W3C Declarative Web Push notification

**Goal:** Deliver a Declarative Web Push message (`web_push: 8030`) with `Content-Type: application/json` so supporting browsers can display it without waking a Service Worker.

`DeclarativeWebPushMessage` defaults its `content_type` option to `application/json` and validates that both `title` and `navigate` are non-blank before queueing or sending.

```rust
use laravel_rust_webpush::{DeclarativeWebPushMessage, MessagePayload, SendOptions, Urgency};

fn build_declarative() -> laravel::Result<MessagePayload> {
    let options = SendOptions {
        content_type: Some("application/json".into()),
        ttl: Some(3600),
        urgency: Some(Urgency::High),
        topic: Some("alerts".into()),
        ..SendOptions::default()
    };

    let message = DeclarativeWebPushMessage::new()
        .title("Security alert")
        .navigate("https://example.com/account/sessions")
        .body("A new browser signed in.")
        .mutable(false)
        .require_interaction(true)
        .action("Review", "review", "https://example.com/account/sessions", None)
        .with_options(options);

    let payload = MessagePayload::Declarative(message);
    let _json = payload.to_json()?;
    Ok(payload)
}
```

`WebPushChannel::check()` rejects missing or blank `title`/`navigate` fields and payloads exceeding 4,078 bytes before a notification is queued or transmitted. For a service that accepts 4,096-byte HTTP bodies, keep unpadded `aes128gcm` plaintext to 3,993 bytes or less. See [RFC 8291 §4](https://www.rfc-editor.org/rfc/rfc8291.html#section-4).

## Store, update, and transfer browser subscriptions

**Goal:** Persist a browser's `PushSubscription` object for an authenticated user and transfer ownership cleanly if a shared device switches accounts.

Implement `Subscribable` on your user type and call the `HasPushSubscriptions` extension methods against the registered `SubscriptionStore` (`DatabaseSubscriptionStore` or `InMemorySubscriptionStore`).

```rust
use laravel_rust_webpush::{
    ContentEncoding, HasPushSubscriptions, InMemorySubscriptionStore, Subscribable,
};

struct Account {
    id: i64,
}

impl Subscribable for Account {
    fn subscribable_type(&self) -> &str {
        "users"
    }

    fn subscribable_id(&self) -> String {
        self.id.to_string()
    }
}

async fn save_browser_subscription(
    store: &InMemorySubscriptionStore,
    account: &Account,
) -> laravel::Result<()> {
    let saved = account
        .update_push_subscription(
            store,
            "https://push.example.com/wpush/v2/device-1",
            Some("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
            Some("BTBZMqHH6r4Tts7J_aSIgg"),
            Some(ContentEncoding::Aes128Gcm),
        )
        .await?;

    assert!(account.owns_push_subscription(&saved));

    let all = account.push_subscriptions(store).await?;
    assert_eq!(all.len(), 1);

    account
        .delete_push_subscription(store, "https://push.example.com/wpush/v2/device-1")
        .await?;
    Ok(())
}
```

When a different `Subscribable` saves an endpoint that already belongs to another account, `update_push_subscription` deletes the previous owner's row and inserts a new row for the current account, matching PHP's `HasPushSubscriptions`.

## Listen for delivery outcomes and expiry cleanup

**Goal:** Record metrics or log failures when push services accept or reject notifications.

`DefaultReportHandler` deletes the matching subscription revision when a push service returns HTTP `404` or `410`, then dispatches `NotificationFailed`. Non-expiry errors (`429`, `5xx`, transport errors) keep the subscription and still dispatch `NotificationFailed`.

```rust
use laravel::event::{Event, listener};
use laravel_rust_webpush::{NotificationFailed, NotificationSent};

#[listener]
async fn on_push_sent(event: Event<NotificationSent>) -> laravel::Result<()> {
    let _endpoint = laravel_rust_webpush_core::redact_endpoint(event.report.endpoint());
    let _status = event.report.status_code();
    Ok(())
}

#[listener]
async fn on_push_failed(event: Event<NotificationFailed>) -> laravel::Result<()> {
    if event.report.is_subscription_expired() {
        // Record an expiry. A concurrent renewal or transfer survives cleanup.
    }
    Ok(())
}
```

To customize failure handling, implement `ReportHandler` and pass it to `WebPushServiceProvider::new().with_report_handler(...)`.

## Test notifications offline with `testing::fake()`

**Goal:** Verify notification payloads and expiry cleanup in tests without contacting external push services or setting VAPID keys.

`testing::fake()` only installs when `APP_ENV=testing` and refuses to run in production or other environments.

```rust
use laravel::notification;
use laravel_rust_webpush::testing;

async fn verify_delivery<U, N>(user: &U, notification_value: N) -> laravel::Result<()>
where
    U: laravel::notification::Receives<laravel_rust_webpush::WebPushChannel> + Send + Sync,
    N: laravel::notification::Notification<U, Channels = laravel_rust_webpush::WebPushChannel>
        + laravel::notification::ToChannel<laravel_rust_webpush::WebPushChannel, U>
        + Send
        + Sync,
{
    let fake = testing::fake().await?;
    fake.respond_with("https://push.example.com/sub/expired", 410);

    notification::to(user).send(notification_value).await?;

    fake.assert_sent_times(1);
    Ok(())
}
```

## Use `laravel-rust-webpush-core` without Laravel

**Goal:** Encrypt payloads, sign VAPID headers, and flush batches in a standalone Rust service or worker.

```rust
use laravel_rust_webpush_core::{
    ContentEncoding, ReqwestTransport, Subscription, VapidConfig, WebPushClient, WebPushMessage,
    generate_vapid_keys,
};

async fn send_standalone() -> Result<(), Box<dyn std::error::Error>> {
    let keys = generate_vapid_keys()?;
    let vapid = VapidConfig::from_keys(
        "https://example.com",
        &keys.public_key,
        keys.private_key.as_str(),
    )?;

    let transport = ReqwestTransport::new()?;
    let mut client = WebPushClient::new(transport)
        .with_vapid(vapid)
        .with_reuse_vapid_headers(true);

    let subscription = Subscription::new(
        "https://push.example.com/wpush/v2/sub-1",
        Some("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4".into()),
        Some("BTBZMqHH6r4Tts7J_aSIgg".into()),
        Some(ContentEncoding::Aes128Gcm),
    )?;

    let payload = WebPushMessage::new().title("Standalone").to_json()?;
    client.queue_notification(subscription, Some(payload.as_bytes()), Default::default())?;
    for report in client.flush(None).await? {
        println!("{report:?}");
    }
    Ok(())
}
```
