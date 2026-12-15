//! Build Web Push messages and register the Laravel adapter.
use laravel::Application;
use laravel_rust_webpush::{
    DeclarativeWebPushMessage, MessagePayload, WebPushMessage, WebPushServiceProvider,
};

fn main() -> laravel::Result<()> {
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(WebPushServiceProvider::new());
        })
        .create();

    let standard = MessagePayload::Standard(
        WebPushMessage::new()
            .title("Order ready")
            .body("Pickup is available."),
    );
    let declarative = MessagePayload::Declarative(
        DeclarativeWebPushMessage::new()
            .title("Order ready")
            .navigate("https://example.com/orders"),
    );

    println!("{}", standard.to_json()?);
    println!("{}", declarative.to_json()?);
    Ok(())
}
