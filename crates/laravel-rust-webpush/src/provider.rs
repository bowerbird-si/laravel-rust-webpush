use std::sync::Arc;

use laravel::{
    config::{Config, Env},
    container::{Container, Registrar},
    foundation::ServiceProvider,
};

#[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
use crate::InMemorySubscriptionStore;
use crate::{
    ConfigError, ReportHandler, SubscriptionStore, VapidKeysGenerateCommand, WebPush, WebPushConfig,
};
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
use crate::{DatabaseSubscriptionStore, migrations};

/// Registers the PHP WebPushServiceProvider equivalents for Laravel for Rust.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_webpush::WebPushServiceProvider;
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(WebPushServiceProvider::new());
/// });
/// ```
#[derive(Default)]
pub struct WebPushServiceProvider {
    skip_migrations: bool,
    store: Option<Arc<dyn SubscriptionStore>>,
    handler: Option<Arc<dyn ReportHandler>>,
}

impl WebPushServiceProvider {
    /// Create PHP's package provider with the default store and report handler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Skip registration of PHP's bundled subscription migration.
    pub fn without_migrations(mut self) -> Self {
        self.skip_migrations = true;
        self
    }

    /// Replace the storage behind PHP's PushSubscription model.
    pub fn with_store(mut self, store: Arc<dyn SubscriptionStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// Replace PHP's ReportHandler.
    pub fn with_report_handler(mut self, handler: Arc<dyn ReportHandler>) -> Self {
        self.handler = Some(handler);
        self
    }
}

impl ServiceProvider for WebPushServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.commands().add::<VapidKeysGenerateCommand>();
        #[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
        if !self.skip_migrations {
            app.migrations().add(migrations());
        }

        if let Some(store) = &self.store {
            app.instance_as::<dyn SubscriptionStore>(store.clone());
        } else {
            app.singleton_as::<dyn SubscriptionStore, _, _>(|app: Container| async move {
                #[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
                let store: Arc<dyn SubscriptionStore> = Arc::new(DatabaseSubscriptionStore::new(
                    app.config().section::<WebPushConfig>(),
                )?);
                #[cfg(not(any(feature = "postgres", feature = "mysql", feature = "sqlite")))]
                let store: Arc<dyn SubscriptionStore> = {
                    let _ = app;
                    Arc::new(InMemorySubscriptionStore::default())
                };
                Ok(store)
            });
        }

        let handler = self.handler.clone();
        app.singleton(move |app: Container| {
            let handler = handler.clone();
            async move {
                let config = app.config();
                let mut service = WebPush::from_config(
                    config.section::<WebPushConfig>(),
                    Some(&config.app.url),
                    Some(&config.app.base_path),
                    app.resolve::<dyn SubscriptionStore>().await?,
                )?;
                if let Some(handler) = handler {
                    service = service.with_report_handler(handler);
                }
                Ok(service)
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        let settings = config.section::<WebPushConfig>();
        settings.validate_settings()?;
        let vapid = settings.resolve_vapid(Some(&config.app.url), Some(&config.app.base_path))?;
        if config.app.env.is_production() && vapid.is_none() {
            return Err(ConfigError::MissingVapid.into());
        }
        Ok(())
    }
}
