use laravel::{
    db::{self, Builder, FromRow, Row, col, values},
    time::Timestamp,
};
use zeroize::Zeroizing;

use super::{StoreFuture, StoredSubscription, SubscriptionStore, validate_endpoint};
use crate::{ConfigError, ContentEncoding, WebPushConfig};

laravel::db::migrations!(fn bundled_migrations = "database/migrations");

/// Return the bundled PHP-style subscription schema for the default table.
/// Register it with the Laravel migrator or use the service provider.
pub fn migrations() -> laravel::db::Migrations {
    bundled_migrations()
}

/// SQL implementation of PHP's PushSubscription persistence contract.
///
/// ```
/// use laravel_rust_webpush::{DatabaseSubscriptionStore, WebPushConfig};
/// let store = DatabaseSubscriptionStore::new(&WebPushConfig::default())?;
/// # Ok::<(), laravel_rust_webpush::ConfigError>(())
/// ```
#[derive(Clone, Debug)]
pub struct DatabaseSubscriptionStore {
    table_name: String,
    connection: Option<String>,
}

impl DatabaseSubscriptionStore {
    /// Select the table and optional connection as in PHP's webpush config.
    pub fn new(config: &WebPushConfig) -> Result<Self, ConfigError> {
        config.validate_settings()?;
        Ok(Self {
            table_name: config.table_name.clone(),
            connection: config.database_connection.clone().filter(|name| !name.is_empty()),
        })
    }

    fn connection(&self) -> laravel::Result<db::Connection> {
        match &self.connection {
            Some(name) => db::connection(name),
            None => db::default_connection(),
        }
    }

    fn table(&self, connection: &db::Connection) -> Builder {
        connection.table(self.table_name.as_str()).use_write_connection()
    }
}

impl FromRow for StoredSubscription {
    fn from_row(row: &Row) -> laravel::Result<Self> {
        let encoding: Option<String> = row.try_get("content_encoding")?;
        Ok(Self {
            id: row.try_get("id")?,
            subscribable_type: row.try_get("subscribable_type")?,
            subscribable_id: row.try_get("subscribable_id")?,
            endpoint: row.try_get("endpoint")?,
            public_key: row.try_get("public_key")?,
            auth_token: row.try_get::<Option<String>>("auth_token")?.map(Zeroizing::new),
            content_encoding: encoding.as_deref().map(str::parse).transpose()?,
            created_at: row
                .try_get::<Option<Timestamp>>("created_at")?
                .map(|time| time.to_string()),
            updated_at: row
                .try_get::<Option<Timestamp>>("updated_at")?
                .map(|time| time.to_string()),
        })
    }
}

impl SubscriptionStore for DatabaseSubscriptionStore {
    fn find_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, Option<StoredSubscription>> {
        Box::pin(async move {
            self.table(&self.connection()?)
                .filter(col("endpoint").eq(endpoint))
                .first()
                .await
        })
    }

    fn for_subscribable<'a>(
        &'a self,
        kind: &'a str,
        owner: &'a str,
    ) -> StoreFuture<'a, Vec<StoredSubscription>> {
        Box::pin(async move {
            owned_rows(self.table(&self.connection()?), kind, owner)
                .order_by(col("id").asc())
                .get()
                .await
        })
    }

    fn upsert_for_subscribable<'a>(
        &'a self,
        kind: &'a str,
        owner: &'a str,
        endpoint: &'a str,
        public_key: Option<&'a str>,
        auth_token: Option<&'a str>,
        content_encoding: Option<ContentEncoding>,
    ) -> StoreFuture<'a, StoredSubscription> {
        Box::pin(async move {
            validate_endpoint(endpoint)?;
            let connection = self.connection()?;
            let table = self.table(&connection);
            let query = table.clone().filter(col("endpoint").eq(endpoint));

            let mut remaining_retries = 2;
            loop {
                let result = connection
                    .transaction_with_attempts(3, async |_| {
                        // Start with a write so SQLite takes its writer lock before reading.
                        query.update(values! { "updated_at": col("updated_at") }).await?;
                        let old = query
                            .clone()
                            .select(["subscribable_type", "subscribable_id"])
                            .lock_for_update()
                            .first::<(String, String)>()
                            .await?;
                        let now = laravel::now().timestamp();
                        let attributes = values! {
                            "public_key": public_key,
                            "auth_token": auth_token,
                            "content_encoding": content_encoding.map(ContentEncoding::as_str),
                            "updated_at": now,
                        };
                        if old
                            .as_ref()
                            .is_some_and(|(old_kind, old_owner)| old_kind == kind && old_owner == owner)
                        {
                            query.update(attributes).await?;
                        } else {
                            if old.is_some() {
                                query.delete().await?;
                            }
                            table
                                .insert(
                                    attributes
                                        .set("endpoint", endpoint)
                                        .set("subscribable_type", kind)
                                        .set("subscribable_id", owner)
                                        .set("created_at", now),
                                )
                                .await?;
                        }
                        query
                            .first()
                            .await?
                            .ok_or_else(|| laravel::Error::msg("stored push subscription is missing"))
                    })
                    .await;
                match result {
                    Err(ref error) if remaining_retries > 0 && db::is_unique_violation(error) => {
                        remaining_retries -= 1;
                    }
                    result => return result,
                }
            }
        })
    }

    fn delete_for_subscribable<'a>(
        &'a self,
        kind: &'a str,
        owner: &'a str,
        endpoint: &'a str,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let deleted = owned_rows(self.table(&self.connection()?), kind, owner)
                .filter(col("endpoint").eq(endpoint))
                .delete()
                .await?;
            Ok(deleted != 0)
        })
    }

    fn delete_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let deleted = self
                .table(&self.connection()?)
                .filter(col("endpoint").eq(endpoint))
                .delete()
                .await?;
            Ok(deleted != 0)
        })
    }
}

fn owned_rows(table: Builder, kind: &str, owner: &str) -> Builder {
    table
        .filter(col("subscribable_type").eq(kind))
        .filter(col("subscribable_id").eq(owner))
}
