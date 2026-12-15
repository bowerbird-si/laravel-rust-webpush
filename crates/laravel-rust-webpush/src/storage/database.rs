use laravel::{
    db::{self, Builder, FromRow, Row, col, values},
    time::Timestamp,
};
use zeroize::Zeroizing;

use super::{StoreFuture, StoredSubscription, SubscriptionStore, validate_registration};
use crate::{ConfigError, ContentEncoding, WebPushConfig};

const ENCRYPTED_PREFIX: &str = "enc:v1:";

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
        let mut invalid_reason = None;
        let encoding = match row.try_get::<Option<String>>("content_encoding") {
            Ok(value) => value,
            Err(_) => {
                invalid_reason = Some("Stored push content encoding could not be decoded".to_owned());
                None
            }
        };
        let content_encoding = encoding.as_deref().and_then(|value| match value.parse() {
            Ok(encoding) => Some(encoding),
            Err(_) => {
                invalid_reason.get_or_insert_with(|| "Unsupported stored push content encoding".to_owned());
                None
            }
        });
        let public_key = match row.try_get::<Option<String>>("public_key") {
            Ok(value) => value,
            Err(_) => {
                invalid_reason
                    .get_or_insert_with(|| "Stored push public key could not be decoded".to_owned());
                None
            }
        };
        let auth_token = match row.try_get::<Option<String>>("auth_token") {
            Ok(value) => value.and_then(|value| {
                let value = Zeroizing::new(value);
                let Some(ciphertext) = value.strip_prefix(ENCRYPTED_PREFIX) else {
                    // Imported PHP rows carry plaintext until the next registration.
                    return Some(value);
                };
                match laravel::crypt::decrypt_string(ciphertext) {
                    Ok(token) => Some(Zeroizing::new(token)),
                    Err(_) => {
                        invalid_reason.get_or_insert_with(|| {
                            "Stored push authentication secret could not be decrypted".to_owned()
                        });
                        None
                    }
                }
            }),
            Err(_) => {
                invalid_reason.get_or_insert_with(|| {
                    "Stored push authentication secret could not be decoded".to_owned()
                });
                None
            }
        };
        let created_at = match row.try_get::<Option<Timestamp>>("created_at") {
            Ok(value) => value.map(|time| time.to_string()),
            Err(_) => {
                invalid_reason.get_or_insert_with(|| {
                    "Stored push subscription timestamp could not be decoded".to_owned()
                });
                None
            }
        };
        let updated_at = match row.try_get::<Option<Timestamp>>("updated_at") {
            Ok(value) => value.map(|time| time.to_string()),
            Err(_) => {
                invalid_reason.get_or_insert_with(|| {
                    "Stored push subscription timestamp could not be decoded".to_owned()
                });
                None
            }
        };
        Ok(Self {
            id: row.try_get("id")?,
            generation: row.try_get("generation")?,
            invalid_reason,
            subscribable_type: row.try_get("subscribable_type")?,
            subscribable_id: row.try_get("subscribable_id")?,
            endpoint: row.try_get("endpoint")?,
            public_key,
            auth_token,
            content_encoding,
            created_at,
            updated_at,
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
            validate_registration(endpoint, public_key, auth_token, content_encoding)?;
            let encrypted = auth_token
                .map(laravel::crypt::encrypt_string)
                .transpose()?
                .map(|payload| format!("{ENCRYPTED_PREFIX}{payload}"));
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
                            .select(["subscribable_type", "subscribable_id", "generation"])
                            .lock_for_update()
                            .first::<(String, String, i64)>()
                            .await?;
                        let now = laravel::now().timestamp();
                        let attributes = values! {
                            "public_key": public_key,
                            "auth_token": encrypted.as_deref(),
                            "content_encoding": content_encoding.map(ContentEncoding::as_str),
                            "updated_at": now,
                        };
                        if let Some((old_kind, old_owner, generation)) = &old
                            && old_kind == kind
                            && old_owner == owner
                        {
                            super::next_generation(*generation)?;
                            query
                                .update(attributes.set("generation", col("generation") + 1_i64))
                                .await?;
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
                                        .set("created_at", now)
                                        .set("generation", 1_i64),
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

    fn delete_if_matches<'a>(&'a self, subscription: &'a StoredSubscription) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let (Some(id), Some(generation)) = (subscription.id, subscription.generation) else {
                return Ok(false);
            };
            let deleted = owned_rows(
                self.table(&self.connection()?),
                &subscription.subscribable_type,
                &subscription.subscribable_id,
            )
            .filter(col("endpoint").eq(subscription.endpoint.as_str()))
            .filter(col("id").eq(id))
            .filter(col("generation").eq(generation))
            .delete()
            .await?;
            Ok(deleted > 0)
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
