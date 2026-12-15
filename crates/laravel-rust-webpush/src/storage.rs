use std::{collections::BTreeMap, fmt, future::Future, pin::Pin, sync::Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{ContentEncoding, ENDPOINT_MAX_LENGTH, Subscription, WebPushError};

/// A persisted PHP PushSubscription row.
///
/// ```
/// use laravel_rust_webpush::StoredSubscription;
/// assert!(StoredSubscription::default().auth_token().is_none());
/// ```
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct StoredSubscription {
    /// Database identity, if persisted.
    pub id: Option<i64>,
    /// PHP's polymorphic owner type.
    pub subscribable_type: String,
    /// PHP's polymorphic owner ID.
    pub subscribable_id: String,
    /// The browser-provided push endpoint.
    pub endpoint: String,
    /// The browser's public encryption key.
    pub public_key: Option<String>,
    /// The browser's redacted authentication secret.
    #[serde(with = "auth_token")]
    pub auth_token: Option<Zeroizing<String>>,
    /// The negotiated encoding; older rows can omit it.
    pub content_encoding: Option<ContentEncoding>,
    /// When the row was first stored.
    pub created_at: Option<String>,
    /// When the row was last updated.
    pub updated_at: Option<String>,
}

impl fmt::Debug for StoredSubscription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSubscription")
            .field("id", &self.id)
            .field("subscribable_type", &self.subscribable_type)
            .field("subscribable_id", &self.subscribable_id)
            .field("endpoint", &self.endpoint)
            .field("public_key", &self.public_key)
            .field("auth_token", &self.auth_token.as_ref().map(|_| "[REDACTED]"))
            .field("content_encoding", &self.content_encoding)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl StoredSubscription {
    /// Convert a stored row as PHP's WebPushChannel::send does, including the
    /// legacy null encoding fallback. Invalid endpoints or keys return an error.
    pub fn to_core_subscription(&self) -> Result<Subscription, WebPushError> {
        Subscription::new(
            &self.endpoint,
            self.public_key.clone(),
            self.auth_token().map(str::to_owned),
            Some(self.content_encoding.unwrap_or(ContentEncoding::Aes128Gcm)),
        )
    }

    /// Borrow the PHP model's auth_token for encryption.
    pub fn auth_token(&self) -> Option<&str> {
        self.auth_token.as_ref().map(|value| value.as_str())
    }

    fn belongs_to(&self, owner_type: &str, owner_id: &str) -> bool {
        self.subscribable_type == owner_type && self.subscribable_id == owner_id
    }
}

/// A polymorphic owner of PHP PushSubscription rows.
pub trait Subscribable {
    /// The PHP morph type, such as "users".
    fn subscribable_type(&self) -> &str;
    /// The owner identifier as stored in the PHP morph relation.
    fn subscribable_id(&self) -> String;
}

/// PHP HasPushSubscriptions behavior for any subscribable.
pub trait HasPushSubscriptions: Subscribable {
    /// Load PHP's pushSubscriptions relation for this owner.
    fn push_subscriptions<'a>(
        &'a self,
        store: &'a dyn SubscriptionStore,
    ) -> StoreFuture<'a, Vec<StoredSubscription>> {
        let id = self.subscribable_id();
        let kind = self.subscribable_type();
        Box::pin(async move { store.for_subscribable(kind, &id).await })
    }

    /// Implement PHP's updatePushSubscription, transferring ownership if needed.
    fn update_push_subscription<'a>(
        &'a self,
        store: &'a dyn SubscriptionStore,
        endpoint: &'a str,
        public_key: Option<&'a str>,
        auth_token: Option<&'a str>,
        content_encoding: Option<ContentEncoding>,
    ) -> StoreFuture<'a, StoredSubscription> {
        let id = self.subscribable_id();
        let kind = self.subscribable_type();
        Box::pin(async move {
            store
                .upsert_for_subscribable(kind, &id, endpoint, public_key, auth_token, content_encoding)
                .await
        })
    }

    /// Implement PHP's ownsPushSubscription.
    fn owns_push_subscription(&self, subscription: &StoredSubscription) -> bool {
        subscription.belongs_to(self.subscribable_type(), &self.subscribable_id())
    }

    /// Implement PHP's owner-scoped deletePushSubscription.
    fn delete_push_subscription<'a>(
        &'a self,
        store: &'a dyn SubscriptionStore,
        endpoint: &'a str,
    ) -> StoreFuture<'a, bool> {
        let id = self.subscribable_id();
        let kind = self.subscribable_type();
        Box::pin(async move { store.delete_for_subscribable(kind, &id, endpoint).await })
    }
}

impl<T: Subscribable + ?Sized> HasPushSubscriptions for T {}

/// Future for an operation on PHP's push subscription relation.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// Persistence contract for PHP's PushSubscription and HasPushSubscriptions.
pub trait SubscriptionStore: Send + Sync {
    /// Find a row as in PHP's findByEndpoint.
    fn find_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, Option<StoredSubscription>>;

    /// Load PHP's polymorphic pushSubscriptions relation.
    fn for_subscribable<'a>(
        &'a self,
        subscribable_type: &'a str,
        subscribable_id: &'a str,
    ) -> StoreFuture<'a, Vec<StoredSubscription>>;

    /// Create, update in place, or transfer an endpoint as in PHP's updatePushSubscription.
    fn upsert_for_subscribable<'a>(
        &'a self,
        subscribable_type: &'a str,
        subscribable_id: &'a str,
        endpoint: &'a str,
        public_key: Option<&'a str>,
        auth_token: Option<&'a str>,
        content_encoding: Option<ContentEncoding>,
    ) -> StoreFuture<'a, StoredSubscription>;

    /// Delete only an endpoint owned by the given PHP morph relation.
    fn delete_for_subscribable<'a>(
        &'a self,
        subscribable_type: &'a str,
        subscribable_id: &'a str,
        endpoint: &'a str,
    ) -> StoreFuture<'a, bool>;

    /// Delete an expired endpoint as in PHP's ReportHandler.
    fn delete_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, bool>;
}

fn validate_endpoint(endpoint: &str) -> laravel::Result<()> {
    if endpoint.is_empty()
        || endpoint.len() > ENDPOINT_MAX_LENGTH
        || !endpoint.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(laravel::Error::msg(
            "push endpoint must be nonempty printable ASCII without spaces and at most 1024 bytes",
        ));
    }
    Ok(())
}

#[derive(Default)]
struct MemoryRows {
    subscriptions: BTreeMap<String, StoredSubscription>,
    last_id: i64,
}

/// In-memory implementation of PHP's PushSubscription storage contract.
///
/// ```
/// use laravel_rust_webpush::InMemorySubscriptionStore;
/// let store = InMemorySubscriptionStore::default();
/// ```
#[derive(Default)]
pub struct InMemorySubscriptionStore(Mutex<MemoryRows>);

impl InMemorySubscriptionStore {
    fn rows(&self) -> laravel::Result<std::sync::MutexGuard<'_, MemoryRows>> {
        self.0
            .lock()
            .map_err(|_| laravel::Error::msg("push subscription store lock failed"))
    }
}

impl SubscriptionStore for InMemorySubscriptionStore {
    fn find_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, Option<StoredSubscription>> {
        Box::pin(async move { Ok(self.rows()?.subscriptions.get(endpoint).cloned()) })
    }

    fn for_subscribable<'a>(
        &'a self,
        kind: &'a str,
        owner: &'a str,
    ) -> StoreFuture<'a, Vec<StoredSubscription>> {
        Box::pin(async move {
            let mut rows: Vec<_> = self
                .rows()?
                .subscriptions
                .values()
                .filter(|row| row.belongs_to(kind, owner))
                .cloned()
                .collect();
            rows.sort_by_key(|row| row.id);
            Ok(rows)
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
            let mut rows = self.rows()?;
            let old = rows
                .subscriptions
                .get(endpoint)
                .filter(|row| row.belongs_to(kind, owner));
            let now = laravel::now().timestamp().to_string();
            let (id, created_at) = if let Some(old) = old {
                (old.id, old.created_at.clone())
            } else {
                rows.last_id += 1;
                (Some(rows.last_id), Some(now.clone()))
            };
            let row = StoredSubscription {
                id,
                subscribable_type: kind.to_owned(),
                subscribable_id: owner.to_owned(),
                endpoint: endpoint.to_owned(),
                public_key: public_key.map(str::to_owned),
                auth_token: auth_token.map(|value| Zeroizing::new(value.to_owned())),
                content_encoding,
                created_at,
                updated_at: Some(now),
            };
            rows.subscriptions.insert(endpoint.to_owned(), row.clone());
            Ok(row)
        })
    }

    fn delete_for_subscribable<'a>(
        &'a self,
        kind: &'a str,
        owner: &'a str,
        endpoint: &'a str,
    ) -> StoreFuture<'a, bool> {
        Box::pin(async move {
            let mut rows = self.rows()?;
            if !rows
                .subscriptions
                .get(endpoint)
                .is_some_and(|row| row.belongs_to(kind, owner))
            {
                return Ok(false);
            }
            Ok(rows.subscriptions.remove(endpoint).is_some())
        })
    }

    fn delete_by_endpoint<'a>(&'a self, endpoint: &'a str) -> StoreFuture<'a, bool> {
        Box::pin(async move { Ok(self.rows()?.subscriptions.remove(endpoint).is_some()) })
    }
}

#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
mod database;
#[cfg(any(feature = "postgres", feature = "mysql", feature = "sqlite"))]
pub use database::{DatabaseSubscriptionStore, migrations};

mod auth_token {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        value: &Option<Zeroizing<String>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_ref().map(|value| value.as_str()).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map(Zeroizing::new))
    }
}
