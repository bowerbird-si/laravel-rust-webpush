use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Urgency, WebPushError};

/// Per-message or client-wide options accepted by PHP's WebPush::setDefaultOptions().
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendOptions {
    /// Time to live in seconds, PHP's TTL option.
    #[serde(rename = "TTL", skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// RFC 8030 delivery urgency.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub urgency: Option<Urgency>,
    /// A replacement topic of up to 32 base64url characters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Content type of the original payload, PHP's contentType option.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Maximum number of notifications processed in one batch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// Maximum number of in-flight requests in a pooled flush.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_concurrency: Option<usize>,
}

impl SendOptions {
    /// Return PHP's built-in WebPush defaults.
    pub fn web_push_defaults() -> Self {
        Self {
            ttl: Some(2_419_200),
            content_type: Some("application/octet-stream".to_owned()),
            batch_size: Some(1000),
            request_concurrency: Some(100),
            ..Self::default()
        }
    }

    /// Validate options before building HTTP headers or flushing the queue.
    pub fn validate(&self) -> Result<(), WebPushError> {
        if self.topic.as_ref().is_some_and(|topic| {
            topic.is_empty()
                || topic.len() > 32
                || !topic
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        }) {
            return Err(WebPushError::InvalidTopic);
        }
        if self.content_type.as_ref().is_some_and(|value| {
            value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control() && byte != b'\t')
        }) {
            return Err(WebPushError::InvalidContentType);
        }
        if self.batch_size == Some(0) || self.request_concurrency == Some(0) {
            return Err(WebPushError::InvalidBatchOptions);
        }
        Ok(())
    }

    pub(crate) fn over(self, defaults: &Self) -> Self {
        Self {
            ttl: self.ttl.or(defaults.ttl),
            urgency: self.urgency.or(defaults.urgency),
            topic: self.topic.or_else(|| defaults.topic.clone()),
            content_type: self.content_type.or_else(|| defaults.content_type.clone()),
            batch_size: self.batch_size.or(defaults.batch_size),
            request_concurrency: self.request_concurrency.or(defaults.request_concurrency),
        }
    }
}

const FIELD_ORDER: &[&str] = &[
    "title",
    "actions",
    "badge",
    "body",
    "dir",
    "icon",
    "image",
    "lang",
    "navigate",
    "renotify",
    "requireInteraction",
    "silent",
    "tag",
    "timestamp",
    "vibrate",
    "data",
];

fn php_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !matches!(value.as_str(), "" | "0"),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn filtered(fields: &Map<String, Value>) -> Value {
    let output: Map<_, _> = FIELD_ORDER
        .iter()
        .filter_map(|&name| {
            fields
                .get(name)
                .filter(|value| php_truthy(value))
                .map(|value| (name.to_owned(), value.clone()))
        })
        .collect();
    if output.is_empty() {
        Value::Array(Vec::new())
    } else {
        Value::Object(output)
    }
}

fn append_action(fields: &mut Map<String, Value>, mut action: Value, icon: Option<&str>) {
    if let Some(icon) = icon {
        action["icon"] = json!(icon);
    }
    let actions = fields
        .entry("actions")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(actions) = actions {
        actions.push(action);
    }
}

macro_rules! setters {
    ($(#[$doc:meta] $method:ident($ty:ty) => $field:literal $(as $convert:ty)?),+ $(,)?) => {
        $(
            #[$doc]
            pub fn $method(mut self, value: $ty) -> Self {
                $(let value: $convert = value.into();)?
                self.fields.insert($field.to_owned(), json!(value));
                self
            }
        )+
    };
}

macro_rules! common_setters {
    () => {
        setters! {
            /// Set the title, like PHP's title().
            title(impl Into<String>) => "title" as String,
            /// Set the badge URL, like PHP's badge().
            badge(impl Into<String>) => "badge" as String,
            /// Set body text, like PHP's body().
            body(impl Into<String>) => "body" as String,
            /// Set text direction, like PHP's dir().
            dir(impl Into<String>) => "dir" as String,
            /// Set the icon URL, like PHP's icon().
            icon(impl Into<String>) => "icon" as String,
            /// Set the image URL, like PHP's image().
            image(impl Into<String>) => "image" as String,
            /// Set the language, like PHP's lang().
            lang(impl Into<String>) => "lang" as String,
            /// Set whether to notify for replacements, like PHP's renotify().
            renotify(bool) => "renotify",
            /// Set whether interaction is required, like PHP's requireInteraction().
            require_interaction(bool) => "requireInteraction",
            /// Set the notification tag, like PHP's tag().
            tag(impl Into<String>) => "tag" as String,
            /// Set the vibration pattern, like PHP's vibrate().
            vibrate(Vec<i64>) => "vibrate",
            /// Set application data, like PHP's data().
            data(Value) => "data",
        }
    };
}

macro_rules! option_methods {
    () => {
        /// Replace the send options, like PHP's options().
        pub fn with_options(mut self, options: SendOptions) -> Self {
            self.options = options;
            self
        }

        /// Read the send options, like PHP's getOptions().
        pub fn options(&self) -> &SendOptions {
            &self.options
        }
    };
}

/// PHP's NotificationChannels WebPushMessage builder.
#[derive(Clone, Default, Deserialize, Serialize)]
pub struct WebPushMessage {
    fields: Map<String, Value>,
    options: SendOptions,
}

impl WebPushMessage {
    /// Start an empty PHP WebPushMessage.
    pub fn new() -> Self {
        Self::default()
    }

    common_setters!();
    option_methods!();

    /// Append an action, like PHP's WebPushMessage::action().
    pub fn action(mut self, title: &str, action: &str, icon: Option<&str>) -> Self {
        append_action(
            &mut self.fields,
            json!({ "title": title, "action": action }),
            icon,
        );
        self
    }

    /// Build the PHP WebPushMessage::toArray() representation.
    pub fn to_json_value(&self) -> Value {
        filtered(&self.fields)
    }

    /// Encode the message for delivery.
    pub fn to_json(&self) -> Result<String, WebPushError> {
        serde_json::to_string(&self.to_json_value()).map_err(|_| WebPushError::InvalidMessage)
    }
}

/// PHP's NotificationChannels DeclarativeWebPushMessage builder.
#[derive(Clone, Deserialize, Serialize)]
pub struct DeclarativeWebPushMessage {
    fields: Map<String, Value>,
    options: SendOptions,
    mutable: Option<bool>,
}

impl Default for DeclarativeWebPushMessage {
    fn default() -> Self {
        Self {
            fields: Map::new(),
            options: SendOptions {
                content_type: Some("application/json".to_owned()),
                ..SendOptions::default()
            },
            mutable: None,
        }
    }
}

impl DeclarativeWebPushMessage {
    /// Start a PHP DeclarativeWebPushMessage with the JSON content type.
    pub fn new() -> Self {
        Self::default()
    }

    common_setters!();
    option_methods!();

    setters! {
        /// Set the default navigation URL, like PHP's navigate().
        navigate(impl Into<String>) => "navigate" as String,
        /// Set whether delivery is silent, like PHP's silent().
        silent(bool) => "silent",
        /// Set the notification timestamp, like PHP's timestamp().
        timestamp(i64) => "timestamp",
    }

    /// Set mutability, like PHP's DeclarativeWebPushMessage::mutable().
    pub fn mutable(mut self, value: bool) -> Self {
        self.mutable = Some(value);
        self
    }

    /// Append an action with a navigation URL, like PHP's DeclarativeWebPushMessage::action().
    pub fn action(mut self, title: &str, action: &str, navigate: &str, icon: Option<&str>) -> Self {
        append_action(
            &mut self.fields,
            json!({ "title": title, "action": action, "navigate": navigate }),
            icon,
        );
        self
    }

    /// Validate and build PHP's DeclarativeWebPushMessage::toArray() representation.
    pub fn to_json_value(&self) -> Result<Value, WebPushError> {
        for (field, error) in [
            ("title", WebPushError::MissingTitle),
            ("navigate", WebPushError::MissingNavigate),
        ] {
            if self
                .fields
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(|value| {
                    value
                        .trim_matches([' ', '\t', '\n', '\r', '\0', '\x0b'])
                        .is_empty()
                })
            {
                return Err(error);
            }
        }
        let mut payload = json!({ "web_push": 8030, "notification": filtered(&self.fields) });
        if let Some(mutable) = self.mutable {
            payload["mutable"] = json!(mutable);
        }
        Ok(payload)
    }

    /// Validate and encode the declarative message for delivery.
    pub fn to_json(&self) -> Result<String, WebPushError> {
        serde_json::to_string(&self.to_json_value()?).map_err(|_| WebPushError::InvalidMessage)
    }
}

/// A notification payload built by either PHP message builder.
#[derive(Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub enum MessagePayload {
    /// A PHP WebPushMessage.
    Standard(WebPushMessage),
    /// A PHP DeclarativeWebPushMessage.
    Declarative(DeclarativeWebPushMessage),
}

impl MessagePayload {
    /// Read the send options from PHP's message getOptions().
    pub fn options(&self) -> &SendOptions {
        match self {
            Self::Standard(message) => message.options(),
            Self::Declarative(message) => message.options(),
        }
    }

    /// Encode the message for delivery.
    pub fn to_json(&self) -> Result<String, WebPushError> {
        match self {
            Self::Standard(message) => message.to_json(),
            Self::Declarative(message) => message.to_json(),
        }
    }
}

impl std::fmt::Debug for MessagePayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Standard(_) => f.write_str("MessagePayload::Standard([REDACTED])"),
            Self::Declarative(_) => f.write_str("MessagePayload::Declarative([REDACTED])"),
        }
    }
}
