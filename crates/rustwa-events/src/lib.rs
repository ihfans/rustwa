//! Durable event log of a tenant.
//!
//! An event is written in the transaction that makes it true, so there is no change without its
//! event and no event without its change. Consumers read the log at their own pace.

mod hub;
mod reader;
pub mod retention;

pub use hub::{EventHub, HubLimits, Subscription, TooManyStreams};
pub use reader::{Cursor, Page, Positioned, Reader, Scope};

use rustwa_core::{Error, IdPrefix, PrefixedId, new_uuid};
use rustwa_tenancy::{TenantTx, db_err};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

macro_rules! event_types {
    ($($(#[$meta:meta])* $variant:ident => $name:literal,)*) => {
        /// Kind of event. The names are part of the public API.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum EventType {
            $($(#[$meta])* $variant,)*
        }

        impl EventType {
            pub const ALL: &'static [EventType] = &[$(EventType::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(EventType::$variant => $name,)*
                }
            }
        }
    };
}

event_types! {
    SessionCreated => "session.created",
    SessionConnected => "session.connected",
    /// The connection is gone, on request or not.
    SessionDisconnected => "session.disconnected",
    SessionReconnecting => "session.reconnecting",
    /// New pairing data can be fetched. The event does not contain it.
    SessionQrUpdated => "session.qr.updated",
    /// Unlinked from the phone or blocked. It has to be paired again.
    SessionLoggedOut => "session.logged_out",
    /// Any other change of the session status.
    SessionStatusChanged => "session.status_changed",
    SessionDeleted => "session.deleted",
    /// Message events name the message; the contents are read from there.
    MessageQueued => "message.queued",
    MessageSent => "message.sent",
    MessageDelivered => "message.delivered",
    MessageRead => "message.read",
    MessageFailed => "message.failed",
    /// Nobody knows whether it was sent. Another event follows if that becomes clear.
    MessageUnknown => "message.unknown",
    MessageReceived => "message.received",
    MessageReaction => "message.reaction",
    /// Disabled after its endpoint failed for a long time.
    WebhookFailed => "webhook.failed",
}

/// `LISTEN/NOTIFY` channel that announces new events once they are committed. The payload is the
/// UUID of the tenant. A trigger on the table sends it.
pub const NOTIFY_CHANNEL: &str = "rustwa_events";

/// Current version of every event payload.
pub const EVENT_VERSION: i32 = 1;

/// A stored event.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Event {
    pub id: Uuid,
    pub seq: i64,
    pub session_id: Option<Uuid>,
    pub event_type: String,
    pub event_version: i32,
    pub payload: Value,
    pub occurred_at: OffsetDateTime,
}

impl Event {
    /// Whether the event is about a message, which takes the permission to read messages.
    pub fn is_about_message(&self) -> bool {
        self.event_type.starts_with("message.")
    }
}

/// An event as consumers receive it, on every transport.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Envelope {
    /// Stays the same when an event is delivered again.
    #[schema(example = "evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    #[serde(rename = "type")]
    #[schema(example = "message.received")]
    pub event_type: String,
    /// Version of the format of `data`.
    pub version: i32,
    pub tenant_id: String,
    /// `null` for events that are not about a session.
    pub session_id: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    #[schema(value_type = Object)]
    pub data: Value,
}

impl Envelope {
    pub fn new(tenant_id: Uuid, event: &Event) -> Self {
        let id = |prefix, id| PrefixedId::from_uuid(prefix, id).to_string();
        Self {
            id: id(IdPrefix::Event, event.id),
            event_type: event.event_type.clone(),
            version: event.event_version,
            tenant_id: id(IdPrefix::Tenant, tenant_id),
            session_id: event.session_id.map(|s| id(IdPrefix::Session, s)),
            occurred_at: event.occurred_at,
            data: event.payload.clone(),
        }
    }
}

/// Append an event about a session. `payload` is a JSON object without secrets. Hold the lock of
/// the session row, which keeps its events in order.
pub async fn insert_for_session(
    tx: &mut TenantTx,
    session_id: Uuid,
    event_type: EventType,
    payload: &Value,
) -> Result<Uuid, Error> {
    let id = new_uuid();
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "INSERT INTO events (id, tenant_id, session_id, event_type, event_version, payload,
                             occurred_at)
         VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(session_id)
    .bind(event_type.as_str())
    .bind(EVENT_VERSION)
    .bind(payload)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(id)
}

/// Append an event that is not about a session. `payload` is a JSON object without secrets.
pub async fn insert_for_tenant(
    tx: &mut TenantTx,
    event_type: EventType,
    payload: &Value,
) -> Result<Uuid, Error> {
    let id = new_uuid();
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "INSERT INTO events (id, tenant_id, event_type, event_version, payload, occurred_at)
         VALUES ($1, $2, $3, $4, $5, clock_timestamp())",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(event_type.as_str())
    .bind(EVENT_VERSION)
    .bind(payload)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(id)
}

/// Events of one session in order, starting after `after`.
pub async fn list_for_session(
    tx: &mut TenantTx,
    session_id: Uuid,
    after: i64,
    limit: i64,
) -> Result<Vec<Event>, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(
        "SELECT id, seq, session_id, event_type, event_version, payload, occurred_at
         FROM events WHERE tenant_id = $1 AND session_id = $2 AND seq > $3
         ORDER BY seq LIMIT $4",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(after)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)
}
