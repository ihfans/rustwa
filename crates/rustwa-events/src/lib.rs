//! Durable event log of a tenant.
//!
//! An event is written in the transaction that makes it true, so there is no change without its
//! event and no event without its change. Consumers read the log at their own pace.

use rustwa_core::{Error, new_uuid};
use rustwa_tenancy::{TenantTx, db_err};
use serde_json::Value;
use time::OffsetDateTime;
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
}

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
