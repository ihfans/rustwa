//! Messages, conversations, and the queue between the API and the session workers.
//!
//! The `messages` table is the queue. [`messages::enqueue`] stores a message for a session, and
//! only the worker that holds the lease of that session sends it, with the functions in [`queue`].
//!
//! A message is sent at most once per attempt, and an attempt is repeated on its own only when it
//! is certain that nothing was sent. Everything else becomes `UNKNOWN` and waits for a delivery
//! report or for a person.
//!
//! Every function that writes expects the caller to hold the row lock of the session. That keeps
//! the events of a session in order and makes each change see the one before.

mod content;
pub mod conversations;
pub mod idempotency;
pub mod messages;
pub mod queue;
pub mod view;

pub use content::{Button, Content, SendAs};
pub use queue::RetryPolicy;

use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId};
use rustwa_events::EventType;
use rustwa_tenancy::TenantTx;
use serde_json::json;
use uuid::Uuid;

/// `LISTEN/NOTIFY` channel that wakes the sender of a session; the payload is the session ID.
pub const NOTIFY_CHANNEL: &str = "rustwa_outbox";

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(json!({ "reason": reason }))
}

fn invalid(field: &str) -> Error {
    Error::validation(json!({ field: "invalid" }))
}

/// Why a message is not where it should be. Stable codes, safe to show.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Fault<'a> {
    pub code: &'a str,
    pub reason: Option<&'a str>,
}

/// Record an event about a message. It carries IDs and codes only, so contents are stored, and
/// deleted, in one place.
pub(crate) async fn emit(
    tx: &mut TenantTx,
    session_id: Uuid,
    event: EventType,
    message_id: Uuid,
    conversation_id: Uuid,
    fault: Option<Fault<'_>>,
) -> Result<(), Error> {
    let mut payload = json!({
        "message_id": PrefixedId::from_uuid(IdPrefix::Message, message_id),
        "conversation_id": PrefixedId::from_uuid(IdPrefix::Conversation, conversation_id),
    });
    if let Some(fault) = fault {
        payload["error"] = json!({ "code": fault.code, "reason": fault.reason });
    }
    rustwa_events::insert_for_session(tx, session_id, event, &payload).await?;
    Ok(())
}
