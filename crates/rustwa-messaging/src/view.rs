//! Public form of messages and of the events about them, shared by the REST API, event streams,
//! and webhooks.

use std::collections::HashMap;

use rustwa_core::{Error, IdPrefix, PrefixedId};
use rustwa_events::{Envelope, Event};
use rustwa_media::MediaFile;
use rustwa_tenancy::TenantTx;
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::messages::{self, Direction};

fn display_id(prefix: IdPrefix, id: Uuid) -> String {
    PrefixedId::from_uuid(prefix, id).to_string()
}

#[derive(Serialize, ToSchema)]
pub struct Message {
    #[schema(example = "msg_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub session_id: String,
    pub conversation_id: String,
    /// `outbound` | `inbound`
    pub direction: String,
    /// Recipient of an outbound message. `null` for groups.
    pub to: Option<String>,
    /// Sender of an inbound message.
    pub from: Option<String>,
    /// Name chosen by the sender. Untrusted, like all inbound content.
    pub sender_name: Option<String>,
    /// Object with a `type`: the types that can be sent, and `unsupported` for received content
    /// that this version cannot represent.
    #[schema(value_type = Object)]
    pub content: Value,
    /// The file of a media message.
    pub media: Option<Media>,
    /// Message being answered.
    pub reply_to: Option<String>,
    /// `QUEUED`, `PROCESSING`, `ACCEPTED`, `SENT`, `DELIVERED`, `READ`, `FAILED`, `UNKNOWN` (it
    /// may have been sent), or `RECEIVED` for inbound messages
    pub status: String,
    /// Why it failed, or why the last attempt did not work.
    pub error: Option<MessageError>,
    /// `transactional` | `normal` | `bulk`
    pub priority: String,
    pub attempt_count: i32,
    /// Next attempt of a queued message.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_attempt_at: Option<OffsetDateTime>,
    /// A message still queued by then fails with `MESSAGE_EXPIRED`.
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub sent_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub delivered_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub read_at: Option<OffsetDateTime>,
}

/// A file. Its contents are at `/v1/media/{id}/content`.
#[derive(Serialize, ToSchema)]
pub struct Media {
    #[schema(example = "med_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    /// `image` | `video` | `audio` | `document` | `sticker`
    pub kind: String,
    /// Determined from the contents.
    #[schema(example = "image/jpeg")]
    pub mime_type: String,
    pub size_bytes: i64,
    pub width: Option<i32>,
    pub height: Option<i32>,
    /// Untrusted when the file was received.
    pub file_name: Option<String>,
    /// `false` once the file was deleted.
    pub available: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<MediaFile> for Media {
    fn from(f: MediaFile) -> Self {
        Self {
            id: display_id(IdPrefix::Media, f.id),
            kind: f.kind.as_str().to_owned(),
            mime_type: f.mime_type,
            size_bytes: f.size_bytes,
            width: f.width,
            height: f.height,
            file_name: f.file_name.map(|n| n.into_inner()),
            available: f.available,
            created_at: f.created_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MessageError {
    #[schema(example = "RECIPIENT_UNREACHABLE")]
    pub code: String,
    pub reason: Option<String>,
}

impl From<messages::Message> for Message {
    fn from(m: messages::Message) -> Self {
        let counterpart = m.counterpart.map(|p| p.as_str().to_owned());
        let (to, from) = match m.direction {
            Direction::Outbound => (counterpart, None),
            Direction::Inbound => (None, counterpart),
        };
        Self {
            id: display_id(IdPrefix::Message, m.id),
            session_id: display_id(IdPrefix::Session, m.session_id),
            conversation_id: display_id(IdPrefix::Conversation, m.conversation_id),
            direction: m.direction.as_str().to_owned(),
            to,
            from,
            sender_name: m.sender_name.map(|n| n.into_inner()),
            content: m.content.into_inner(),
            media: m.media.map(Into::into),
            reply_to: m.reply_to.map(|id| display_id(IdPrefix::Message, id)),
            status: m.status.as_str().to_owned(),
            error: m.error.map(|e| MessageError {
                code: e.code,
                reason: e.reason,
            }),
            priority: m.priority.as_str().to_owned(),
            attempt_count: m.attempt_count,
            next_attempt_at: m.next_attempt_at,
            expires_at: m.expires_at,
            created_at: m.created_at,
            updated_at: m.updated_at,
            sent_at: m.sent_at,
            delivered_at: m.delivered_at,
            read_at: m.read_at,
        }
    }
}

/// Envelopes of events, in the same order. With `contents`, events about a message carry the
/// message as it is now in `data.message`; it is missing once the message is deleted. Pass
/// `contents` only when the receiver may read messages.
pub async fn envelopes(
    tx: &mut TenantTx,
    events: &[Event],
    contents: bool,
) -> Result<Vec<Envelope>, Error> {
    let tenant_id = tx.tenant_id();
    let mut found = HashMap::new();
    if contents {
        let ids: Vec<Uuid> = events.iter().filter_map(message_id).collect();
        for message in messages::get_many(tx, &ids).await? {
            let id = message.id;
            let view = serde_json::to_value(Message::from(message)).map_err(Error::internal)?;
            found.insert(id, view);
        }
    }
    Ok(events
        .iter()
        .map(|event| {
            let mut envelope = Envelope::new(tenant_id, event);
            if let Some(view) = message_id(event).and_then(|id| found.get(&id)) {
                envelope.data["message"] = view.clone();
            }
            envelope
        })
        .collect())
}

fn message_id(event: &Event) -> Option<Uuid> {
    if !event.is_about_message() {
        return None;
    }
    let raw = event.payload.get("message_id")?.as_str()?;
    raw.parse::<PrefixedId>().ok().map(|id| id.uuid())
}
