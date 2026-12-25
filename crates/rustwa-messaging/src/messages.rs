//! Messages as the API sees them.

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_events::EventType;
use rustwa_media::MediaFile;
use rustwa_provider::{CapabilitySet, PhoneNumber, ProviderError, Redacted};
use rustwa_tenancy::{Page, TenantTx, db_err};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::content::{Content, References, has_nul, outbound};
use crate::conversations::{self, Kind};
use crate::{NOTIFY_CHANNEL, conflict, emit, invalid};

/// How long a message may wait in the queue unless the sender says otherwise.
pub const DEFAULT_TTL_SECONDS: u32 = 24 * 3600;
pub const MIN_TTL_SECONDS: u32 = 10;
pub const MAX_TTL_SECONDS: u32 = 7 * 24 * 3600;

macro_rules! statuses {
    ($($(#[$meta:meta])* $variant:ident => $name:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum MessageStatus {
            $($(#[$meta])* $variant,)*
        }

        impl MessageStatus {
            pub const ALL: &'static [MessageStatus] = &[$(MessageStatus::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(MessageStatus::$variant => $name,)*
                }
            }
        }
    };
}

statuses! {
    /// Stored, waiting for its turn or for the next attempt.
    Queued => "QUEUED",
    /// Being handed to the provider.
    Processing => "PROCESSING",
    /// The provider took it over. Not proof that it was sent.
    Accepted => "ACCEPTED",
    Sent => "SENT",
    Delivered => "DELIVERED",
    Read => "READ",
    Failed => "FAILED",
    /// It may have been sent.
    Unknown => "UNKNOWN",
    /// The status of every inbound message.
    Received => "RECEIVED",
}

impl MessageStatus {
    pub fn from_name(raw: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == raw)
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, Error> {
        Self::from_name(raw).ok_or_else(|| Error::internal("unknown message status in database"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Outbound,
    Inbound,
}

impl Direction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Inbound => "inbound",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        [Self::Outbound, Self::Inbound]
            .into_iter()
            .find(|d| d.as_str() == raw)
    }
}

/// Who goes first within a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// One-time codes and the like.
    Transactional,
    Normal,
    /// Many messages that can wait.
    Bulk,
}

impl Priority {
    pub const fn level(self) -> i16 {
        match self {
            Self::Transactional => 0,
            Self::Normal => 5,
            Self::Bulk => 9,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transactional => "transactional",
            Self::Normal => "normal",
            Self::Bulk => "bulk",
        }
    }

    const fn from_level(level: i16) -> Self {
        match level {
            ..=2 => Self::Transactional,
            3..=6 => Self::Normal,
            _ => Self::Bulk,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageError {
    pub code: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: Uuid,
    pub session_id: Uuid,
    pub conversation_id: Uuid,
    pub direction: Direction,
    /// The other person, `None` for messages to a group.
    pub counterpart: Option<PhoneNumber>,
    pub sender_name: Option<Redacted<String>>,
    /// Object with a `type`. See [`Content`]; inbound messages have a few more types.
    pub content: Redacted<Value>,
    /// The file of a media message, also when it was deleted since.
    pub media: Option<MediaFile>,
    pub reply_to: Option<Uuid>,
    pub status: MessageStatus,
    pub error: Option<MessageError>,
    pub priority: Priority,
    pub attempt_count: i32,
    /// Set while the message is queued.
    pub next_attempt_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub sent_at: Option<OffsetDateTime>,
    pub delivered_at: Option<OffsetDateTime>,
    pub read_at: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    session_id: Uuid,
    conversation_id: Uuid,
    direction: String,
    counterpart: Option<String>,
    sender_name: Option<String>,
    payload: Value,
    media_id: Option<Uuid>,
    reply_to_message_id: Option<Uuid>,
    status: String,
    error_code: Option<String>,
    error_reason: Option<String>,
    priority: i16,
    attempt_count: i32,
    next_attempt_at: Option<OffsetDateTime>,
    expires_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    sent_at: Option<OffsetDateTime>,
    delivered_at: Option<OffsetDateTime>,
    read_at: Option<OffsetDateTime>,
}

const SELECT: &str = "SELECT m.id, m.session_id, m.conversation_id, m.direction,
        COALESCE(m.sender, CASE WHEN c.kind = 'person' THEN c.address END) AS counterpart,
        m.sender_name, m.payload, m.media_id, m.reply_to_message_id, m.status, m.error_code, m.error_reason,
        m.priority, m.attempt_count,
        CASE WHEN m.status = 'QUEUED' THEN m.next_attempt_at END AS next_attempt_at,
        m.expires_at, m.created_at, m.updated_at, m.sent_at, m.delivered_at, m.read_at
    FROM messages m
    JOIN conversations c ON c.tenant_id = m.tenant_id AND c.id = m.conversation_id";

/// Messages from rows, together with their files.
async fn load(tx: &mut TenantTx, rows: Vec<Row>) -> Result<Vec<Message>, Error> {
    let ids: Vec<Uuid> = rows.iter().filter_map(|r| r.media_id).collect();
    let files = rustwa_media::files::get_many(tx, &ids).await?;
    rows.into_iter()
        .map(|row| {
            let media = files.iter().find(|f| Some(f.id) == row.media_id).cloned();
            Message::from_row(row, media)
        })
        .collect()
}

impl Message {
    fn from_row(row: Row, media: Option<MediaFile>) -> Result<Self, Error> {
        Ok(Self {
            media,
            id: row.id,
            session_id: row.session_id,
            conversation_id: row.conversation_id,
            direction: Direction::from_name(&row.direction)
                .ok_or_else(|| Error::internal("unknown message direction in database"))?,
            counterpart: row.counterpart.map(|p| p.parse()).transpose()?,
            sender_name: row.sender_name.map(Redacted::new),
            content: row.payload.into(),
            reply_to: row.reply_to_message_id,
            status: MessageStatus::parse(&row.status)?,
            error: row.error_code.map(|code| MessageError {
                code,
                reason: row.error_reason,
            }),
            priority: Priority::from_level(row.priority),
            attempt_count: row.attempt_count,
            next_attempt_at: row.next_attempt_at,
            expires_at: row.expires_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
            sent_at: row.sent_at,
            delivered_at: row.delivered_at,
            read_at: row.read_at,
        })
    }
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Message, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE m.tenant_id = $1 AND m.id = $2"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let row = row.ok_or(ErrorCode::NotFound)?;
    let message = load(tx, vec![row]).await?.pop();
    Ok(message.ok_or(ErrorCode::NotFound)?)
}

/// Those of the given messages that exist, in no particular order.
pub(crate) async fn get_many(tx: &mut TenantTx, ids: &[Uuid]) -> Result<Vec<Message>, Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE m.tenant_id = $1 AND m.id = ANY($2)"
    )))
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    load(tx, rows).await
}

/// What [`list`] returns. `None` = any.
#[derive(Debug, Clone, Copy, Default)]
pub struct Filter {
    pub session_id: Option<Uuid>,
    pub conversation_id: Option<Uuid>,
    pub direction: Option<Direction>,
    pub status: Option<MessageStatus>,
}

/// Newest first, starting after `cursor`.
pub async fn list(
    tx: &mut TenantTx,
    filter: &Filter,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Message>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT}
         WHERE m.tenant_id = $1 AND ($2::uuid IS NULL OR m.id < $2)
           AND ($3::uuid IS NULL OR m.session_id = $3)
           AND ($4::uuid IS NULL OR m.conversation_id = $4)
           AND ($5::text IS NULL OR m.direction = $5)
           AND ($6::text IS NULL OR m.status = $6)
         ORDER BY m.id DESC LIMIT $7"
    )))
    .bind(tenant_id)
    .bind(cursor)
    .bind(filter.session_id)
    .bind(filter.conversation_id)
    .bind(filter.direction.map(Direction::as_str))
    .bind(filter.status.map(MessageStatus::as_str))
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    let items = load(tx, rows).await?;
    Ok(Page::from_overfetch(items, limit, |m: &Message| m.id))
}

/// One attempt to hand a message to the provider.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Attempt {
    pub attempt_number: i32,
    /// `PROCESSING` | `ACCEPTED` | `NOT_SENT` | `UNKNOWN`
    pub status: String,
    pub error_code: Option<String>,
    pub error_reason: Option<String>,
    pub provider_code: Option<i64>,
    pub started_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
}

/// The latest attempts of a message, newest first.
pub async fn attempts(tx: &mut TenantTx, id: Uuid, limit: i64) -> Result<Vec<Attempt>, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(
        "SELECT attempt_number, status, error_code, error_reason, provider_code, started_at,
                finished_at
         FROM message_attempts WHERE tenant_id = $1 AND message_id = $2
         ORDER BY attempt_number DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(limit)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)
}

#[derive(Debug, Clone)]
pub enum Target {
    Phone(PhoneNumber),
    /// An existing conversation of the same session, the way to write to a group.
    Conversation(Uuid),
}

#[derive(Debug, Clone)]
pub struct NewMessage {
    pub to: Target,
    pub content: Content,
    pub reply_to: Option<Uuid>,
    pub priority: Priority,
    pub ttl_seconds: u32,
}

/// Provider ID of a message in the chat with this address, `None` when there is no such message or
/// it was never sent.
pub(crate) async fn external_id(
    tx: &mut TenantTx,
    session_id: Uuid,
    kind: Kind,
    address: &str,
    id: Uuid,
) -> Result<Option<String>, Error> {
    let tenant_id = tx.tenant_id();
    let found: Option<Option<String>> = sqlx::query_scalar(
        "SELECT m.external_message_id FROM messages m
         JOIN conversations c ON c.tenant_id = m.tenant_id AND c.id = m.conversation_id
         WHERE m.tenant_id = $1 AND m.id = $2 AND m.session_id = $3
           AND c.kind = $4 AND c.address = $5",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(session_id)
    .bind(kind.as_str())
    .bind(address)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(found.flatten())
}

/// Check a message against the provider and put it into the queue of the session. The caller has
/// locked the session.
pub async fn enqueue(
    tx: &mut TenantTx,
    session_id: Uuid,
    capabilities: CapabilitySet,
    new: &NewMessage,
) -> Result<Message, Error> {
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&new.ttl_seconds) {
        return Err(invalid("ttl_seconds"));
    }
    let (kind, address) = match &new.to {
        Target::Phone(phone) => (Kind::Person, phone.as_str().to_owned()),
        Target::Conversation(id) => conversations::address(tx, session_id, *id)
            .await?
            .ok_or_else(|| invalid("to"))?,
    };
    let payload = serde_json::to_value(&new.content).map_err(Error::internal)?;
    if has_nul(&payload) {
        return Err(invalid("content"));
    }
    let mut references = References::default();
    if let Some(target) = new.reply_to {
        let found = external_id(tx, session_id, kind, &address, target).await?;
        references.reply_to = Some(found.ok_or_else(|| invalid("reply_to"))?);
    }
    if let Some(target) = new.content.reaction_target()? {
        references.reaction_target = external_id(tx, session_id, kind, &address, target).await?;
    }
    let media_id = new.content.media_id()?;
    if let Some(media_id) = media_id {
        let file = rustwa_media::files::attach(tx, media_id).await?;
        references.media = Some(file.ok_or_else(|| invalid("media_id"))?);
    }
    let id = new_uuid();
    let message = outbound(id, kind, &address, new.content.clone(), references)?;
    let missing = message.required_capabilities().minus(capabilities);
    if !missing.is_empty() {
        return Err(ProviderError::missing_capabilities(missing).into());
    }

    let conversation_id = conversations::find_or_create(tx, session_id, kind, &address, id).await?;
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "INSERT INTO messages (id, tenant_id, session_id, conversation_id, direction, message_type,
                               payload, reply_to_message_id, status, priority, next_attempt_at,
                               ttl_seconds, expires_at, media_id)
         VALUES ($1, $2, $3, $4, 'outbound', $5, $6, $7, 'QUEUED', $8, now(), $9,
                 now() + make_interval(secs => $9), $10)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(session_id)
    .bind(conversation_id)
    .bind(new.content.kind())
    .bind(payload)
    .bind(new.reply_to)
    .bind(new.priority.level())
    .bind(i32::try_from(new.ttl_seconds).map_err(Error::internal)?)
    .bind(media_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    conversations::touch(tx, conversation_id, id, None).await?;
    let event = EventType::MessageQueued;
    emit(tx, session_id, event, id, conversation_id, None).await?;
    notify(tx, session_id).await?;
    get(tx, id).await
}

/// Queue a message again that failed. One with an unknown result may have arrived, so repeating it
/// needs `accept_duplicate`. The caller has locked the session.
pub async fn retry(tx: &mut TenantTx, id: Uuid, accept_duplicate: bool) -> Result<Message, Error> {
    let tenant_id = tx.tenant_id();
    let (status, media_id): (String, Option<Uuid>) = sqlx::query_as(
        "SELECT status, media_id FROM messages WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    match MessageStatus::parse(&status)? {
        MessageStatus::Failed => {}
        MessageStatus::Unknown if accept_duplicate => {}
        MessageStatus::Unknown => return Err(ErrorCode::ResultUnknown.into()),
        _ => return Err(conflict("not_retryable")),
    }
    if let Some(media_id) = media_id
        && rustwa_media::files::attach(tx, media_id).await?.is_none()
    {
        return Err(conflict("media_deleted"));
    }
    sqlx::query(
        "UPDATE messages
         SET status = 'QUEUED', error_code = NULL, error_reason = NULL, retry_count = 0,
             external_message_id = NULL, next_attempt_at = now(),
             expires_at = now() + make_interval(secs => ttl_seconds),
             sent_at = NULL, delivered_at = NULL, read_at = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let message = get(tx, id).await?;
    let (session_id, event) = (message.session_id, EventType::MessageQueued);
    emit(tx, session_id, event, id, message.conversation_id, None).await?;
    notify(tx, session_id).await?;
    Ok(message)
}

/// Wake the sender of a session. Delivered when the transaction commits.
async fn notify(tx: &mut TenantTx, session_id: Uuid) -> Result<(), Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(session_id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}
