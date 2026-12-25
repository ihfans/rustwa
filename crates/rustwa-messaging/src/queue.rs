//! What the worker that holds a session does with its messages.
//!
//! Order: transactional before normal before bulk, then oldest first. Messages of one
//! conversation are handed over one at a time, so they keep their order unless one has to wait
//! for a retry. Each session has its own queue and its own sender, so no tenant waits for the
//! messages of another.

use std::time::Duration;

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_events::EventType;
use rustwa_jobs::BackoffPolicy;
use rustwa_media::MediaFile;
use rustwa_provider::{
    DeliveryStatus, DeliveryUpdate, ErrorClass, InboundContent, InboundMessage, OutboundMessage,
    PhoneNumber, ProviderError, ProviderErrorCode, SendOutcome,
};
use rustwa_storage::PgPool;
use rustwa_tenancy::{PlatformAccess, TenantContext, TenantTx, db_err, platform_tx, tenant_tx};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::content::{Content, References, outbound};
use crate::conversations::{self, Kind};
use crate::messages::{MessageStatus, Priority, external_id};
use crate::{Fault, emit};

/// Rows changed per query by the functions that end many messages at once.
const BATCH: i64 = 500;

/// When to try a message again that certainly was not sent.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub backoff: BackoffPolicy,
    /// Retries after which the message fails. Waiting for a connection does not count.
    pub max_retries: i32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            backoff: BackoffPolicy {
                base: Duration::from_secs(2),
                max: Duration::from_secs(300),
                jitter: true,
            },
            max_retries: 8,
        }
    }
}

/// A message to hand to the provider now.
#[derive(Debug)]
pub struct Outgoing {
    pub id: Uuid,
    pub attempt: i32,
    pub bulk: bool,
    /// Without the contents of `media`, which the sender has to load.
    pub message: OutboundMessage,
    pub media: Option<MediaFile>,
}

#[derive(Debug)]
pub enum Next {
    Send(Box<Outgoing>),
    /// Nothing to do now. The time until the next retry is due, if there is one.
    Idle(Option<Duration>),
}

/// Take the next message. It is `PROCESSING` until [`record`] stores the outcome. `allow_bulk`
/// is `false` when bulk messages already use their share of the sender.
pub async fn next(tx: &mut TenantTx, session_id: Uuid, allow_bulk: bool) -> Result<Next, Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        conversation_id: Uuid,
        kind: String,
        address: String,
        payload: Value,
        media_id: Option<Uuid>,
        reply_to_message_id: Option<Uuid>,
        priority: i16,
        attempt: i32,
    }
    expire(tx, session_id).await?;
    let tenant_id = tx.tenant_id();
    let bulk = Priority::Bulk.level();
    loop {
        let row: Option<Row> = sqlx::query_as(
            "UPDATE messages m
             SET status = 'PROCESSING', attempt_count = attempt_count + 1, updated_at = now()
             FROM conversations c
             WHERE c.tenant_id = m.tenant_id AND c.id = m.conversation_id AND m.id = (
                 SELECT q.id FROM messages q
                 WHERE q.tenant_id = $1 AND q.session_id = $2 AND q.status = 'QUEUED'
                   AND q.next_attempt_at <= clock_timestamp()
                   AND q.expires_at > clock_timestamp()
                   AND ($3 OR q.priority < $4)
                   AND NOT EXISTS (
                       SELECT 1 FROM messages p
                       WHERE p.tenant_id = $1 AND p.session_id = $2 AND p.status = 'PROCESSING'
                         AND p.conversation_id = q.conversation_id)
                 ORDER BY q.priority, q.id LIMIT 1)
             RETURNING m.id, m.conversation_id, c.kind, c.address, m.payload,
                       m.media_id, m.reply_to_message_id, m.priority, m.attempt_count AS attempt",
        )
        .bind(tenant_id)
        .bind(session_id)
        .bind(allow_bulk)
        .bind(bulk)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            let wait: Option<f64> = sqlx::query_scalar(
                "SELECT EXTRACT(EPOCH FROM min(next_attempt_at) - clock_timestamp())::float8
                 FROM messages
                 WHERE tenant_id = $1 AND session_id = $2 AND status = 'QUEUED'
                   AND next_attempt_at > clock_timestamp()",
            )
            .bind(tenant_id)
            .bind(session_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;
            let wait = wait.map(|s| Duration::try_from_secs_f64(s).unwrap_or_default());
            return Ok(Next::Idle(wait));
        };
        sqlx::query(
            "INSERT INTO message_attempts (id, tenant_id, message_id, attempt_number, status,
                                           started_at)
             VALUES ($1, $2, $3, $4, 'PROCESSING', clock_timestamp())",
        )
        .bind(new_uuid())
        .bind(tenant_id)
        .bind(row.id)
        .bind(row.attempt)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        let kind = Kind::parse(&row.kind)?;
        let mut references = References::default();
        // Written by `enqueue`. If this version cannot read it, only this message fails.
        let mut content = serde_json::from_value::<Content>(row.payload).map_err(|_| {
            ProviderError::new(ProviderErrorCode::InvalidRequest).with_reason("content_invalid")
        });
        if let Some(target) = row.reply_to_message_id {
            references.reply_to = external_id(tx, session_id, kind, &row.address, target).await?;
            if references.reply_to.is_none() {
                // It is being sent again itself.
                content = Err(ProviderError::new(ProviderErrorCode::InvalidRequest)
                    .with_reason("reply_to_invalid"));
            }
        }
        if let Ok(content) = &content
            && let Ok(Some(target)) = content.reaction_target()
        {
            references.reaction_target =
                external_id(tx, session_id, kind, &row.address, target).await?;
        }
        if let Some(media_id) = row.media_id {
            references.media = rustwa_media::files::attach(tx, media_id).await?;
        }
        let media = references.media.clone();
        let message = content.and_then(|c| outbound(row.id, kind, &row.address, c, references));
        match message {
            Ok(message) => {
                return Ok(Next::Send(Box::new(Outgoing {
                    id: row.id,
                    attempt: row.attempt,
                    bulk: row.priority >= bulk,
                    message,
                    media,
                })));
            }
            Err(err) => {
                let fault = fault_of(&err);
                finish_attempt(tx, row.id, row.attempt, "NOT_SENT", Some(fault), None).await?;
                fail(tx, session_id, row.id, row.conversation_id, fault).await?;
            }
        }
    }
}

fn fault_of(err: &ProviderError) -> Fault<'static> {
    Fault {
        code: err.code().error_code().as_str(),
        reason: err.reason(),
    }
}

/// Returns `false` when the outcome of this attempt is already stored.
async fn finish_attempt(
    tx: &mut TenantTx,
    id: Uuid,
    attempt: i32,
    status: &str,
    fault: Option<Fault<'_>>,
    provider_code: Option<i64>,
) -> Result<bool, Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "UPDATE message_attempts
         SET status = $4, error_code = $5, error_reason = $6, provider_code = $7,
             finished_at = clock_timestamp()
         WHERE tenant_id = $1 AND message_id = $2 AND attempt_number = $3
           AND status = 'PROCESSING'",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(attempt)
    .bind(status)
    .bind(fault.map(|f| f.code))
    .bind(fault.and_then(|f| f.reason))
    .bind(provider_code)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(done.rows_affected() == 1)
}

async fn fail(
    tx: &mut TenantTx,
    session_id: Uuid,
    id: Uuid,
    conversation_id: Uuid,
    fault: Fault<'_>,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE messages SET status = 'FAILED', error_code = $3, error_reason = $4,
                             updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(fault.code)
    .bind(fault.reason)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let event = EventType::MessageFailed;
    emit(tx, session_id, event, id, conversation_id, Some(fault)).await
}

/// Store the outcome of an attempt. Storing it again changes nothing.
pub async fn record(
    tx: &mut TenantTx,
    session_id: Uuid,
    id: Uuid,
    attempt: i32,
    outcome: &SendOutcome,
    policy: &RetryPolicy,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<(Uuid, String, i32, i32)> = sqlx::query_as(
        "SELECT conversation_id, status, attempt_count, retry_count FROM messages
         WHERE tenant_id = $1 AND session_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some((conversation_id, status, current, retry_count)) = row else {
        return Ok(());
    };
    let unknown = match outcome {
        SendOutcome::Unknown(unknown) => Some(unknown.error()),
        _ => None,
    };
    let (label, error) = match outcome {
        SendOutcome::Accepted(_) => ("ACCEPTED", None),
        SendOutcome::NotSent(err) => ("NOT_SENT", Some(err)),
        SendOutcome::Unknown(_) => ("UNKNOWN", unknown.as_ref()),
    };
    let fault = error.map(fault_of);
    let provider_code = error.and_then(ProviderError::provider_code);
    if !finish_attempt(tx, id, attempt, label, fault, provider_code).await? || current != attempt {
        return Ok(());
    }
    // A delivery report can be faster than the answer to the send. It knows more.
    let undecided = status == MessageStatus::Processing.as_str();
    match outcome {
        SendOutcome::Accepted(accepted) => {
            sqlx::query(
                "UPDATE messages
                 SET external_message_id = $3, error_code = NULL, error_reason = NULL,
                     status = CASE WHEN status = 'PROCESSING' THEN 'ACCEPTED' ELSE status END,
                     updated_at = now()
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(id)
            .bind(&accepted.external_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
            Ok(())
        }
        SendOutcome::Unknown(unknown) if undecided => {
            let external = unknown.external_id.as_deref();
            let fault = fault_of(&unknown.error());
            set_unknown(tx, session_id, id, conversation_id, external, fault).await
        }
        SendOutcome::NotSent(err) if undecided => {
            // Not the fault of the message. Its expiry limits the waiting.
            let waiting = matches!(
                err.code(),
                ProviderErrorCode::NotConnected | ProviderErrorCode::Disabled
            ) || err.code() == ProviderErrorCode::Unavailable
                && err.reason() == Some(MEDIA_UNAVAILABLE);
            let gives_up = !waiting
                && (err.class() != ErrorClass::Retryable || retry_count >= policy.max_retries);
            if gives_up {
                return fail(tx, session_id, id, conversation_id, fault_of(err)).await;
            }
            let round = if waiting { attempt } else { retry_count + 1 };
            let delay = policy
                .backoff
                .delay(round.unsigned_abs())
                .max(err.retry_after().unwrap_or_default());
            let fault = fault_of(err);
            sqlx::query(
                "UPDATE messages
                 SET status = 'QUEUED', error_code = $3, error_reason = $4,
                     retry_count = $6,
                     next_attempt_at = clock_timestamp() + make_interval(secs => $5),
                     updated_at = now()
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(id)
            .bind(fault.code)
            .bind(fault.reason)
            .bind(delay.as_secs_f64())
            .bind(if waiting {
                retry_count
            } else {
                retry_count + 1
            })
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
            Ok(())
        }
        SendOutcome::Unknown(_) | SendOutcome::NotSent(_) => Ok(()),
    }
}

async fn set_unknown(
    tx: &mut TenantTx,
    session_id: Uuid,
    id: Uuid,
    conversation_id: Uuid,
    external: Option<&str>,
    fault: Fault<'_>,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE messages
         SET status = 'UNKNOWN', error_code = $3, error_reason = $4,
             external_message_id = COALESCE($5, external_message_id), updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(fault.code)
    .bind(fault.reason)
    .bind(external)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let event = EventType::MessageUnknown;
    emit(tx, session_id, event, id, conversation_id, Some(fault)).await
}

/// Messages that are `PROCESSING`, without those in `except`.
async fn processing(
    tx: &mut TenantTx,
    session_id: Uuid,
    except: &[Uuid],
) -> Result<Vec<(Uuid, Uuid, i32)>, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(
        "SELECT id, conversation_id, attempt_count FROM messages
         WHERE tenant_id = $1 AND session_id = $2 AND status = 'PROCESSING' AND id <> ALL($3)
         ORDER BY id FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(except)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)
}

/// Nobody will report the outcome of sends that are still open, for example because their worker
/// disappeared: they become `UNKNOWN`. Call it when a connection starts and when it has ended.
pub async fn interrupt(tx: &mut TenantTx, session_id: Uuid) -> Result<(), Error> {
    for (id, conversation_id, attempt) in processing(tx, session_id, &[]).await? {
        let fault = Fault {
            code: ErrorCode::ResultUnknown.as_str(),
            reason: Some("interrupted"),
        };
        finish_attempt(tx, id, attempt, "UNKNOWN", Some(fault), None).await?;
        set_unknown(tx, session_id, id, conversation_id, None, fault).await?;
    }
    Ok(())
}

/// Put messages back that were taken but, for sure, never handed over: all that the sender does
/// not have in `in_flight`. This happens when the answer to a commit got lost.
pub async fn release(tx: &mut TenantTx, session_id: Uuid, in_flight: &[Uuid]) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    for (id, _, attempt) in processing(tx, session_id, in_flight).await? {
        let fault = Fault {
            code: ErrorCode::InternalError.as_str(),
            reason: Some("not_handed_over"),
        };
        finish_attempt(tx, id, attempt, "NOT_SENT", Some(fault), None).await?;
        sqlx::query(
            "UPDATE messages SET status = 'QUEUED', updated_at = now()
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// End queued messages whose time is over. Returns how many, at most [`BATCH`].
async fn expire(tx: &mut TenantTx, session_id: Uuid) -> Result<usize, Error> {
    let fault = Fault {
        code: ErrorCode::MessageExpired.as_str(),
        reason: None,
    };
    let condition = "expires_at <= clock_timestamp()";
    end_queued(tx, session_id, condition, fault).await
}

async fn end_queued(
    tx: &mut TenantTx,
    session_id: Uuid,
    condition: &'static str,
    fault: Fault<'_>,
) -> Result<usize, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, conversation_id FROM messages
         WHERE tenant_id = $1 AND session_id = $2 AND status = 'QUEUED' AND {condition}
         ORDER BY id LIMIT $3 FOR UPDATE"
    )))
    .bind(tenant_id)
    .bind(session_id)
    .bind(BATCH)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    for (id, conversation_id) in &rows {
        fail(tx, session_id, *id, *conversation_id, fault).await?;
    }
    Ok(rows.len())
}

/// End everything that is still open, because the session is being deleted.
pub async fn abandon(tx: &mut TenantTx, session_id: Uuid) -> Result<(), Error> {
    interrupt(tx, session_id).await?;
    let fault = Fault {
        code: ErrorCode::SessionNotConnected.as_str(),
        reason: Some("session_deleted"),
    };
    while end_queued(tx, session_id, "true", fault).await? > 0 {}
    Ok(())
}

/// End expired messages of all tenants, also of sessions that no worker holds. Returns how many.
pub async fn sweep(pool: &PgPool) -> Result<usize, Error> {
    let mut tx = platform_tx(pool, PlatformAccess::MessageHousekeeping).await?;
    let sessions = TenantContext::for_expired_messages(&mut tx, 100).await?;
    tx.commit().await?;
    let mut ended = 0;
    for (ctx, session_id) in sessions {
        loop {
            let mut tx = tenant_tx(pool, &ctx).await?;
            sqlx::query("SELECT 1 FROM sessions WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
                .bind(ctx.tenant_id())
                .bind(session_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            let count = expire(&mut tx, session_id).await?;
            tx.commit().await?;
            ended += count;
            if count == 0 {
                break;
            }
        }
    }
    Ok(ended)
}

const fn rank(status: MessageStatus) -> u8 {
    match status {
        MessageStatus::Sent => 1,
        MessageStatus::Delivered => 2,
        MessageStatus::Read => 3,
        _ => 0,
    }
}

/// Apply a delivery report. Reports may come late, twice, or in any order; a status never goes
/// backwards. Returns `false` when the message is not known yet or its send is not answered yet:
/// try again after the next [`record`].
pub async fn apply_update(
    tx: &mut TenantTx,
    session_id: Uuid,
    update: &DeliveryUpdate,
) -> Result<bool, Error> {
    use MessageStatus as S;
    let tenant_id = tx.tenant_id();
    let row: Option<(Uuid, Uuid, String, Option<String>, bool, bool)> = sqlx::query_as(
        "SELECT id, conversation_id, status, external_message_id,
                sent_at IS NOT NULL, delivered_at IS NOT NULL
         FROM messages
         WHERE tenant_id = $1 AND session_id = $2 AND direction = 'outbound'
           AND (id = $3 OR $3::uuid IS NULL AND external_message_id = $4)
         ORDER BY id DESC LIMIT 1 FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(session_id)
    .bind(update.client_ref)
    .bind(&update.external_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some((id, conversation_id, status, external, was_sent, was_delivered)) = row else {
        return Ok(false);
    };
    let from = S::parse(&status)?;
    let to = match update.status {
        DeliveryStatus::Failed(code) => {
            if from == S::Processing {
                return Ok(false);
            }
            // It may be about an earlier attempt.
            let same = external.is_none_or(|e| e == update.external_id);
            if same && matches!(from, S::Accepted | S::Sent | S::Unknown) {
                let fault = Fault {
                    code: code.error_code().as_str(),
                    reason: Some("delivery_failed"),
                };
                fail(tx, session_id, id, conversation_id, fault).await?;
            }
            return Ok(true);
        }
        DeliveryStatus::Sent => match from {
            S::Processing => return Ok(false),
            // Queued again since, or known to have failed after it left.
            S::Queued | S::Failed => return Ok(true),
            _ => S::Sent,
        },
        // Whatever we believed: it arrived. A queued repetition is not needed any more.
        DeliveryStatus::Delivered => S::Delivered,
        DeliveryStatus::Read => S::Read,
    };
    if rank(to) <= rank(from) {
        return Ok(true);
    }
    sqlx::query(
        "UPDATE messages m
         SET status = $3, error_code = NULL, error_reason = NULL,
             external_message_id = COALESCE(external_message_id, $4),
             sent_at = COALESCE(sent_at, t.at),
             delivered_at = CASE WHEN $3 IN ('DELIVERED', 'READ')
                                 THEN COALESCE(delivered_at, t.at) END,
             read_at = CASE WHEN $3 = 'READ' THEN t.at END,
             updated_at = now()
         FROM (SELECT LEAST($5, clock_timestamp()) AS at) t
         WHERE m.tenant_id = $1 AND m.id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(to.as_str())
    .bind(&update.external_id)
    .bind(update.at)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    // Reports can be skipped or overtake each other. Whoever follows the events still sees every
    // step, once.
    for (reached, event) in [
        (!was_sent, EventType::MessageSent),
        (!was_delivered && to != S::Sent, EventType::MessageDelivered),
        (to == S::Read, EventType::MessageRead),
    ] {
        if reached {
            emit(tx, session_id, event, id, conversation_id, None).await?;
        }
    }
    Ok(true)
}

/// Reason of a send that did not happen because the file of the message could not be read. With
/// [`ProviderErrorCode::Unavailable`] the message waits, without using up its retries.
pub const MEDIA_UNAVAILABLE: &str = "media_unavailable";

/// What became of the file of a received message: its ID, or why it was not stored.
pub type ReceivedMedia = Result<Uuid, &'static str>;

/// Store a received message. `media` belongs to media messages. Returns `false` when it was stored before.
pub async fn receive(
    tx: &mut TenantTx,
    session_id: Uuid,
    message: &InboundMessage,
    media: Option<ReceivedMedia>,
) -> Result<bool, Error> {
    let (kind, address) = match &message.group {
        Some(group) => (Kind::Group, group.as_str()),
        None => (Kind::Person, message.sender.as_str()),
    };
    let id = new_uuid();
    let conversation_id = conversations::find_or_create(tx, session_id, kind, address, id).await?;
    let tenant_id = tx.tenant_id();
    let (message_type, payload, event) = match &message.content {
        InboundContent::Text(body) => (
            "text",
            json!({ "type": "text", "body": **body }),
            EventType::MessageReceived,
        ),
        InboundContent::Media(file) => {
            let id = media
                .and_then(Result::ok)
                .map(|id| rustwa_core::PrefixedId::from_uuid(rustwa_core::IdPrefix::Media, id));
            let unavailable = media.map_or(Some("not_stored"), Result::err);
            (
                "media",
                json!({
                    "type": "media",
                    "media_id": id,
                    "kind": file.kind,
                    "caption": file.caption.as_ref().map(|c| c.as_str()),
                    "unavailable": unavailable,
                }),
                EventType::MessageReceived,
            )
        }
        InboundContent::Reaction { external_id, emoji } => {
            let target: Option<Uuid> = sqlx::query_scalar(
                "SELECT id FROM messages
                 WHERE tenant_id = $1 AND session_id = $2 AND external_message_id = $3
                   AND conversation_id = $4
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(tenant_id)
            .bind(session_id)
            .bind(external_id)
            .bind(conversation_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
            let target = target
                .map(|t| rustwa_core::PrefixedId::from_uuid(rustwa_core::IdPrefix::Message, t));
            (
                "reaction",
                json!({ "type": "reaction", "message_id": target, "emoji": **emoji }),
                EventType::MessageReaction,
            )
        }
        InboundContent::Unsupported { kind } => (
            "unsupported",
            json!({ "type": "unsupported", "kind": kind }),
            EventType::MessageReceived,
        ),
        _ => (
            "unsupported",
            json!({ "type": "unsupported", "kind": "unknown" }),
            EventType::MessageReceived,
        ),
    };
    let sender_name = message.sender_name.as_ref().map(|n| n.as_str());
    let done = sqlx::query(
        "INSERT INTO messages (id, tenant_id, session_id, conversation_id, direction, message_type,
                               payload, sender, sender_name, external_message_id, status, sent_at,
                               media_id)
         VALUES ($1, $2, $3, $4, 'inbound', $5, $6, $7, $8, $9, 'RECEIVED',
                 LEAST($10, clock_timestamp()), $11)
         ON CONFLICT (tenant_id, conversation_id, sender, external_message_id)
             WHERE direction = 'inbound' DO NOTHING",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(session_id)
    .bind(conversation_id)
    .bind(message_type)
    .bind(payload)
    .bind(PhoneNumber::as_str(&message.sender))
    .bind(sender_name)
    .bind(&message.external_id)
    .bind(message.at)
    .bind(media.and_then(Result::ok))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    let display_name = sender_name.filter(|_| kind == Kind::Person);
    conversations::touch(tx, conversation_id, id, display_name).await?;
    emit(tx, session_id, event, id, conversation_id, None).await?;
    Ok(true)
}
