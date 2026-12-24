//! Sending messages and following them.
//!
//! A message is stored and answered with 202; the worker that holds the session sends it.

use axum::extract::{Path, Query, State};
use http::{HeaderMap, Method, StatusCode};
use rustwa_core::{Error, IdPrefix};
use rustwa_messaging::Content;
use rustwa_messaging::idempotency::{self, Begin};
use rustwa_messaging::messages::{self, Direction, Filter, MessageStatus, NewMessage, Target};
pub use rustwa_messaging::view::{Message, MessageError};
use rustwa_provider::CapabilitySet;
use rustwa_session::sessions;
use rustwa_tenancy::{Permission, TenantTx, tenant_tx};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, TenantAuth};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Paging, invalid_field, paged, parse_id};
use crate::routes::sessions::capabilities;
use crate::{ApiError, ApiResponse, AppState};

const MAX_BULK: usize = 100;
/// Attempts shown with a message.
const MAX_ATTEMPTS: i64 = 50;
const IDEMPOTENCY_KEY: &str = "idempotency-key";

pub fn routes(state: &AppState) -> ApiRoutes {
    let read = Access::Tenant(Permission::MessageRead);
    let write = Access::Tenant(Permission::MessageSend);
    ApiRoutes::new(state.clone())
        .route(Method::POST, "/v1/sessions/{id}/messages", write, send)
        .route(
            Method::POST,
            "/v1/sessions/{id}/messages/bulk",
            write,
            send_bulk,
        )
        .route(Method::GET, "/v1/messages", read, list)
        .route(Method::GET, "/v1/messages/{id}", read, get)
        .route(Method::POST, "/v1/messages/{id}/retry", write, retry)
}

#[derive(Serialize, ToSchema)]
pub struct MessageDetails {
    #[serde(flatten)]
    pub message: Message,
    /// The latest attempts to send it, newest first.
    pub attempts: Vec<MessageAttempt>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MessageAttempt {
    pub number: i32,
    /// `PROCESSING` | `ACCEPTED` | `NOT_SENT` | `UNKNOWN`
    pub status: String,
    pub error: Option<MessageError>,
    /// Numeric error code of the remote service.
    pub provider_code: Option<i64>,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// One-time codes and the like. Goes before everything else in the session.
    Transactional,
    Normal,
    /// Can wait.
    Bulk,
}

impl From<Priority> for messages::Priority {
    fn from(p: Priority) -> Self {
        match p {
            Priority::Transactional => Self::Transactional,
            Priority::Normal => Self::Normal,
            Priority::Bulk => Self::Bulk,
        }
    }
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendMessageRequest {
    /// Phone number in E.164 format, or a conversation of this session (`cnv_...`), which is the
    /// way to write to a group.
    #[schema(example = "+6281234567890")]
    pub to: String,
    pub content: Content,
    /// Message of the same conversation to answer (`msg_...`).
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Default `normal`, in a bulk request `bulk`.
    #[serde(default)]
    pub priority: Option<Priority>,
    /// How long the message may wait in the queue: 10 to 604800, default 86400. Keep it short for
    /// one-time codes.
    #[serde(default)]
    pub ttl_seconds: Option<u32>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SendBulkRequest {
    /// 1 to 100 messages. All are queued or none.
    pub messages: Vec<SendMessageRequest>,
}

impl SendMessageRequest {
    fn parse(self, default: messages::Priority) -> Result<NewMessage, ApiError> {
        let to = if self.to.starts_with("cnv_") {
            Target::Conversation(parse_id(IdPrefix::Conversation, &self.to)?)
        } else {
            Target::Phone(self.to.parse().map_err(|_| invalid_field("to"))?)
        };
        let reply_to = self
            .reply_to
            .map(|id| parse_id(IdPrefix::Message, &id))
            .transpose()?;
        Ok(NewMessage {
            to,
            content: self.content,
            reply_to,
            priority: self.priority.map_or(default, Into::into),
            ttl_seconds: self.ttl_seconds.unwrap_or(messages::DEFAULT_TTL_SECONDS),
        })
    }
}

fn idempotency_key(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    headers
        .get(IDEMPOTENCY_KEY)
        .map(|v| v.to_str().map_err(|_| invalid_field("idempotency_key")))
        .transpose()
}

/// Lock the session, which has to be meant to be connected. Returns what its provider can do.
async fn open_outbox(
    state: &AppState,
    tx: &mut TenantTx,
    session_id: Uuid,
) -> Result<CapabilitySet, ApiError> {
    let session = sessions::lock_for_sending(tx, session_id).await?;
    capabilities(state, session.provider_type)
}

/// Queue messages, once per idempotency key. The answer to a repeated request is the first one.
async fn submit(
    state: &AppState,
    auth: &TenantAuth,
    headers: &HeaderMap,
    operation: &str,
    session_id: Uuid,
    request: SendBulkRequest,
    default: messages::Priority,
) -> Result<(Vec<Value>, bool), ApiError> {
    let key = idempotency_key(headers)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    if let Some(key) = key {
        let request = idempotency::fingerprint(operation, &(session_id, &request))?;
        if let Begin::Replay(answer) = idempotency::begin(&mut tx, key, &request).await? {
            let answer = serde_json::from_value(answer).map_err(Error::internal)?;
            return Ok((answer, true));
        }
    }
    let offered = open_outbox(state, &mut tx, session_id).await?;
    // Here the session is known to be the caller's, and an answer to a repeated request costs
    // nothing. Whatever fails below gives the allowance back.
    let transactional = request
        .messages
        .iter()
        .filter(|m| m.priority.map_or(default, Into::into) == messages::Priority::Transactional)
        .count();
    let other = request.messages.len() - transactional;
    if let Some(limit) = state.rate_limits().batch_exceeds(transactional, other) {
        // Waiting would not help, so this is not RATE_LIMITED.
        return Err(Error::validation(json!({
            "messages": "exceeds_session_limit",
            "limit": limit,
        }))
        .into());
    }
    let charge = state
        .rate_limits()
        .check_messages(session_id, transactional, other)?;
    let single = request.messages.len() == 1;
    let mut answer = Vec::with_capacity(request.messages.len());
    for (index, message) in request.messages.into_iter().enumerate() {
        let queued = async {
            let new = message.parse(default)?;
            let queued = messages::enqueue(&mut tx, session_id, offered, &new).await?;
            Ok::<_, ApiError>(queued)
        };
        let queued = queued
            .await
            .map_err(|e| if single { e } else { at_index(e, index) })?;
        answer.push(serde_json::to_value(Message::from(queued)).map_err(Error::internal)?);
    }
    if let Some(key) = key {
        idempotency::complete(&mut tx, key, &json!(answer)).await?;
    }
    // First: if the answer to the commit is lost, the messages may be stored all the same.
    charge.keep();
    tx.commit().await?;
    Ok((answer, false))
}

/// Say which message of a bulk request is wrong.
fn at_index(ApiError(err): ApiError, index: usize) -> ApiError {
    if err.code().is_server_error() {
        return err.into();
    }
    let mut details = err.details().cloned().unwrap_or_else(|| json!({}));
    details["index"] = json!(index);
    err.with_details(details).into()
}

/// Queue a message. 202 means that it is stored, not that it was sent: follow the status.
///
/// While the session reconnects, messages wait. Send an `Idempotency-Key` header with a value that
/// is unique per message, and repeating the request within 24 hours has no further effect.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/messages", tag = "messages", security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Session ID (`ses_...`)"),
        ("Idempotency-Key" = Option<String>, Header, description = "1 to 255 visible ASCII characters")
    ),
    request_body = SendMessageRequest,
    responses(
        (status = 202, description = "Queued. `meta.idempotent_replay` tells whether this is the answer to an earlier request", body = ApiResponse<Message>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "SESSION_NOT_CONNECTED: connect the session first. CONFLICT: `details.reason` is `idempotency_key_reused` when the key was used for another request", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR / CAPABILITY_NOT_SUPPORTED", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After. `details.scope` is `session` when the message limit of the session is used up", body = ErrorEnvelope)
    )
)]
pub async fn send(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SendMessageRequest>,
) -> Result<ApiResponse<Value>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let request = SendBulkRequest {
        messages: vec![body],
    };
    let default = messages::Priority::Normal;
    let (mut queued, replay) =
        submit(&state, &auth, &headers, "send", id, request, default).await?;
    let message = queued
        .pop()
        .ok_or_else(|| Error::internal("no message queued"))?;
    Ok(accepted(message, replay))
}

fn accepted(data: Value, replay: bool) -> ApiResponse<Value> {
    ApiResponse::ok(data)
        .with_status(StatusCode::ACCEPTED)
        .with_meta(json!({ "idempotent_replay": replay }))
}

/// Queue up to 100 messages at once, all or none. They have low priority unless they say
/// otherwise.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/messages/bulk", tag = "messages", security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Session ID (`ses_...`)"),
        ("Idempotency-Key" = Option<String>, Header, description = "1 to 255 visible ASCII characters")
    ),
    request_body = SendBulkRequest,
    responses(
        (status = 202, description = "Queued, in the order of the request", body = ApiResponse<Vec<Message>>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "SESSION_NOT_CONNECTED / CONFLICT", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR / CAPABILITY_NOT_SUPPORTED: `details.index` names the message. `details.messages` is `exceeds_session_limit` when there are more than `details.limit`, the messages a session may queue per minute on this instance", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After. `details.scope` is `session` when the message limit of the session is used up", body = ErrorEnvelope)
    )
)]
pub async fn send_bulk(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SendBulkRequest>,
) -> Result<ApiResponse<Value>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    if !(1..=MAX_BULK).contains(&body.messages.len()) {
        return Err(invalid_field("messages"));
    }
    let default = messages::Priority::Bulk;
    let (queued, replay) = submit(&state, &auth, &headers, "bulk", id, body, default).await?;
    Ok(accepted(queued.into(), replay))
}

#[derive(Debug, Deserialize)]
pub struct MessageQuery {
    session_id: Option<String>,
    conversation_id: Option<String>,
    direction: Option<String>,
    status: Option<String>,
}

impl MessageQuery {
    fn parse(self) -> Result<Filter, ApiError> {
        Ok(Filter {
            session_id: self
                .session_id
                .map(|id| parse_id(IdPrefix::Session, &id))
                .transpose()?,
            conversation_id: self
                .conversation_id
                .map(|id| parse_id(IdPrefix::Conversation, &id))
                .transpose()?,
            direction: self
                .direction
                .map(|d| Direction::from_name(&d).ok_or_else(|| invalid_field("direction")))
                .transpose()?,
            status: self
                .status
                .map(|s| MessageStatus::from_name(&s).ok_or_else(|| invalid_field("status")))
                .transpose()?,
        })
    }
}

/// Messages, newest first.
#[utoipa::path(
    get, path = "/v1/messages", tag = "messages", security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page"),
        ("session_id" = Option<String>, Query, description = "Only this session (`ses_...`)"),
        ("conversation_id" = Option<String>, Query, description = "Only this conversation (`cnv_...`)"),
        ("direction" = Option<String>, Query, description = "`outbound` or `inbound`"),
        ("status" = Option<String>, Query, description = "For example `FAILED`")
    ),
    responses(
        (status = 200, description = "Messages", body = ApiResponse<Vec<Message>>),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
    Query(query): Query<MessageQuery>,
) -> Result<ApiResponse<Vec<Message>>, ApiError> {
    let filter = query.parse()?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = messages::list(&mut tx, &filter, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Message::from))
}

/// One message with its attempts.
#[utoipa::path(
    get, path = "/v1/messages/{id}", tag = "messages", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Message ID (`msg_...`)")),
    responses(
        (status = 200, description = "Message", body = ApiResponse<MessageDetails>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<MessageDetails>, ApiError> {
    let id = parse_id(IdPrefix::Message, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let message = messages::get(&mut tx, id).await?;
    let attempts = messages::attempts(&mut tx, id, MAX_ATTEMPTS).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(MessageDetails {
        message: message.into(),
        attempts: attempts
            .into_iter()
            .map(|a| MessageAttempt {
                number: a.attempt_number,
                status: a.status,
                error: a.error_code.map(|code| MessageError {
                    code,
                    reason: a.error_reason,
                }),
                provider_code: a.provider_code,
                started_at: a.started_at,
                finished_at: a.finished_at,
            })
            .collect(),
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RetryMessageRequest {
    /// Needed when the status is `UNKNOWN`: the recipient may get the message twice.
    #[serde(default)]
    pub accept_duplicate: bool,
}

/// Queue a failed message again. A message with an unknown result needs `accept_duplicate`.
#[utoipa::path(
    post, path = "/v1/messages/{id}/retry", tag = "messages", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Message ID (`msg_...`)")),
    request_body = RetryMessageRequest,
    responses(
        (status = 202, description = "Queued", body = ApiResponse<Message>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "RESULT_UNKNOWN: it may have been sent. SESSION_NOT_CONNECTED. CONFLICT: `details.reason` is `not_retryable` unless the message failed", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After. `details.scope` is `session` when the message limit of the session is used up", body = ErrorEnvelope)
    )
)]
pub async fn retry(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RetryMessageRequest>,
) -> Result<ApiResponse<Message>, ApiError> {
    let id = parse_id(IdPrefix::Message, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let failed = messages::get(&mut tx, id).await?;
    open_outbox(&state, &mut tx, failed.session_id).await?;
    let transactional = usize::from(failed.priority == messages::Priority::Transactional);
    let charge =
        state
            .rate_limits()
            .check_messages(failed.session_id, transactional, 1 - transactional)?;
    let message = messages::retry(&mut tx, id, body.accept_duplicate).await?;
    // First: if the answer to the commit is lost, the messages may be stored all the same.
    charge.keep();
    tx.commit().await?;
    Ok(ApiResponse::ok(message.into()).with_status(StatusCode::ACCEPTED))
}
