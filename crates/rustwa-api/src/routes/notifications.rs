//! Alerts of the active tenant: the inbox, and the channels that carry them elsewhere.

use axum::Extension;
use axum::extract::{Path, State};
use http::{Method, StatusCode};
use rustwa_alerts::channels::{self, Changes, EMAIL, NewChannel, TELEGRAM, Target};
use rustwa_alerts::delivery::{self, AlertJob};
use rustwa_alerts::telegram::Telegram;
use rustwa_alerts::{AlertType, inbox};
use rustwa_auth::with_meta;
use rustwa_core::{Error, ErrorCode, IdPrefix, SecretString};
use rustwa_storage::audit;
use rustwa_tenancy::{Permission, TenantTx, tenant_tx};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, CurrentSession, Principal, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::routes::auth::Empty;
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let manage = Access::Tenant(Permission::NotificationManage);
    ApiRoutes::new(state.clone())
        .route(
            Method::GET,
            "/v1/notification-channels",
            manage,
            list_channels,
        )
        .route(
            Method::POST,
            "/v1/notification-channels",
            manage.with_step_up(),
            create_channel,
        )
        // Asks for a confirmation itself when the destination changes.
        .route(
            Method::PATCH,
            "/v1/notification-channels/{id}",
            manage,
            update_channel,
        )
        .route(
            Method::DELETE,
            "/v1/notification-channels/{id}",
            manage.with_step_up(),
            remove_channel,
        )
        .route(
            Method::POST,
            "/v1/notification-channels/{id}/test",
            manage,
            test_channel,
        )
        .route(
            Method::GET,
            "/v1/notifications",
            Access::Tenant(Permission::SessionRead),
            list,
        )
        .route(
            Method::POST,
            "/v1/notifications/read",
            Access::SessionTenant(Permission::SessionRead),
            mark_read,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NotificationChannel {
    #[schema(example = "nch_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
    /// `email` | `telegram`
    #[serde(rename = "type")]
    pub channel_type: String,
    pub enabled: bool,
    /// `session.disconnected`, `session.action_required`, `session.recovered`,
    /// `webhook.disabled`
    pub events: Vec<String>,
    /// Masked.
    #[schema(example = "o***@example.com")]
    pub destination: String,
    /// Why the last attempt failed, `null` when it did not. For Telegram `BOT_TOKEN_INVALID`,
    /// `CHAT_NOT_FOUND`, `BOT_BLOCKED`, `RATE_LIMITED`, `REJECTED`, `TELEGRAM_UNAVAILABLE`,
    /// `TIMEOUT`, `CONNECT_FAILED`, or `TLS_FAILED`; for email `MAIL_REFUSED`,
    /// `MAIL_UNAVAILABLE`, or `MAIL_NOT_CONFIGURED`.
    pub last_error: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_success_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_failure_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<channels::Channel> for NotificationChannel {
    fn from(c: channels::Channel) -> Self {
        Self {
            id: display_id(IdPrefix::NotificationChannel, c.id),
            name: c.name,
            channel_type: c.channel_type,
            enabled: c.enabled,
            events: c.events,
            destination: c.destination,
            last_error: c.last_error,
            last_success_at: c.last_success_at,
            last_failure_at: c.last_failure_at,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

/// `address` for email; `bot_token` and `chat_id` for Telegram.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChannelConfig {
    #[schema(example = "ops@example.com")]
    address: Option<String>,
    /// From @BotFather. Stored encrypted and never returned.
    #[schema(value_type = Option<String>)]
    bot_token: Option<SecretString>,
    /// A number, negative for groups, or the `@name` of a public channel.
    #[schema(example = "-1001234567890")]
    chat_id: Option<String>,
}

/// Check a configuration. Errors never quote it: it may contain a token.
fn parse_config(state: &AppState, channel_type: &str, raw: Value) -> Result<Target, ApiError> {
    let config: ChannelConfig = serde_json::from_value(raw).map_err(|_| invalid_field("config"))?;
    match (channel_type, config) {
        (
            EMAIL,
            ChannelConfig {
                address: Some(address),
                bot_token: None,
                chat_id: None,
            },
        ) => {
            mail_available(state)?;
            Ok(Target::email(&address)?)
        }
        (
            TELEGRAM,
            ChannelConfig {
                address: None,
                bot_token: Some(token),
                chat_id: Some(chat_id),
            },
        ) => Ok(Target::telegram(&token, &chat_id)?),
        (EMAIL | TELEGRAM, _) => Err(invalid_field("config")),
        _ => Err(invalid_field("type")),
    }
}

fn mail_available(state: &AppState) -> Result<(), ApiError> {
    if state.config().mail_enabled() {
        return Ok(());
    }
    Err(Error::new(ErrorCode::CapabilityNotSupported)
        .with_details(json!({ "reason": "mail_not_configured" }))
        .into())
}

async fn record(
    tx: &mut TenantTx,
    auth: &TenantAuth,
    meta: &Meta,
    action: &str,
    id: Uuid,
    details: &[(&str, Value)],
) -> Result<(), ApiError> {
    let mut entry = auth.audit(meta, action).resource(
        "notification_channel",
        Some(&display_id(IdPrefix::NotificationChannel, id)),
    );
    for (key, value) in details {
        entry = with_meta(entry, key, value.clone());
    }
    audit::insert(&mut **tx, &entry).await?;
    Ok(())
}

/// Channels, newest first. There are at most 20.
#[utoipa::path(
    get, path = "/v1/notification-channels", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Channels", body = ApiResponse<Vec<NotificationChannel>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list_channels(
    State(state): State<AppState>,
    auth: TenantAuth,
) -> Result<ApiResponse<Vec<NotificationChannel>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let channels = channels::list(&mut tx).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(
        channels.into_iter().map(Into::into).collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateChannelRequest {
    /// Up to 120 characters.
    pub name: String,
    /// `email` | `telegram`
    #[serde(rename = "type")]
    pub channel_type: String,
    #[schema(value_type = ChannelConfig)]
    pub config: Value,
    #[schema(example = json!(["session.disconnected", "session.action_required"]))]
    pub events: Vec<String>,
}

/// Create a channel. People need a recent confirmation of their identity. Messages use the
/// language and time zone of whoever creates it.
#[utoipa::path(
    post, path = "/v1/notification-channels", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    request_body = CreateChannelRequest,
    responses(
        (status = 201, description = "Created", body = ApiResponse<NotificationChannel>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR. CAPABILITY_NOT_SUPPORTED: email without a mail server", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED: there are 20 already", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: Telegram without a master key", body = ErrorEnvelope)
    )
)]
pub async fn create_channel(
    State(state): State<AppState>,
    auth: TenantAuth,
    Extension(principal): Extension<Principal>,
    meta: Meta,
    ApiJson(body): ApiJson<CreateChannelRequest>,
) -> Result<ApiResponse<NotificationChannel>, ApiError> {
    let target = parse_config(&state, &body.channel_type, body.config)?;
    let new = NewChannel {
        name: &body.name,
        target: &target,
        events: &body.events,
        created_by: match &principal {
            Principal::Session(s) => Some(s.user_id),
            Principal::ApiKey(_) => None,
        },
    };
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let channel = channels::create(&mut tx, state.kms(), &new).await?;
    let details = [
        ("type", json!(channel.channel_type)),
        ("events", json!(channel.events)),
    ];
    let action = "notification_channel.created";
    record(&mut tx, &auth, &meta, action, channel.id, &details).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(channel.into()).with_status(StatusCode::CREATED))
}

/// Only the fields that are present change.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateChannelRequest {
    pub name: Option<String>,
    /// Alerts that wait for a channel are dropped once it is turned off.
    pub enabled: Option<bool>,
    pub events: Option<Vec<String>>,
    /// Replaces all of the configuration. The type stays the same.
    #[schema(value_type = Option<ChannelConfig>)]
    pub config: Option<Value>,
}

/// Change a channel. People need a recent confirmation of their identity to change its `config`.
#[utoipa::path(
    patch, path = "/v1/notification-channels/{id}", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Channel ID (`nch_...`)")),
    request_body = UpdateChannelRequest,
    responses(
        (status = 200, description = "Channel", body = ApiResponse<NotificationChannel>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR / CAPABILITY_NOT_SUPPORTED", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: Telegram without a master key", body = ErrorEnvelope)
    )
)]
pub async fn update_channel(
    State(state): State<AppState>,
    auth: TenantAuth,
    Extension(principal): Extension<Principal>,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UpdateChannelRequest>,
) -> Result<ApiResponse<NotificationChannel>, ApiError> {
    let id = parse_id(IdPrefix::NotificationChannel, &id)?;
    let confirmed = match &principal {
        Principal::Session(s) => s.has_step_up(),
        Principal::ApiKey(_) => true,
    };
    if body.config.is_some() && !confirmed {
        return Err(ErrorCode::StepUpRequired.into());
    }
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let before = channels::lock(&mut tx, id).await?;
    let target = body
        .config
        .map(|raw| parse_config(&state, &before.channel_type, raw))
        .transpose()?;
    let changes = Changes {
        name: body.name.as_deref(),
        enabled: body.enabled,
        events: body.events.as_deref(),
        target,
    };
    let after = channels::update(&mut tx, state.kms(), &before, &changes).await?;
    let mut details = Vec::new();
    if changes.target.is_some() {
        details.push(("config_changed", json!(true)));
    }
    if after.events != before.events {
        details.push(("events", json!(after.events)));
    }
    if after.enabled != before.enabled {
        details.push(("enabled", json!(after.enabled)));
    }
    let action = "notification_channel.updated";
    record(&mut tx, &auth, &meta, action, id, &details).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(after.into()))
}

/// Delete a channel. People need a recent confirmation of their identity.
#[utoipa::path(
    delete, path = "/v1/notification-channels/{id}", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Channel ID (`nch_...`)")),
    responses(
        (status = 200, description = "Deleted", body = ApiResponse<Empty>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn remove_channel(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::NotificationChannel, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    channels::delete(&mut tx, id).await?;
    let action = "notification_channel.deleted";
    record(&mut tx, &auth, &meta, action, id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ChannelTest {
    /// For email: handed to the queue of the mail server. The result shows up in the channel.
    pub delivered: bool,
    /// Same codes as `last_error` of the channel.
    pub error: Option<String>,
}

/// Send a test message to a channel, also when it is turned off.
#[utoipa::path(
    post, path = "/v1/notification-channels/{id}/test", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Channel ID (`nch_...`)")),
    responses(
        (status = 200, description = "Result", body = ApiResponse<ChannelTest>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "CAPABILITY_NOT_SUPPORTED: email without a mail server", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED: an email channel can be tested every 30 seconds", body = ErrorEnvelope),
        (status = 503, description = "SERVICE_UNAVAILABLE: Telegram without a master key", body = ErrorEnvelope)
    )
)]
pub async fn test_channel(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<ChannelTest>, ApiError> {
    let id = parse_id(IdPrefix::NotificationChannel, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let job = AlertJob {
        channel_id: id,
        notification_id: None,
    };
    let site = state.config().site_url();
    let prepared = delivery::prepare(&mut tx, state.kms(), &site, &job)
        .await?
        .ok_or(ErrorCode::NotFound)?;
    if matches!(prepared.target, Target::Email { .. }) {
        mail_available(&state)?;
    }
    channels::start_test(&mut tx, id).await?;
    if matches!(prepared.target, Target::Email { .. }) {
        delivery::enqueue_email_test(&mut tx, id).await?;
    }
    let action = "notification_channel.tested";
    record(&mut tx, &auth, &meta, action, id, &[]).await?;
    tx.commit().await?;

    // No transaction is open while Telegram is contacted.
    let error = match &prepared.target {
        Target::Email { .. } => None,
        Target::Telegram { bot_token, chat_id } => {
            let telegram = Telegram::new(state.config().telegram_api_url.as_deref())?;
            let result =
                delivery::send_telegram(&telegram, bot_token, chat_id, &prepared.text).await;
            let error = result.err().map(|f| f.code);
            let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
            channels::record_result(&mut tx, id, prepared.version, error).await?;
            tx.commit().await?;
            error
        }
    };
    Ok(ApiResponse::ok(ChannelTest {
        delivered: error.is_none(),
        error: error.map(str::to_owned),
    }))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Notification {
    #[schema(example = "ntf_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    /// `session.disconnected`, `session.action_required`, `session.recovered`,
    /// `webhook.disabled`
    #[serde(rename = "type")]
    pub event_type: String,
    /// `info` | `warning` | `critical`
    pub severity: String,
    pub session_id: Option<String>,
    pub webhook_id: Option<String>,
    /// Name of the session, or host of the webhook, at that time.
    pub subject: String,
    /// Error code, when there is one.
    #[schema(example = "SESSION_LOGGED_OUT")]
    pub reason: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// By the person who asks. Always `false` for API keys.
    pub read: bool,
}

impl From<inbox::Notification> for Notification {
    fn from(n: inbox::Notification) -> Self {
        Self {
            id: display_id(IdPrefix::Notification, n.id),
            severity: AlertType::from_name(&n.event_type)
                .map_or("info", AlertType::severity)
                .to_owned(),
            event_type: n.event_type,
            session_id: n.session_id.map(|id| display_id(IdPrefix::Session, id)),
            webhook_id: n.webhook_id.map(|id| display_id(IdPrefix::Webhook, id)),
            subject: n.subject,
            reason: n.reason,
            created_at: n.created_at,
            read: n.read,
        }
    }
}

/// Alerts, newest first. They are kept for 90 days. `meta.unread_count` counts those that the
/// person has not read; it is `null` for API keys.
#[utoipa::path(
    get, path = "/v1/notifications", tag = "notifications",
    security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Alerts", body = ApiResponse<Vec<Notification>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    Extension(principal): Extension<Principal>,
    paging: Paging,
) -> Result<ApiResponse<Vec<Notification>>, ApiError> {
    let reader = match &principal {
        Principal::Session(s) => Some(s.user_id),
        Principal::ApiKey(_) => None,
    };
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = inbox::list(&mut tx, reader, paging.limit, paging.cursor).await?;
    let unread = match reader {
        Some(reader) => Some(inbox::unread_count(&mut tx, reader).await?),
        None => None,
    };
    tx.commit().await?;
    let mut response = paged(page, Notification::from);
    response.meta["unread_count"] = json!(unread);
    Ok(response)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct MarkReadRequest {
    /// The newest notification that was seen. All older ones count as read too.
    #[schema(example = "ntf_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub up_to: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UnreadCount {
    pub unread_count: i64,
}

/// Mark notifications as read, for the signed-in person only.
#[utoipa::path(
    post, path = "/v1/notifications/read", tag = "notifications", security(("session" = [])),
    request_body = MarkReadRequest,
    responses(
        (status = 200, description = "What is left", body = ApiResponse<UnreadCount>),
        (status = 403, description = "FORBIDDEN: also for API keys", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn mark_read(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    ApiJson(body): ApiJson<MarkReadRequest>,
) -> Result<ApiResponse<UnreadCount>, ApiError> {
    let up_to =
        parse_id(IdPrefix::Notification, &body.up_to).map_err(|_| invalid_field("up_to"))?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    inbox::mark_read(&mut tx, session.user_id, up_to).await?;
    let unread_count = inbox::unread_count(&mut tx, session.user_id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(UnreadCount { unread_count }))
}
