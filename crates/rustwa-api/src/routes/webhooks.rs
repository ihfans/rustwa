//! Webhooks of the active tenant.

use axum::Extension;
use axum::extract::{Path, Query, State};
use http::{Method, StatusCode};
use rustwa_auth::with_meta;
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_crypto::KeyManagementProvider;
use rustwa_events::EventType;
use rustwa_storage::audit;
use rustwa_tenancy::quota::{self, Quota};
use rustwa_tenancy::{Permission, TenantTx, tenant_tx};
use rustwa_webhooks::AddressPolicy;
use rustwa_webhooks::deliveries::{self, DeliveryStatus};
use rustwa_webhooks::endpoints::{self, Changes, NewWebhook};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, Principal, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::routes::auth::Empty;
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::Tenant(Permission::WebhookManage);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/webhooks", rule, list)
        .route(Method::POST, "/v1/webhooks", rule.with_step_up(), create)
        .route(Method::GET, "/v1/webhooks/event-types", rule, event_types)
        .route(Method::GET, "/v1/webhooks/{id}", rule, get)
        // Asks for a confirmation itself when the address changes.
        .route(Method::PATCH, "/v1/webhooks/{id}", rule, update)
        .route(
            Method::DELETE,
            "/v1/webhooks/{id}",
            rule.with_step_up(),
            remove,
        )
        .route(
            Method::POST,
            "/v1/webhooks/{id}/rotate-secret",
            rule.with_step_up(),
            rotate_secret,
        )
        .route(Method::POST, "/v1/webhooks/{id}/test", rule, test)
        .route(
            Method::GET,
            "/v1/webhooks/{id}/deliveries",
            rule,
            list_deliveries,
        )
        .route(
            Method::POST,
            "/v1/webhooks/{id}/deliveries/{delivery_id}/retry",
            rule,
            retry_delivery,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Webhook {
    #[schema(example = "whk_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub url: String,
    pub description: Option<String>,
    /// Names of event types, or `["*"]` for all of them.
    pub events: Vec<String>,
    pub enabled: bool,
    /// `user`, or `failing` when every attempt failed for a day. `null` while enabled.
    pub disabled_reason: Option<String>,
    /// First failed attempt since the last success.
    #[serde(with = "time::serde::rfc3339::option")]
    pub failing_since: Option<OffsetDateTime>,
    /// Last 4 characters of the signing secret.
    pub secret_hint: String,
    /// Until then deliveries are signed with the previous secret as well.
    #[serde(with = "time::serde::rfc3339::option")]
    pub previous_secret_expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<endpoints::Webhook> for Webhook {
    fn from(w: endpoints::Webhook) -> Self {
        Self {
            id: display_id(IdPrefix::Webhook, w.id),
            url: w.url,
            description: w.description,
            events: w.events,
            enabled: w.enabled,
            disabled_reason: w.disabled_reason,
            failing_since: w.failing_since,
            secret_hint: w.secret_hint,
            previous_secret_expires_at: w.previous_secret_expires_at,
            created_at: w.created_at,
            updated_at: w.updated_at,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct WebhookWithSecret {
    pub webhook: Webhook,
    /// Key of the signatures. Shown only in this response.
    #[schema(example = "whsec_...")]
    pub secret: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Delivery {
    #[schema(example = "dlv_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub webhook_id: String,
    pub event_id: String,
    #[schema(example = "message.received")]
    pub event_type: String,
    /// `PENDING` | `DELIVERED` | `FAILED`
    pub status: String,
    pub attempt_count: i32,
    /// HTTP status of the last answer.
    pub response_code: Option<i32>,
    pub latency_ms: Option<i32>,
    /// `TIMEOUT`, `CONNECT_FAILED`, `TLS_FAILED`, `ADDRESS_NOT_ALLOWED` (not public, or the
    /// host does not exist), `HTTP_STATUS`, `REDIRECT` (not followed), `WEBHOOK_DISABLED` or
    /// `NOT_SUBSCRIBED` (given up, because the webhook was turned off or changed), or
    /// `INTERNAL_ERROR` (the attempt broke off on this server)
    pub error: Option<String>,
    /// `null` while an attempt runs, and when there will be none.
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_attempt_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<deliveries::Delivery> for Delivery {
    fn from(d: deliveries::Delivery) -> Self {
        Self {
            id: display_id(IdPrefix::WebhookDelivery, d.id),
            webhook_id: display_id(IdPrefix::Webhook, d.webhook_id),
            event_id: d.public_event_id(),
            event_type: d.event_type,
            status: d.status,
            attempt_count: d.attempt_count,
            response_code: d.response_code,
            latency_ms: d.latency_ms,
            error: d.error,
            next_attempt_at: d.next_attempt_at,
            created_at: d.created_at,
            updated_at: d.updated_at,
        }
    }
}

/// Secrets are encrypted, so there are no webhooks without the master key.
fn kms(state: &AppState) -> Result<&dyn KeyManagementProvider, ApiError> {
    state.kms().ok_or_else(|| {
        Error::new(ErrorCode::CapabilityNotSupported)
            .with_details(json!({ "reason": "master_key_missing" }))
            .into()
    })
}

/// The endpoint in normal form, and its host for the audit log.
fn parse_url(state: &AppState, raw: &str) -> Result<(String, String), ApiError> {
    let policy = AddressPolicy {
        allow_http: state.config().webhook_http_allowed(),
        allowed_networks: state.config().webhook_allowed_networks(),
    };
    let url = policy
        .parse_url(raw.trim())
        .map_err(|reason| Error::validation(json!({ "url": reason })))?;
    let host = url.host_str().unwrap_or_default().to_owned();
    Ok((url.into(), host))
}

/// Webhooks about messages carry their contents out of the system.
fn may_subscribe(auth: &TenantAuth, events: &[String]) -> Result<(), ApiError> {
    if endpoints::includes_messages(events) && !auth.permissions.contains(&Permission::MessageRead)
    {
        return Err(Error::new(ErrorCode::Forbidden)
            .with_details(json!({ "required": Permission::MessageRead.as_str() }))
            .into());
    }
    Ok(())
}

async fn record(
    tx: &mut TenantTx,
    auth: &TenantAuth,
    meta: &Meta,
    action: &str,
    id: Uuid,
    details: &[(&str, Value)],
) -> Result<(), ApiError> {
    let mut entry = auth
        .audit(meta, action)
        .resource("webhook", Some(&display_id(IdPrefix::Webhook, id)));
    for (key, value) in details {
        entry = with_meta(entry, key, value.clone());
    }
    audit::insert(&mut **tx, &entry).await?;
    Ok(())
}

/// Webhooks, newest first.
#[utoipa::path(
    get, path = "/v1/webhooks", tag = "webhooks", security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Webhooks", body = ApiResponse<Vec<Webhook>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<Webhook>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = endpoints::list(&mut tx, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Webhook::from))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventTypes {
    #[schema(value_type = Vec<String>, example = json!(["message.received", "session.connected"]))]
    pub event_types: Vec<&'static str>,
}

/// Event types a webhook can subscribe to.
#[utoipa::path(
    get, path = "/v1/webhooks/event-types", tag = "webhooks",
    security(("session" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Event types", body = ApiResponse<EventTypes>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn event_types(_: TenantAuth) -> ApiResponse<EventTypes> {
    ApiResponse::ok(EventTypes {
        event_types: EventType::ALL.iter().map(|t| t.as_str()).collect(),
    })
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateWebhookRequest {
    /// An `https://` address on the public internet, without credentials.
    #[schema(example = "https://example.com/webhooks/rustwa")]
    pub url: String,
    /// Up to 200 characters.
    pub description: Option<String>,
    /// Names of event types, or `["*"]` for all of them. `*` and `message.*` types contain
    /// messages and need the `message.read` permission.
    pub events: Vec<String>,
}

/// Create a webhook. People need a recent confirmation of their identity.
#[utoipa::path(
    post, path = "/v1/webhooks", tag = "webhooks", security(("session" = []), ("api_key" = [])),
    request_body = CreateWebhookRequest,
    responses(
        (status = 201, description = "Created; the secret is shown once", body = ApiResponse<WebhookWithSecret>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN: `details.required` names a missing permission", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR: `details.url` is `invalid`, `too_long`, `https_required`, `credentials_not_allowed`, or `address_not_allowed`. CAPABILITY_NOT_SUPPORTED: this instance has no master key", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED", body = ErrorEnvelope)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    ApiJson(body): ApiJson<CreateWebhookRequest>,
) -> Result<ApiResponse<WebhookWithSecret>, ApiError> {
    let kms = kms(&state)?;
    let (url, host) = parse_url(&state, &body.url)?;
    may_subscribe(&auth, &body.events)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    quota::enforce(&mut tx, &auth.ctx, Quota::MaxWebhooks).await?;
    let new = NewWebhook {
        url: &url,
        description: body.description.as_deref(),
        events: &body.events,
    };
    let (webhook, secret) = endpoints::create(&mut tx, kms, &new).await?;
    let details = [("host", json!(host)), ("events", json!(webhook.events))];
    record(
        &mut tx,
        &auth,
        &meta,
        "webhook.created",
        webhook.id,
        &details,
    )
    .await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(WebhookWithSecret {
        webhook: webhook.into(),
        secret: secret.expose().to_owned(),
    })
    .with_status(StatusCode::CREATED))
}

/// One webhook.
#[utoipa::path(
    get, path = "/v1/webhooks/{id}", tag = "webhooks", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Webhook ID (`whk_...`)")),
    responses(
        (status = 200, description = "Webhook", body = ApiResponse<Webhook>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<Webhook>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let webhook = endpoints::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(webhook.into()))
}

/// Tells an explicit `null` (remove the description) from a missing field (keep it).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// Only the fields that are present change.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateWebhookRequest {
    pub url: Option<String>,
    /// `null` or empty to remove it.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub description: Option<Option<String>>,
    pub events: Option<Vec<String>>,
    /// Disabling a webhook gives up its waiting deliveries. Enabling it starts afresh.
    pub enabled: Option<bool>,
}

/// Change a webhook. People need a recent confirmation of their identity to change its `url`.
#[utoipa::path(
    patch, path = "/v1/webhooks/{id}", tag = "webhooks", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Webhook ID (`whk_...`)")),
    request_body = UpdateWebhookRequest,
    responses(
        (status = 200, description = "Webhook", body = ApiResponse<Webhook>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN: `details.required` names a missing permission", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    auth: TenantAuth,
    Extension(principal): Extension<Principal>,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UpdateWebhookRequest>,
) -> Result<ApiResponse<Webhook>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let confirmed = match &principal {
        Principal::Session(s) => s.has_step_up(),
        Principal::ApiKey(_) => true,
    };
    if body.url.is_some() && !confirmed {
        return Err(ErrorCode::StepUpRequired.into());
    }
    let url = body.url.map(|raw| parse_url(&state, &raw)).transpose()?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let before = endpoints::lock(&mut tx, id).await?;
    // A new address decides who gets the messages, and so does turning the webhook on again.
    if url.is_some() || body.events.is_some() || body.enabled == Some(true) {
        may_subscribe(&auth, body.events.as_ref().unwrap_or(&before.events))?;
    }
    // Also if this very request ends the subscription: there may be messages on their way.
    if url.is_some() {
        may_subscribe(&auth, &before.events)?;
    }
    let mut details = Vec::new();
    if let Some((_, host)) = &url {
        details.push(("host", json!(host)));
    }
    let changes = Changes {
        url: url.map(|(url, _)| url),
        description: body.description.map(Option::unwrap_or_default),
        events: body.events,
        enabled: body.enabled,
    };
    let after = endpoints::update(&mut tx, &before, changes).await?;
    if after.events != before.events {
        details.push(("events", json!(after.events)));
    }
    if after.enabled != before.enabled {
        details.push(("enabled", json!(after.enabled)));
    }
    record(&mut tx, &auth, &meta, "webhook.updated", id, &details).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(after.into()))
}

/// Delete a webhook with its history. People need a recent confirmation of their identity.
#[utoipa::path(
    delete, path = "/v1/webhooks/{id}", tag = "webhooks", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Webhook ID (`whk_...`)")),
    responses(
        (status = 200, description = "Deleted", body = ApiResponse<Empty>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    endpoints::delete(&mut tx, id).await?;
    record(&mut tx, &auth, &meta, "webhook.deleted", id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(Empty {}))
}

fn default_overlap() -> i64 {
    endpoints::DEFAULT_OVERLAP_SECONDS
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RotateSecretRequest {
    /// How long deliveries are signed with the old secret as well: 0 to 604800, default 86400.
    #[serde(default = "default_overlap")]
    pub overlap_seconds: i64,
}

/// Replace the signing secret. People need a recent confirmation of their identity.
#[utoipa::path(
    post, path = "/v1/webhooks/{id}/rotate-secret", tag = "webhooks",
    security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Webhook ID (`whk_...`)")),
    request_body = RotateSecretRequest,
    responses(
        (status = 200, description = "The new secret is shown once", body = ApiResponse<WebhookWithSecret>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn rotate_secret(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RotateSecretRequest>,
) -> Result<ApiResponse<WebhookWithSecret>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let kms = kms(&state)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (webhook, secret) =
        endpoints::rotate_secret(&mut tx, kms, id, body.overlap_seconds).await?;
    let details = [("overlap_seconds", json!(body.overlap_seconds))];
    record(
        &mut tx,
        &auth,
        &meta,
        "webhook.secret_rotated",
        id,
        &details,
    )
    .await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(WebhookWithSecret {
        webhook: webhook.into(),
        secret: secret.expose().to_owned(),
    }))
}

/// Send a `webhook.test` event to a webhook. It is attempted once. While a test is waiting, that
/// one is returned instead of a second one.
#[utoipa::path(
    post, path = "/v1/webhooks/{id}/test", tag = "webhooks",
    security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Webhook ID (`whk_...`)")),
    responses(
        (status = 202, description = "Queued; follow it in the deliveries", body = ApiResponse<Delivery>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `webhook_disabled`", body = ErrorEnvelope)
    )
)]
pub async fn test(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Delivery>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let delivery = deliveries::test(&mut tx, id).await?;
    record(&mut tx, &auth, &meta, "webhook.tested", id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(delivery.into()).with_status(StatusCode::ACCEPTED))
}

#[derive(Debug, Deserialize)]
pub struct DeliveryQuery {
    status: Option<String>,
}

/// Deliveries to a webhook, newest first. They are kept as long as their events.
#[utoipa::path(
    get, path = "/v1/webhooks/{id}/deliveries", tag = "webhooks",
    security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Webhook ID (`whk_...`)"),
        ("status" = Option<String>, Query, description = "`PENDING`, `DELIVERED`, or `FAILED`"),
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Deliveries", body = ApiResponse<Vec<Delivery>>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn list_deliveries(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
    paging: Paging,
    Query(query): Query<DeliveryQuery>,
) -> Result<ApiResponse<Vec<Delivery>>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let status = query
        .status
        .filter(|s| !s.is_empty())
        .map(|s| DeliveryStatus::from_name(&s).ok_or_else(|| invalid_field("status")))
        .transpose()?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    endpoints::get(&mut tx, id).await?;
    let page = deliveries::list(&mut tx, id, status, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Delivery::from))
}

/// Send a finished delivery once more, with the same event ID.
#[utoipa::path(
    post, path = "/v1/webhooks/{id}/deliveries/{delivery_id}/retry", tag = "webhooks",
    security(("session" = []), ("api_key" = [])),
    params(
        ("id" = String, Path, description = "Webhook ID (`whk_...`)"),
        ("delivery_id" = String, Path, description = "Delivery ID (`dlv_...`)")
    ),
    responses(
        (status = 202, description = "Queued for one more attempt", body = ApiResponse<Delivery>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 403, description = "FORBIDDEN: deliveries about messages need `message.read`", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `delivery_pending`, `webhook_disabled`, or `not_subscribed` when the webhook no longer subscribes to the event", body = ErrorEnvelope)
    )
)]
pub async fn retry_delivery(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path((id, delivery_id)): Path<(String, String)>,
) -> Result<ApiResponse<Delivery>, ApiError> {
    let id = parse_id(IdPrefix::Webhook, &id)?;
    let delivery_id = parse_id(IdPrefix::WebhookDelivery, &delivery_id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let current = deliveries::get(&mut tx, id, delivery_id).await?;
    may_subscribe(&auth, &[current.event_type])?;
    let delivery = Delivery::from(deliveries::retry(&mut tx, id, delivery_id).await?);
    let details = [("delivery_id", json!(delivery.id))];
    record(
        &mut tx,
        &auth,
        &meta,
        "webhook.delivery_retried",
        id,
        &details,
    )
    .await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(delivery).with_status(StatusCode::ACCEPTED))
}
