//! API keys of the active tenant.

use std::collections::BTreeSet;

use axum::extract::{Path, State};
use http::{Method, StatusCode};
use rustwa_auth::api_keys::{self, NewApiKey};
use rustwa_auth::with_meta;
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_storage::audit;
use rustwa_tenancy::{Permission, tenant_tx};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, CurrentSession, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::routes::auth::Empty;
use crate::{ApiError, ApiResponse, AppState};

const MAX_ALLOWED_IPS: usize = 64;

/// API keys can never hold `api_key.manage`, so these routes are for people only.
pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::SessionTenant(Permission::ApiKeyManage);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/api-keys", rule, list)
        .route(Method::POST, "/v1/api-keys", rule.with_step_up(), create)
        .route(
            Method::POST,
            "/v1/api-keys/{id}/rotate",
            rule.with_step_up(),
            rotate,
        )
        .route(Method::DELETE, "/v1/api-keys/{id}", rule, revoke)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKey {
    #[schema(example = "key_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
    /// First characters of the secret, to recognize it.
    pub key_prefix: String,
    pub permissions: Vec<String>,
    /// Networks the key may be used from. Empty = any.
    pub allowed_ips: Vec<String>,
    /// Who created the key, or `null` when that account no longer exists. The key belongs to the
    /// tenant and keeps working after its creator leaves.
    pub created_by: Option<ApiKeyCreator>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub revoked_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiKeyCreator {
    #[schema(example = "usr_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
}

impl From<api_keys::ApiKey> for ApiKey {
    fn from(k: api_keys::ApiKey) -> Self {
        Self {
            id: display_id(IdPrefix::ApiKey, k.id),
            name: k.name,
            key_prefix: k.key_prefix,
            permissions: k.permissions,
            allowed_ips: k.allowed_ips,
            created_by: k
                .creator_id
                .zip(k.creator_name)
                .map(|(id, name)| ApiKeyCreator {
                    id: display_id(IdPrefix::User, id),
                    name,
                }),
            expires_at: k.expires_at,
            last_used_at: k.last_used_at,
            revoked_at: k.revoked_at,
            created_at: k.created_at,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct CreatedApiKey {
    pub api_key: ApiKey,
    /// The full key. Shown only in this response.
    pub secret: String,
}

/// API keys including revoked ones, newest first.
#[utoipa::path(
    get, path = "/v1/api-keys", tag = "api-keys", security(("session" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "API keys", body = ApiResponse<Vec<ApiKey>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<ApiKey>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = api_keys::list(&mut tx, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, ApiKey::from))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateApiKeyRequest {
    pub name: String,
    /// Subset of your own permissions, e.g. `message.send`.
    pub permissions: Vec<String>,
    /// Addresses or CIDR ranges. Omit or leave empty to allow any.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
}

fn validate(
    body: CreateApiKeyRequest,
    holder: &BTreeSet<Permission>,
) -> Result<NewApiKey, ApiError> {
    let name = body.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(invalid_field("name"));
    }
    if body.permissions.is_empty() {
        return Err(Error::validation(json!({ "permissions": "required" })).into());
    }
    let permissions = body
        .permissions
        .iter()
        .map(|p| {
            p.parse::<Permission>()
                .ok()
                .filter(|p| p.grantable_to_api_key())
                .ok_or_else(|| invalid_field("permissions"))
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    // A key must not be able to do more than the person creating it.
    if !permissions.is_subset(holder) {
        return Err(ErrorCode::Forbidden.into());
    }
    if body.allowed_ips.len() > MAX_ALLOWED_IPS {
        return Err(invalid_field("allowed_ips"));
    }
    let allowed_ips = body
        .allowed_ips
        .iter()
        .map(|s| rustwa_config::parse_network(s.trim()).ok_or_else(|| invalid_field("allowed_ips")))
        .collect::<Result<Vec<_>, _>>()?;
    if body
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(invalid_field("expires_at"));
    }
    Ok(NewApiKey {
        name,
        permissions,
        allowed_ips,
        expires_at: body.expires_at,
    })
}

/// Create an API key. Needs a recent password confirmation.
#[utoipa::path(
    post, path = "/v1/api-keys", tag = "api-keys", security(("session" = [])),
    request_body = CreateApiKeyRequest,
    responses(
        (status = 201, description = "Created; the secret is shown once", body = ApiResponse<CreatedApiKey>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED", body = ErrorEnvelope)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    meta: Meta,
    ApiJson(body): ApiJson<CreateApiKeyRequest>,
) -> Result<ApiResponse<CreatedApiKey>, ApiError> {
    let new = validate(body, &auth.permissions)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (key, secret) = api_keys::create(&mut tx, &auth.ctx, session.user_id, &new).await?;
    let api_key = ApiKey::from(key);
    let entry = auth
        .audit(&meta, "api_key.created")
        .resource("api_key", Some(&api_key.id));
    let entry = with_meta(entry, "permissions", json!(api_key.permissions));
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(CreatedApiKey { api_key, secret }).with_status(StatusCode::CREATED))
}

/// Replace an API key. The old secret stops working immediately.
#[utoipa::path(
    post, path = "/v1/api-keys/{id}/rotate", tag = "api-keys", security(("session" = [])),
    params(("id" = String, Path, description = "API key ID (`key_...`)")),
    responses(
        (status = 201, description = "New key with the same settings", body = ApiResponse<CreatedApiKey>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `already_revoked` or `expired`", body = ErrorEnvelope)
    )
)]
pub async fn rotate(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<CreatedApiKey>, ApiError> {
    let key_id = parse_id(IdPrefix::ApiKey, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (key, secret) = api_keys::rotate(&mut tx, &auth.ctx, session.user_id, key_id).await?;
    let api_key = ApiKey::from(key);
    let entry = auth
        .audit(&meta, "api_key.rotated")
        .resource("api_key", Some(&display_id(IdPrefix::ApiKey, key_id)));
    let entry = with_meta(entry, "replaced_by", json!(api_key.id));
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(CreatedApiKey { api_key, secret }).with_status(StatusCode::CREATED))
}

/// Revoke an API key immediately.
#[utoipa::path(
    delete, path = "/v1/api-keys/{id}", tag = "api-keys", security(("session" = [])),
    params(("id" = String, Path, description = "API key ID (`key_...`)")),
    responses(
        (status = 200, description = "Revoked", body = ApiResponse<Empty>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: already revoked", body = ErrorEnvelope)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let key_id = parse_id(IdPrefix::ApiKey, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    api_keys::revoke(&mut tx, session.user_id, key_id).await?;
    let entry = auth
        .audit(&meta, "api_key.revoked")
        .resource("api_key", Some(&display_id(IdPrefix::ApiKey, key_id)));
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(Empty {}))
}
