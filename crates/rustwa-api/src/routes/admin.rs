//! Platform administration of tenants.

use axum::extract::{Path, Query, State};
use http::Method;
use rustwa_core::{Error, IdPrefix};
use rustwa_storage::audit::{self, ActorType};
use rustwa_tenancy::{Permission, PlatformAccess, TenantStatus, platform_tx, tenants};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, PlatformAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let read = Access::Platform(Permission::PlatformTenantRead);
    let manage = Access::Platform(Permission::PlatformTenantManage).with_step_up();
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/admin/v1/tenants", read, list)
        .route(Method::GET, "/admin/v1/tenants/{id}", read, get)
        .route(
            Method::POST,
            "/admin/v1/tenants/{id}/suspend",
            manage,
            suspend,
        )
        .route(
            Method::POST,
            "/admin/v1/tenants/{id}/reactivate",
            manage,
            reactivate,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Tenant {
    #[schema(example = "ten_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
    pub slug: String,
    /// `active` | `suspended`
    pub status: String,
    pub country: Option<String>,
    pub default_timezone: String,
    pub default_locale: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub member_count: i64,
}

impl From<tenants::Tenant> for Tenant {
    fn from(t: tenants::Tenant) -> Self {
        Self {
            id: display_id(IdPrefix::Tenant, t.id),
            name: t.name,
            slug: t.slug,
            status: t.status,
            country: t.country,
            default_timezone: t.default_timezone,
            default_locale: t.default_locale,
            created_at: t.created_at,
            member_count: t.member_count,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct TenantFilter {
    status: Option<String>,
}

/// All tenants, newest first.
#[utoipa::path(
    get, path = "/admin/v1/tenants", tag = "admin", security(("session" = [])),
    params(
        ("status" = Option<String>, Query, description = "`active` or `suspended`"),
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Tenants", body = ApiResponse<Vec<Tenant>>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    paging: Paging,
    Query(filter): Query<TenantFilter>,
) -> Result<ApiResponse<Vec<Tenant>>, ApiError> {
    let status = match filter.status.as_deref() {
        None | Some("") => None,
        Some("active") => Some(TenantStatus::Active),
        Some("suspended") => Some(TenantStatus::Suspended),
        Some(_) => return Err(invalid_field("status")),
    };
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let page = tenants::list(&mut tx, status, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, Tenant::from))
}

/// One tenant.
#[utoipa::path(
    get, path = "/admin/v1/tenants/{id}", tag = "admin", security(("session" = [])),
    params(("id" = String, Path, description = "Tenant ID (`ten_...`)")),
    responses(
        (status = 200, description = "Tenant", body = ApiResponse<Tenant>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<Tenant>, ApiError> {
    let id = parse_id(IdPrefix::Tenant, &id)?;
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let tenant = tenants::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(tenant.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SuspendRequest {
    /// Recorded in the audit log. 1 to 500 characters on a single line.
    pub reason: String,
}

/// Suspend a tenant: its members and API keys lose access to tenant data.
#[utoipa::path(
    post, path = "/admin/v1/tenants/{id}/suspend", tag = "admin", security(("session" = [])),
    params(("id" = String, Path, description = "Tenant ID (`ten_...`)")),
    request_body = SuspendRequest,
    responses(
        (status = 200, description = "Suspended", body = ApiResponse<Tenant>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: already suspended", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn suspend(
    State(state): State<AppState>,
    auth: PlatformAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<SuspendRequest>,
) -> Result<ApiResponse<Tenant>, ApiError> {
    let reason = body.reason.trim();
    if reason.is_empty() {
        return Err(Error::validation(json!({ "reason": "required" })).into());
    }
    if reason.chars().count() > 500 {
        return Err(Error::validation(json!({ "reason": "too_long" })).into());
    }
    if reason.chars().any(char::is_control) {
        return Err(invalid_field("reason"));
    }
    set_status(
        &state,
        &auth,
        &meta,
        &id,
        TenantStatus::Suspended,
        Some(reason),
    )
    .await
}

/// Reactivate a suspended tenant.
#[utoipa::path(
    post, path = "/admin/v1/tenants/{id}/reactivate", tag = "admin", security(("session" = [])),
    params(("id" = String, Path, description = "Tenant ID (`ten_...`)")),
    responses(
        (status = 200, description = "Reactivated", body = ApiResponse<Tenant>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: already active", body = ErrorEnvelope)
    )
)]
pub async fn reactivate(
    State(state): State<AppState>,
    auth: PlatformAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Tenant>, ApiError> {
    set_status(&state, &auth, &meta, &id, TenantStatus::Active, None).await
}

async fn set_status(
    state: &AppState,
    PlatformAuth(actor): &PlatformAuth,
    Meta(meta): &Meta,
    raw_id: &str,
    status: TenantStatus,
    reason: Option<&str>,
) -> Result<ApiResponse<Tenant>, ApiError> {
    let id = parse_id(IdPrefix::Tenant, raw_id)?;
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(actor)).await?;
    actor
        .require(&mut tx, Permission::PlatformTenantManage)
        .await?;
    let tenant = Tenant::from(tenants::set_status(&mut tx, id, status).await?);
    let action = match status {
        TenantStatus::Suspended => "tenant.suspended",
        TenantStatus::Active => "tenant.reactivated",
    };
    let actor_id = display_id(IdPrefix::User, actor.user_id());
    let mut entry = meta
        .audit(ActorType::PlatformUser, Some(actor_id), action)
        .resource("tenant", Some(&tenant.id));
    // Recorded in the tenant's own log, so the tenant can see it too.
    entry.tenant_id = Some(id);
    entry.reason = reason.map(str::to_owned);
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(tenant))
}
