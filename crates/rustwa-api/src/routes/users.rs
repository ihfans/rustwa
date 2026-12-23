//! Members of the active tenant.

use axum::extract::{Path, State};
use http::Method;
use rustwa_auth::with_meta;
use rustwa_core::IdPrefix;
use rustwa_storage::audit;
use rustwa_tenancy::{Permission, TenantRole, members, tenant_tx};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, CurrentSession, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::SessionTenant(Permission::UserManage);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/users", rule, list)
        .route(Method::PATCH, "/v1/users/{id}", rule, update)
        .route(Method::DELETE, "/v1/users/{id}", rule, remove)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Member {
    /// User ID, equal to `user.id` in `/v1/auth/me`.
    #[schema(example = "usr_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub email: String,
    pub name: String,
    pub role: String,
    /// `active` | `disabled`
    pub status: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<members::Member> for Member {
    fn from(m: members::Member) -> Self {
        Self {
            id: display_id(IdPrefix::User, m.user_id),
            email: m.email,
            name: m.name,
            role: m.role,
            status: m.status,
            last_login_at: m.last_login_at,
            created_at: m.created_at,
        }
    }
}

/// Members of the active tenant, oldest first.
#[utoipa::path(
    get, path = "/v1/users", tag = "users", security(("session" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Members", body = ApiResponse<Vec<Member>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<Member>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = members::list(&mut tx, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, Member::from))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateMemberRequest {
    /// `owner` | `admin` | `developer` | `marketer` | `agent` | `approver` | `viewer`
    pub role: String,
}

/// Change a member's role. Only an owner may grant or change the owner role.
#[utoipa::path(
    patch, path = "/v1/users/{id}", tag = "users", security(("session" = [])),
    params(("id" = String, Path, description = "User ID (`usr_...`)")),
    request_body = UpdateMemberRequest,
    responses(
        (status = 200, description = "Updated", body = ApiResponse<Member>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `last_owner`", body = ErrorEnvelope)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UpdateMemberRequest>,
) -> Result<ApiResponse<Member>, ApiError> {
    let user_id = parse_id(IdPrefix::User, &id)?;
    let role: TenantRole = body.role.parse().map_err(|()| invalid_field("role"))?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (member, previous) = members::set_role(&mut tx, session.user_id, user_id, role).await?;
    let member = Member::from(member);
    if previous != role {
        let entry = auth
            .audit(&meta, "member.role_changed")
            .resource("user", Some(&member.id));
        let entry = with_meta(entry, "from", previous.as_str().into());
        let entry = with_meta(entry, "to", role.as_str().into());
        audit::insert(&mut *tx, &entry).await?;
    }
    tx.commit().await?;
    Ok(ApiResponse::ok(member))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RemovedMember {
    /// API keys this person created that are neither revoked nor expired. They belong to the
    /// tenant and keep working until somebody revokes them.
    pub active_api_keys: i64,
}

/// Remove a member from the active tenant. The user account itself remains, and so do the API
/// keys the person created.
#[utoipa::path(
    delete, path = "/v1/users/{id}", tag = "users", security(("session" = [])),
    params(("id" = String, Path, description = "User ID (`usr_...`)")),
    responses(
        (status = 200, description = "Removed", body = ApiResponse<RemovedMember>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `last_owner`", body = ErrorEnvelope)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<RemovedMember>, ApiError> {
    let user_id = parse_id(IdPrefix::User, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let removed = members::remove(&mut tx, session.user_id, user_id).await?;
    let entry = auth
        .audit(&meta, "member.removed")
        .resource("user", Some(&display_id(IdPrefix::User, user_id)));
    let entry = with_meta(entry, "role", removed.role.as_str().into());
    let entry = with_meta(entry, "active_api_keys", removed.active_api_keys.into());
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(RemovedMember {
        active_api_keys: removed.active_api_keys,
    }))
}
