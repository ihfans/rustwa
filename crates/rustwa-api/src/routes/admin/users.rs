//! Every account of the instance.

use axum::extract::{Query, State};
use http::Method;
use rustwa_core::IdPrefix;
use rustwa_tenancy::users::{self, UserStatus};
use rustwa_tenancy::{Permission, PlatformAccess, platform_tx};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::parse_filter;
use crate::access::{Access, ApiRoutes, PlatformAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{Paging, invalid_field, paged};
use crate::{ApiError, ApiResponse, AppState};

const MAX_QUERY: usize = 200;

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone()).route(
        Method::GET,
        "/admin/v1/users",
        Access::Platform(Permission::PlatformUserRead),
        list,
    )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Account {
    #[schema(example = "usr_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub email: String,
    pub name: String,
    /// `active` | `disabled`
    pub status: String,
    /// Highest platform role, for example `platform_admin`.
    pub platform_role: Option<String>,
    /// Has a passkey or an authenticator app.
    pub two_factor_enabled: bool,
    pub tenant_count: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<users::User> for Account {
    fn from(u: users::User) -> Self {
        Self {
            id: display_id(IdPrefix::User, u.id),
            platform_role: u.platform_role().map(|r| r.to_string()),
            email: u.email,
            name: u.name,
            status: u.status,
            two_factor_enabled: u.two_factor_enabled,
            tenant_count: u.tenant_count,
            last_login_at: u.last_login_at,
            created_at: u.created_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct UserFilter {
    query: Option<String>,
    status: Option<String>,
}

/// All accounts, newest first.
#[utoipa::path(
    get, path = "/admin/v1/users", tag = "admin", security(("session" = [])),
    params(
        ("query" = Option<String>, Query, description = "Part of the email address or name, any case, at most 200 characters"),
        ("status" = Option<String>, Query, description = "`active` or `disabled`"),
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Accounts", body = ApiResponse<Vec<Account>>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    paging: Paging,
    Query(filter): Query<UserFilter>,
) -> Result<ApiResponse<Vec<Account>>, ApiError> {
    let query = parse_filter("query", filter.query.as_deref(), MAX_QUERY)?;
    let status = match filter.status.as_deref() {
        None | Some("") => None,
        Some("active") => Some(UserStatus::Active),
        Some("disabled") => Some(UserStatus::Disabled),
        Some(_) => return Err(invalid_field("status")),
    };
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let page = users::list(&mut tx, query, status, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, Account::from))
}
