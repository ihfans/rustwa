//! Audit log of the active tenant.

use axum::extract::State;
use http::Method;
use rustwa_core::IdPrefix;
use rustwa_tenancy::audit_view::{self, AuditRow};
use rustwa_tenancy::{Permission, tenant_tx};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{Paging, paged};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone()).route(
        Method::GET,
        "/v1/audit-logs",
        Access::Tenant(Permission::AuditRead),
        list,
    )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditEntry {
    #[schema(example = "aud_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    /// `anonymous` | `system` | `user` | `api_key` | `platform_user`
    pub actor_type: String,
    pub actor_id: Option<String>,
    #[schema(example = "api_key.created")]
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub ip: Option<String>,
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

impl From<AuditRow> for AuditEntry {
    fn from(r: AuditRow) -> Self {
        Self {
            id: display_id(IdPrefix::Audit, r.id),
            actor_type: r.actor_type,
            actor_id: r.actor_id,
            action: r.action,
            resource_type: r.resource_type,
            resource_id: r.resource_id,
            ip: r.ip,
            metadata: r.metadata,
            created_at: r.created_at,
        }
    }
}

/// Audit entries of the tenant, newest first.
#[utoipa::path(
    get, path = "/v1/audit-logs", tag = "audit", security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Audit entries", body = ApiResponse<Vec<AuditEntry>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<AuditEntry>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = audit_view::list(&mut tx, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, AuditEntry::from))
}
