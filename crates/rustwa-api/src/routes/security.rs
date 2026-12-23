//! Security policy of the active tenant.

use axum::Extension;
use axum::extract::State;
use http::Method;
use rustwa_auth::with_meta;
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_storage::audit;
use rustwa_tenancy::security::{self, SecurityChanges};
use rustwa_tenancy::{Permission, tenant_tx};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, CurrentSession, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, ClientIp, Meta, invalid_field};
use crate::{ApiError, ApiResponse, AppState};

const MAX_NETWORKS: usize = 256;

pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::SessionTenant(Permission::SecurityManage);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/security/settings", rule, get)
        .route(
            Method::PATCH,
            "/v1/security/settings",
            rule.with_step_up(),
            update,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecuritySettings {
    /// Members need a second factor to use this tenant. API keys are not affected.
    pub require_2fa: bool,
    /// End sessions after this many minutes without activity.
    pub idle_timeout_minutes: Option<i32>,
    /// End sessions this many hours after sign-in.
    pub max_session_hours: Option<i32>,
    /// Networks that may use the dashboard and API keys. Empty = any.
    pub ip_allowlist: Vec<String>,
}

impl From<security::SecuritySettings> for SecuritySettings {
    fn from(s: security::SecuritySettings) -> Self {
        Self {
            require_2fa: s.require_2fa,
            idle_timeout_minutes: s.idle_timeout_minutes,
            max_session_hours: s.max_session_hours,
            ip_allowlist: s.ip_allowlist,
        }
    }
}

/// Tells an explicit `null` (remove the limit) from a missing field (keep it).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i32>>, D::Error> {
    Option::<i32>::deserialize(d).map(Some)
}

/// Only the fields that are present change.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateSecuritySettingsRequest {
    pub require_2fa: Option<bool>,
    /// 5 to 10080, or `null` for no limit.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i32>)]
    pub idle_timeout_minutes: Option<Option<i32>>,
    /// 1 to 720, or `null` for the instance default.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i32>)]
    pub max_session_hours: Option<Option<i32>>,
    /// Addresses or CIDR ranges. Must include your own address, or be empty.
    pub ip_allowlist: Option<Vec<String>>,
}

/// Security policy of the active tenant.
#[utoipa::path(
    get, path = "/v1/security/settings", tag = "security", security(("session" = [])),
    responses(
        (status = 200, description = "Settings", body = ApiResponse<SecuritySettings>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
) -> Result<ApiResponse<SecuritySettings>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let settings = security::get(&mut tx).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(settings.into()))
}

fn in_range(
    field: &'static str,
    value: Option<Option<i32>>,
    range: std::ops::RangeInclusive<i32>,
) -> Result<Option<Option<i32>>, ApiError> {
    match value {
        Some(Some(n)) if !range.contains(&n) => Err(invalid_field(field)),
        other => Ok(other),
    }
}

/// Change the security policy. Applies to the next request of every member.
///
/// Changes that would lock out the caller are refused.
#[utoipa::path(
    patch, path = "/v1/security/settings", tag = "security", security(("session" = [])),
    request_body = UpdateSecuritySettingsRequest,
    responses(
        (status = 200, description = "Updated", body = ApiResponse<SecuritySettings>),
        (status = 403, description = "FORBIDDEN / STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `own_second_factor_missing` or `own_address_not_included`", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    Extension(ClientIp(ip)): Extension<ClientIp>,
    meta: Meta,
    ApiJson(body): ApiJson<UpdateSecuritySettingsRequest>,
) -> Result<ApiResponse<SecuritySettings>, ApiError> {
    let ip_allowlist = match body.ip_allowlist {
        Some(list) if list.len() > MAX_NETWORKS => return Err(invalid_field("ip_allowlist")),
        Some(list) => Some(
            list.iter()
                .map(|s| rustwa_config::parse_network(s.trim()))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| invalid_field("ip_allowlist"))?,
        ),
        None => None,
    };
    let changes = SecurityChanges {
        require_2fa: body.require_2fa,
        idle_timeout_minutes: in_range(
            "idle_timeout_minutes",
            body.idle_timeout_minutes,
            5..=10080,
        )?,
        max_session_hours: in_range("max_session_hours", body.max_session_hours, 1..=720)?,
        ip_allowlist,
    };
    let conflict = |reason: &str| -> ApiError {
        Error::new(ErrorCode::Conflict)
            .with_details(json!({ "reason": reason }))
            .into()
    };
    if changes.require_2fa == Some(true) && session.mfa_method.is_none() {
        return Err(conflict("own_second_factor_missing"));
    }
    if let Some(list) = &changes.ip_allowlist
        && !list.is_empty()
        && !ip.is_some_and(|ip| list.iter().any(|net| net.contains(&ip)))
    {
        return Err(conflict("own_address_not_included"));
    }

    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (before, after) = security::update(&mut tx, session.user_id, &changes).await?;
    let mut changed = Vec::new();
    if before.require_2fa != after.require_2fa {
        changed.push("require_2fa");
    }
    if before.idle_timeout_minutes != after.idle_timeout_minutes {
        changed.push("idle_timeout_minutes");
    }
    if before.max_session_hours != after.max_session_hours {
        changed.push("max_session_hours");
    }
    if before.ip_allowlist != after.ip_allowlist {
        changed.push("ip_allowlist");
    }
    if !changed.is_empty() {
        let tenant = display_id(IdPrefix::Tenant, auth.ctx.tenant_id());
        let entry = auth
            .audit(&meta, "security.settings_changed")
            .resource("tenant", Some(&tenant));
        let entry = with_meta(entry, "changed", json!(changed));
        let entry = with_meta(entry, "require_2fa", after.require_2fa.into());
        audit::insert(&mut *tx, &entry).await?;
    }
    tx.commit().await?;
    Ok(ApiResponse::ok(after.into()))
}
