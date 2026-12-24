//! Quotas of a tenant: the limits of its plan and overrides on top of them.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, State};
use http::Method;
use rustwa_auth::with_meta;
use rustwa_core::{Error, IdPrefix};
use rustwa_storage::audit::{self, ActorType};
use rustwa_tenancy::quota::{self, OverrideChange, Quota, QuotaStatus};
use rustwa_tenancy::{Permission, PlatformAccess, platform_tx};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use utoipa::ToSchema;

use super::parse_reason;
use crate::access::{Access, ApiRoutes, PlatformAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, parse_id};
use crate::{ApiError, ApiResponse, AppState};

const PATH: &str = "/admin/v1/tenants/{id}/quotas";

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone())
        .route(
            Method::GET,
            PATH,
            Access::Platform(Permission::PlatformTenantRead),
            get,
        )
        .route(
            Method::PATCH,
            PATH,
            Access::Platform(Permission::PlatformTenantManage).with_step_up(),
            update,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Plan {
    #[schema(example = "self-hosted")]
    pub code: String,
    pub name: String,
}

/// A limit of `null` means unlimited.
#[derive(Debug, Serialize, ToSchema)]
pub struct TenantQuota {
    /// `max_users` | `max_api_keys` | `max_sessions` | `max_webhooks`
    pub key: &'static str,
    pub plan_limit: Option<i64>,
    /// Whether `override_limit` replaces the limit of the plan.
    pub overridden: bool,
    pub override_limit: Option<i64>,
    pub effective_limit: Option<i64>,
    /// May exceed the limit when that was lowered later.
    pub used: i64,
}

impl From<&QuotaStatus> for TenantQuota {
    fn from(q: &QuotaStatus) -> Self {
        Self {
            key: q.quota.key(),
            plan_limit: q.plan_limit,
            overridden: q.override_limit.is_some(),
            override_limit: q.override_limit.flatten(),
            effective_limit: q.effective_limit(),
            used: q.used,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TenantQuotas {
    pub plan: Plan,
    pub quotas: Vec<TenantQuota>,
}

impl From<quota::TenantQuotas> for TenantQuotas {
    fn from(t: quota::TenantQuotas) -> Self {
        Self {
            quotas: t.quotas.iter().map(TenantQuota::from).collect(),
            plan: Plan {
                code: t.plan_code,
                name: t.plan_name,
            },
        }
    }
}

/// Limits and current use of a tenant.
#[utoipa::path(
    get, path = "/admin/v1/tenants/{id}/quotas", tag = "admin", security(("session" = [])),
    params(("id" = String, Path, description = "Tenant ID (`ten_...`)")),
    responses(
        (status = 200, description = "Quotas", body = ApiResponse<TenantQuotas>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<TenantQuotas>, ApiError> {
    let id = parse_id(IdPrefix::Tenant, &id)?;
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let quotas = quota::overview(&mut tx, id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(quotas.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateQuotasRequest {
    /// New overrides by quota key. `null` = unlimited.
    #[serde(default)]
    #[schema(value_type = BTreeMap<String, Option<i64>>, example = json!({"max_users": 25}))]
    pub set: BTreeMap<String, Value>,
    /// Quota keys that go back to the limit of the plan.
    #[serde(default)]
    pub reset: BTreeSet<String>,
    /// Recorded in the audit log. 1 to 500 characters on a single line.
    #[serde(default)]
    #[schema(required)]
    pub reason: String,
}

/// Requested changes. Problems are reported per quota.
fn parse_changes(body: &UpdateQuotasRequest) -> Result<Vec<OverrideChange>, ApiError> {
    let parse = |key: &str, limit: Option<&Value>| -> Result<OverrideChange, &'static str> {
        let quota = Quota::from_key(key).ok_or("unknown")?;
        match limit {
            None if body.set.contains_key(key) => Err("set_and_reset"),
            None => Ok((quota, None)),
            Some(Value::Null) => Ok((quota, Some(None))),
            Some(v) => match v.as_i64().filter(|n| *n >= 0) {
                Some(n) => Ok((quota, Some(Some(n)))),
                None => Err("invalid"),
            },
        }
    };
    let mut changes = Vec::new();
    let mut problems = Map::new();
    let requested = (body.set.iter().map(|(k, limit)| (k, Some(limit))))
        .chain(body.reset.iter().map(|k| (k, None)));
    for (key, limit) in requested {
        match parse(key, limit) {
            Ok(change) => changes.push(change),
            Err(problem) => {
                problems.insert(key.chars().take(64).collect(), problem.into());
            }
        }
    }
    if !problems.is_empty() {
        return Err(Error::validation(problems.into()).into());
    }
    if changes.is_empty() {
        return Err(Error::validation(json!({ "set": "required" })).into());
    }
    Ok(changes)
}

fn describe(limit: Option<Option<i64>>) -> Value {
    json!({ "overridden": limit.is_some(), "override_limit": limit.flatten() })
}

/// Override limits of a tenant, or go back to those of its plan. A limit below the current use
/// removes nothing; it only refuses additions.
#[utoipa::path(
    patch, path = "/admin/v1/tenants/{id}/quotas", tag = "admin", security(("session" = [])),
    params(("id" = String, Path, description = "Tenant ID (`ten_...`)")),
    request_body = UpdateQuotasRequest,
    responses(
        (status = 200, description = "Changed", body = ApiResponse<TenantQuotas>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR: also when nothing would change", body = ErrorEnvelope)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    Meta(meta): Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UpdateQuotasRequest>,
) -> Result<ApiResponse<TenantQuotas>, ApiError> {
    let id = parse_id(IdPrefix::Tenant, &id)?;
    let changes = parse_changes(&body)?;
    let reason = parse_reason(&body.reason)?;

    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    actor
        .require(&mut tx, Permission::PlatformTenantManage)
        .await?;
    let previous = quota::set_overrides(&mut tx, id, &changes).await?;
    if previous.is_empty() {
        let unchanged = changes
            .iter()
            .map(|(q, _)| (q.key().to_owned(), "unchanged".into()));
        return Err(Error::validation(unchanged.collect::<Map<_, _>>().into()).into());
    }
    let quotas = quota::overview(&mut tx, id).await?;

    let mut recorded = Map::new();
    for (quota, old) in previous {
        let new = changes.iter().find(|(q, _)| *q == quota).and_then(|c| c.1);
        recorded.insert(
            quota.key().to_owned(),
            json!({ "old": describe(old), "new": describe(new) }),
        );
    }
    let entry = meta
        .audit(
            ActorType::PlatformUser,
            Some(display_id(IdPrefix::User, actor.user_id())),
            "tenant.quotas_changed",
        )
        .resource("tenant", Some(&display_id(IdPrefix::Tenant, id)));
    let mut entry = with_meta(entry, "changes", recorded.into());
    // Recorded in the tenant's own log, so the tenant can see it too.
    entry.tenant_id = Some(id);
    entry.reason = Some(reason.to_owned());
    audit::insert(&mut *tx, &entry).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(quotas.into()))
}
