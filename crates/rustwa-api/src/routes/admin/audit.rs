//! Audit log of the whole instance and verification of its hash chains.

use axum::extract::{Query, State};
use http::Method;
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_crypto::{MacKey, MasterKey};
use rustwa_storage::audit_chain::{self, AuditChainError, Partition};
use rustwa_tenancy::audit_view::{self, AuditScope, PlatformAuditRow};
use rustwa_tenancy::{Permission, PlatformAccess, platform_tx, tenants};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::{parse_filter, parse_scope};
use crate::access::{Access, ApiRoutes, PlatformAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Paging, paged};
use crate::routes::audit::AuditEntry;
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::Platform(Permission::PlatformSecurity);
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/admin/v1/audit-logs", rule, list)
        .route(Method::POST, "/admin/v1/audit-logs/verify", rule, verify)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PlatformAuditEntry {
    #[serde(flatten)]
    pub entry: AuditEntry,
    /// `null` for entries of the platform itself.
    pub tenant_id: Option<String>,
    /// Written justification, for example of a suspension.
    pub reason: Option<String>,
}

impl From<PlatformAuditRow> for PlatformAuditEntry {
    fn from(r: PlatformAuditRow) -> Self {
        Self {
            entry: r.entry.into(),
            tenant_id: r.tenant_id.map(|id| display_id(IdPrefix::Tenant, id)),
            reason: r.reason,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditFilter {
    scope: Option<String>,
    action: Option<String>,
}

/// Audit entries of all tenants and the platform, newest first.
#[utoipa::path(
    get, path = "/admin/v1/audit-logs", tag = "admin", security(("session" = [])),
    params(
        ("scope" = Option<String>, Query, description = "`platform` or a tenant ID (`ten_...`); everything when absent"),
        ("action" = Option<String>, Query, description = "Exact action, for example `tenant.suspended`"),
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Audit entries", body = ApiResponse<Vec<PlatformAuditEntry>>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    paging: Paging,
    Query(filter): Query<AuditFilter>,
) -> Result<ApiResponse<Vec<PlatformAuditEntry>>, ApiError> {
    let scope = match filter.scope.as_deref().filter(|s| !s.is_empty()) {
        None => AuditScope::Everything,
        Some(raw) => parse_scope(raw)?.map_or(AuditScope::Platform, AuditScope::Tenant),
    };
    let action = parse_filter("action", filter.action.as_deref(), 128)?;
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let page =
        audit_view::list_platform(&mut tx, scope, action, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, PlatformAuditEntry::from))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyAuditRequest {
    /// `platform` or a tenant ID (`ten_...`)
    #[schema(example = "platform")]
    pub scope: String,
}

/// First damage found in a chain.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditProblem {
    /// `missing_entry` | `modified_entry` | `broken_link` | `truncated_tail` | `head_mismatch` |
    /// `checkpoint_mismatch` | `unchecked_checkpoint_mismatch` | `invalid_checkpoint` |
    /// `unchained_count_changed`
    pub kind: &'static str,
    /// Number of the first entry that cannot be trusted.
    pub seq: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditVerification {
    pub scope: String,
    pub valid: bool,
    pub entries_checked: i64,
    /// Entries written before hashing was introduced. They cannot be verified.
    pub unchained_entries: i64,
    pub checkpoints_checked: usize,
    /// Checkpoints signed with a key this server does not have.
    pub checkpoints_unchecked: usize,
    pub problem: Option<AuditProblem>,
    #[serde(with = "time::serde::rfc3339")]
    pub verified_at: OffsetDateTime,
}

/// Recompute the hash chain of one audit log and compare it with its checkpoints. A damaged log
/// is a successful answer with `valid: false`.
#[utoipa::path(
    post, path = "/admin/v1/audit-logs/verify", tag = "admin", security(("session" = [])),
    request_body = VerifyAuditRequest,
    responses(
        (status = 200, description = "Result", body = ApiResponse<AuditVerification>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND: no such tenant", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: another verification is running", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    PlatformAuth(actor): PlatformAuth,
    ApiJson(body): ApiJson<VerifyAuditRequest>,
) -> Result<ApiResponse<AuditVerification>, ApiError> {
    let tenant_id = parse_scope(&body.scope)?;
    // Released when the handler ends, also when the request times out or the client leaves.
    let _running = state.audit_verification().try_lock().map_err(|_| {
        Error::new(ErrorCode::Conflict).with_details(json!({ "reason": "verification_running" }))
    })?;

    let keys = checkpoint_keys(&state);
    let mut tx = platform_tx(state.pool(), PlatformAccess::PlatformRole(&actor)).await?;
    let report = audit_chain::verify_one(&mut tx, &keys, Partition::from(tenant_id))
        .await
        .map_err(|e| match e {
            AuditChainError::Database(e) => rustwa_tenancy::db_err(e),
            e => Error::internal(e),
        })?;
    if let (None, Some(id)) = (&report, tenant_id) {
        // Nothing was ever logged there; make sure the tenant exists at all.
        tenants::get(&mut tx, id).await?;
    }
    tx.commit().await?;

    let broken = report.as_ref().and_then(|r| r.broken.as_ref());
    if let Some(b) = broken {
        tracing::error!(scope = %body.scope, seq = b.seq, kind = b.kind.as_str(), "audit log verification failed");
    }
    Ok(ApiResponse::ok(AuditVerification {
        valid: broken.is_none(),
        entries_checked: report.as_ref().map_or(0, |r| r.verified_entries),
        unchained_entries: report.as_ref().map_or(0, |r| r.unverified_entries),
        checkpoints_checked: report.as_ref().map_or(0, |r| r.checkpoints_verified),
        checkpoints_unchecked: report.as_ref().map_or(0, |r| r.checkpoints_unchecked),
        problem: broken.map(|b| AuditProblem {
            kind: b.kind.as_str(),
            seq: b.seq,
        }),
        scope: body.scope,
        verified_at: OffsetDateTime::now_utc(),
    }))
}

/// Without a key the chain is still verified; its checkpoints then count as unchecked. The
/// secondary key covers checkpoints signed before a rotation.
fn checkpoint_keys(state: &AppState) -> Vec<MacKey> {
    state
        .config()
        .master_key_files()
        .into_iter()
        .filter_map(|path| {
            MasterKey::from_file(path)
                .inspect_err(|e| tracing::warn!(error = %e, "audit checkpoints cannot be checked"))
                .ok()
        })
        .map(|k| k.audit_checkpoint_key())
        .collect()
}
