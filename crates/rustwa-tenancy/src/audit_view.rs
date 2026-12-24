//! Read access to the audit log: of one tenant, or of the whole instance for platform staff.

use rustwa_core::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Page, PlatformTx, TenantTx, db_err};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditRow {
    pub id: Uuid,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub ip: Option<String>,
    pub metadata: serde_json::Value,
    pub created_at: OffsetDateTime,
}

/// Audit entries of the tenant, newest first.
pub async fn list(
    tx: &mut TenantTx,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<AuditRow>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT id, actor_type, actor_id, action, resource_type, resource_id, host(ip) AS ip,
                metadata, created_at
         FROM audit_logs
         WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id < $2)
         ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant_id)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |r| r.id))
}

/// Which entries platform staff want to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditScope {
    Everything,
    /// Entries that belong to no tenant.
    Platform,
    Tenant(Uuid),
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlatformAuditRow {
    pub tenant_id: Option<Uuid>,
    /// Written justification, for example of a suspension.
    pub reason: Option<String>,
    #[sqlx(flatten)]
    pub entry: AuditRow,
}

/// Audit entries across tenants, newest first. `action` matches exactly.
pub async fn list_platform(
    tx: &mut PlatformTx,
    scope: AuditScope,
    action: Option<&str>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<PlatformAuditRow>, Error> {
    let (kind, tenant_id) = match scope {
        AuditScope::Everything => ("everything", None),
        AuditScope::Platform => ("platform", None),
        AuditScope::Tenant(id) => ("tenant", Some(id)),
    };
    let rows: Vec<PlatformAuditRow> = sqlx::query_as(
        "SELECT tenant_id, reason, id, actor_type, actor_id, action, resource_type, resource_id,
                host(ip) AS ip, metadata, created_at
         FROM audit_logs
         WHERE ($1::text = 'everything'
                OR ($1::text = 'platform' AND tenant_id IS NULL)
                OR ($1::text = 'tenant' AND tenant_id = $2::uuid))
           AND ($3::text IS NULL OR action = $3)
           AND ($4::uuid IS NULL OR id < $4)
         ORDER BY id DESC LIMIT $5",
    )
    .bind(kind)
    .bind(tenant_id)
    .bind(action)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |r| r.entry.id))
}
