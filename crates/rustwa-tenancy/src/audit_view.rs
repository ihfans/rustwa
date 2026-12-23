//! Read access to the audit log of one tenant.

use rustwa_core::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Page, TenantTx, db_err};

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
