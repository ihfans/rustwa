//! Security policy of a tenant.

use ipnet::IpNet;
use rustwa_core::Error;
use uuid::Uuid;

use crate::{Permission, TenantTx, db_err, members};

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SecuritySettings {
    /// People need a second factor. API keys are not affected.
    pub require_2fa: bool,
    pub idle_timeout_minutes: Option<i32>,
    pub max_session_hours: Option<i32>,
    /// Networks for dashboard and API keys. Empty = any.
    pub ip_allowlist: Vec<String>,
}

/// Fields to change; `None` keeps the current value.
#[derive(Debug, Clone, Default)]
pub struct SecurityChanges {
    pub require_2fa: Option<bool>,
    pub idle_timeout_minutes: Option<Option<i32>>,
    pub max_session_hours: Option<Option<i32>>,
    pub ip_allowlist: Option<Vec<IpNet>>,
}

const COLUMNS: &str = "require_2fa, idle_timeout_minutes, max_session_hours,
                       ip_allowlist::text[] AS ip_allowlist";

pub async fn get(tx: &mut TenantTx) -> Result<SecuritySettings, Error> {
    let tenant_id = tx.tenant_id();
    let row = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM security_settings WHERE tenant_id = $1"
    )))
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    // No row means that nothing was configured.
    Ok(row.unwrap_or(SecuritySettings {
        require_2fa: false,
        idle_timeout_minutes: None,
        max_session_hours: None,
        ip_allowlist: Vec::new(),
    }))
}

/// Apply `changes`. Returns the settings before and after.
pub async fn update(
    tx: &mut TenantTx,
    actor: Uuid,
    changes: &SecurityChanges,
) -> Result<(SecuritySettings, SecuritySettings), Error> {
    members::require(tx, actor, Permission::SecurityManage).await?;
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "INSERT INTO security_settings (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    sqlx::query("SELECT 1 FROM security_settings WHERE tenant_id = $1 FOR UPDATE")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    let before = get(tx).await?;
    let networks: Option<Vec<String>> = changes
        .ip_allowlist
        .as_ref()
        .map(|list| list.iter().map(|n| n.trunc().to_string()).collect());
    let after = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE security_settings
         SET require_2fa = coalesce($2, require_2fa),
             idle_timeout_minutes = CASE WHEN $3 THEN $4 ELSE idle_timeout_minutes END,
             max_session_hours = CASE WHEN $5 THEN $6 ELSE max_session_hours END,
             ip_allowlist = coalesce($7::text[]::cidr[], ip_allowlist),
             updated_at = now()
         WHERE tenant_id = $1
         RETURNING {COLUMNS}"
    )))
    .bind(tenant_id)
    .bind(changes.require_2fa)
    .bind(changes.idle_timeout_minutes.is_some())
    .bind(changes.idle_timeout_minutes.flatten())
    .bind(changes.max_session_hours.is_some())
    .bind(changes.max_session_hours.flatten())
    .bind(networks)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok((before, after))
}
