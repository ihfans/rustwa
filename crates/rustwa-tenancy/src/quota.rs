//! Tenant quotas: plan value, optionally overridden per tenant.

use rustwa_core::{Error, ErrorCode};
use serde_json::{Map, Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use crate::{PlatformTx, TenantContext, db_err};

/// Quotas that are enforced today. Add a variant together with its enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    /// Members of the tenant.
    MaxUsers,
    /// API keys that are neither revoked nor expired.
    MaxApiKeys,
    /// WhatsApp sessions, connected or not.
    MaxSessions,
    /// Webhook endpoints, enabled or not.
    MaxWebhooks,
    /// Bytes of all media files.
    MaxMediaBytes,
}

impl Quota {
    pub const ALL: &'static [Quota] = &[
        Quota::MaxUsers,
        Quota::MaxApiKeys,
        Quota::MaxSessions,
        Quota::MaxWebhooks,
        Quota::MaxMediaBytes,
    ];

    pub const fn key(self) -> &'static str {
        match self {
            Quota::MaxUsers => "max_users",
            Quota::MaxApiKeys => "max_api_keys",
            Quota::MaxSessions => "max_sessions",
            Quota::MaxWebhooks => "max_webhooks",
            Quota::MaxMediaBytes => "max_media_bytes",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|q| q.key() == key)
    }
}

/// How much of a quota the tenant uses now.
async fn used(conn: &mut PgConnection, tenant_id: Uuid, quota: Quota) -> Result<i64, Error> {
    let sql = match quota {
        Quota::MaxUsers => "SELECT count(*) FROM tenant_memberships WHERE tenant_id = $1",
        Quota::MaxApiKeys => {
            "SELECT count(*) FROM api_keys
             WHERE tenant_id = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())"
        }
        Quota::MaxSessions => {
            "SELECT count(*) FROM sessions WHERE tenant_id = $1 AND deleted_at IS NULL"
        }
        Quota::MaxWebhooks => {
            "SELECT count(*) FROM webhooks WHERE tenant_id = $1 AND deleted_at IS NULL"
        }
        Quota::MaxMediaBytes => {
            "SELECT coalesce(sum(size_bytes), 0)::bigint FROM media_files
             WHERE tenant_id = $1 AND status <> 'DELETED'"
        }
    };
    sqlx::query_scalar(sql)
        .bind(tenant_id)
        .fetch_one(conn)
        .await
        .map_err(db_err)
}

/// Serialize changes to one kind of tenant resource until the transaction ends.
pub(crate) async fn lock(
    conn: &mut PgConnection,
    kind: &str,
    tenant_id: Uuid,
) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("rustwa:{kind}:{tenant_id}"))
        .execute(conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Effective limit, `None` = unlimited. A tenant override wins over the plan.
pub async fn limit(
    conn: &mut PgConnection,
    ctx: &TenantContext,
    quota: Quota,
) -> Result<Option<i64>, Error> {
    let value: Option<Value> = sqlx::query_scalar(
        "SELECT CASE WHEN t.quota_overrides ? $2 THEN t.quota_overrides -> $2
                     ELSE p.quotas -> $2 END
         FROM tenants t JOIN plans p ON p.id = t.plan_id
         WHERE t.id = $1",
    )
    .bind(ctx.tenant_id())
    .bind(quota.key())
    .fetch_one(conn)
    .await
    .map_err(db_err)?;
    parse_limit(value, quota)
}

fn parse_limit(value: Option<Value>, quota: Quota) -> Result<Option<i64>, Error> {
    match value {
        None | Some(Value::Null) => Ok(None),
        // A malformed limit must not turn into "unlimited".
        Some(v) => match v.as_i64().filter(|n| *n >= 0) {
            Some(n) => Ok(Some(n)),
            None => Err(Error::internal(format!(
                "quota {} is not a non-negative integer",
                quota.key()
            ))),
        },
    }
}

/// Fail with `QUOTA_EXCEEDED` unless one more resource fits. The caller must insert the resource
/// in the same transaction: the advisory lock taken here makes check and insert atomic.
pub async fn enforce(
    conn: &mut PgConnection,
    ctx: &TenantContext,
    quota: Quota,
) -> Result<(), Error> {
    enforce_amount(conn, ctx, quota, 1).await
}

/// [`enforce`] for something that takes `amount` of the quota.
pub async fn enforce_amount(
    conn: &mut PgConnection,
    ctx: &TenantContext,
    quota: Quota,
    amount: i64,
) -> Result<(), Error> {
    lock(conn, quota.key(), ctx.tenant_id()).await?;
    let Some(limit) = limit(conn, ctx, quota).await? else {
        return Ok(());
    };
    if used(conn, ctx.tenant_id(), quota)
        .await?
        .saturating_add(amount)
        > limit
    {
        return Err(Error::new(ErrorCode::QuotaExceeded)
            .with_details(json!({ "quota": quota.key(), "limit": limit })));
    }
    Ok(())
}

/// One quota of a tenant as platform staff see it. A limit of `None` = unlimited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaStatus {
    pub quota: Quota,
    pub plan_limit: Option<i64>,
    /// `None` = the plan applies.
    pub override_limit: Option<Option<i64>>,
    pub used: i64,
}

impl QuotaStatus {
    pub fn effective_limit(&self) -> Option<i64> {
        self.override_limit.unwrap_or(self.plan_limit)
    }
}

#[derive(Debug, Clone)]
pub struct TenantQuotas {
    pub plan_code: String,
    pub plan_name: String,
    pub quotas: Vec<QuotaStatus>,
}

/// Quota key -> limit, as stored.
type Limits = Json<Map<String, Value>>;

fn override_of(overrides: &Map<String, Value>, quota: Quota) -> Result<Option<Option<i64>>, Error> {
    match overrides.get(quota.key()) {
        None => Ok(None),
        Some(v) => parse_limit(Some(v.clone()), quota).map(Some),
    }
}

/// Plan, overrides, and use of every enforced quota of a tenant.
pub async fn overview(tx: &mut PlatformTx, tenant_id: Uuid) -> Result<TenantQuotas, Error> {
    let row: Option<(String, String, Limits, Limits)> = sqlx::query_as(
        "SELECT p.code, p.name, p.quotas, t.quota_overrides
             FROM tenants t JOIN plans p ON p.id = t.plan_id WHERE t.id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let (plan_code, plan_name, Json(plan), Json(overrides)) = row.ok_or(ErrorCode::NotFound)?;
    let mut quotas = Vec::with_capacity(Quota::ALL.len());
    for &quota in Quota::ALL {
        quotas.push(QuotaStatus {
            quota,
            plan_limit: parse_limit(plan.get(quota.key()).cloned(), quota)?,
            override_limit: override_of(&overrides, quota)?,
            used: used(tx, tenant_id, quota).await?,
        });
    }
    Ok(TenantQuotas {
        plan_code,
        plan_name,
        quotas,
    })
}

/// New override of a quota, `None` to go back to the plan.
pub type OverrideChange = (Quota, Option<Option<i64>>);

/// Apply `changes` to the overrides of a tenant. Returns each quota whose override really
/// changed with its previous override. Use above a new limit stays; only additions are refused.
pub async fn set_overrides(
    tx: &mut PlatformTx,
    tenant_id: Uuid,
    changes: &[OverrideChange],
) -> Result<Vec<OverrideChange>, Error> {
    // Not FOR UPDATE: that would hold up every insert that references the tenant.
    let Json(mut overrides): Limits =
        sqlx::query_scalar("SELECT quota_overrides FROM tenants WHERE id = $1 FOR NO KEY UPDATE")
            .bind(tenant_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?
            .ok_or(ErrorCode::NotFound)?;
    let mut previous = Vec::new();
    for &(quota, new) in changes {
        let old = override_of(&overrides, quota)?;
        if old == new {
            continue;
        }
        match new {
            Some(limit) => overrides.insert(quota.key().to_owned(), json!(limit)),
            None => overrides.remove(quota.key()),
        };
        previous.push((quota, old));
    }
    if !previous.is_empty() {
        sqlx::query("UPDATE tenants SET quota_overrides = $2, updated_at = now() WHERE id = $1")
            .bind(tenant_id)
            .bind(Json(overrides))
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_limits_fail_closed() {
        let q = Quota::MaxUsers;
        assert_eq!(parse_limit(None, q).unwrap(), None);
        assert_eq!(parse_limit(Some(Value::Null), q).unwrap(), None);
        assert_eq!(parse_limit(Some(json!(0)), q).unwrap(), Some(0));
        assert!(parse_limit(Some(json!("5")), q).is_err());
        assert!(parse_limit(Some(json!(-1)), q).is_err());
    }
}
