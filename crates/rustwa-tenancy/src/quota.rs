//! Tenant quotas: plan value, optionally overridden per tenant.

use rustwa_core::{Error, ErrorCode};
use serde_json::Value;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{TenantContext, db_err};

/// Quotas that are enforced today. Add a variant together with its enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    /// Members of the tenant.
    MaxUsers,
    /// API keys that are neither revoked nor expired.
    MaxApiKeys,
}

impl Quota {
    pub const fn key(self) -> &'static str {
        match self {
            Quota::MaxUsers => "max_users",
            Quota::MaxApiKeys => "max_api_keys",
        }
    }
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
    lock(conn, quota.key(), ctx.tenant_id()).await?;
    let Some(limit) = limit(conn, ctx, quota).await? else {
        return Ok(());
    };
    let sql = match quota {
        Quota::MaxUsers => "SELECT count(*) FROM tenant_memberships WHERE tenant_id = $1",
        Quota::MaxApiKeys => {
            "SELECT count(*) FROM api_keys
             WHERE tenant_id = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())"
        }
    };
    let used: i64 = sqlx::query_scalar(sql)
        .bind(ctx.tenant_id())
        .fetch_one(conn)
        .await
        .map_err(db_err)?;
    if used >= limit {
        return Err(Error::new(ErrorCode::QuotaExceeded)
            .with_details(serde_json::json!({ "quota": quota.key(), "limit": limit })));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
