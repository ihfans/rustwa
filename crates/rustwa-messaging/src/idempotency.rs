//! Requests that carry an `Idempotency-Key` take effect once.
//!
//! The key is stored in the transaction of the request. A second request with the same key waits
//! for the first one: when that succeeds it gets the same answer, when it fails it runs itself.
//! Failed requests are not remembered.

use rustwa_core::{Error, new_uuid};
use rustwa_storage::PgPool;
use rustwa_tenancy::{PlatformAccess, TenantTx, db_err, platform_tx};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{conflict, invalid};

const LIFETIME_HOURS: i32 = 24;

/// Outcome of [`begin`].
#[derive(Debug)]
pub enum Begin {
    /// Do the work, then call [`complete`] in the same transaction.
    New,
    /// It was done before; this was the answer.
    Replay(Value),
}

/// Hash of what is asked. `operation` keeps requests to different endpoints apart.
pub fn fingerprint(operation: &str, request: &impl Serialize) -> Result<[u8; 32], Error> {
    let bytes = serde_json::to_vec(&(operation, request)).map_err(Error::internal)?;
    Ok(Sha256::digest(bytes).into())
}

/// Claim `key` for the tenant of `tx`. Do this before anything else in the transaction, so that
/// waiting for a request with the same key blocks nobody.
pub async fn begin(tx: &mut TenantTx, key: &str, request: &[u8; 32]) -> Result<Begin, Error> {
    if !(1..=255).contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid("idempotency_key"));
    }
    let tenant_id = tx.tenant_id();
    let claimed = sqlx::query(
        "INSERT INTO idempotency_keys AS k (id, tenant_id, key, request_hash, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5))
         ON CONFLICT (tenant_id, key) DO UPDATE
         SET request_hash = EXCLUDED.request_hash, response = NULL, created_at = now(),
             expires_at = EXCLUDED.expires_at
         WHERE k.expires_at <= now()",
    )
    .bind(new_uuid())
    .bind(tenant_id)
    .bind(key)
    .bind(request.as_slice())
    .bind(LIFETIME_HOURS)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if claimed.rows_affected() == 1 {
        return Ok(Begin::New);
    }
    let row: Option<(Vec<u8>, Option<Value>)> = sqlx::query_as(
        "SELECT request_hash, response FROM idempotency_keys WHERE tenant_id = $1 AND key = $2",
    )
    .bind(tenant_id)
    .bind(key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    match row {
        Some((hash, _)) if hash != request => Err(conflict("idempotency_key_reused")),
        Some((_, Some(response))) => Ok(Begin::Replay(response)),
        // Removed as expired just now, or stored without an answer, which `complete` prevents.
        _ => Err(conflict("idempotency_key_unavailable")),
    }
}

/// Remember the answer.
pub async fn complete(tx: &mut TenantTx, key: &str, response: &Value) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query("UPDATE idempotency_keys SET response = $3 WHERE tenant_id = $1 AND key = $2")
        .bind(tenant_id)
        .bind(key)
        .bind(response)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Delete keys that expired, across tenants.
pub async fn purge(pool: &PgPool) -> Result<u64, Error> {
    let mut tx = platform_tx(pool, PlatformAccess::MessageHousekeeping).await?;
    let done = sqlx::query(
        "DELETE FROM idempotency_keys WHERE id IN (
             SELECT id FROM idempotency_keys WHERE expires_at <= now()
             ORDER BY expires_at LIMIT 5000 FOR UPDATE SKIP LOCKED)",
    )
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await?;
    Ok(done.rows_affected())
}
