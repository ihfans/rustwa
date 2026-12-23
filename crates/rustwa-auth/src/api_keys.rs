//! API keys: create, list, rotate, revoke, authenticate.

use std::collections::BTreeSet;

use ipnet::IpNet;
use rustwa_core::token::{generate_token, hash_token};
use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_tenancy::quota::{self, Quota};
use rustwa_tenancy::{ApiKeyAccess, Page, Permission, TenantContext, TenantTx, db_err, members};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::AuthService;

pub const KEY_PREFIX: &str = "rwk_live_";
/// 288 bits: even without the visible prefix, 256 bits stay secret.
const KEY_BYTES: usize = 36;
const VISIBLE_CHARS: usize = 8;
const MAX_KEY_LEN: usize = 128;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiKey {
    pub id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub permissions: Vec<String>,
    pub allowed_ips: Vec<String>,
    /// `None` when the account of the person who created the key no longer exists.
    pub creator_id: Option<Uuid>,
    pub creator_name: Option<String>,
    pub expires_at: Option<OffsetDateTime>,
    pub last_used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct NewApiKey {
    pub name: String,
    pub permissions: BTreeSet<Permission>,
    pub allowed_ips: Vec<IpNet>,
    pub expires_at: Option<OffsetDateTime>,
}

/// Reads one or more keys; `u` is the creator.
const SELECT_KEY: &str = "SELECT k.id, k.name, k.key_prefix, k.permissions,
        k.allowed_ips::text[] AS allowed_ips, u.id AS creator_id, u.name AS creator_name,
        k.expires_at, k.last_used_at, k.revoked_at, k.created_at
 FROM api_keys k LEFT JOIN users u ON u.id = k.created_by
 WHERE k.tenant_id = $1";

/// Create a key within the quota. Returns the record and the secret, which is shown once.
/// `FORBIDDEN` unless `actor` may manage keys and holds every permission of the new key.
pub async fn create(
    tx: &mut TenantTx,
    ctx: &TenantContext,
    actor: Uuid,
    new: &NewApiKey,
) -> Result<(ApiKey, String), Error> {
    let role = members::require(tx, actor, Permission::ApiKeyManage).await?;
    if !new.permissions.is_subset(&role.permissions()) {
        return Err(ErrorCode::Forbidden.into());
    }
    insert(tx, ctx, actor, new).await
}

async fn insert(
    tx: &mut TenantTx,
    ctx: &TenantContext,
    created_by: Uuid,
    new: &NewApiKey,
) -> Result<(ApiKey, String), Error> {
    quota::enforce(tx, ctx, Quota::MaxApiKeys).await?;
    let secret = generate_token(KEY_PREFIX, KEY_BYTES);
    let visible = &secret[..KEY_PREFIX.len() + VISIBLE_CHARS];
    let permissions: Vec<&str> = new.permissions.iter().map(|p| p.as_str()).collect();
    let ips: Vec<String> = new
        .allowed_ips
        .iter()
        .map(|n| n.trunc().to_string())
        .collect();
    let tenant_id = tx.tenant_id();
    let id = new_uuid();
    sqlx::query(
        "INSERT INTO api_keys
            (id, tenant_id, name, key_hash, key_prefix, permissions, allowed_ips, created_by,
             expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7::text[]::cidr[], $8, $9)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&new.name)
    .bind(hash_token(&secret).as_slice())
    .bind(visible)
    .bind(permissions)
    .bind(ips)
    .bind(created_by)
    .bind(new.expires_at)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok((lock_key(tx, id).await?, secret))
}

/// Load a key and lock it. `NOT_FOUND` for keys of other tenants.
async fn lock_key(tx: &mut TenantTx, id: Uuid) -> Result<ApiKey, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_KEY} AND k.id = $2 FOR UPDATE OF k"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Keys of the tenant including revoked ones, newest first.
pub async fn list(
    tx: &mut TenantTx,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<ApiKey>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<ApiKey> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT_KEY} AND ($2::uuid IS NULL OR k.id < $2) ORDER BY k.id DESC LIMIT $3"
    )))
    .bind(tenant_id)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |k| k.id))
}

/// Revoke a key. `NOT_FOUND` for keys of other tenants, `CONFLICT` when already revoked,
/// `FORBIDDEN` unless `actor` may manage keys.
pub async fn revoke(tx: &mut TenantTx, actor: Uuid, id: Uuid) -> Result<(), Error> {
    members::require(tx, actor, Permission::ApiKeyManage).await?;
    end(tx, id).await.map(drop)
}

async fn end(tx: &mut TenantTx, id: Uuid) -> Result<ApiKey, Error> {
    let key = lock_key(tx, id).await?;
    if key.revoked_at.is_some() {
        return Err(conflict("already_revoked"));
    }
    let tenant_id = tx.tenant_id();
    sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(key)
}

/// Replace a key: the old one stops working immediately, the new one has the same settings.
/// A key that can do more than `actor` can must not end up in their hands. They become the
/// creator of the new key, because they hold its secret.
pub async fn rotate(
    tx: &mut TenantTx,
    ctx: &TenantContext,
    actor: Uuid,
    id: Uuid,
) -> Result<(ApiKey, String), Error> {
    let role = members::require(tx, actor, Permission::ApiKeyManage).await?;
    let old = end(tx, id).await?;
    if old
        .expires_at
        .is_some_and(|t| t <= OffsetDateTime::now_utc())
    {
        return Err(conflict("expired"));
    }
    let permissions: BTreeSet<Permission> = old
        .permissions
        .iter()
        .filter_map(|p| p.parse().ok())
        .collect();
    if !permissions.is_subset(&role.permissions()) {
        return Err(ErrorCode::Forbidden.into());
    }
    let allowed_ips = old
        .allowed_ips
        .iter()
        .map(|s| s.parse::<IpNet>().map_err(Error::internal))
        .collect::<Result<Vec<_>, _>>()?;
    let new = NewApiKey {
        name: old.name,
        permissions,
        allowed_ips,
        expires_at: old.expires_at,
    };
    insert(tx, ctx, actor, &new).await
}

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}

impl AuthService {
    /// Resolve a presented API key. `None` = malformed, unknown, revoked, or expired.
    pub async fn resolve_api_key(&self, presented: &str) -> Result<Option<ApiKeyAccess>, Error> {
        if !presented.starts_with(KEY_PREFIX) || presented.len() > MAX_KEY_LEN {
            return Ok(None);
        }
        ApiKeyAccess::resolve(&self.pool, &hash_token(presented)).await
    }
}
