//! Tenant records: creation and platform administration.

use rustwa_core::{Error, ErrorCode, new_uuid};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Page, PlatformTx, TenantContext, TenantStatus, UserTx, db_err};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Tenant {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub status: String,
    pub country: Option<String>,
    pub default_timezone: String,
    pub default_locale: String,
    pub created_at: OffsetDateTime,
    pub member_count: i64,
}

#[derive(Debug, Clone)]
pub struct NewTenant<'a> {
    pub name: &'a str,
    pub country: Option<&'a str>,
    pub default_timezone: &'a str,
    pub default_locale: &'a str,
}

/// Create a tenant on the default plan together with its security settings.
pub async fn create(tx: &mut PlatformTx, new: &NewTenant<'_>) -> Result<TenantContext, Error> {
    let id = new_uuid();
    let base = slugify(new.name);
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tenants WHERE slug = $1)")
        .bind(&base)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
    let slug = if taken {
        // The tail of a UUIDv7 is random.
        let hex = id.simple().to_string();
        format!("{base}-{}", &hex[hex.len() - 8..])
    } else {
        base
    };
    sqlx::query(
        "INSERT INTO tenants (id, plan_id, name, slug, country, default_timezone, default_locale)
         VALUES ($1, (SELECT id FROM plans WHERE is_default), $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(new.name)
    .bind(&slug)
    .bind(new.country)
    .bind(new.default_timezone)
    .bind(new.default_locale)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    sqlx::query("INSERT INTO security_settings (tenant_id) VALUES ($1)")
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(TenantContext::trusted(id))
}

fn slugify(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        "tenant".to_owned()
    } else {
        out.to_owned()
    }
}

/// Tenant summary for the tenant switcher.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Membership {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: String,
}

/// Tenants the signed-in user belongs to (at most 200).
pub async fn memberships_of(tx: &mut UserTx) -> Result<Vec<Membership>, Error> {
    let user_id = tx.user_id();
    sqlx::query_as(
        "SELECT t.id, t.name, t.slug, m.role
         FROM tenant_memberships m JOIN tenants t ON t.id = m.tenant_id
         WHERE m.user_id = $1 ORDER BY lower(t.name), t.id LIMIT 200",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)
}

/// All tenants, newest first.
pub async fn list(
    tx: &mut PlatformTx,
    status: Option<TenantStatus>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<Tenant>, Error> {
    let rows: Vec<Tenant> = sqlx::query_as(
        "SELECT t.id, t.name, t.slug, t.status, t.country, t.default_timezone, t.default_locale,
                t.created_at,
                (SELECT count(*) FROM tenant_memberships m WHERE m.tenant_id = t.id) AS member_count
         FROM tenants t
         WHERE ($1::text IS NULL OR t.status = $1) AND ($2::uuid IS NULL OR t.id < $2)
         ORDER BY t.id DESC LIMIT $3",
    )
    .bind(status.map(TenantStatus::as_str))
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |t| t.id))
}

pub async fn get(tx: &mut PlatformTx, id: Uuid) -> Result<Tenant, Error> {
    sqlx::query_as(
        "SELECT t.id, t.name, t.slug, t.status, t.country, t.default_timezone, t.default_locale,
                t.created_at,
                (SELECT count(*) FROM tenant_memberships m WHERE m.tenant_id = t.id) AS member_count
         FROM tenants t WHERE t.id = $1",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Suspend or reactivate a tenant. `CONFLICT` when it already has that status.
pub async fn set_status(
    tx: &mut PlatformTx,
    id: Uuid,
    status: TenantStatus,
) -> Result<Tenant, Error> {
    let changed = sqlx::query(
        "UPDATE tenants SET status = $2, updated_at = now() WHERE id = $1 AND status <> $2",
    )
    .bind(id)
    .bind(status.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    let tenant = get(tx, id).await?;
    if changed == 0 {
        return Err(Error::new(ErrorCode::Conflict).with_details(
            serde_json::json!({ "reason": format!("already_{}", status.as_str()) }),
        ));
    }
    Ok(tenant)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        assert_eq!(slugify("Toko Sinar Jaya"), "toko-sinar-jaya");
        assert_eq!(slugify("  A&B!! "), "a-b");
        assert_eq!(slugify("日本"), "tenant");
        assert!(slugify(&"x".repeat(200)).len() <= 40);
    }
}
