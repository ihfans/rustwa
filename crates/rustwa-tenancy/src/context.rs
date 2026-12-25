//! Trusted access contexts, always loaded from the database.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use rustwa_core::{Error, ErrorCode};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::scope::set_local;
use crate::{Permission, PlatformRole, PlatformTx, TenantRole, db_err};

/// Proof that the current request may act inside one tenant.
///
/// There is deliberately no public constructor and no `Deserialize`: request input can never
/// become a tenant context.
///
/// ```compile_fail
/// let ctx = rustwa_tenancy::TenantContext { tenant_id: Default::default() };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantContext {
    tenant_id: Uuid,
}

impl TenantContext {
    pub(crate) fn trusted(tenant_id: Uuid) -> Self {
        Self { tenant_id }
    }

    pub fn tenant_id(&self) -> Uuid {
        self.tenant_id
    }

    /// Tenant of a WhatsApp session, for the worker that holds its lease. `None` when the lease
    /// is not (or no longer) the one described.
    pub async fn for_session_lease(
        tx: &mut PlatformTx,
        session_id: Uuid,
        owner: &str,
        epoch: i64,
    ) -> Result<Option<Self>, Error> {
        let tenant_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT tenant_id FROM sessions
             WHERE id = $1 AND lease_owner = $2 AND lease_epoch = $3 AND deleted_at IS NULL",
        )
        .bind(session_id)
        .bind(owner)
        .bind(epoch)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(tenant_id.map(Self::trusted))
    }

    /// Tenant of a webhook delivery, for the worker that claimed it. `None` when the claim is not
    /// (or no longer) the one described, or when the delivery must not be sent any more because
    /// the webhook was disabled or the tenant suspended.
    pub async fn for_webhook_delivery(
        tx: &mut PlatformTx,
        delivery_id: Uuid,
        lease_id: Uuid,
    ) -> Result<Option<Self>, Error> {
        let tenant_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT d.tenant_id FROM webhook_deliveries d
             JOIN webhooks w ON w.tenant_id = d.tenant_id AND w.id = d.webhook_id
             JOIN tenants t ON t.id = d.tenant_id
             WHERE d.id = $1 AND d.lease_id = $2 AND d.next_attempt_at > now()
               AND w.enabled AND t.status = 'active'",
        )
        .bind(delivery_id)
        .bind(lease_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(tenant_id.map(Self::trusted))
    }

    /// Tenant of a notification channel, for the worker that delivers an alert to it. `None` when
    /// the channel was deleted or the tenant suspended.
    pub async fn for_notification_channel(
        tx: &mut PlatformTx,
        channel_id: Uuid,
    ) -> Result<Option<Self>, Error> {
        let tenant_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT c.tenant_id FROM notification_channels c JOIN tenants t ON t.id = c.tenant_id
             WHERE c.id = $1 AND t.status = 'active'",
        )
        .bind(channel_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(tenant_id.map(Self::trusted))
    }

    /// Tenant of a media file, for whoever follows a signed link to it. The caller has checked the
    /// signature. `None` when the file was deleted or the tenant suspended.
    pub async fn for_media_link(
        tx: &mut PlatformTx,
        tenant_id: Uuid,
        media_id: Uuid,
    ) -> Result<Option<Self>, Error> {
        let tenant_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT f.tenant_id FROM media_files f JOIN tenants t ON t.id = f.tenant_id
             WHERE f.tenant_id = $1 AND f.id = $2 AND f.status = 'READY'
               AND t.status = 'active'",
        )
        .bind(tenant_id)
        .bind(media_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(tenant_id.map(Self::trusted))
    }

    /// Tenants and sessions with messages that expired in the queue, for the worker that ends
    /// them. At most `limit`.
    pub async fn for_expired_messages(
        tx: &mut PlatformTx,
        limit: i64,
    ) -> Result<Vec<(Self, Uuid)>, Error> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT DISTINCT tenant_id, session_id FROM messages
             WHERE status = 'QUEUED' AND expires_at <= now() LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(rows
            .into_iter()
            .map(|(tenant, session)| (Self::trusted(tenant), session))
            .collect())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantStatus {
    Active,
    Suspended,
}

impl TenantStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            TenantStatus::Active => "active",
            TenantStatus::Suspended => "suspended",
        }
    }

    /// Unknown values are treated as suspended (fail closed).
    pub fn parse(s: &str) -> Self {
        match s {
            "active" => TenantStatus::Active,
            _ => TenantStatus::Suspended,
        }
    }
}

/// Tenant context plus what is needed to authorize a request in it.
#[derive(Debug, Clone)]
pub struct TenantAccess {
    ctx: TenantContext,
    pub name: String,
    pub slug: String,
    pub status: TenantStatus,
    /// Set for people, `None` for API keys.
    pub role: Option<TenantRole>,
    /// Tenant-wide network allowlist. Empty = no restriction.
    pub ip_allowlist: Vec<IpNet>,
    pub idle_timeout_minutes: Option<i32>,
    pub max_session_hours: Option<i32>,
    /// People need a second factor to work in this tenant.
    pub require_2fa: bool,
}

#[derive(sqlx::FromRow)]
struct AccessRow {
    name: String,
    slug: String,
    status: String,
    role: Option<String>,
    ip_allowlist: Vec<String>,
    idle_timeout_minutes: Option<i32>,
    max_session_hours: Option<i32>,
    require_2fa: bool,
}

impl AccessRow {
    fn into_access(self, tenant_id: Uuid, role: Option<TenantRole>) -> Result<TenantAccess, Error> {
        Ok(TenantAccess {
            ctx: TenantContext::trusted(tenant_id),
            name: self.name,
            slug: self.slug,
            status: TenantStatus::parse(&self.status),
            role,
            ip_allowlist: parse_networks(&self.ip_allowlist)?,
            idle_timeout_minutes: self.idle_timeout_minutes,
            max_session_hours: self.max_session_hours,
            require_2fa: self.require_2fa,
        })
    }
}

/// Networks come from `cidr[]` columns; a parse failure must not silently widen access.
fn parse_networks(raw: &[String]) -> Result<Vec<IpNet>, Error> {
    raw.iter()
        .map(|s| s.parse::<IpNet>().map_err(Error::internal))
        .collect()
}

/// An empty list allows everything; an unknown client address never matches a non-empty list.
fn ip_allowed(list: &[IpNet], ip: Option<IpAddr>) -> bool {
    list.is_empty() || ip.is_some_and(|ip| list.iter().any(|net| net.contains(&ip)))
}

impl TenantAccess {
    pub fn context(&self) -> &TenantContext {
        &self.ctx
    }

    pub fn is_active(&self) -> bool {
        self.status == TenantStatus::Active
    }

    pub fn allows_ip(&self, ip: Option<IpAddr>) -> bool {
        ip_allowed(&self.ip_allowlist, ip)
    }

    /// Access of `user_id` to `tenant_id`, or `None` when the user is not a member.
    pub async fn for_member(
        tx: &mut PlatformTx,
        user_id: Uuid,
        tenant_id: Uuid,
    ) -> Result<Option<Self>, Error> {
        let row: Option<AccessRow> = sqlx::query_as(
            "SELECT t.name, t.slug, t.status, m.role,
                    coalesce(s.ip_allowlist::text[], '{}') AS ip_allowlist,
                    s.idle_timeout_minutes, s.max_session_hours,
                    coalesce(s.require_2fa, false) AS require_2fa
             FROM tenant_memberships m
             JOIN tenants t ON t.id = m.tenant_id
             LEFT JOIN security_settings s ON s.tenant_id = t.id
             WHERE m.user_id = $1 AND m.tenant_id = $2",
        )
        .bind(user_id)
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?;
        // An unknown role grants nothing.
        let Some(row) = row else { return Ok(None) };
        let Some(role) = row.role.as_deref().and_then(|r| r.parse().ok()) else {
            return Ok(None);
        };
        row.into_access(tenant_id, Some(role)).map(Some)
    }
}

/// A valid, unexpired, unrevoked API key and its tenant.
#[derive(Debug, Clone)]
pub struct ApiKeyAccess {
    pub key_id: Uuid,
    pub tenant: TenantAccess,
    pub permissions: BTreeSet<Permission>,
    pub allowed_ips: Vec<IpNet>,
}

impl ApiKeyAccess {
    pub fn allows_ip(&self, ip: Option<IpAddr>) -> bool {
        ip_allowed(&self.allowed_ips, ip) && self.tenant.allows_ip(ip)
    }

    /// Resolve an API key by its SHA-256 hash, without any cross-tenant access: the row is
    /// visible only because the caller knows the hash.
    pub async fn resolve(pool: &PgPool, key_hash: &[u8; 32]) -> Result<Option<Self>, Error> {
        #[derive(sqlx::FromRow)]
        struct KeyRow {
            id: Uuid,
            tenant_id: Uuid,
            permissions: Vec<String>,
            allowed_ips: Vec<String>,
            last_used_at: Option<OffsetDateTime>,
        }
        let hex: String = key_hash.iter().map(|b| format!("{b:02x}")).collect();
        let mut tx = pool.begin().await.map_err(db_err)?;
        set_local(&mut tx, "app.api_key_hash", &hex).await?;
        let key: Option<KeyRow> = sqlx::query_as(
            "SELECT id, tenant_id, permissions, allowed_ips::text[] AS allowed_ips, last_used_at
             FROM api_keys
             WHERE key_hash = $1 AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())",
        )
        .bind(key_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some(key) = key else { return Ok(None) };

        set_local(&mut tx, "app.tenant_id", &key.tenant_id.to_string()).await?;
        let row: AccessRow = sqlx::query_as(
            "SELECT t.name, t.slug, t.status, NULL::text AS role,
                    coalesce(s.ip_allowlist::text[], '{}') AS ip_allowlist,
                    s.idle_timeout_minutes, s.max_session_hours,
                    coalesce(s.require_2fa, false) AS require_2fa
             FROM tenants t
             LEFT JOIN security_settings s ON s.tenant_id = t.id
             WHERE t.id = $1",
        )
        .bind(key.tenant_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        // At most one write per minute and key.
        let stale = key
            .last_used_at
            .is_none_or(|t| OffsetDateTime::now_utc() - t > time::Duration::minutes(1));
        if stale {
            sqlx::query(
                "UPDATE api_keys SET last_used_at = now() WHERE id = $1 AND tenant_id = $2",
            )
            .bind(key.id)
            .bind(key.tenant_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;

        Ok(Some(Self {
            key_id: key.id,
            tenant: row.into_access(key.tenant_id, None)?,
            permissions: key
                .permissions
                .iter()
                .filter_map(|p| p.parse::<Permission>().ok())
                .filter(|p| p.grantable_to_api_key())
                .collect(),
            allowed_ips: parse_networks(&key.allowed_ips)?,
        }))
    }
}

/// A user whose platform roles were confirmed by the database.
#[derive(Debug, Clone)]
pub struct PlatformActor {
    user_id: Uuid,
    roles: Vec<PlatformRole>,
}

impl PlatformActor {
    /// `None` when the user has no platform role.
    pub async fn load(tx: &mut PlatformTx, user_id: Uuid) -> Result<Option<Self>, Error> {
        let roles: Vec<String> =
            sqlx::query_scalar("SELECT role FROM platform_memberships WHERE user_id = $1")
                .bind(user_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(db_err)?;
        Ok(Self::from_rows(user_id, &roles))
    }

    /// `FORBIDDEN` unless the user still has `permission` now: a role seen when the request was
    /// authenticated may have been taken away since. The roles stay locked until `tx` ends.
    pub async fn require(&self, tx: &mut PlatformTx, permission: Permission) -> Result<(), Error> {
        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT role FROM platform_memberships WHERE user_id = $1 FOR SHARE",
        )
        .bind(self.user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        Self::from_rows(self.user_id, &roles)
            .filter(|a| a.permissions().contains(&permission))
            .map(drop)
            .ok_or_else(|| ErrorCode::Forbidden.into())
    }

    fn from_rows(user_id: Uuid, roles: &[String]) -> Option<Self> {
        let mut roles: Vec<PlatformRole> = roles.iter().filter_map(|r| r.parse().ok()).collect();
        roles.sort_unstable();
        (!roles.is_empty()).then_some(Self { user_id, roles })
    }

    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn roles(&self) -> &[PlatformRole] {
        &self.roles
    }

    pub fn permissions(&self) -> BTreeSet<Permission> {
        self.roles.iter().flat_map(|r| r.permissions()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_allowlist_semantics() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let nets: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(ip_allowed(&[], None));
        assert!(ip_allowed(&nets, Some(ip)));
        assert!(!ip_allowed(&nets, Some("11.0.0.1".parse().unwrap())));
        assert!(!ip_allowed(&nets, None));
    }

    #[test]
    fn unknown_status_fails_closed() {
        assert_eq!(TenantStatus::parse("weird"), TenantStatus::Suspended);
    }
}
