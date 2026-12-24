//! Every account of the instance, for platform staff.

use rustwa_core::Error;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Page, PlatformRole, PlatformTx, db_err};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub status: String,
    platform_roles: Vec<String>,
    /// Has a passkey or a confirmed authenticator app.
    pub two_factor_enabled: bool,
    pub tenant_count: i64,
    pub last_login_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl User {
    /// The most powerful platform role.
    pub fn platform_role(&self) -> Option<PlatformRole> {
        // Declared from most to least powerful.
        self.platform_roles
            .iter()
            .filter_map(|r| r.parse().ok())
            .min()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    Active,
    Disabled,
}

impl UserStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            UserStatus::Active => "active",
            UserStatus::Disabled => "disabled",
        }
    }
}

/// Accounts, newest first. `query` is a literal part of the email address or name.
pub async fn list(
    tx: &mut PlatformTx,
    query: Option<&str>,
    status: Option<UserStatus>,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<User>, Error> {
    // strpos has no wildcards, so `%` and `_` need no escaping.
    let rows: Vec<User> = sqlx::query_as(
        "SELECT u.id, u.email, u.name, u.status, u.last_login_at, u.created_at,
                ARRAY(SELECT p.role FROM platform_memberships p WHERE p.user_id = u.id)
                    AS platform_roles,
                (EXISTS (SELECT 1 FROM passkeys k WHERE k.user_id = u.id)
                 OR EXISTS (SELECT 1 FROM user_totp o
                            WHERE o.user_id = u.id AND o.confirmed_at IS NOT NULL))
                    AS two_factor_enabled,
                (SELECT count(*) FROM tenant_memberships m WHERE m.user_id = u.id) AS tenant_count
         FROM users u
         WHERE ($1::text IS NULL OR strpos(u.email, lower($1)) > 0
                                 OR strpos(lower(u.name), lower($1)) > 0)
           AND ($2::text IS NULL OR u.status = $2)
           AND ($3::uuid IS NULL OR u.id < $3)
         ORDER BY u.id DESC LIMIT $4",
    )
    .bind(query)
    .bind(status.map(UserStatus::as_str))
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |u| u.id))
}
