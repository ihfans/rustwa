//! Invitations to a tenant.
//!
//! An invitation carries no authority of its own: it counts only as long as the person who sent
//! it may still grant the role. Somebody who was removed cannot return through an old link.

use rustwa_core::{Error, ErrorCode, new_uuid};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::members::{self, conflict};
use crate::quota::{self, Quota};
use crate::{
    Page, Permission, PlatformTx, TenantContext, TenantRole, TenantStatus, TenantTx, db_err,
    is_unique_violation,
};

/// Entry of the list of open invitations.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    /// Name of the sender, `None` when they left the tenant. The link is dead then.
    pub invited_by: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct NewInvitation<'a> {
    pub email: &'a str,
    pub role: TenantRole,
    pub locale: &'a str,
    pub expires_at: OffsetDateTime,
    /// Set when the link is handed over directly instead of by email.
    pub token_hash: Option<[u8; 32]>,
}

const OPEN: &str = "i.accepted_at IS NULL AND i.revoked_at IS NULL";

fn role_of(raw: &str) -> Result<TenantRole, Error> {
    raw.parse()
        .map_err(|()| Error::internal("unknown tenant role in database"))
}

/// The person must be allowed to manage users, and to grant `role`.
async fn require_grant(tx: &mut TenantTx, actor: Uuid, role: TenantRole) -> Result<(), Error> {
    let actor = members::require(tx, actor, Permission::UserManage).await?;
    if role == TenantRole::Owner && actor != TenantRole::Owner {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(())
}

async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Invitation, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.email, i.role, u.name AS invited_by, i.created_at, i.expires_at
         FROM tenant_invitations i JOIN users u ON u.id = i.invited_by
         WHERE i.tenant_id = $1 AND i.id = $2 AND {OPEN}"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Lock an open invitation and return its role.
async fn lock_open(tx: &mut TenantTx, id: Uuid) -> Result<TenantRole, Error> {
    let tenant_id = tx.tenant_id();
    let role: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT i.role FROM tenant_invitations i
         WHERE i.tenant_id = $1 AND i.id = $2 AND {OPEN} FOR UPDATE"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    role_of(&role.ok_or(ErrorCode::NotFound)?)
}

pub async fn create(
    tx: &mut TenantTx,
    ctx: &TenantContext,
    actor: Uuid,
    new: &NewInvitation<'_>,
) -> Result<Invitation, Error> {
    let tenant_id = tx.tenant_id();
    require_grant(tx, actor, new.role).await?;
    // Checked again on acceptance; this only avoids invitations that cannot be accepted.
    quota::enforce(tx, ctx, Quota::MaxUsers).await?;
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tenant_memberships m JOIN users u ON u.id = m.user_id
                        WHERE m.tenant_id = $1 AND u.email = $2)",
    )
    .bind(tenant_id)
    .bind(new.email)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if member {
        return Err(conflict("already_member"));
    }
    sqlx::query(
        "UPDATE tenant_invitations SET revoked_at = now()
         WHERE tenant_id = $1 AND email = $2 AND accepted_at IS NULL AND revoked_at IS NULL
           AND expires_at <= now()",
    )
    .bind(tenant_id)
    .bind(new.email)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let id = new_uuid();
    sqlx::query(
        "INSERT INTO tenant_invitations
            (id, tenant_id, email, role, invited_by, locale, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(new.email)
    .bind(new.role.as_str())
    .bind(actor)
    .bind(new.locale)
    .bind(new.token_hash.map(|h| h.to_vec()))
    .bind(new.expires_at)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            conflict("already_invited")
        } else {
            db_err(e)
        }
    })?;
    get(tx, id).await
}

/// Extend an open invitation and invalidate its previous link. `actor` now vouches for it.
pub async fn renew(
    tx: &mut TenantTx,
    actor: Uuid,
    id: Uuid,
    expires_at: OffsetDateTime,
    token_hash: Option<[u8; 32]>,
) -> Result<Invitation, Error> {
    let tenant_id = tx.tenant_id();
    let role = lock_open(tx, id).await?;
    require_grant(tx, actor, role).await?;
    sqlx::query(
        "UPDATE tenant_invitations SET invited_by = $3, expires_at = $4, token_hash = $5
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(actor)
    .bind(expires_at)
    .bind(token_hash.map(|h| h.to_vec()))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    get(tx, id).await
}

pub async fn revoke(tx: &mut TenantTx, actor: Uuid, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let role = lock_open(tx, id).await?;
    require_grant(tx, actor, role).await?;
    sqlx::query(
        "UPDATE tenant_invitations SET revoked_at = now(), token_hash = NULL
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Open invitations including expired ones, newest first.
pub async fn list(
    tx: &mut TenantTx,
    before: Option<Uuid>,
    limit: i64,
) -> Result<Page<Invitation>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Invitation> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.email, i.role, u.name AS invited_by, i.created_at,
                i.expires_at
         FROM tenant_invitations i LEFT JOIN users u ON u.id = i.invited_by
         WHERE i.tenant_id = $1 AND {OPEN} AND ($2::uuid IS NULL OR i.id < $2)
         ORDER BY i.id DESC LIMIT $3"
    )))
    .bind(tenant_id)
    .bind(before)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |i| i.id))
}

/// A valid invitation, found by its token.
#[derive(Debug, Clone)]
pub struct Invited {
    pub id: Uuid,
    pub ctx: TenantContext,
    pub tenant: String,
    pub inviter: String,
    pub email: String,
    pub role: TenantRole,
    pub locale: String,
}

#[derive(Clone, Copy)]
enum Find<'a> {
    Token(&'a [u8; 32]),
    Id(Uuid),
}

/// `None` unless the invitation is open, unexpired, and still backed by its sender.
async fn find(tx: &mut PlatformTx, by: Find<'_>) -> Result<Option<Invited>, Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        tenant_id: Uuid,
        tenant: String,
        tenant_status: String,
        email: String,
        role: String,
        locale: String,
        inviter: String,
        inviter_role: String,
    }
    let (token, id) = match by {
        Find::Token(hash) => (Some(hash.as_slice()), None),
        Find::Id(id) => (None, Some(id)),
    };
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, i.tenant_id, t.name AS tenant, t.status AS tenant_status, i.email, i.role,
                i.locale, u.name AS inviter, m.role AS inviter_role
         FROM tenant_invitations i
         JOIN tenants t ON t.id = i.tenant_id
         JOIN users u ON u.id = i.invited_by AND u.status = 'active'
         JOIN tenant_memberships m ON m.tenant_id = i.tenant_id AND m.user_id = i.invited_by
         WHERE (i.token_hash = $1 OR i.id = $2) AND {OPEN} AND i.expires_at > now()
         FOR UPDATE OF i FOR SHARE OF m"
    )))
    .bind(token)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some(row) = row else { return Ok(None) };
    if TenantStatus::parse(&row.tenant_status) != TenantStatus::Active {
        return Err(ErrorCode::TenantSuspended.into());
    }
    let role = role_of(&row.role)?;
    let inviter_role = role_of(&row.inviter_role)?;
    let backed = inviter_role.permissions().contains(&Permission::UserManage)
        && (role != TenantRole::Owner || inviter_role == TenantRole::Owner);
    Ok(backed.then(|| Invited {
        id: row.id,
        ctx: TenantContext::trusted(row.tenant_id),
        tenant: row.tenant,
        inviter: row.inviter,
        email: row.email,
        role,
        locale: row.locale,
    }))
}

/// The invitation behind a link, locked until the transaction ends. `LINK_INVALID` otherwise.
pub async fn by_token(tx: &mut PlatformTx, token_hash: &[u8; 32]) -> Result<Invited, Error> {
    find(tx, Find::Token(token_hash))
        .await?
        .ok_or_else(|| ErrorCode::LinkInvalid.into())
}

/// Attach the token of the link that is about to be mailed. `None` when there is nothing to send
/// any more.
pub async fn attach_token(
    tx: &mut PlatformTx,
    id: Uuid,
    token_hash: &[u8; 32],
) -> Result<Option<Invited>, Error> {
    let found = match find(tx, Find::Id(id)).await {
        Err(e) if e.code() == ErrorCode::TenantSuspended => None,
        other => other?,
    };
    if found.is_some() {
        sqlx::query("UPDATE tenant_invitations SET token_hash = $2 WHERE id = $1")
            .bind(id)
            .bind(token_hash.as_slice())
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(found)
}

/// Use up the invitation and make `user_id` a member. The caller must have checked that the
/// person owns the invited address, and must hold the lock taken by [`by_token`].
pub async fn accept(tx: &mut PlatformTx, invited: &Invited, user_id: Uuid) -> Result<(), Error> {
    members::add(tx, &invited.ctx, user_id, invited.role).await?;
    sqlx::query(
        "UPDATE tenant_invitations SET accepted_at = now(), token_hash = NULL WHERE id = $1",
    )
    .bind(invited.id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
