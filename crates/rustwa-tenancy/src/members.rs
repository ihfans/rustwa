//! Members of a tenant.

use rustwa_core::{Error, ErrorCode, new_uuid};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::quota::{self, Quota};
use crate::{Page, Permission, TenantContext, TenantRole, TenantTx, db_err, is_unique_violation};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    pub membership_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub name: String,
    pub role: String,
    pub status: String,
    pub last_login_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

const MEMBER_BY_USER: &str = "SELECT m.id AS membership_id, u.id AS user_id, u.email, u.name,
        m.role, u.status, u.last_login_at, m.created_at
 FROM tenant_memberships m JOIN users u ON u.id = m.user_id
 WHERE m.tenant_id = $1 AND m.user_id = $2";

/// Add a user to the tenant, within the user quota.
pub async fn add(
    conn: &mut PgConnection,
    ctx: &TenantContext,
    user_id: Uuid,
    role: TenantRole,
) -> Result<(), Error> {
    quota::enforce(conn, ctx, Quota::MaxUsers).await?;
    sqlx::query(
        "INSERT INTO tenant_memberships (id, tenant_id, user_id, role) VALUES ($1, $2, $3, $4)",
    )
    .bind(new_uuid())
    .bind(ctx.tenant_id())
    .bind(user_id)
    .bind(role.as_str())
    .execute(conn)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            conflict("already_member")
        } else {
            db_err(e)
        }
    })?;
    Ok(())
}

/// Members, oldest first.
pub async fn list(
    tx: &mut TenantTx,
    after: Option<Uuid>,
    limit: i64,
) -> Result<Page<Member>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Member> = sqlx::query_as(
        "SELECT m.id AS membership_id, u.id AS user_id, u.email, u.name, m.role, u.status,
                u.last_login_at, m.created_at
         FROM tenant_memberships m JOIN users u ON u.id = m.user_id
         WHERE m.tenant_id = $1 AND ($2::uuid IS NULL OR m.id > $2)
         ORDER BY m.id LIMIT $3",
    )
    .bind(tenant_id)
    .bind(after)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |m| m.membership_id))
}

pub(crate) fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}

/// Role of `actor` as it is now, if it still includes `permission`; `FORBIDDEN` otherwise. The
/// role seen when the request was authenticated may have been taken away since. The membership
/// stays locked, so it cannot change before this transaction ends.
pub async fn require(
    tx: &mut TenantTx,
    actor: Uuid,
    permission: Permission,
) -> Result<TenantRole, Error> {
    let tenant_id = tx.tenant_id();
    let role: Option<String> = sqlx::query_scalar(
        "SELECT m.role FROM tenant_memberships m JOIN users u ON u.id = m.user_id
         WHERE m.tenant_id = $1 AND m.user_id = $2 AND u.status = 'active'
         FOR SHARE OF m",
    )
    .bind(tenant_id)
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    role.and_then(|r| r.parse::<TenantRole>().ok())
        .filter(|r| r.permissions().contains(&permission))
        .ok_or_else(|| ErrorCode::Forbidden.into())
}

/// Lock the owner set, load the member, and check that `actor` may alter it. Returns the member,
/// its role, and the role of `actor`.
async fn load_for_change(
    tx: &mut TenantTx,
    actor: Uuid,
    user_id: Uuid,
) -> Result<(Member, TenantRole, TenantRole), Error> {
    let tenant_id = tx.tenant_id();
    // Concurrent demotions/removals would otherwise each see the other owner as remaining.
    quota::lock(tx, "members", tenant_id).await?;
    let actor = require(tx, actor, Permission::UserManage).await?;
    let member: Member = sqlx::query_as(MEMBER_BY_USER)
        .bind(tenant_id)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_err)?
        .ok_or(ErrorCode::NotFound)?;
    let current: TenantRole = member
        .role
        .parse()
        .map_err(|()| Error::internal("unknown tenant role in database"))?;
    if current == TenantRole::Owner && actor != TenantRole::Owner {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok((member, current, actor))
}

async fn ensure_other_owner(tx: &mut TenantTx, user_id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tenant_memberships m JOIN users u ON u.id = m.user_id
                        WHERE m.tenant_id = $1 AND m.role = 'owner' AND m.user_id <> $2
                          AND u.status = 'active')",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if exists {
        Ok(())
    } else {
        Err(conflict("last_owner"))
    }
}

/// Change a member's role. Returns the member and the previous role.
pub async fn set_role(
    tx: &mut TenantTx,
    actor: Uuid,
    user_id: Uuid,
    role: TenantRole,
) -> Result<(Member, TenantRole), Error> {
    let (mut member, previous, actor) = load_for_change(tx, actor, user_id).await?;
    if role == TenantRole::Owner && actor != TenantRole::Owner {
        return Err(ErrorCode::Forbidden.into());
    }
    if previous == TenantRole::Owner && role != TenantRole::Owner {
        ensure_other_owner(tx, user_id).await?;
    }
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE tenant_memberships SET role = $3, updated_at = now()
         WHERE tenant_id = $1 AND user_id = $2",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    member.role = role.as_str().to_owned();
    Ok((member, previous))
}

/// Outcome of [`remove`].
#[derive(Debug, Clone, Copy)]
pub struct Removed {
    pub role: TenantRole,
    /// Usable API keys the person created. They belong to the tenant and keep working.
    pub active_api_keys: i64,
}

/// Remove a member. Access ends immediately: membership is checked on every request.
pub async fn remove(tx: &mut TenantTx, actor: Uuid, user_id: Uuid) -> Result<Removed, Error> {
    let (_, role, _) = load_for_change(tx, actor, user_id).await?;
    if role == TenantRole::Owner {
        ensure_other_owner(tx, user_id).await?;
    }
    let tenant_id = tx.tenant_id();
    sqlx::query("DELETE FROM tenant_memberships WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant_id)
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    // Counted after the delete, which waits for a key creation in progress.
    let active_api_keys = sqlx::query_scalar(
        "SELECT count(*) FROM api_keys
         WHERE tenant_id = $1 AND created_by = $2 AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(tenant_id)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Removed {
        role,
        active_api_keys,
    })
}
