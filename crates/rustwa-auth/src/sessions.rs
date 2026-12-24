//! Login sessions: issue, resolve, refresh with rotation and reuse detection, revoke.

use rustwa_core::token::{DEFAULT_TOKEN_BYTES, generate_token, hash_token, verify_token};
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, new_uuid};
use rustwa_storage::audit;
use rustwa_tenancy::{
    Page, PlatformAccess, PlatformActor, PlatformTx, TenantAccess, UserTx, db_err, platform_tx,
    user_tx,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::mfa::MfaMethod;
use crate::{AuthService, ClientMeta, device, storage_err, with_meta};

pub const ACCESS_TTL: Duration = Duration::minutes(10);
pub const REFRESH_TTL: Duration = Duration::days(7);
/// A session ends after this long even when it is refreshed all the time.
pub const ABSOLUTE_TTL: Duration = Duration::days(30);
/// How long the previous refresh token may be retried after a lost response.
pub const REFRESH_GRACE: Duration = Duration::seconds(10);
/// Sessions of platform staff end earlier.
pub const PLATFORM_MAX_AGE: Duration = Duration::hours(8);
pub const STEP_UP_TTL: Duration = Duration::minutes(10);

/// Raw tokens, handed to the browser once.
pub struct IssuedTokens {
    pub session_id: Uuid,
    pub access: String,
    pub refresh: String,
    pub csrf: String,
}

/// A valid login session with its freshly loaded access rights.
#[derive(Debug, Clone)]
pub struct AuthSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub name: String,
    pub locale: String,
    pub timezone: String,
    pub expires_at: OffsetDateTime,
    pub step_up_expires_at: Option<OffsetDateTime>,
    /// Active tenant, `None` when there is none or the membership ended.
    pub tenant: Option<TenantAccess>,
    pub platform: Option<PlatformActor>,
    /// Second factor proven in this session, `None` = password only.
    pub mfa_method: Option<MfaMethod>,
    csrf_hash: Vec<u8>,
}

impl AuthSession {
    pub fn csrf_matches(&self, token: &str) -> bool {
        verify_token(token, &self.csrf_hash)
    }

    pub fn has_step_up(&self) -> bool {
        self.step_up_expires_at
            .is_some_and(|t| t > OffsetDateTime::now_utc())
    }
}

/// Entry of the "active sessions" list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub device: String,
    pub ip: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

fn login_ref(id: Uuid) -> String {
    PrefixedId::from_uuid(IdPrefix::LoginSession, id).to_string()
}

/// Create a session. The tenant must already be verified for the user (or be `None`).
pub(crate) async fn issue(
    tx: &mut PlatformTx,
    user_id: Uuid,
    tenant_id: Option<Uuid>,
    mfa_method: Option<MfaMethod>,
    meta: &ClientMeta,
) -> Result<IssuedTokens, Error> {
    let tokens = IssuedTokens {
        session_id: new_uuid(),
        access: generate_token("rwat_", DEFAULT_TOKEN_BYTES),
        refresh: generate_token("rwrt_", DEFAULT_TOKEN_BYTES),
        csrf: generate_token("rwcs_", DEFAULT_TOKEN_BYTES),
    };
    let now = OffsetDateTime::now_utc();
    sqlx::query(
        "INSERT INTO user_sessions
            (id, user_id, tenant_id, access_hash, access_expires_at, refresh_hash, csrf_hash,
             expires_at, absolute_expires_at, device, ip, mfa_method)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::inet, $12)",
    )
    .bind(tokens.session_id)
    .bind(user_id)
    .bind(tenant_id)
    .bind(hash_token(&tokens.access).as_slice())
    .bind(now + ACCESS_TTL)
    .bind(hash_token(&tokens.refresh).as_slice())
    .bind(hash_token(&tokens.csrf).as_slice())
    .bind(now + REFRESH_TTL)
    .bind(now + ABSOLUTE_TTL)
    .bind(device::label(meta.user_agent.as_deref()))
    .bind(meta.ip.map(|ip| ip.to_string()))
    .bind(mfa_method.map(MfaMethod::as_str))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(tokens)
}

/// Whether the person signed in from this kind of device before, and from this part of the
/// network. Compared with the sessions that are still stored, which go back at least 30 days.
/// Networks are compared roughly, because providers hand out changing addresses.
pub(crate) async fn is_familiar(
    tx: &mut PlatformTx,
    user_id: Uuid,
    meta: &ClientMeta,
) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT coalesce(bool_or(device = $2), false)
            AND coalesce(bool_or(ip IS NOT DISTINCT FROM $3::inet
                    OR (family(ip) = family($3::inet)
                        AND set_masklen(ip, CASE family(ip) WHEN 4 THEN 16 ELSE 48 END)
                            >>= $3::inet)), false)
         FROM user_sessions WHERE user_id = $1",
    )
    .bind(user_id)
    .bind(device::label(meta.user_agent.as_deref()))
    .bind(meta.ip.map(|ip| ip.to_string()))
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

#[derive(sqlx::FromRow)]
struct LoadRow {
    user_id: Uuid,
    tenant_id: Option<Uuid>,
    csrf_hash: Vec<u8>,
    expires_at: OffsetDateTime,
    step_up_expires_at: Option<OffsetDateTime>,
    last_seen_at: OffsetDateTime,
    created_at: OffsetDateTime,
    mfa_method: Option<String>,
    email: String,
    name: String,
    locale: String,
    timezone: String,
}

/// Whether a request shows that a person is there. Without one a session goes idle, even while
/// an open page keeps asking for news.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Active,
    Background,
}

/// Load a live session of an active user, with current memberships and roles.
pub(crate) async fn load(
    tx: &mut PlatformTx,
    id: Uuid,
    presence: Presence,
) -> Result<Option<AuthSession>, Error> {
    let row: Option<LoadRow> = sqlx::query_as(
        "SELECT s.user_id, s.tenant_id, s.csrf_hash, s.expires_at, s.step_up_expires_at,
                s.last_seen_at, s.created_at, s.mfa_method, u.email, u.name, u.locale, u.timezone
         FROM user_sessions s JOIN users u ON u.id = s.user_id
         WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
           AND u.status = 'active'",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some(row) = row else { return Ok(None) };
    let tenant = match row.tenant_id {
        Some(t) => TenantAccess::for_member(tx, row.user_id, t).await?,
        None => None,
    };
    let now = OffsetDateTime::now_utc();
    let idle_limit = tenant.as_ref().and_then(|t| t.idle_timeout_minutes);
    if idle_limit.is_some_and(|m| now - row.last_seen_at > Duration::minutes(m.into())) {
        return Ok(None);
    }
    let platform = PlatformActor::load(tx, row.user_id).await?;
    let max_age = [
        tenant
            .as_ref()
            .and_then(|t| t.max_session_hours)
            .map(|h| Duration::hours(h.into())),
        platform.as_ref().map(|_| PLATFORM_MAX_AGE),
    ]
    .into_iter()
    .flatten()
    .min();
    let expires_at = max_age.map_or(row.expires_at, |m| row.expires_at.min(row.created_at + m));
    if expires_at <= now {
        return Ok(None);
    }
    if presence == Presence::Active && now - row.last_seen_at > Duration::minutes(1) {
        sqlx::query("UPDATE user_sessions SET last_seen_at = now() WHERE id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(Some(AuthSession {
        id,
        user_id: row.user_id,
        email: row.email,
        name: row.name,
        locale: row.locale,
        timezone: row.timezone,
        expires_at,
        step_up_expires_at: row.step_up_expires_at.filter(|t| *t > now),
        tenant,
        platform,
        mfa_method: row.mfa_method.as_deref().and_then(MfaMethod::parse),
        csrf_hash: row.csrf_hash,
    }))
}

impl AuthService {
    /// Resolve the access cookie. `None` = expired, revoked, or unknown.
    pub async fn resolve_access(
        &self,
        access_token: &str,
        presence: Presence,
    ) -> Result<Option<AuthSession>, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::SessionResolution).await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM user_sessions
             WHERE access_hash = $1 AND access_expires_at > now() AND revoked_at IS NULL",
        )
        .bind(hash_token(access_token).as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let session = match id {
            Some(id) => load(&mut tx, id, presence).await?,
            None => None,
        };
        tx.commit().await?;
        Ok(session)
    }

    /// Exchange a refresh token. The old one becomes invalid; presenting it again revokes the
    /// session, because either the browser or an attacker holds a stolen copy.
    ///
    /// A lost response must not look like theft: the immediately previous token is accepted
    /// within [`REFRESH_GRACE`]. That works once, because it installs a new successor and the
    /// retried token is then no longer the immediately previous one.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        csrf: &str,
        meta: &ClientMeta,
        presence: Presence,
    ) -> Result<(IssuedTokens, AuthSession), Error> {
        let old_hash = hash_token(refresh_token);
        let mut tx = platform_tx(&self.pool, PlatformAccess::SessionResolution).await?;
        // A concurrent refresh with the same token waits here, then no longer matches.
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM user_sessions
             WHERE refresh_hash = $1 AND revoked_at IS NULL AND expires_at > now()
             FOR UPDATE",
        )
        .bind(old_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let (id, current_hash) = match id {
            Some(id) => (id, old_hash.to_vec()),
            None => match find_retry(&mut tx, &old_hash).await? {
                Some(retry) => retry,
                None => {
                    self.handle_reuse(tx, &old_hash, meta).await?;
                    return Err(ErrorCode::SessionExpired.into());
                }
            },
        };
        let Some(session) = load(&mut tx, id, presence).await? else {
            return Err(ErrorCode::SessionExpired.into());
        };
        if !session.csrf_matches(csrf) {
            return Err(ErrorCode::CsrfInvalid.into());
        }
        // The CSRF token stays the same for the whole session, so requests already in flight in
        // other tabs keep working.
        let tokens = IssuedTokens {
            session_id: id,
            access: generate_token("rwat_", DEFAULT_TOKEN_BYTES),
            refresh: generate_token("rwrt_", DEFAULT_TOKEN_BYTES),
            csrf: csrf.to_owned(),
        };
        sqlx::query(
            "INSERT INTO user_session_rotated_tokens (token_hash, session_id, successor_hash)
             VALUES ($1, $2, $3)",
        )
        .bind(current_hash)
        .bind(id)
        .bind(hash_token(&tokens.refresh).as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let now = OffsetDateTime::now_utc();
        sqlx::query(
            "UPDATE user_sessions SET access_hash = $2, access_expires_at = $3, refresh_hash = $4,
                    expires_at = least($5, absolute_expires_at),
                    last_seen_at = CASE WHEN $6 THEN now() ELSE last_seen_at END
             WHERE id = $1",
        )
        .bind(id)
        .bind(hash_token(&tokens.access).as_slice())
        .bind(now + ACCESS_TTL)
        .bind(hash_token(&tokens.refresh).as_slice())
        .bind(now + REFRESH_TTL)
        .bind(presence == Presence::Active)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let session = load(&mut tx, id, presence)
            .await?
            .ok_or(ErrorCode::SessionExpired)?;
        tx.commit().await?;
        Ok((tokens, session))
    }

    async fn handle_reuse(
        &self,
        mut tx: PlatformTx,
        token_hash: &[u8; 32],
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let revoked: Option<(Uuid, Uuid)> = sqlx::query_as(
            "UPDATE user_sessions s SET revoked_at = now(), revoked_reason = 'refresh_reuse'
             FROM user_session_rotated_tokens r
             WHERE r.token_hash = $1 AND s.id = r.session_id AND s.revoked_at IS NULL
             RETURNING s.id, s.user_id",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let Some((session_id, user_id)) = revoked else {
            return Ok(());
        };
        tracing::warn!(session_id = %login_ref(session_id), "refresh token reuse; session revoked");
        let entry = meta
            .user_audit(user_id, "auth.refresh_reuse_detected")
            .resource("login_session", Some(&login_ref(session_id)));
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// End one session of the user. `NOT_FOUND` when it is not theirs or already ended.
    pub async fn revoke_session(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        logout: bool,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let mut tx = user_tx(&self.pool, user_id).await?;
        let n = sqlx::query(
            "UPDATE user_sessions SET revoked_at = now(), revoked_reason = $3
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(user_id)
        .bind(if logout { "logout" } else { "user_revoked" })
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 0 {
            return Err(ErrorCode::NotFound.into());
        }
        let action = if logout {
            "auth.logout"
        } else {
            "auth.session_revoked"
        };
        let entry = meta
            .user_audit(user_id, action)
            .resource("login_session", Some(&login_ref(session_id)));
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// End all sessions of the user except `keep`. Returns how many ended.
    pub async fn revoke_other_sessions(
        &self,
        user_id: Uuid,
        keep: Uuid,
        meta: &ClientMeta,
    ) -> Result<u64, Error> {
        let mut tx = user_tx(&self.pool, user_id).await?;
        let n = revoke_others(&mut tx, keep, "user_revoked").await?;
        let entry = with_meta(
            meta.user_audit(user_id, "auth.sessions_revoked"),
            "revoked",
            n.into(),
        );
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(n)
    }

    /// Live sessions of the user, newest first.
    pub async fn list_sessions(
        &self,
        user_id: Uuid,
        before: Option<Uuid>,
        limit: i64,
    ) -> Result<Page<SessionRow>, Error> {
        let mut tx = user_tx(&self.pool, user_id).await?;
        let rows: Vec<SessionRow> = sqlx::query_as(
            "SELECT id, device, host(ip) AS ip, created_at, last_seen_at, expires_at
             FROM user_sessions
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
               AND ($2::uuid IS NULL OR id < $2)
             ORDER BY id DESC LIMIT $3",
        )
        .bind(user_id)
        .bind(before)
        .bind(limit + 1)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        Ok(Page::from_overfetch(rows, limit, |r| r.id))
    }

    /// Make `tenant_id` the active tenant. `NOT_FOUND` unless the user is a member, so the
    /// response does not reveal which tenants exist.
    pub async fn switch_tenant(
        &self,
        session: &AuthSession,
        tenant_id: Uuid,
    ) -> Result<AuthSession, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::SessionResolution).await?;
        if TenantAccess::for_member(&mut tx, session.user_id, tenant_id)
            .await?
            .is_none()
        {
            return Err(ErrorCode::NotFound.into());
        }
        sqlx::query("UPDATE user_sessions SET tenant_id = $2 WHERE id = $1 AND user_id = $3")
            .bind(session.id)
            .bind(tenant_id)
            .bind(session.user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let session = load(&mut tx, session.id, Presence::Active)
            .await?
            .ok_or(ErrorCode::SessionExpired)?;
        tx.commit().await?;
        Ok(session)
    }
}

/// Session and current token hash when `token_hash` is the immediately previous token and still
/// within the grace period. The row lock is taken on the session, and the comparison is made on
/// the locked version, so parallel retries cannot both succeed.
async fn find_retry(
    tx: &mut PlatformTx,
    token_hash: &[u8; 32],
) -> Result<Option<(Uuid, Vec<u8>)>, Error> {
    sqlx::query_as(
        "SELECT s.id, s.refresh_hash
         FROM user_sessions s JOIN user_session_rotated_tokens r ON r.session_id = s.id
         WHERE r.token_hash = $1 AND r.successor_hash = s.refresh_hash
           AND r.rotated_at > clock_timestamp() - make_interval(secs => $2)
           AND s.revoked_at IS NULL AND s.expires_at > now()
         FOR UPDATE OF s",
    )
    .bind(token_hash.as_slice())
    .bind(REFRESH_GRACE.as_seconds_f64())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)
}

/// Lock a session of the user until the transaction ends. `SESSION_EXPIRED` unless it is live.
pub(crate) async fn lock_live(tx: &mut UserTx, id: Uuid) -> Result<(), Error> {
    let user_id = tx.user_id();
    let live: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM user_sessions
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
         FOR UPDATE",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    live.map(drop)
        .ok_or_else(|| ErrorCode::SessionExpired.into())
}

pub(crate) async fn revoke_others(
    tx: &mut UserTx,
    keep: Uuid,
    reason: &'static str,
) -> Result<u64, Error> {
    let user_id = tx.user_id();
    Ok(sqlx::query(
        "UPDATE user_sessions SET revoked_at = now(), revoked_reason = $3
         WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(user_id)
    .bind(keep)
    .bind(reason)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?
    .rows_affected())
}
