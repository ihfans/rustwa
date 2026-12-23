//! Password login, password confirmation (step-up), and password change.

use rustwa_core::{Error, ErrorCode, SecretString};
use rustwa_storage::audit::{self, ActorType};
use rustwa_tenancy::{PlatformAccess, PlatformTx, UserTx, db_err, platform_tx, user_tx};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::sessions::{self, AuthSession, IssuedTokens, STEP_UP_TTL};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, password, storage_err, user_ref, with_meta};

/// Trim and lowercase an email and check its rough shape. Whether it exists is only known by
/// sending mail, so the check stays simple.
pub fn normalize_email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    let (local, domain) = email.rsplit_once('@')?;
    let ok = !local.is_empty()
        && !local.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && email.chars().count() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(email)
}

/// Lock the user row until the transaction ends. `false` unless the user is active and still has
/// the password hash that was checked earlier, outside this transaction.
async fn lock_verified(
    conn: &mut PgConnection,
    user_id: Uuid,
    verified_hash: &str,
) -> Result<bool, Error> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT password_hash, status FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(conn)
            .await
            .map_err(db_err)?;
    Ok(row.is_some_and(|(hash, status)| hash == verified_hash && status == "active"))
}

/// Active tenant for a new session: the one used last, preferring tenants that are not
/// suspended.
async fn pick_tenant(tx: &mut PlatformTx, user_id: Uuid) -> Result<Option<Uuid>, Error> {
    sqlx::query_scalar(
        "SELECT m.tenant_id
         FROM tenant_memberships m JOIN tenants t ON t.id = m.tenant_id
         WHERE m.user_id = $1
         ORDER BY (t.status = 'active') DESC,
                  (SELECT max(s.last_seen_at) FROM user_sessions s
                   WHERE s.user_id = $1 AND s.tenant_id = m.tenant_id) DESC NULLS LAST,
                  m.id
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)
}

impl AuthService {
    /// Sign in with email and password. Unknown, disabled, and wrong-password cases do the same
    /// work and return the same error.
    pub async fn login(
        &self,
        email: &str,
        password: &SecretString,
        meta: &ClientMeta,
    ) -> Result<(IssuedTokens, AuthSession), Error> {
        let email = email.trim().to_lowercase();
        let charged = throttle::charge(&self.pool, &Subject::login(&email, meta.ip)).await?;
        // No account has such an email, and PostgreSQL refuses NUL in text: look up nothing.
        let lookup = (!email.chars().any(char::is_control)).then_some(&email);

        let mut tx = platform_tx(&self.pool, PlatformAccess::Login).await?;
        let user: Option<(Uuid, String, String)> =
            sqlx::query_as("SELECT id, password_hash, status FROM users WHERE email = $1")
                .bind(lookup)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        // Do not hold a connection while hashing.
        tx.commit().await?;

        let stored = user.as_ref().map(|(_, hash, _)| hash.clone());
        let verified = self.hasher.verify(password, stored).await?;
        let found = user.as_ref().map(|(id, _, _)| *id);
        let Some((user_id, verified_hash, _)) =
            user.filter(|(_, _, status)| verified.ok && status == "active")
        else {
            return Err(self.login_failed(found, meta).await);
        };
        let new_hash = if verified.needs_rehash {
            Some(self.hasher.hash(password).await?)
        } else {
            None
        };

        let mut tx = platform_tx(&self.pool, PlatformAccess::Login).await?;
        // The password may have changed since it was checked.
        if !lock_verified(&mut tx, user_id, &verified_hash).await? {
            drop(tx);
            return Err(self.login_failed(found, meta).await);
        }
        sqlx::query(
            "UPDATE users SET last_login_at = now(), password_hash = coalesce($2, password_hash)
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(new_hash)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        // Ended sessions are kept for a while for investigations, then removed.
        sqlx::query(
            "DELETE FROM user_sessions
             WHERE user_id = $1 AND expires_at < now() - interval '30 days'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let tenant_id = pick_tenant(&mut tx, user_id).await?;
        let tokens = sessions::issue(&mut tx, user_id, tenant_id, meta).await?;
        let session = sessions::load(&mut tx, tokens.session_id)
            .await?
            .ok_or(ErrorCode::InvalidCredentials)?;
        let mut entry = meta.user_audit(user_id, "auth.login");
        entry.tenant_id = tenant_id;
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;

        throttle::refund(&self.pool, charged).await?;
        throttle::prune(&self.pool).await?;
        Ok((tokens, session))
    }

    /// Record a failed login and return the error for it.
    async fn login_failed(&self, user_id: Option<Uuid>, meta: &ClientMeta) -> Error {
        let resource = user_id.map(user_ref);
        let entry = meta
            .audit(ActorType::Anonymous, None, "auth.login_failed")
            .resource("user", resource.as_deref());
        match audit::insert(&self.pool, &entry).await {
            Ok(_) => ErrorCode::InvalidCredentials.into(),
            Err(e) => storage_err(e),
        }
    }

    /// Check the password of a signed-in user, throttled per user. Returns the hash it matched,
    /// for [`begin_confirmed`](Self::begin_confirmed).
    async fn confirm_password(
        &self,
        session: &AuthSession,
        password: &SecretString,
        meta: &ClientMeta,
    ) -> Result<String, Error> {
        let charged = throttle::charge(&self.pool, &[Subject::step_up(session.user_id)]).await?;
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        let stored: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                .bind(session.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        tx.commit().await?;
        let ok = self.hasher.verify(password, stored.clone()).await?.ok;
        let Some(hash) = stored.filter(|_| ok) else {
            let entry = meta.user_audit(session.user_id, "auth.password_confirmation_failed");
            audit::insert(&self.pool, &entry)
                .await
                .map_err(storage_err)?;
            return Err(ErrorCode::InvalidCredentials.into());
        };
        throttle::refund(&self.pool, charged).await?;
        Ok(hash)
    }

    /// Begin the change that a password confirmation allows. Fails if the password was changed
    /// or the session ended since the confirmation; both stay locked until commit.
    async fn begin_confirmed(&self, session: &AuthSession, hash: &str) -> Result<UserTx, Error> {
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        if !lock_verified(&mut tx, session.user_id, hash).await? {
            return Err(ErrorCode::InvalidCredentials.into());
        }
        let live: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM user_sessions
             WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
             FOR UPDATE",
        )
        .bind(session.id)
        .bind(session.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if live.is_none() {
            return Err(ErrorCode::SessionExpired.into());
        }
        Ok(tx)
    }

    /// Confirm the password to unlock sensitive actions for a short time.
    pub async fn step_up(
        &self,
        session: &AuthSession,
        password: &SecretString,
        meta: &ClientMeta,
    ) -> Result<OffsetDateTime, Error> {
        let hash = self.confirm_password(session, password, meta).await?;
        let mut tx = self.begin_confirmed(session, &hash).await?;
        let expires_at = OffsetDateTime::now_utc() + STEP_UP_TTL;
        sqlx::query(
            "UPDATE user_sessions SET step_up_expires_at = $3
             WHERE id = $1 AND user_id = $2",
        )
        .bind(session.id)
        .bind(session.user_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let entry = meta.user_audit(session.user_id, "auth.step_up");
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(expires_at)
    }

    /// Change the password and end all other sessions.
    pub async fn change_password(
        &self,
        session: &AuthSession,
        current: &SecretString,
        new: &SecretString,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let confirmed = self.confirm_password(session, current, meta).await?;
        password::check_policy(
            new.expose(),
            &password_context(&session.email, &session.name),
        )?;
        let hash = self.hasher.hash(new).await?;
        let mut tx = self.begin_confirmed(session, &confirmed).await?;
        sqlx::query(
            "UPDATE users SET password_hash = $2, password_changed_at = now(), updated_at = now()
             WHERE id = $1",
        )
        .bind(session.user_id)
        .bind(hash)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let revoked = sessions::revoke_others(&mut tx, session.id, "password_changed").await?;
        let entry = with_meta(
            meta.user_audit(session.user_id, "auth.password_changed"),
            "revoked_sessions",
            revoked.into(),
        );
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }
}

/// Words that must not make up most of the password.
pub(crate) fn password_context<'a>(email: &'a str, name: &'a str) -> [&'a str; 3] {
    let local = email.split('@').next().unwrap_or_default();
    [email, local, name]
}

#[cfg(test)]
mod tests {
    use super::normalize_email;

    #[test]
    fn emails() {
        assert_eq!(
            normalize_email("  Owner@Example.COM "),
            Some("owner@example.com".into())
        );
        for bad in [
            "", "a", "a@b", "@b.co", "a b@c.co", "a@b@c.co", "a@.co", "a@co.", "a\n@b.co",
        ] {
            assert_eq!(normalize_email(bad), None, "{bad:?}");
        }
    }
}
