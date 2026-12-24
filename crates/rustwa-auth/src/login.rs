//! Password login, password confirmation (step-up), and password change.

use rustwa_core::token::{DEFAULT_TOKEN_BYTES, generate_token, hash_token};
use rustwa_core::{Error, ErrorCode, SecretString, new_uuid};
use rustwa_notifications::Notice;
use rustwa_storage::audit::{self, ActorType};
use rustwa_tenancy::{PlatformAccess, PlatformTx, UserTx, db_err, platform_tx, user_tx};
use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;
use webauthn_rs::prelude::RequestChallengeResponse;

use crate::mfa::{self, CHALLENGE_TTL, MfaMethod, SecondFactor};
use crate::password_reset::invalidate_pending;
use crate::sessions::{self, AuthSession, IssuedTokens, STEP_UP_TTL};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, password, storage_err, user_ref, with_meta};

/// Result of a correct password.
pub enum LoginOutcome {
    SignedIn(Box<(IssuedTokens, AuthSession)>),
    /// The account has a second factor, which is still missing.
    MfaRequired(MfaChallenge),
}

/// A sign-in that waits for the second factor.
pub struct MfaChallenge {
    /// Raw token, handed to the browser once.
    pub token: String,
    pub methods: Vec<MfaMethod>,
    pub expires_at: OffsetDateTime,
}

/// Input of a confirmation for sensitive actions.
pub struct StepUp {
    pub password: Option<SecretString>,
    pub factor: Option<SecondFactor>,
}

#[derive(sqlx::FromRow)]
struct PendingLogin {
    id: Uuid,
    user_id: Uuid,
    state: Option<serde_json::Value>,
}

/// Find a pending sign-in. `MFA_EXPIRED` when it is unknown, expired, or used.
async fn pending_login(tx: &mut PlatformTx, token: &str) -> Result<PendingLogin, Error> {
    let row: Option<PendingLogin> = sqlx::query_as(
        "SELECT c.id, c.user_id, c.state
         FROM auth_challenges c JOIN users u ON u.id = c.user_id
         WHERE c.token_hash = $1 AND c.purpose = 'login' AND c.expires_at > now()
           AND u.status = 'active'",
    )
    .bind(hash_token(token).as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.ok_or_else(|| ErrorCode::MfaExpired.into())
}

/// Create the session of a fully verified sign-in.
async fn complete_login(
    auth: &AuthService,
    tx: &mut PlatformTx,
    user_id: Uuid,
    method: Option<MfaMethod>,
    meta: &ClientMeta,
) -> Result<(IssuedTokens, AuthSession), Error> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    // Ended sessions are kept for a while for investigations, then removed.
    sqlx::query(
        "DELETE FROM user_sessions
         WHERE user_id = $1 AND expires_at < now() - interval '30 days'",
    )
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let tenant_id = pick_tenant(tx, user_id).await?;
    let familiar = sessions::is_familiar(tx, user_id, meta).await?;
    let tokens = sessions::issue(tx, user_id, tenant_id, method, meta).await?;
    let session = sessions::load(tx, tokens.session_id, sessions::Presence::Active)
        .await?
        .ok_or(ErrorCode::InvalidCredentials)?;
    if !familiar {
        auth.notify(tx, user_id, Notice::NewSignIn, Some(tokens.session_id))
            .await?;
    }
    let mut entry = with_meta(
        meta.user_audit(user_id, "auth.login"),
        "second_factor",
        method.map(MfaMethod::as_str).into(),
    );
    entry.tenant_id = tenant_id;
    audit::insert(&mut **tx, &entry)
        .await
        .map_err(storage_err)?;
    Ok((tokens, session))
}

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
    /// Check email and password, and sign in unless a second factor is needed. Unknown, disabled, and wrong-password cases do the same
    /// work and return the same error.
    pub async fn login(
        &self,
        email: &str,
        password: &SecretString,
        meta: &ClientMeta,
    ) -> Result<LoginOutcome, Error> {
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
        if let Some(hash) = new_hash {
            sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
                .bind(user_id)
                .bind(hash)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        let factors = mfa::factors(&mut tx, user_id).await?;
        let outcome = if factors.enrolled() {
            let challenge = MfaChallenge {
                token: generate_token("rwmfa_", DEFAULT_TOKEN_BYTES),
                methods: factors.methods(),
                expires_at: OffsetDateTime::now_utc() + CHALLENGE_TTL,
            };
            sqlx::query("DELETE FROM auth_challenges WHERE user_id = $1 AND expires_at < now()")
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            sqlx::query(
                "INSERT INTO auth_challenges (id, user_id, purpose, token_hash, expires_at)
                 VALUES ($1, $2, 'login', $3, $4)",
            )
            .bind(new_uuid())
            .bind(user_id)
            .bind(hash_token(&challenge.token).as_slice())
            .bind(challenge.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            let entry = meta.user_audit(user_id, "auth.login_awaits_second_factor");
            audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
            LoginOutcome::MfaRequired(challenge)
        } else {
            LoginOutcome::SignedIn(Box::new(
                complete_login(self, &mut tx, user_id, None, meta).await?,
            ))
        };
        tx.commit().await?;

        throttle::refund(&self.pool, charged).await?;
        throttle::prune(&self.pool).await?;
        Ok(outcome)
    }

    /// Passkey prompt for a sign-in that waits for the second factor.
    pub async fn login_passkey_options(
        &self,
        mfa_token: &str,
    ) -> Result<RequestChallengeResponse, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::Login).await?;
        let pending = pending_login(&mut tx, mfa_token).await?;
        let (options, state) = self.start_assertion(&mut tx, pending.user_id).await?;
        sqlx::query("UPDATE auth_challenges SET state = $2 WHERE id = $1")
            .bind(pending.id)
            .bind(state)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await?;
        Ok(options)
    }

    /// Finish a sign-in with the second factor.
    pub async fn login_mfa(
        &self,
        mfa_token: &str,
        factor: &SecondFactor,
        meta: &ClientMeta,
    ) -> Result<(IssuedTokens, AuthSession), Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::Login).await?;
        let pending = pending_login(&mut tx, mfa_token).await?;
        let user_id = pending.user_id;
        let factors = mfa::factors(&mut tx, user_id).await?;
        tx.commit().await?;
        let method = factor.method();
        if !factors.methods().contains(&method) {
            return Err(self.mfa_failed(user_id, method, meta).await);
        }
        let charged = self.charge_factor(user_id, factor).await?;
        let Some(checked) = self.check_factor(user_id, factor, pending.state).await? else {
            return Err(self.mfa_failed(user_id, method, meta).await);
        };

        let mut tx = platform_tx(&self.pool, PlatformAccess::Login).await?;
        // The same lock order as every other change of the account: the user first.
        sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        // Gone after a password change, a change of factors, or a parallel request. The role may
        // also have changed what is acceptable.
        pending_login(&mut tx, mfa_token).await?;
        let allowed = mfa::factors(&mut tx, user_id)
            .await?
            .methods()
            .contains(&method);
        if !allowed || !mfa::consume(&mut tx, user_id, &checked).await? {
            drop(tx);
            return Err(self.mfa_failed(user_id, method, meta).await);
        }
        sqlx::query("DELETE FROM auth_challenges WHERE id = $1")
            .bind(pending.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let signed_in = complete_login(self, &mut tx, user_id, Some(method), meta).await?;
        tx.commit().await?;
        if let Some(charged) = charged {
            throttle::refund(&self.pool, charged).await?;
        }
        Ok(signed_in)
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
        sessions::lock_live(&mut tx, session.id).await?;
        Ok(tx)
    }

    /// Confirm the person's identity to unlock sensitive actions for a short time.
    ///
    /// A passkey is enough on its own: it verifies the person as well. Otherwise the password is
    /// needed, plus a code when the account has a second factor. Somebody who signed in with a
    /// recovery code has lost the factor and may continue with the password alone.
    pub async fn step_up(
        &self,
        session: &AuthSession,
        input: &StepUp,
        meta: &ClientMeta,
    ) -> Result<OffsetDateTime, Error> {
        const PURPOSE: &str = "step_up";
        let user_id = session.user_id;
        let mut tx = user_tx(&self.pool, user_id).await?;
        let factors = mfa::factors(&mut tx, user_id).await?;
        tx.commit().await?;
        let method = input.factor.as_ref().map(SecondFactor::method);
        if method.is_some_and(|m| !factors.methods().contains(&m)) {
            return Err(mfa::mfa_required(&factors));
        }

        let mut ceremony = None;
        let mut confirmed = None;
        if method == Some(MfaMethod::Passkey) {
            ceremony = Some(self.ceremony(session, PURPOSE).await?);
        } else {
            let excused = session.mfa_method == Some(MfaMethod::RecoveryCode);
            if factors.enrolled() && method.is_none() && !excused {
                return Err(mfa::mfa_required(&factors));
            }
            let password = input
                .password
                .as_ref()
                .ok_or_else(|| Error::validation(serde_json::json!({ "password": "required" })))?;
            confirmed = Some(self.confirm_password(session, password, meta).await?);
        }
        let mut charged = None;
        let mut checked = None;
        if let Some(factor) = &input.factor {
            charged = self.charge_factor(user_id, factor).await?;
            checked = self.check_factor(user_id, factor, ceremony.clone()).await?;
            if checked.is_none() {
                return Err(self.mfa_failed(user_id, factor.method(), meta).await);
            }
        }

        let mut tx = match &confirmed {
            Some(hash) => self.begin_confirmed(session, hash).await?,
            None => self.begin_change(session).await?,
        };
        if let Some(state) = &ceremony
            && !Self::take_ceremony(&mut tx, session, PURPOSE, state).await?
        {
            return Err(ErrorCode::MfaExpired.into());
        }
        if let (Some(checked), Some(method)) = (&checked, method)
            && !mfa::consume(&mut tx, user_id, checked).await?
        {
            drop(tx);
            return Err(self.mfa_failed(user_id, method, meta).await);
        }
        let expires_at = OffsetDateTime::now_utc() + STEP_UP_TTL;
        // A passkey confirmation also upgrades a session that began with a weaker factor.
        let upgrade = method.filter(|m| *m == MfaMethod::Passkey);
        sqlx::query(
            "UPDATE user_sessions
             SET step_up_expires_at = $3, mfa_method = coalesce($4, mfa_method)
             WHERE id = $1 AND user_id = $2",
        )
        .bind(session.id)
        .bind(user_id)
        .bind(expires_at)
        .bind(upgrade.map(MfaMethod::as_str))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let entry = with_meta(
            meta.user_audit(user_id, "auth.step_up"),
            "second_factor",
            method.map(MfaMethod::as_str).into(),
        );
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        if let Some(charged) = charged {
            throttle::refund(&self.pool, charged).await?;
        }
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
        invalidate_pending(&mut tx, session.user_id).await?;
        let revoked = sessions::revoke_others(&mut tx, session.id, "password_changed").await?;
        self.notify(
            &mut tx,
            session.user_id,
            Notice::PasswordChanged,
            Some(session.id),
        )
        .await?;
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
