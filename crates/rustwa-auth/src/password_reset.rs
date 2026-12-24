//! Password reset by link.
//!
//! A reset proves only that the person can read the mailbox. It replaces the password and ends
//! all sessions, but neither signs in nor touches the second factors.

use rustwa_core::token::hash_token;
use rustwa_core::{Error, ErrorCode, SecretString, new_uuid};
use rustwa_notifications::Notice;
use rustwa_storage::audit::{self, ActorType};
use rustwa_tenancy::{PlatformAccess, PlatformTx, db_err, platform_tx};
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::login::password_context;
use crate::mail::{MailJob, RESET_PATH, mail_unavailable, new_link_token};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, password, storage_err, user_ref, with_meta};

pub const RESET_TTL: Duration = Duration::hours(1);

async fn insert_reset(
    conn: &mut PgConnection,
    user_id: Option<Uuid>,
    token_hash: Option<[u8; 32]>,
) -> Result<Uuid, Error> {
    sqlx::query("DELETE FROM password_resets WHERE expires_at < now()")
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    let id = new_uuid();
    sqlx::query(
        "INSERT INTO password_resets (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(user_id)
    .bind(token_hash.map(|h| h.to_vec()))
    .bind(OffsetDateTime::now_utc() + RESET_TTL)
    .execute(conn)
    .await
    .map_err(db_err)?;
    Ok(id)
}

/// ID, email, and name of the active account behind a reset link.
async fn by_token(tx: &mut PlatformTx, hash: &[u8; 32]) -> Result<(Uuid, String, String), Error> {
    sqlx::query_as(
        "SELECT u.id, u.email, u.name FROM password_resets r JOIN users u ON u.id = r.user_id
         WHERE r.token_hash = $1 AND r.expires_at > now() AND u.status = 'active'",
    )
    .bind(hash.as_slice())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::LinkInvalid.into())
}

impl AuthService {
    /// Send a reset link if an active account has this address. The answer and the work done are
    /// the same when there is none.
    pub async fn request_password_reset(
        &self,
        email: &str,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        if !self.mail_available() {
            return Err(mail_unavailable());
        }
        let email = email.trim().to_lowercase();
        // Every request counts, so nothing is refunded.
        let _ = throttle::charge(&self.pool, &Subject::password_reset(&email, meta.ip)).await?;
        let lookup = (!email.chars().any(char::is_control)).then_some(&email);

        let mut tx = platform_tx(&self.pool, PlatformAccess::PasswordReset).await?;
        let user_id: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE email = $1 AND status = 'active'")
                .bind(lookup)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let id = insert_reset(&mut tx, user_id, None).await?;
        self.queue_mail(&mut tx, None, &MailJob::PasswordReset { id })
            .await?;
        let resource = user_id.map(user_ref);
        let entry = meta
            .audit(ActorType::Anonymous, None, "auth.password_reset_requested")
            .resource("user", resource.as_deref());
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// Set a new password with the token of a reset link.
    pub async fn reset_password(
        &self,
        token: &str,
        new: &SecretString,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let token_hash = hash_token(token);
        let mut tx = platform_tx(&self.pool, PlatformAccess::PasswordReset).await?;
        let (user_id, email, name) = by_token(&mut tx, &token_hash).await?;
        // Do not hold a connection while hashing.
        tx.commit().await?;
        password::check_policy(new.expose(), &password_context(&email, &name))?;
        let hash = self.hasher.hash(new).await?;

        let mut tx = platform_tx(&self.pool, PlatformAccess::PasswordReset).await?;
        // The same lock order as every other change of the account: the user first.
        sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        // Gone after a parallel request or a password change.
        by_token(&mut tx, &token_hash).await?;
        sqlx::query(
            "UPDATE users SET password_hash = $2, password_changed_at = now(), updated_at = now()
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(hash)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        invalidate_pending(&mut tx, user_id).await?;
        let revoked = sqlx::query(
            "UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'password_reset'
             WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        self.notify(&mut tx, user_id, Notice::PasswordReset, None)
            .await?;
        let entry = with_meta(
            meta.audit(ActorType::Anonymous, None, "auth.password_reset")
                .resource("user", Some(&user_ref(user_id))),
            "revoked_sessions",
            revoked.into(),
        );
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// Host command: create a reset link for somebody who cannot receive email. `NOT_FOUND` when
    /// no active account has this address.
    pub async fn operator_password_link(&self, email: &str) -> Result<SecretString, Error> {
        let (token, hash) = new_link_token();
        let link = self.link(RESET_PATH, &token)?;
        let mut tx = platform_tx(&self.pool, PlatformAccess::OperatorCommand).await?;
        let user_id: Uuid =
            sqlx::query_scalar("SELECT id FROM users WHERE email = $1 AND status = 'active'")
                .bind(email.trim().to_lowercase())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?
                .ok_or(ErrorCode::NotFound)?;
        insert_reset(&mut tx, Some(user_id), Some(hash)).await?;
        let entry = ClientMeta::default()
            .audit(
                ActorType::System,
                None,
                "auth.password_link_created_by_operator",
            )
            .resource("user", Some(&user_ref(user_id)));
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(link)
    }
}

/// After a password change: sign-ins that passed the old password must not be completed, and
/// older reset links must not undo the change.
pub(crate) async fn invalidate_pending(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<(), Error> {
    for statement in [
        "DELETE FROM auth_challenges WHERE user_id = $1",
        "DELETE FROM password_resets WHERE user_id = $1",
    ] {
        sqlx::query(statement)
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}
