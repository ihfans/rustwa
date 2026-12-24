//! Second factors: passkeys (WebAuthn), authenticator app codes (TOTP), and recovery codes.
//!
//! A proof is checked first, without holding locks, and *consumed* later inside the transaction
//! that acts on it. Consuming is a conditional write, so a code or a challenge works once even
//! when it is submitted several times in parallel.

use rustwa_core::token::hash_token;
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, new_uuid};
use rustwa_crypto::{FieldContext, key_id_of};
use rustwa_notifications::Notice;
use rustwa_storage::audit::{self, ActorType};
use rustwa_storage::encryption_keys::{self, PURPOSE_DATA};
use rustwa_tenancy::{PlatformAccess, UserTx, db_err, is_unique_violation, platform_tx, user_tx};
use serde_json::json;
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use totp_rs::{Builder, Totp};
use uuid::Uuid;
use webauthn_rs::prelude::{
    AuthenticationResult, Passkey, PasskeyAuthentication, PasskeyRegistration, Webauthn,
};
pub use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};
use zeroize::Zeroizing;

use crate::sessions::{self, AuthSession};
use crate::throttle::{self, Subject};
use crate::{AuthService, ClientMeta, device, storage_err, user_ref, with_meta};

/// How long a sign-in may wait for the second factor, and how long a passkey prompt is valid.
pub const CHALLENGE_TTL: Duration = Duration::minutes(10);
pub const MAX_PASSKEYS: i64 = 20;
pub const MAX_PASSKEY_NAME: usize = 60;
const RECOVERY_CODES: usize = 10;
const ISSUER: &str = "RustWa";

/// How the second factor was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaMethod {
    Passkey,
    Totp,
    RecoveryCode,
}

impl MfaMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            MfaMethod::Passkey => "passkey",
            MfaMethod::Totp => "totp",
            MfaMethod::RecoveryCode => "recovery_code",
        }
    }

    /// Unknown values count as "no second factor" (fail closed).
    pub fn parse(s: &str) -> Option<Self> {
        [Self::Passkey, Self::Totp, Self::RecoveryCode]
            .into_iter()
            .find(|m| m.as_str() == s)
    }
}

/// A second factor as submitted by the client.
pub enum SecondFactor {
    Totp(String),
    RecoveryCode(String),
    Passkey(Box<PublicKeyCredential>),
}

impl SecondFactor {
    pub const fn method(&self) -> MfaMethod {
        match self {
            SecondFactor::Totp(_) => MfaMethod::Totp,
            SecondFactor::RecoveryCode(_) => MfaMethod::RecoveryCode,
            SecondFactor::Passkey(_) => MfaMethod::Passkey,
        }
    }
}

/// Which second factors an account has.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub struct Factors {
    pub passkeys: i64,
    pub totp: bool,
    pub recovery_codes_left: i64,
    /// The person holds a platform role.
    pub platform: bool,
}

impl Factors {
    pub fn enrolled(&self) -> bool {
        self.passkeys > 0 || self.totp
    }

    /// What may be used to sign in or confirm. Authenticator codes can be phished, so they are
    /// not accepted from platform staff who have a passkey.
    pub fn methods(&self) -> Vec<MfaMethod> {
        if !self.enrolled() {
            return Vec::new();
        }
        let mut methods = Vec::new();
        if self.passkeys > 0 {
            methods.push(MfaMethod::Passkey);
        }
        if self.totp && !(self.platform && self.passkeys > 0) {
            methods.push(MfaMethod::Totp);
        }
        if self.recovery_codes_left > 0 {
            methods.push(MfaMethod::RecoveryCode);
        }
        methods
    }
}

pub(crate) async fn factors(conn: &mut PgConnection, user_id: Uuid) -> Result<Factors, Error> {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM passkeys WHERE user_id = $1) AS passkeys,
                EXISTS (SELECT 1 FROM user_totp
                        WHERE user_id = $1 AND confirmed_at IS NOT NULL) AS totp,
                (SELECT count(*) FROM user_recovery_codes
                 WHERE user_id = $1 AND used_at IS NULL) AS recovery_codes_left,
                EXISTS (SELECT 1 FROM platform_memberships WHERE user_id = $1) AS platform",
    )
    .bind(user_id)
    .fetch_one(conn)
    .await
    .map_err(db_err)
}

/// Proof that is valid in itself but not yet used up.
pub(crate) enum Checked {
    Totp { secret: Vec<u8>, step: i64 },
    RecoveryCode { hash: [u8; 32] },
    Passkey { result: Box<AuthenticationResult> },
}

/// Use up a proof. `false` when it was used before or the factor is gone.
pub(crate) async fn consume(
    conn: &mut PgConnection,
    user_id: Uuid,
    checked: &Checked,
) -> Result<bool, Error> {
    let done = match checked {
        Checked::Totp { secret, step } => {
            sqlx::query(
                "UPDATE user_totp SET last_used_step = $3
                 WHERE user_id = $1 AND secret_encrypted = $2 AND confirmed_at IS NOT NULL
                   AND (last_used_step IS NULL OR last_used_step < $3)",
            )
            .bind(user_id)
            .bind(secret)
            .bind(step)
            .execute(conn)
            .await
        }
        Checked::RecoveryCode { hash } => {
            sqlx::query(
                "UPDATE user_recovery_codes SET used_at = now()
                 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
            )
            .bind(user_id)
            .bind(hash.as_slice())
            .execute(conn)
            .await
        }
        Checked::Passkey { result } => {
            let row: Option<(Uuid, serde_json::Value)> = sqlx::query_as(
                "SELECT id, credential FROM passkeys
                 WHERE user_id = $1 AND credential_id = $2 FOR UPDATE",
            )
            .bind(user_id)
            .bind(result.cred_id().as_slice())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_err)?;
            let Some((id, credential)) = row else {
                return Ok(false);
            };
            let mut passkey: Passkey =
                serde_json::from_value(credential).map_err(Error::internal)?;
            // Keeps the signature counter, which exposes cloned authenticators.
            passkey.update_credential(result);
            sqlx::query("UPDATE passkeys SET credential = $2, last_used_at = now() WHERE id = $1")
                .bind(id)
                .bind(serde_json::to_value(&passkey).map_err(Error::internal)?)
                .execute(conn)
                .await
        }
    };
    Ok(done.map_err(db_err)?.rows_affected() == 1)
}

fn totp(secret: &[u8]) -> Result<Totp, Error> {
    // The defaults are what every authenticator app supports: SHA-1, 6 digits, 30 seconds, and
    // one step of clock difference.
    Builder::new()
        .with_secret(secret.to_vec())
        .build()
        .map_err(|e| Error::internal(e.to_string()))
}

fn unix_now() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)
}

/// Time step that `code` belongs to, if it is valid now.
fn match_step(secret: &[u8], code: &str) -> Result<Option<i64>, Error> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    Ok(totp(secret)?
        .check(&code, unix_now())
        .and_then(|step| i64::try_from(step).ok()))
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 16 characters with 5 random bits each, in groups of four.
fn new_recovery_code() -> String {
    let bytes: [u8; 16] = rand::random();
    let mut out = String::with_capacity(19);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(char::from(CROCKFORD[usize::from(b & 31)]));
    }
    out
}

/// Forgive case, separators, and the look-alikes that Crockford's alphabet leaves out.
fn recovery_code_hash(code: &str) -> [u8; 32] {
    let normalized: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .take(64)
        .collect();
    hash_token(&normalized)
}

/// Replace all recovery codes. The returned codes are shown once.
async fn replace_recovery_codes(tx: &mut UserTx) -> Result<Vec<String>, Error> {
    let user_id = tx.user_id();
    sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect();
    let hashes: Vec<Vec<u8>> = codes
        .iter()
        .map(|c| recovery_code_hash(c).to_vec())
        .collect();
    sqlx::query(
        "INSERT INTO user_recovery_codes (user_id, code_hash) SELECT $1, unnest($2::bytea[])",
    )
    .bind(user_id)
    .bind(hashes)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(codes)
}

pub(crate) fn mfa_required(factors: &Factors) -> Error {
    let methods: Vec<&str> = factors.methods().iter().map(|m| m.as_str()).collect();
    Error::new(ErrorCode::MfaRequired).with_details(json!({ "methods": methods }))
}

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(json!({ "reason": reason }))
}

fn unavailable(reason: &str) -> Error {
    Error::new(ErrorCode::CapabilityNotSupported).with_details(json!({ "reason": reason }))
}

fn passkey_ref(id: Uuid) -> String {
    PrefixedId::from_uuid(IdPrefix::Passkey, id).to_string()
}

fn totp_field(user_id: Uuid) -> FieldContext<'static> {
    FieldContext {
        tenant_id: None,
        table: "user_totp",
        column: "secret_encrypted",
        record_id: user_id,
    }
}

async fn load_passkeys(conn: &mut PgConnection, user_id: Uuid) -> Result<Vec<Passkey>, Error> {
    let rows: Vec<serde_json::Value> =
        sqlx::query_scalar("SELECT credential FROM passkeys WHERE user_id = $1 ORDER BY id")
            .bind(user_id)
            .fetch_all(conn)
            .await
            .map_err(db_err)?;
    rows.into_iter()
        .map(|v| serde_json::from_value(v).map_err(Error::internal))
        .collect()
}

/// Entry of the passkey list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PasskeyRow {
    pub id: Uuid,
    pub name: String,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
}

/// State of the account's second factors, for the settings page.
#[derive(Debug, Clone)]
pub struct MfaStatus {
    pub factors: Factors,
    pub passkeys: Vec<PasskeyRow>,
    /// This instance can register passkeys (needs HTTPS and a host name, or localhost).
    pub passkey_available: bool,
    /// This account may use an authenticator app.
    pub totp_available: bool,
}

/// A started authenticator app enrolment.
pub struct TotpEnrollment {
    /// Base32, for typing in by hand.
    pub secret: Zeroizing<String>,
    /// `otpauth://` link, usually shown as a QR code.
    pub url: Zeroizing<String>,
}

impl AuthService {
    fn webauthn(&self) -> Result<&Webauthn, Error> {
        self.webauthn
            .as_deref()
            .ok_or_else(|| unavailable("passkeys_need_https_and_host_name"))
    }

    pub async fn mfa_status(&self, user_id: Uuid) -> Result<MfaStatus, Error> {
        let mut tx = user_tx(&self.pool, user_id).await?;
        let factors = factors(&mut tx, user_id).await?;
        let passkeys = sqlx::query_as(
            "SELECT id, name, created_at, last_used_at FROM passkeys
             WHERE user_id = $1 ORDER BY id",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await?;
        Ok(MfaStatus {
            factors,
            passkeys,
            passkey_available: self.webauthn.is_some(),
            totp_available: self.kms.is_some() && !factors.platform,
        })
    }

    /// Begin a passkey prompt. Returns the options for the browser and the state to store.
    pub(crate) async fn start_assertion(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
    ) -> Result<(RequestChallengeResponse, serde_json::Value), Error> {
        let passkeys = load_passkeys(conn, user_id).await?;
        if passkeys.is_empty() {
            return Err(conflict("no_passkey"));
        }
        let (options, state) = self
            .webauthn()?
            .start_passkey_authentication(&passkeys)
            .map_err(Error::internal)?;
        Ok((
            options,
            serde_json::to_value(state).map_err(Error::internal)?,
        ))
    }

    /// Check a second factor. `state` is the stored passkey challenge. Codes are throttled per
    /// account; passkeys cannot be guessed. `None` = wrong.
    pub(crate) async fn check_factor(
        &self,
        user_id: Uuid,
        factor: &SecondFactor,
        state: Option<serde_json::Value>,
    ) -> Result<Option<Checked>, Error> {
        match factor {
            SecondFactor::Passkey(credential) => {
                let state = state.ok_or(ErrorCode::MfaExpired)?;
                let state: PasskeyAuthentication =
                    serde_json::from_value(state).map_err(Error::internal)?;
                match self
                    .webauthn()?
                    .finish_passkey_authentication(credential, &state)
                {
                    Ok(result) => Ok(Some(Checked::Passkey {
                        result: Box::new(result),
                    })),
                    Err(e) => {
                        tracing::warn!(error = %e, "passkey assertion refused");
                        Ok(None)
                    }
                }
            }
            SecondFactor::Totp(code) => {
                let stored: Option<Vec<u8>> = {
                    let mut tx = user_tx(&self.pool, user_id).await?;
                    sqlx::query_scalar(
                        "SELECT secret_encrypted FROM user_totp
                         WHERE user_id = $1 AND confirmed_at IS NOT NULL",
                    )
                    .bind(user_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(db_err)?
                };
                let Some(secret) = stored else {
                    return Ok(None);
                };
                let plain = self.decrypt_totp(user_id, &secret).await?;
                Ok(match_step(&plain, code)?.map(|step| Checked::Totp { secret, step }))
            }
            SecondFactor::RecoveryCode(code) => Ok(Some(Checked::RecoveryCode {
                hash: recovery_code_hash(code),
            })),
        }
    }

    /// Record a wrong second factor and return the error for it.
    pub(crate) async fn mfa_failed(
        &self,
        user_id: Uuid,
        method: MfaMethod,
        meta: &ClientMeta,
    ) -> Error {
        let entry = with_meta(
            meta.audit(ActorType::Anonymous, None, "auth.mfa_failed")
                .resource("user", Some(&user_ref(user_id))),
            "method",
            method.as_str().into(),
        );
        match audit::insert(&self.pool, &entry).await {
            Ok(_) => ErrorCode::MfaInvalid.into(),
            Err(e) => storage_err(e),
        }
    }

    /// Charge one guess of a code. Passkey proofs are not charged, so that somebody who knows the
    /// password cannot keep the owner out by entering wrong codes.
    pub(crate) async fn charge_factor(
        &self,
        user_id: Uuid,
        factor: &SecondFactor,
    ) -> Result<Option<throttle::Charged>, Error> {
        if factor.method() == MfaMethod::Passkey {
            return Ok(None);
        }
        throttle::charge(&self.pool, &[Subject::mfa(user_id)])
            .await
            .map(Some)
    }

    async fn decrypt_totp(
        &self,
        user_id: Uuid,
        secret: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let kms = self
            .kms
            .as_deref()
            .ok_or_else(|| Error::internal("authenticator secrets need the master key"))?;
        let key_id = key_id_of(secret).map_err(Error::internal)?;
        let mut tx = platform_tx(&self.pool, PlatformAccess::UserSecret).await?;
        let key = encryption_keys::load(&mut tx, kms, key_id).await?;
        tx.commit().await?;
        key.decrypt(&totp_field(user_id), secret)
            .map_err(Error::internal)
    }

    /// Lock the account and the session until commit. Fails if either ended meanwhile.
    pub(crate) async fn begin_change(&self, session: &AuthSession) -> Result<UserTx, Error> {
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        let active: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM users WHERE id = $1 AND status = 'active' FOR UPDATE",
        )
        .bind(session.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if active.is_none() {
            return Err(ErrorCode::SessionExpired.into());
        }
        sessions::lock_live(&mut tx, session.id).await?;
        Ok(tx)
    }

    /// Finish a change of second factors: end the other sessions and pending ceremonies, and
    /// note what this session has proven.
    async fn finish_change(
        &self,
        mut tx: UserTx,
        session: &AuthSession,
        method: Option<MfaMethod>,
        notice: Notice,
        entry: audit::NewAuditEntry,
    ) -> Result<(), Error> {
        sqlx::query("DELETE FROM auth_challenges WHERE user_id = $1")
            .bind(session.user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("UPDATE user_sessions SET mfa_method = $3 WHERE id = $1 AND user_id = $2")
            .bind(session.id)
            .bind(session.user_id)
            .bind(method.map(MfaMethod::as_str))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let revoked = sessions::revoke_others(&mut tx, session.id, "mfa_changed").await?;
        self.notify(&mut tx, session.user_id, notice, Some(session.id))
            .await?;
        let entry = with_meta(entry, "revoked_sessions", revoked.into());
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }

    /// Store a ceremony of a signed-in person, replacing an unfinished one.
    async fn store_ceremony(
        &self,
        tx: &mut UserTx,
        session: &AuthSession,
        purpose: &'static str,
        state: serde_json::Value,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO auth_challenges (id, user_id, session_id, purpose, state, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (session_id, purpose) DO UPDATE
             SET state = excluded.state, expires_at = excluded.expires_at, created_at = now()",
        )
        .bind(new_uuid())
        .bind(session.user_id)
        .bind(session.id)
        .bind(purpose)
        .bind(state)
        .bind(OffsetDateTime::now_utc() + CHALLENGE_TTL)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub(crate) async fn ceremony(
        &self,
        session: &AuthSession,
        purpose: &'static str,
    ) -> Result<serde_json::Value, Error> {
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        let state: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT state FROM auth_challenges
             WHERE session_id = $1 AND user_id = $2 AND purpose = $3 AND expires_at > now()",
        )
        .bind(session.id)
        .bind(session.user_id)
        .bind(purpose)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        state.ok_or_else(|| ErrorCode::MfaExpired.into())
    }

    /// Use up a ceremony. `false` when a parallel request was faster or a newer one replaced it.
    pub(crate) async fn take_ceremony(
        tx: &mut UserTx,
        session: &AuthSession,
        purpose: &'static str,
        state: &serde_json::Value,
    ) -> Result<bool, Error> {
        Ok(sqlx::query(
            "DELETE FROM auth_challenges
             WHERE session_id = $1 AND user_id = $2 AND purpose = $3 AND state = $4",
        )
        .bind(session.id)
        .bind(session.user_id)
        .bind(purpose)
        .bind(state)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?
        .rows_affected()
            == 1)
    }

    /// Passkey prompt that unlocks sensitive actions.
    pub async fn step_up_options(
        &self,
        session: &AuthSession,
    ) -> Result<RequestChallengeResponse, Error> {
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        let (options, state) = self.start_assertion(&mut tx, session.user_id).await?;
        self.store_ceremony(&mut tx, session, "step_up", state)
            .await?;
        tx.commit().await?;
        Ok(options)
    }

    pub async fn start_passkey(
        &self,
        session: &AuthSession,
    ) -> Result<CreationChallengeResponse, Error> {
        let webauthn = self.webauthn()?;
        let mut tx = user_tx(&self.pool, session.user_id).await?;
        let existing = load_passkeys(&mut tx, session.user_id).await?;
        let exclude = existing.iter().map(|p| p.cred_id().clone()).collect();
        let (options, state) = webauthn
            .start_passkey_registration(
                session.user_id,
                &session.email,
                &session.name,
                Some(exclude),
            )
            .map_err(Error::internal)?;
        let state = serde_json::to_value(state).map_err(Error::internal)?;
        self.store_ceremony(&mut tx, session, "passkey_registration", state)
            .await?;
        tx.commit().await?;
        Ok(options)
    }

    /// Register the passkey. Returns recovery codes when this is the first second factor.
    pub async fn finish_passkey(
        &self,
        session: &AuthSession,
        credential: &RegisterPublicKeyCredential,
        name: Option<&str>,
        meta: &ClientMeta,
    ) -> Result<(PasskeyRow, Option<Vec<String>>), Error> {
        const PURPOSE: &str = "passkey_registration";
        let name = match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(n) if n.chars().count() > MAX_PASSKEY_NAME || n.chars().any(char::is_control) => {
                return Err(Error::validation(json!({ "name": "invalid" })));
            }
            Some(n) => n.to_owned(),
            None => device::label(meta.user_agent.as_deref()),
        };
        let stored = self.ceremony(session, PURPOSE).await?;
        let state: PasskeyRegistration =
            serde_json::from_value(stored.clone()).map_err(Error::internal)?;
        let passkey = self
            .webauthn()?
            .finish_passkey_registration(credential, &state)
            .map_err(|e| {
                tracing::warn!(error = %e, "passkey registration refused");
                Error::new(ErrorCode::MfaInvalid)
            })?;

        let mut tx = self.begin_change(session).await?;
        if !Self::take_ceremony(&mut tx, session, PURPOSE, &stored).await? {
            return Err(ErrorCode::MfaExpired.into());
        }
        let before = factors(&mut tx, session.user_id).await?;
        if before.passkeys >= MAX_PASSKEYS {
            return Err(conflict("too_many_passkeys"));
        }
        let row: PasskeyRow = sqlx::query_as(
            "INSERT INTO passkeys (id, user_id, credential_id, credential, name)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, name, created_at, last_used_at",
        )
        .bind(new_uuid())
        .bind(session.user_id)
        .bind(passkey.cred_id().as_slice())
        .bind(serde_json::to_value(&passkey).map_err(Error::internal)?)
        .bind(name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                conflict("passkey_exists")
            } else {
                db_err(e)
            }
        })?;
        let codes = if before.enrolled() {
            None
        } else {
            Some(replace_recovery_codes(&mut tx).await?)
        };
        let entry = meta
            .user_audit(session.user_id, "auth.passkey_added")
            .resource("passkey", Some(&passkey_ref(row.id)));
        self.finish_change(
            tx,
            session,
            Some(MfaMethod::Passkey),
            Notice::PasskeyAdded,
            entry,
        )
        .await?;
        Ok((row, codes))
    }

    pub async fn remove_passkey(
        &self,
        session: &AuthSession,
        id: Uuid,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let mut tx = self.begin_change(session).await?;
        let n = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(session.user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if n == 0 {
            return Err(ErrorCode::NotFound.into());
        }
        let left = factors(&mut tx, session.user_id).await?;
        if left.platform && left.passkeys == 0 {
            // Rolled back with the transaction.
            return Err(conflict("last_passkey"));
        }
        let entry = meta
            .user_audit(session.user_id, "auth.passkey_removed")
            .resource("passkey", Some(&passkey_ref(id)));
        self.after_removal(tx, session, left, Notice::PasskeyRemoved, entry)
            .await
    }

    pub async fn disable_totp(
        &self,
        session: &AuthSession,
        meta: &ClientMeta,
    ) -> Result<(), Error> {
        let mut tx = self.begin_change(session).await?;
        let n =
            sqlx::query("DELETE FROM user_totp WHERE user_id = $1 AND confirmed_at IS NOT NULL")
                .bind(session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?
                .rows_affected();
        if n == 0 {
            return Err(ErrorCode::NotFound.into());
        }
        let left = factors(&mut tx, session.user_id).await?;
        let entry = meta.user_audit(session.user_id, "auth.totp_disabled");
        self.after_removal(tx, session, left, Notice::TotpDisabled, entry)
            .await
    }

    async fn after_removal(
        &self,
        mut tx: UserTx,
        session: &AuthSession,
        left: Factors,
        notice: Notice,
        entry: audit::NewAuditEntry,
    ) -> Result<(), Error> {
        if !left.enrolled() {
            sqlx::query("DELETE FROM user_recovery_codes WHERE user_id = $1")
                .bind(session.user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        let method = match session.mfa_method {
            _ if !left.enrolled() => None,
            Some(MfaMethod::Passkey) if left.passkeys == 0 => Some(MfaMethod::Totp),
            other => other,
        };
        self.finish_change(tx, session, method, notice, entry).await
    }

    /// Start enrolling an authenticator app. Replaces an unconfirmed attempt.
    pub async fn start_totp(&self, session: &AuthSession) -> Result<TotpEnrollment, Error> {
        if session.platform.is_some() {
            return Err(unavailable("platform_roles_need_a_passkey"));
        }
        let kms = self
            .kms
            .as_deref()
            .ok_or_else(|| unavailable("master_key_missing"))?;
        let mut tx = platform_tx(&self.pool, PlatformAccess::UserSecret).await?;
        let key = encryption_keys::get_or_create_active(&mut tx, kms, None, PURPOSE_DATA).await?;
        tx.commit().await?;

        let mut secret = Zeroizing::new([0u8; 20]);
        rand::fill(secret.as_mut_slice());
        let encrypted = key
            .encrypt(&totp_field(session.user_id), secret.as_slice())
            .map_err(Error::internal)?;
        let mut tx = self.begin_change(session).await?;
        let n = sqlx::query(
            "INSERT INTO user_totp (user_id, secret_encrypted) VALUES ($1, $2)
             ON CONFLICT (user_id) DO UPDATE
             SET secret_encrypted = excluded.secret_encrypted, created_at = now(),
                 last_used_step = NULL
             WHERE user_totp.confirmed_at IS NULL",
        )
        .bind(session.user_id)
        .bind(encrypted)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 0 {
            return Err(conflict("totp_enabled"));
        }
        tx.commit().await?;

        let base32 = Zeroizing::new(totp(secret.as_slice())?.secret().to_base32());
        let account: String =
            url::form_urlencoded::byte_serialize(session.email.as_bytes()).collect();
        let url = Zeroizing::new(format!(
            "otpauth://totp/{ISSUER}:{account}?secret={}&issuer={ISSUER}",
            base32.as_str()
        ));
        Ok(TotpEnrollment {
            secret: base32,
            url,
        })
    }

    /// Finish the enrolment with a first code. Returns recovery codes when this is the first
    /// second factor.
    pub async fn confirm_totp(
        &self,
        session: &AuthSession,
        code: &str,
        meta: &ClientMeta,
    ) -> Result<Option<Vec<String>>, Error> {
        let charged = throttle::charge(&self.pool, &[Subject::mfa(session.user_id)]).await?;
        let pending: Option<Vec<u8>> = {
            let mut tx = user_tx(&self.pool, session.user_id).await?;
            sqlx::query_scalar(
                "SELECT secret_encrypted FROM user_totp
                 WHERE user_id = $1 AND confirmed_at IS NULL
                   AND created_at > now() - interval '1 hour'",
            )
            .bind(session.user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
        };
        let secret = pending.ok_or(ErrorCode::MfaExpired)?;
        let plain = self.decrypt_totp(session.user_id, &secret).await?;
        let Some(step) = match_step(&plain, code)? else {
            return Err(self
                .mfa_failed(session.user_id, MfaMethod::Totp, meta)
                .await);
        };
        throttle::refund(&self.pool, charged).await?;

        let mut tx = self.begin_change(session).await?;
        let before = factors(&mut tx, session.user_id).await?;
        let n = sqlx::query(
            "UPDATE user_totp SET confirmed_at = now(), last_used_step = $3
             WHERE user_id = $1 AND secret_encrypted = $2 AND confirmed_at IS NULL",
        )
        .bind(session.user_id)
        .bind(&secret)
        .bind(step)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        if n == 0 {
            return Err(ErrorCode::MfaExpired.into());
        }
        let codes = if before.enrolled() {
            None
        } else {
            Some(replace_recovery_codes(&mut tx).await?)
        };
        let method = match session.mfa_method {
            Some(MfaMethod::Passkey) => MfaMethod::Passkey,
            _ => MfaMethod::Totp,
        };
        let entry = meta.user_audit(session.user_id, "auth.totp_enabled");
        self.finish_change(tx, session, Some(method), Notice::TotpEnabled, entry)
            .await?;
        Ok(codes)
    }

    /// Replace the recovery codes, for example after losing the printout.
    pub async fn regenerate_recovery_codes(
        &self,
        session: &AuthSession,
        meta: &ClientMeta,
    ) -> Result<Vec<String>, Error> {
        let mut tx = self.begin_change(session).await?;
        if !factors(&mut tx, session.user_id).await?.enrolled() {
            return Err(conflict("no_second_factor"));
        }
        let codes = replace_recovery_codes(&mut tx).await?;
        self.notify(
            &mut tx,
            session.user_id,
            Notice::RecoveryCodesReplaced,
            Some(session.id),
        )
        .await?;
        let entry = meta.user_audit(session.user_id, "auth.recovery_codes_replaced");
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await?;
        Ok(codes)
    }

    /// Host command for a person who lost every factor: remove them all and end all sessions.
    /// The password stays. `NOT_FOUND` when there is no such account.
    pub async fn operator_reset_mfa(&self, email: &str) -> Result<(), Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::OperatorCommand).await?;
        let user_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1 FOR UPDATE")
            .bind(email.trim().to_lowercase())
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .ok_or(ErrorCode::NotFound)?;
        for statement in [
            "DELETE FROM passkeys WHERE user_id = $1",
            "DELETE FROM user_totp WHERE user_id = $1",
            "DELETE FROM user_recovery_codes WHERE user_id = $1",
            "DELETE FROM auth_challenges WHERE user_id = $1",
            "UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'operator_reset'
             WHERE user_id = $1 AND revoked_at IS NULL",
        ] {
            sqlx::query(statement)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        self.notify(&mut tx, user_id, Notice::MfaReset, None)
            .await?;
        let entry = ClientMeta::default()
            .audit(ActorType::System, None, "auth.mfa_reset_by_operator")
            .resource("user", Some(&user_ref(user_id)));
        audit::insert(&mut *tx, &entry).await.map_err(storage_err)?;
        tx.commit().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_are_unique_and_forgiving() {
        let code = new_recovery_code();
        assert_eq!(code.len(), 19);
        assert_ne!(code, new_recovery_code());
        let sloppy = format!(" {} ", code.to_lowercase().replace('-', " "));
        assert_eq!(recovery_code_hash(&code), recovery_code_hash(&sloppy));
        assert_eq!(recovery_code_hash("O0Il"), recovery_code_hash("0011"));
        assert_ne!(recovery_code_hash(&code), recovery_code_hash(""));
    }

    /// RFC 6238, appendix B (last six digits, SHA-1).
    #[test]
    fn totp_follows_the_rfc() {
        let t = totp(b"12345678901234567890").unwrap();
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(t.check(code, time), Some(time / 30));
            // One step late is accepted and still counts as the original step.
            assert_eq!(t.check(code, time + 30), Some(time / 30));
            assert_eq!(t.check(code, time + 61), None);
        }
    }

    #[test]
    fn codes_must_have_six_digits() {
        for bad in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦"] {
            assert_eq!(match_step(b"12345678901234567890", bad).unwrap(), None);
        }
    }

    #[test]
    fn platform_staff_with_a_passkey_cannot_fall_back_to_totp() {
        let f = |passkeys, totp, platform| Factors {
            passkeys,
            totp,
            recovery_codes_left: 1,
            platform,
        };
        use MfaMethod::{Passkey, RecoveryCode, Totp};
        assert_eq!(f(1, true, false).methods(), [Passkey, Totp, RecoveryCode]);
        assert_eq!(f(1, true, true).methods(), [Passkey, RecoveryCode]);
        assert_eq!(f(0, true, true).methods(), [Totp, RecoveryCode]);
        assert_eq!(f(0, false, false).methods(), []);
    }
}
