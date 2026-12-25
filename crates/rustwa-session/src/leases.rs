//! Leases: at most one worker holds the connection of a session.
//!
//! Every write of a worker goes through [`fenced`], which locks the session row and checks owner
//! and epoch. A worker that lost its lease therefore cannot change anything, however late it
//! notices.

use std::time::Duration;

use rustwa_core::{Error, IdPrefix, PrefixedId, SecretBytes};
use rustwa_crypto::KeyManagementProvider;
use rustwa_messaging::queue::{self, Next};
use rustwa_observability::names;
use rustwa_provider::{
    AccountIdentity, DeliveryUpdate, InboundMessage, PairingData, PhoneNumber, ProviderError,
    ProviderType, SendOutcome,
};
use rustwa_storage::PgPool;
use rustwa_storage::audit::{self, ActorType, NewAuditEntry};
use rustwa_tenancy::{PlatformAccess, TenantContext, TenantTx, db_err, platform_tx, tenant_tx};
use uuid::Uuid;

use crate::accounts::{self, AccountStatus, provider_type};
use crate::sessions::{self, SessionStatus};

/// A session that this worker holds, and the command it has to carry out.
#[derive(Debug, Clone)]
pub(crate) struct Claim {
    pub ctx: TenantContext,
    pub session_id: Uuid,
    pub owner: String,
    pub epoch: i64,
    pub generation: i64,
    pub provider_type: ProviderType,
    /// `false`: a worker disappeared while it was stopping the session. Only tidy up.
    pub wanted: bool,
    pub tenant_active: bool,
}

/// Take the lease of up to `limit` sessions that need a worker: those that are due for a
/// connection, and those whose worker disappeared.
pub(crate) async fn claim(
    pool: &PgPool,
    owner: &str,
    providers: &[&str],
    limit: i64,
    ttl: Duration,
) -> Result<Vec<Claim>, Error> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        lease_epoch: i64,
        generation: i64,
        provider_type: String,
        wanted: bool,
        tenant_active: bool,
    }
    let mut tx = platform_tx(pool, PlatformAccess::SessionLease).await?;
    let rows: Vec<Row> = sqlx::query_as(
        "WITH due AS (
             SELECT s.id, t.status = 'active' AS tenant_active
             FROM sessions s JOIN tenants t ON t.id = s.tenant_id
             WHERE s.deleted_at IS NULL AND s.provider_type = ANY($2)
               AND (s.lease_owner IS NOT NULL AND s.lease_expires_at <= now()
                    OR s.lease_owner IS NULL AND s.desired_state = 'running'
                       AND t.status = 'active'
                       AND (s.next_retry_at IS NULL OR s.next_retry_at <= now()))
             ORDER BY s.next_retry_at NULLS FIRST, s.id
             LIMIT $3
             FOR UPDATE OF s SKIP LOCKED
         )
         UPDATE sessions s
         SET lease_owner = $1, lease_expires_at = now() + make_interval(secs => $4),
             lease_epoch = s.lease_epoch + 1
         FROM due WHERE s.id = due.id
         RETURNING s.id, s.lease_epoch, s.generation, s.provider_type,
                   s.desired_state = 'running' AS wanted, due.tenant_active",
    )
    .bind(owner)
    .bind(providers)
    .bind(limit)
    .bind(ttl.as_secs_f64())
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    let mut claims = Vec::with_capacity(rows.len());
    for row in rows {
        let ctx = TenantContext::for_session_lease(&mut tx, row.id, owner, row.lease_epoch)
            .await?
            .ok_or_else(|| Error::internal("lease vanished inside its own transaction"))?;
        claims.push(Claim {
            ctx,
            session_id: row.id,
            owner: owner.to_owned(),
            epoch: row.lease_epoch,
            generation: row.generation,
            provider_type: provider_type(&row.provider_type)?,
            wanted: row.wanted,
            tenant_active: row.tenant_active,
        });
    }
    tx.commit().await?;
    Ok(claims)
}

/// What the API wants, as seen when the lease was renewed.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub(crate) struct Orders {
    pub wanted: bool,
    pub generation: i64,
    pub logout_requested: bool,
    pub tenant_active: bool,
}

/// Extend the lease. `None` when it belongs to somebody else by now.
pub(crate) async fn renew(
    pool: &PgPool,
    claim: &Claim,
    ttl: Duration,
) -> Result<Option<Orders>, Error> {
    let mut tx = tenant_tx(pool, &claim.ctx).await?;
    let orders: Option<Orders> = sqlx::query_as(
        "UPDATE sessions s
         SET lease_expires_at = clock_timestamp() + make_interval(secs => $5)
         FROM tenants t
         WHERE s.tenant_id = $1 AND s.id = $2 AND s.lease_owner = $3 AND s.lease_epoch = $4
           AND t.id = s.tenant_id
         RETURNING s.desired_state = 'running' AS wanted, s.generation, s.logout_requested,
                   t.status = 'active' AS tenant_active",
    )
    .bind(claim.ctx.tenant_id())
    .bind(claim.session_id)
    .bind(&claim.owner)
    .bind(claim.epoch)
    .bind(ttl.as_secs_f64())
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await?;
    Ok(orders)
}

/// The session row as locked by [`fenced`].
#[derive(Debug, sqlx::FromRow)]
struct Held {
    status: String,
    wanted: bool,
    generation: i64,
    logout_requested: bool,
    has_reference: bool,
    retry_count: i32,
}

/// Transaction in which the session row is locked and the lease is known to be ours. `None` when
/// it is not.
async fn fenced(pool: &PgPool, claim: &Claim) -> Result<Option<(TenantTx, Held)>, Error> {
    let mut tx = tenant_tx(pool, &claim.ctx).await?;
    let held: Option<Held> = sqlx::query_as(
        "SELECT status, desired_state = 'running' AS wanted, generation, logout_requested,
                encrypted_session_reference IS NOT NULL AS has_reference, retry_count
         FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND lease_owner = $3 AND lease_epoch = $4
         FOR UPDATE",
    )
    .bind(claim.ctx.tenant_id())
    .bind(claim.session_id)
    .bind(&claim.owner)
    .bind(claim.epoch)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;
    Ok(held.map(|held| (tx, held)))
}

/// Everything needed to open the connection.
pub(crate) struct Opening {
    pub account_active: bool,
    pub account_credentials: Option<SecretBytes>,
    pub reference: Option<SecretBytes>,
    /// Phone that will type a pairing code. `None` = QR code.
    pub code_for: Option<PhoneNumber>,
}

/// Start an attempt: enter the matching state and decrypt what is needed. `None` when the lease
/// is lost.
pub(crate) async fn begin(
    pool: &PgPool,
    kms: &dyn KeyManagementProvider,
    claim: &Claim,
) -> Result<Option<Opening>, Error> {
    use SessionStatus as S;
    let Some((mut tx, held)) = fenced(pool, claim).await? else {
        return Ok(None);
    };
    let id = claim.session_id;
    // Whoever was sending before is gone.
    queue::interrupt(&mut tx, id).await?;
    let session = sessions::get(&mut tx, id).await?;
    let resuming = held.has_reference && session.status.can_become(S::Reconnecting)
        || session.status == S::Reconnecting;
    let status = if resuming {
        S::Reconnecting
    } else {
        S::Initializing
    };
    if held.wanted {
        sessions::transition(&mut tx, id, status).await?;
    }
    let account = accounts::get(&mut tx, session.provider_account_id).await?;
    let code_for: Option<String> = sqlx::query_scalar(
        "SELECT CASE WHEN pairing_method = 'code' THEN pairing_phone END
         FROM sessions WHERE tenant_id = $1 AND id = $2",
    )
    .bind(claim.ctx.tenant_id())
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    let opening = Opening {
        account_active: account.status == AccountStatus::Active,
        account_credentials: accounts::load_credentials(&mut tx, kms, account.id).await?,
        reference: sessions::load_reference(&mut tx, kms, id).await?,
        code_for: code_for.map(|p| p.parse()).transpose()?,
    };
    tx.commit().await?;
    Ok(Some(opening))
}

/// Something that happened on the connection and has to be stored.
#[derive(Debug)]
pub(crate) enum Change {
    Status(SessionStatus),
    Pairing(PairingData),
    Paired(AccountIdentity),
    Credentials(SecretBytes),
    /// With what became of its file, when it has one.
    Received(InboundMessage, Option<queue::ReceivedMedia>),
}

/// Store a change. Returns `false` when the lease is lost.
pub(crate) async fn apply(
    pool: &PgPool,
    kms: &dyn KeyManagementProvider,
    claim: &Claim,
    change: &Change,
) -> Result<bool, Error> {
    let Some((mut tx, held)) = fenced(pool, claim).await? else {
        return Ok(false);
    };
    let id = claim.session_id;
    let current = held.wanted && held.generation == claim.generation;
    match change {
        // A newer command decides about the status; the worker is about to learn of it.
        Change::Status(_) | Change::Pairing(_) if !current => return Ok(true),
        Change::Status(status) => {
            if *status == SessionStatus::Connected {
                sqlx::query(
                    "UPDATE sessions SET last_error_code = NULL, last_error_reason = NULL
                     WHERE tenant_id = $1 AND id = $2",
                )
                .bind(claim.ctx.tenant_id())
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            }
            let from = sessions::get(&mut tx, id).await?.status;
            if from != *status && !from.can_become(*status) {
                tracing::warn!(session_id = %id, from = from.as_str(), to = status.as_str(),
                    "provider reported a status that does not fit; ignored");
                return Ok(true);
            }
            sessions::transition(&mut tx, id, *status).await?;
        }
        Change::Pairing(data) => sessions::store_pairing(&mut tx, kms, id, data).await?,
        Change::Credentials(secret) => {
            sessions::replace_reference(&mut tx, kms, id, Some(secret)).await?;
        }
        Change::Received(message, media) => {
            if queue::receive(&mut tx, id, message, *media).await? {
                metrics::counter!(names::MESSAGES_RECEIVED_TOTAL).increment(1);
            } else if let Some(Ok(copy)) = media {
                // The message came a second time, and its file was stored again.
                rustwa_media::files::delete(&mut tx, *copy).await?;
            }
        }
        Change::Paired(identity) => {
            sqlx::query(
                "UPDATE sessions
                 SET phone_number = COALESCE($3, phone_number), pairing_method = 'qr',
                     pairing_phone = NULL, pairing_kind = NULL, encrypted_pairing = NULL,
                     pairing_key_id = NULL, pairing_expires_at = NULL, updated_at = now()
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(claim.ctx.tenant_id())
            .bind(id)
            .bind(identity.phone.as_ref().map(PhoneNumber::as_str))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            audit(&mut tx, claim, "session.paired").await?;
        }
    }
    tx.commit().await?;
    Ok(true)
}

/// Take the next message to send. After a failed call, `release` names the messages that are
/// really being sent: others were taken without the sender knowing. `None` when the lease is
/// lost.
pub(crate) async fn next_message(
    pool: &PgPool,
    claim: &Claim,
    allow_bulk: bool,
    release: Option<&[Uuid]>,
) -> Result<Option<Next>, Error> {
    let Some((mut tx, held)) = fenced(pool, claim).await? else {
        return Ok(None);
    };
    // The connection is about to be closed.
    if !held.wanted || held.generation != claim.generation {
        return Ok(Some(Next::Idle(None)));
    }
    if let Some(in_flight) = release {
        queue::release(&mut tx, claim.session_id, in_flight).await?;
    }
    let next = queue::next(&mut tx, claim.session_id, allow_bulk).await?;
    tx.commit().await?;
    Ok(Some(next))
}

/// Store the outcome of a send. Returns `false` when the lease is lost.
pub(crate) async fn record_send(
    pool: &PgPool,
    claim: &Claim,
    id: Uuid,
    attempt: i32,
    outcome: &SendOutcome,
    policy: &rustwa_messaging::RetryPolicy,
    early: impl Fn() -> Vec<DeliveryUpdate>,
) -> Result<bool, Error> {
    let Some((mut tx, _)) = fenced(pool, claim).await? else {
        return Ok(false);
    };
    queue::record(&mut tx, claim.session_id, id, attempt, outcome, policy).await?;
    // Asked for under the lock: a report that comes after this waits for the commit and then
    // finds the outcome. In the same transaction, or a worker that dies in between loses them.
    for update in early() {
        queue::apply_update(&mut tx, claim.session_id, &update).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Store a delivery report. `Some(false)` when it has to wait for the outcome of a send, `None`
/// when the lease is lost.
pub(crate) async fn apply_delivery(
    pool: &PgPool,
    claim: &Claim,
    update: &DeliveryUpdate,
) -> Result<Option<bool>, Error> {
    let Some((mut tx, _)) = fenced(pool, claim).await? else {
        return Ok(None);
    };
    let applied = queue::apply_update(&mut tx, claim.session_id, update).await?;
    tx.commit().await?;
    Ok(Some(applied))
}

async fn audit(tx: &mut TenantTx, claim: &Claim, action: &str) -> Result<(), Error> {
    let mut entry = NewAuditEntry::new(ActorType::System, action);
    entry.tenant_id = Some(claim.ctx.tenant_id());
    let id = PrefixedId::from_uuid(IdPrefix::Session, claim.session_id).to_string();
    audit::insert(&mut **tx, &entry.resource("session", Some(&id))).await?;
    Ok(())
}

/// Why an attempt failed: a stable code and a static reason, both safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fault {
    pub code: &'static str,
    pub reason: Option<&'static str>,
}

impl Fault {
    pub const fn new(code: &'static str, reason: Option<&'static str>) -> Self {
        Self { code, reason }
    }
}

impl From<&ProviderError> for Fault {
    fn from(err: &ProviderError) -> Self {
        Self::new(err.code().error_code().as_str(), err.reason())
    }
}

/// How an attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Closed by this worker, because of a command or because it shuts down. `logout` is the
    /// result of unlinking the phone, when that was asked for.
    Closed { logout: Option<Result<(), Fault>> },
    /// Not connected for a reason that may pass. `stable` when the connection had worked for a
    /// while, so that this counts as the first failure.
    Failed {
        fault: Fault,
        stable: bool,
        /// Not before this time, whatever the backoff says.
        at_least: Option<Duration>,
    },
    /// Not connected because somebody turned something off. Does not count as a failure.
    Paused { fault: Fault, retry: Duration },
    /// Trying again is pointless until a person acts.
    Ended {
        status: SessionStatus,
        fault: Fault,
        /// The credentials are void.
        forget: bool,
    },
}

/// When to try again, and when to give up.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub backoff: rustwa_jobs::BackoffPolicy,
    /// Failures in a row after which the session becomes `FAILED`.
    pub max_attempts: i32,
}

/// Record how the attempt ended and give the lease back. A command that arrived in the meantime
/// wins over the outcome. Returns `false` when the lease is lost.
pub(crate) async fn finish(
    pool: &PgPool,
    kms: &dyn KeyManagementProvider,
    claim: &Claim,
    outcome: &Outcome,
    policy: &RetryPolicy,
) -> Result<bool, Error> {
    use SessionStatus as S;
    let Some((mut tx, held)) = fenced(pool, claim).await? else {
        return Ok(false);
    };
    let id = claim.session_id;
    queue::interrupt(&mut tx, id).await?;
    let superseded = held.generation != claim.generation;
    let forget = matches!(
        outcome,
        Outcome::Ended { forget: true, .. }
            | Outcome::Closed {
                logout: Some(Ok(()))
            }
    ) && held.has_reference;
    if forget {
        sessions::replace_reference(&mut tx, kms, id, None).await?;
    }

    let mut wanted = held.wanted;
    let mut fault = None;
    let mut retry_count = 0;
    let mut delay = None;
    let status = if !held.wanted {
        fault = match outcome {
            Outcome::Closed {
                logout: Some(Err(fault)),
            } => Some(*fault),
            _ if held.logout_requested && held.has_reference && !forget => {
                Some(Fault::new("RESULT_UNKNOWN", Some("logout_unconfirmed")))
            }
            _ => None,
        };
        S::Stopped
    } else {
        match outcome {
            Outcome::Ended {
                status, fault: f, ..
            } => {
                wanted = superseded;
                fault = (!superseded).then_some(*f);
                *status
            }
            _ if superseded => S::Disconnected,
            Outcome::Closed { .. } => {
                retry_count = held.retry_count;
                S::Disconnected
            }
            Outcome::Paused { fault: f, retry } => {
                retry_count = held.retry_count;
                fault = Some(*f);
                delay = Some(*retry);
                S::Disconnected
            }
            Outcome::Failed {
                fault: f,
                stable,
                at_least,
            } => {
                fault = Some(*f);
                retry_count = if *stable { 1 } else { held.retry_count + 1 };
                if retry_count >= policy.max_attempts {
                    wanted = false;
                    S::Failed
                } else {
                    let backoff = policy.backoff.delay(retry_count.unsigned_abs());
                    delay = Some(backoff.max(at_least.unwrap_or_default()));
                    S::Disconnected
                }
            }
        }
    };
    sqlx::query(
        "UPDATE sessions
         SET desired_state = CASE WHEN $3 THEN 'running' ELSE 'stopped' END,
             logout_requested = false,
             last_error_code = $4, last_error_reason = $5, retry_count = $6,
             next_retry_at = clock_timestamp() + make_interval(secs => $7),
             pairing_method = CASE WHEN $3 THEN pairing_method ELSE 'qr' END,
             pairing_phone = CASE WHEN $3 THEN pairing_phone END,
             lease_owner = NULL, lease_expires_at = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(claim.ctx.tenant_id())
    .bind(id)
    .bind(wanted)
    .bind(fault.map(|f| f.code))
    .bind(fault.and_then(|f| f.reason))
    .bind(retry_count)
    .bind(delay.map(|d| d.as_secs_f64()))
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    // An attempt that ended before it began has nothing to report.
    let from = S::ALL.iter().find(|s| s.as_str() == held.status);
    if from.is_some_and(|from| from.can_become(status)) {
        sessions::transition(&mut tx, id, status).await?;
    }
    if wanted && delay.is_none() {
        sessions::notify(&mut tx, id).await?;
    }
    if forget {
        audit(&mut tx, claim, "session.logged_out").await?;
    }
    tx.commit().await?;
    Ok(true)
}
