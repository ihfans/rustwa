//! WhatsApp sessions: one linked number each.

use rustwa_core::{Error, ErrorCode, SecretBytes, new_uuid};
use rustwa_crypto::KeyManagementProvider;
use rustwa_events::EventType;
use rustwa_provider::{PairingData, PairingKind, PhoneNumber, ProviderType};
use rustwa_tenancy::{Page, TenantTx, db_err};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::accounts::provider_type;
use crate::secret::SecretColumn;
use crate::{conflict, invalid};

const REFERENCE: SecretColumn = SecretColumn {
    table: "sessions",
    column: "encrypted_session_reference",
    key_column: "session_reference_key_id",
    max_bytes: 512 * 1024,
};

const PAIRING: SecretColumn = SecretColumn {
    table: "sessions",
    column: "encrypted_pairing",
    key_column: "pairing_key_id",
    max_bytes: 8 * 1024,
};
/// Longest time pairing data is offered, whatever the provider says.
const MAX_PAIRING_SECONDS: u64 = 300;

/// `LISTEN/NOTIFY` channel that wakes the supervisor; the payload is the session ID.
pub const NOTIFY_CHANNEL: &str = "rustwa_sessions";

macro_rules! statuses {
    ($($(#[$meta:meta])* $variant:ident => $name:literal,)*) => {
        /// Lifecycle state of a session.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum SessionStatus {
            $($(#[$meta])* $variant,)*
        }

        impl SessionStatus {
            pub const ALL: &'static [SessionStatus] = &[$(SessionStatus::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self {
                    $(SessionStatus::$variant => $name,)*
                }
            }
        }
    };
}

statuses! {
    Created => "CREATED",
    Initializing => "INITIALIZING",
    WaitingForPairing => "WAITING_FOR_PAIRING",
    Connecting => "CONNECTING",
    Connected => "CONNECTED",
    Disconnected => "DISCONNECTED",
    Reconnecting => "RECONNECTING",
    AuthenticationRequired => "AUTHENTICATION_REQUIRED",
    Degraded => "DEGRADED",
    Failed => "FAILED",
    BannedOrLoggedOut => "BANNED_OR_LOGGED_OUT",
    Stopping => "STOPPING",
    Stopped => "STOPPED",
}

impl SessionStatus {
    fn parse(raw: &str) -> Result<Self, Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| s.as_str() == raw)
            .ok_or_else(|| Error::internal("unknown session status in database"))
    }

    /// Whether a session may go from this state to `next`. Staying is not a transition.
    pub fn can_become(self, next: Self) -> bool {
        use SessionStatus as S;
        if self == next {
            return false;
        }
        // An attempt to connect is under way or has succeeded.
        let active = matches!(
            self,
            S::Initializing
                | S::WaitingForPairing
                | S::Connecting
                | S::Connected
                | S::Reconnecting
                | S::Degraded
        );
        match next {
            S::Created => false,
            // A new attempt, or a request to stop, may follow anything.
            S::Initializing | S::Stopping | S::Stopped => true,
            S::Reconnecting => active || self == S::Disconnected,
            S::WaitingForPairing => {
                matches!(self, S::Initializing | S::Connecting | S::Reconnecting)
            }
            S::Connecting => matches!(
                self,
                S::Initializing | S::WaitingForPairing | S::Reconnecting
            ),
            S::Connected => active,
            S::Degraded => self == S::Connected,
            S::Disconnected | S::AuthenticationRequired | S::Failed => {
                active || matches!(self, S::Disconnected | S::Stopping)
            }
            // The phone can unlink a session at any time while it is in use.
            S::BannedOrLoggedOut => active || matches!(self, S::Disconnected | S::Stopping),
        }
    }

    fn event(self) -> EventType {
        match self {
            Self::Connected => EventType::SessionConnected,
            Self::Disconnected | Self::Stopped => EventType::SessionDisconnected,
            Self::Reconnecting => EventType::SessionReconnecting,
            Self::BannedOrLoggedOut => EventType::SessionLoggedOut,
            _ => EventType::SessionStatusChanged,
        }
    }
}

/// Why the last connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastError {
    /// Stable error code, e.g. `PROVIDER_UNAVAILABLE`.
    pub code: String,
    pub reason: Option<String>,
}

/// A session without its secrets.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: Uuid,
    pub provider_account_id: Uuid,
    pub provider_type: ProviderType,
    pub name: String,
    pub phone_number: Option<PhoneNumber>,
    pub status: SessionStatus,
    /// Whether it is meant to be connected. The status follows as soon as a worker acts on it.
    pub wanted: bool,
    /// Whether it can be resumed without pairing.
    pub has_reference: bool,
    pub last_error: Option<LastError>,
    /// Attempts in a row that did not lead to a stable connection.
    pub retry_count: i32,
    pub next_retry_at: Option<OffsetDateTime>,
    pub last_connected_at: Option<OffsetDateTime>,
    pub last_disconnected_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    provider_account_id: Uuid,
    provider_type: String,
    name: String,
    phone_number: Option<String>,
    status: String,
    wanted: bool,
    has_reference: bool,
    last_error_code: Option<String>,
    last_error_reason: Option<String>,
    retry_count: i32,
    next_retry_at: Option<OffsetDateTime>,
    last_connected_at: Option<OffsetDateTime>,
    last_disconnected_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

const COLUMNS: &str = "id, provider_account_id, provider_type, name, phone_number, status,
    desired_state = 'running' AS wanted,
    encrypted_session_reference IS NOT NULL AS has_reference,
    last_error_code, last_error_reason, retry_count, next_retry_at,
    last_connected_at, last_disconnected_at, created_at, updated_at";

impl TryFrom<Row> for Session {
    type Error = Error;

    fn try_from(row: Row) -> Result<Self, Error> {
        Ok(Self {
            id: row.id,
            provider_account_id: row.provider_account_id,
            provider_type: provider_type(&row.provider_type)?,
            name: row.name,
            phone_number: row.phone_number.map(|p| p.parse()).transpose()?,
            status: SessionStatus::parse(&row.status)?,
            wanted: row.wanted,
            has_reference: row.has_reference,
            last_error: row.last_error_code.map(|code| LastError {
                code,
                reason: row.last_error_reason,
            }),
            retry_count: row.retry_count,
            next_retry_at: row.next_retry_at,
            last_connected_at: row.last_connected_at,
            last_disconnected_at: row.last_disconnected_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

#[derive(Debug, Clone)]
pub struct NewSession<'a> {
    pub provider_account_id: Uuid,
    pub name: &'a str,
    /// When it is known before connecting.
    pub phone_number: Option<&'a PhoneNumber>,
}

/// Create a session in state `CREATED`. It takes the provider type from its account.
pub async fn create(tx: &mut TenantTx, new: &NewSession<'_>) -> Result<Session, Error> {
    let name = checked_name(new.name)?;
    let tenant_id = tx.tenant_id();
    let id = new_uuid();
    let done = sqlx::query(
        "INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name, phone_number)
         SELECT $1, $2, a.id, a.provider_type, $4, $5
         FROM provider_accounts a
         WHERE a.tenant_id = $2 AND a.id = $3 AND a.deleted_at IS NULL
         FOR SHARE",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(new.provider_account_id)
    .bind(name)
    .bind(new.phone_number.map(PhoneNumber::as_str))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(ErrorCode::NotFound.into());
    }
    let session = get(tx, id).await?;
    let payload = json!({ "provider_type": session.provider_type });
    rustwa_events::insert_for_session(tx, id, EventType::SessionCreated, &payload).await?;
    Ok(session)
}

fn checked_name(name: &str) -> Result<&str, Error> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(invalid("name"));
    }
    Ok(name)
}

pub async fn rename(tx: &mut TenantTx, id: Uuid, name: &str) -> Result<Session, Error> {
    let name = checked_name(name)?;
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE sessions SET name = $3, updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(name)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    get(tx, id).await
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Session, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.ok_or(ErrorCode::NotFound)?.try_into()
}

/// Newest first, starting after `cursor`.
pub async fn list(
    tx: &mut TenantTx,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Session>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM sessions
         WHERE tenant_id = $1 AND deleted_at IS NULL AND ($2::uuid IS NULL OR id < $2)
         ORDER BY id DESC LIMIT $3"
    )))
    .bind(tenant_id)
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    let items = rows
        .into_iter()
        .map(Session::try_from)
        .collect::<Result<_, _>>()?;
    Ok(Page::from_overfetch(items, limit, |s: &Session| s.id))
}

/// Lock a session until the transaction ends. Returns its state and whether a worker holds it.
async fn lock(tx: &mut TenantTx, id: Uuid) -> Result<(Session, bool), Error> {
    let tenant_id = tx.tenant_id();
    let leased: bool = sqlx::query_scalar(
        "SELECT lease_owner IS NOT NULL FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    Ok((get(tx, id).await?, leased))
}

/// Lock a session in order to queue messages for it. One that is not meant to be connected is
/// refused with `SESSION_NOT_CONNECTED`; one that is only interrupted is fine, the messages wait.
pub async fn lock_for_sending(tx: &mut TenantTx, id: Uuid) -> Result<Session, Error> {
    let (session, _) = lock(tx, id).await?;
    if !session.wanted {
        return Err(ErrorCode::SessionNotConnected.into());
    }
    Ok(session)
}

/// Go to another state and record the event. Entering `CONNECTED` and leaving it also set the
/// matching timestamps. Returns `false` when the session is already there; a transition that the
/// lifecycle does not know is a `CONFLICT`.
pub async fn transition(tx: &mut TenantTx, id: Uuid, to: SessionStatus) -> Result<bool, Error> {
    let tenant_id = tx.tenant_id();
    let from: String = sqlx::query_scalar(
        "SELECT status FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    let from = SessionStatus::parse(&from)?;
    if from == to {
        return Ok(false);
    }
    if !from.can_become(to) {
        return Err(conflict("invalid_transition"));
    }
    // Pairing data is worthless, and must not linger, outside of the pairing.
    let (reason_code, reason): (Option<String>, Option<String>) = sqlx::query_as(
        "UPDATE sessions SET status = $3, updated_at = now(),
             last_connected_at = CASE WHEN $3 = 'CONNECTED' THEN now() ELSE last_connected_at END,
             last_disconnected_at = CASE WHEN status = 'CONNECTED'
                                         THEN now() ELSE last_disconnected_at END,
             pairing_kind = NULL, encrypted_pairing = NULL, pairing_key_id = NULL,
             pairing_expires_at = NULL
         WHERE tenant_id = $1 AND id = $2
         RETURNING last_error_code, last_error_reason",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(to.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    let mut payload = json!({ "from": from.as_str(), "to": to.as_str() });
    if let Some(code) = reason_code {
        payload["error"] = json!({ "code": code, "reason": reason });
    }
    rustwa_events::insert_for_session(tx, id, to.event(), &payload).await?;
    Ok(true)
}

/// Tell the workers that a session has a new command. Delivered when the transaction commits.
pub(crate) async fn notify(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(NOTIFY_CHANNEL)
        .bind(id.to_string())
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Ask for a new connection attempt, whatever the session does now.
async fn start(
    tx: &mut TenantTx,
    id: Uuid,
    leased: bool,
    code_for: Option<&PhoneNumber>,
) -> Result<Session, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE sessions
         SET desired_state = 'running', generation = generation + 1, logout_requested = false,
             pairing_method = CASE WHEN $3::text IS NULL THEN 'qr' ELSE 'code' END,
             pairing_phone = $3, pairing_kind = NULL, encrypted_pairing = NULL,
             pairing_key_id = NULL, pairing_expires_at = NULL,
             last_error_code = NULL, last_error_reason = NULL,
             retry_count = 0, next_retry_at = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(code_for.map(PhoneNumber::as_str))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    // Otherwise the worker first closes what it has.
    if !leased {
        transition(tx, id, SessionStatus::Initializing).await?;
    }
    notify(tx, id).await?;
    get(tx, id).await
}

/// Connect a session. Without a stored reference this starts a pairing by QR code. Nothing
/// changes when the session is already meant to be connected; the second value tells.
pub async fn request_connect(tx: &mut TenantTx, id: Uuid) -> Result<(Session, bool), Error> {
    let (session, leased) = lock(tx, id).await?;
    if session.wanted {
        return Ok((session, false));
    }
    Ok((start(tx, id, leased, None).await?, true))
}

/// Pair by typing a code on the phone with this number. Replaces a pairing by QR code.
pub async fn request_pairing_code(
    tx: &mut TenantTx,
    id: Uuid,
    phone: &PhoneNumber,
) -> Result<Session, Error> {
    let (session, leased) = lock(tx, id).await?;
    if session.has_reference {
        return Err(conflict("already_paired"));
    }
    start(tx, id, leased, Some(phone)).await
}

/// Close the connection, if any, and connect again.
pub async fn request_restart(tx: &mut TenantTx, id: Uuid) -> Result<Session, Error> {
    let (_, leased) = lock(tx, id).await?;
    start(tx, id, leased, None).await
}

/// Stop a session. With `logout` the phone is unlinked too, which needs an open connection. The
/// second value tells whether anything changed.
pub async fn request_disconnect(
    tx: &mut TenantTx,
    id: Uuid,
    logout: bool,
) -> Result<(Session, bool), Error> {
    let (session, leased) = lock(tx, id).await?;
    let logout = logout && session.has_reference;
    let open = matches!(
        session.status,
        SessionStatus::Connected | SessionStatus::Degraded
    );
    if logout && !(session.wanted && leased && open) {
        return Err(ErrorCode::SessionNotConnected.into());
    }
    if !session.wanted {
        return Ok((session, false));
    }
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE sessions
         SET desired_state = 'stopped', generation = generation + 1, logout_requested = $3,
             pairing_method = 'qr', pairing_phone = NULL,
             last_error_code = NULL, last_error_reason = NULL,
             retry_count = 0, next_retry_at = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(logout)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let next = if leased {
        SessionStatus::Stopping
    } else {
        SessionStatus::Stopped
    };
    transition(tx, id, next).await?;
    notify(tx, id).await?;
    Ok((get(tx, id).await?, true))
}

/// Pairing data as shown to the person who is connecting. `Debug` hides the payload.
#[derive(Debug, Clone)]
pub struct Pairing {
    pub kind: PairingKind,
    pub payload: SecretBytes,
    pub expires_at: OffsetDateTime,
}

/// Replace the pairing data of a session, for the worker that holds the lease.
pub(crate) async fn store_pairing(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
    data: &PairingData,
) -> Result<(), Error> {
    let payload = SecretBytes::new(data.payload.expose());
    PAIRING.replace(tx, kms, id, Some(&payload)).await?;
    let kind = match data.kind {
        PairingKind::Qr => "qr",
        PairingKind::Code => "code",
    };
    let seconds = data.valid_for.as_secs().clamp(1, MAX_PAIRING_SECONDS);
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE sessions
         SET pairing_kind = $3, pairing_expires_at = clock_timestamp() + make_interval(secs => $4)
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(kind)
    .bind(seconds as f64)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let payload = json!({ "kind": kind });
    rustwa_events::insert_for_session(tx, id, EventType::SessionQrUpdated, &payload).await?;
    Ok(())
}

/// Pairing data that is valid now. Whoever sees it can link a phone to this session: return it
/// only to a caller that may connect the session, and never log it.
pub async fn load_pairing(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
) -> Result<Option<Pairing>, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<(String, OffsetDateTime)> = sqlx::query_as(
        "SELECT pairing_kind, pairing_expires_at FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL
           AND encrypted_pairing IS NOT NULL AND pairing_kind IS NOT NULL
           AND pairing_expires_at > clock_timestamp()
         FOR SHARE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some((kind, expires_at)) = row else {
        return Ok(None);
    };
    let payload = PAIRING.load(tx, kms, id).await?;
    Ok(payload.map(|payload| Pairing {
        kind: if kind == "code" {
            PairingKind::Code
        } else {
            PairingKind::Qr
        },
        payload,
        expires_at,
    }))
}

/// Replace what the provider needs to resume the session, `None` removes it.
pub async fn replace_reference(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
    reference: Option<&SecretBytes>,
) -> Result<(), Error> {
    REFERENCE.replace(tx, kms, id, reference).await
}

/// Decrypted session reference, only for the worker that holds the lease. Never return it from an
/// endpoint.
pub async fn load_reference(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
) -> Result<Option<SecretBytes>, Error> {
    REFERENCE.load(tx, kms, id).await
}

/// Delete a session that no worker holds. Queued messages fail. Its secrets are gone at once; the row stays for the
/// history until it is purged. This does not unlink the phone: log out first.
pub async fn delete(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let leased: bool = sqlx::query_scalar(
        "SELECT COALESCE(lease_expires_at > now(), false) FROM sessions
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    if leased {
        return Err(conflict("session_in_use"));
    }
    rustwa_messaging::queue::abandon(tx, id).await?;
    sqlx::query(
        "UPDATE sessions
         SET deleted_at = now(), updated_at = now(), status = 'STOPPED',
             encrypted_session_reference = NULL, session_reference_key_id = NULL,
             lease_owner = NULL, lease_expires_at = NULL,
             desired_state = 'stopped', logout_requested = false, next_retry_at = NULL,
             pairing_method = 'qr', pairing_phone = NULL, pairing_kind = NULL,
             encrypted_pairing = NULL, pairing_key_id = NULL, pairing_expires_at = NULL
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    rustwa_events::insert_for_session(tx, id, EventType::SessionDeleted, &json!({})).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_rules() {
        use SessionStatus as S;
        for from in S::ALL {
            assert!(!from.can_become(*from), "{from:?}");
            assert!(!from.can_become(S::Created), "{from:?}");
            if *from != S::Initializing {
                assert!(from.can_become(S::Initializing), "{from:?}");
            }
            // Only an attempt can lead to a connection.
            let resting = matches!(
                from,
                S::Created
                    | S::Disconnected
                    | S::AuthenticationRequired
                    | S::Failed
                    | S::BannedOrLoggedOut
                    | S::Stopping
                    | S::Stopped
            );
            if resting {
                for to in [S::Connecting, S::Connected, S::WaitingForPairing] {
                    assert!(!from.can_become(to), "{from:?} -> {to:?}");
                }
            }
        }
        assert!(S::Disconnected.can_become(S::Reconnecting));
        assert!(!S::BannedOrLoggedOut.can_become(S::Reconnecting));
        assert!(!S::Stopped.can_become(S::Failed));
        assert!(S::Connected.can_become(S::BannedOrLoggedOut));
    }
}
