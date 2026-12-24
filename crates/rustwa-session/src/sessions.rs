//! WhatsApp sessions: one linked number each.

use rustwa_core::{Error, ErrorCode, SecretBytes, new_uuid};
use rustwa_crypto::KeyManagementProvider;
use rustwa_provider::{PhoneNumber, ProviderType};
use rustwa_tenancy::{Page, TenantTx, db_err};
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

macro_rules! statuses {
    ($($(#[$meta:meta])* $variant:ident => $name:literal,)*) => {
        /// Lifecycle state of a session. Which transitions are allowed is up to the session
        /// supervisor.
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

/// A session without its secrets.
#[derive(Debug, Clone)]
pub struct Session {
    pub id: Uuid,
    pub provider_account_id: Uuid,
    pub provider_type: ProviderType,
    pub name: String,
    pub phone_number: Option<PhoneNumber>,
    pub status: SessionStatus,
    /// Whether it can be resumed without pairing.
    pub has_reference: bool,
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
    has_reference: bool,
    last_connected_at: Option<OffsetDateTime>,
    last_disconnected_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

const COLUMNS: &str = "id, provider_account_id, provider_type, name, phone_number, status,
    encrypted_session_reference IS NOT NULL AS has_reference,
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
            status: SessionStatus::ALL
                .iter()
                .copied()
                .find(|s| s.as_str() == row.status)
                .ok_or_else(|| Error::internal("unknown session status in database"))?,
            has_reference: row.has_reference,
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
    let name = new.name.trim();
    if name.is_empty() || name.chars().count() > 120 || name.chars().any(char::is_control) {
        return Err(invalid("name"));
    }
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

/// Record a new state. Entering `CONNECTED` and leaving it also set the matching timestamps.
pub async fn update_status(
    tx: &mut TenantTx,
    id: Uuid,
    status: SessionStatus,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "UPDATE sessions SET status = $3, updated_at = now(),
             last_connected_at = CASE WHEN $3 = 'CONNECTED' AND status <> 'CONNECTED'
                                      THEN now() ELSE last_connected_at END,
             last_disconnected_at = CASE WHEN $3 <> 'CONNECTED' AND status = 'CONNECTED'
                                         THEN now() ELSE last_disconnected_at END
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(status.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(())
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

/// Delete a session that no worker holds. Its secrets are gone at once; the row stays for the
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
    sqlx::query(
        "UPDATE sessions
         SET deleted_at = now(), updated_at = now(), status = 'STOPPED',
             encrypted_session_reference = NULL, session_reference_key_id = NULL,
             lease_owner = NULL, lease_expires_at = NULL
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
