//! Accounts at a provider, for example a WhatsApp Business Account.

use rustwa_core::{Error, ErrorCode, SecretBytes, new_uuid};
use rustwa_crypto::KeyManagementProvider;
use rustwa_provider::ProviderType;
use rustwa_tenancy::{Page, TenantTx, db_err, is_unique_violation};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::secret::SecretColumn;
use crate::{conflict, invalid};

const CREDENTIALS: SecretColumn = SecretColumn {
    table: "provider_accounts",
    column: "encrypted_credentials",
    key_column: "credentials_key_id",
    max_bytes: 32 * 1024,
};
const MAX_METADATA_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountStatus {
    Active,
    /// The provider no longer accepts the credentials.
    CredentialsInvalid,
    /// Turned off by the tenant.
    Disabled,
}

impl AccountStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::CredentialsInvalid => "credentials_invalid",
            Self::Disabled => "disabled",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::Active, Self::CredentialsInvalid, Self::Disabled]
            .into_iter()
            .find(|v| v.as_str() == s)
    }
}

/// A provider account without its credentials.
#[derive(Debug, Clone)]
pub struct ProviderAccount {
    pub id: Uuid,
    pub provider_type: ProviderType,
    pub external_account_id: Option<String>,
    pub status: AccountStatus,
    pub metadata: serde_json::Value,
    pub has_credentials: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    provider_type: String,
    external_account_id: Option<String>,
    status: String,
    metadata: serde_json::Value,
    has_credentials: bool,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

const COLUMNS: &str = "id, provider_type, external_account_id, status, metadata,
    encrypted_credentials IS NOT NULL AS has_credentials, created_at, updated_at";

impl TryFrom<Row> for ProviderAccount {
    type Error = Error;

    fn try_from(row: Row) -> Result<Self, Error> {
        Ok(Self {
            id: row.id,
            provider_type: provider_type(&row.provider_type)?,
            external_account_id: row.external_account_id,
            status: AccountStatus::parse(&row.status)
                .ok_or_else(|| Error::internal("unknown provider account status in database"))?,
            metadata: row.metadata,
            has_credentials: row.has_credentials,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

pub(crate) fn provider_type(raw: &str) -> Result<ProviderType, Error> {
    raw.parse()
        .map_err(|()| Error::internal("unknown provider type in database"))
}

#[derive(Debug, Clone)]
pub struct NewAccount<'a> {
    pub provider_type: ProviderType,
    pub external_account_id: Option<&'a str>,
    /// JSON object with settings and labels. Never put secrets here.
    pub metadata: serde_json::Value,
    pub credentials: Option<&'a SecretBytes>,
}

pub async fn create(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    new: &NewAccount<'_>,
) -> Result<ProviderAccount, Error> {
    if new
        .external_account_id
        .is_some_and(|id| id.is_empty() || id.chars().count() > 255)
    {
        return Err(invalid("external_account_id"));
    }
    if !new.metadata.is_object() || new.metadata.to_string().len() > MAX_METADATA_BYTES {
        return Err(invalid("metadata"));
    }
    let id = new_uuid();
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "INSERT INTO provider_accounts
            (id, tenant_id, provider_type, external_account_id, metadata)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(new.provider_type.as_str())
    .bind(new.external_account_id)
    .bind(&new.metadata)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            conflict("account_exists")
        } else {
            db_err(e)
        }
    })?;
    if new.credentials.is_some() {
        CREDENTIALS.replace(tx, kms, id, new.credentials).await?;
    }
    get(tx, id).await
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<ProviderAccount, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM provider_accounts
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.ok_or(ErrorCode::NotFound)?.try_into()
}

/// The account that sessions of a provider without account credentials share, created when
/// needed. Two requests at once may create two; both work.
pub async fn shared(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    provider_type: ProviderType,
) -> Result<ProviderAccount, Error> {
    let tenant_id = tx.tenant_id();
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM provider_accounts
         WHERE tenant_id = $1 AND provider_type = $2 AND external_account_id IS NULL
           AND encrypted_credentials IS NULL AND status = 'active' AND deleted_at IS NULL
         ORDER BY id LIMIT 1",
    )
    .bind(tenant_id)
    .bind(provider_type.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    if let Some(id) = existing {
        return get(tx, id).await;
    }
    let new = NewAccount {
        provider_type,
        external_account_id: None,
        metadata: serde_json::json!({}),
        credentials: None,
    };
    create(tx, kms, &new).await
}

/// Newest first, starting after `cursor`.
pub async fn list(
    tx: &mut TenantTx,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<ProviderAccount>, Error> {
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM provider_accounts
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
        .map(ProviderAccount::try_from)
        .collect::<Result<_, _>>()?;
    Ok(Page::from_overfetch(items, limit, |a: &ProviderAccount| {
        a.id
    }))
}

pub async fn update_status(
    tx: &mut TenantTx,
    id: Uuid,
    status: AccountStatus,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "UPDATE provider_accounts SET status = $3, updated_at = now()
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

/// Replace the credentials, `None` removes them. The old ones cannot be recovered.
pub async fn replace_credentials(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
    credentials: Option<&SecretBytes>,
) -> Result<(), Error> {
    CREDENTIALS.replace(tx, kms, id, credentials).await
}

/// Decrypted credentials, only for the worker that opens the connection. Never return them from an
/// endpoint.
pub async fn load_credentials(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
) -> Result<Option<SecretBytes>, Error> {
    CREDENTIALS.load(tx, kms, id).await
}

/// Delete an account that no session uses. The credentials are gone at once; the row stays for the
/// history until it is purged.
pub async fn delete(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    // Excludes `sessions::create`, which holds a share lock on the account.
    sqlx::query(
        "SELECT 1 FROM provider_accounts
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions
                        WHERE tenant_id = $1 AND provider_account_id = $2 AND deleted_at IS NULL)",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if in_use {
        return Err(conflict("account_in_use"));
    }
    sqlx::query(
        "UPDATE provider_accounts
         SET deleted_at = now(), updated_at = now(), status = 'disabled',
             encrypted_credentials = NULL, credentials_key_id = NULL
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
