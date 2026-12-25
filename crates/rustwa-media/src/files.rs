//! Rows of `media_files`.

use rustwa_core::{Error, ErrorCode};
use rustwa_provider::{MediaKind, Redacted};
use rustwa_tenancy::{TenantTx, db_err};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::conflict;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Upload,
    /// Received from a contact.
    Inbound,
}

impl Origin {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Inbound => "inbound",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MediaFile {
    pub id: Uuid,
    pub kind: MediaKind,
    pub mime_type: String,
    pub size_bytes: i64,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub file_name: Option<Redacted<String>>,
    pub sha256: Vec<u8>,
    /// The contents can be read. `false` once the file was deleted.
    pub available: bool,
    pub created_at: OffsetDateTime,
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    kind: String,
    mime_type: String,
    size_bytes: i64,
    width: Option<i32>,
    height: Option<i32>,
    file_name: Option<String>,
    sha256: Vec<u8>,
    status: String,
    created_at: OffsetDateTime,
}

impl TryFrom<Row> for MediaFile {
    type Error = Error;

    fn try_from(row: Row) -> Result<Self, Error> {
        Ok(Self {
            id: row.id,
            kind: MediaKind::from_name(&row.kind)
                .ok_or_else(|| Error::internal("unknown media kind in database"))?,
            mime_type: row.mime_type,
            size_bytes: row.size_bytes,
            width: row.width,
            height: row.height,
            file_name: row.file_name.map(Redacted::new),
            sha256: row.sha256,
            available: row.status == "READY",
            created_at: row.created_at,
        })
    }
}

const COLUMNS: &str = "id, kind, mime_type, size_bytes, width, height, file_name, sha256, status,
     created_at";

/// Those of the given files that exist, also deleted ones, in no particular order.
pub async fn get_many(tx: &mut TenantTx, ids: &[Uuid]) -> Result<Vec<MediaFile>, Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let tenant_id = tx.tenant_id();
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM media_files
         WHERE tenant_id = $1 AND id = ANY($2) AND status <> 'PENDING'"
    )))
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    rows.into_iter().map(MediaFile::try_from).collect()
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<MediaFile, Error> {
    let found = get_many(tx, &[id]).await?.pop();
    Ok(found.ok_or(ErrorCode::NotFound)?)
}

/// A file that can be read. It stays that way until the transaction ends, so a message can be
/// attached to it. `None` when it is missing or deleted.
pub async fn attach(tx: &mut TenantTx, id: Uuid) -> Result<Option<MediaFile>, Error> {
    let tenant_id = tx.tenant_id();
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM media_files
         WHERE tenant_id = $1 AND id = $2 AND status = 'READY' FOR SHARE"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.map(MediaFile::try_from).transpose()
}

/// Delete a file. Messages keep saying what it was, without its name. The object is removed soon
/// after.
pub async fn delete(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM media_files
         WHERE tenant_id = $1 AND id = $2 AND status = 'READY' FOR UPDATE",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    // A statement of its own: it has to see the message that the lock may have waited for.
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM messages
                        WHERE tenant_id = $1 AND media_id = $2
                          AND status IN ('QUEUED', 'PROCESSING'))",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if in_use {
        return Err(conflict("in_use"));
    }
    sqlx::query(
        "UPDATE media_files SET status = 'DELETING', file_name = NULL, updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
