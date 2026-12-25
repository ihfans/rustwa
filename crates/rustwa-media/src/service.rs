use std::sync::Arc;
use std::time::Duration;

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_crypto::MacKey;
use rustwa_provider::{MediaKind, Redacted};
use rustwa_storage::PgPool;
use rustwa_tenancy::quota::{self, Quota};
use rustwa_tenancy::{PlatformAccess, TenantContext, db_err, platform_tx, tenant_tx};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::files::{MediaFile, Origin};
use crate::inspect::{self, Refusal};
use crate::store::{Key, Store};
use crate::{LinkKey, Scanner, files};

const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(60);
/// Rows handled per round.
const BATCH: i64 = 200;
/// Objects in a row that cannot be deleted before a round ends.
const MAX_FAILURES: u32 = 3;

/// A file on its way in.
#[derive(Debug, Clone)]
pub struct Incoming {
    pub data: Redacted<Arc<[u8]>>,
    pub origin: Origin,
    /// What the sender says it is. An upload must be honest; a contact need not be.
    pub declared_type: Option<String>,
    pub file_name: Option<Redacted<String>>,
    /// Keep this kind when the contents allow it: a sticker is an image to everybody else.
    pub kind: Option<MediaKind>,
}

/// Why a file was not stored.
#[derive(Debug)]
pub enum Rejected {
    Empty,
    TooLarge,
    UnsupportedType,
    /// The contents are something else than the sender says.
    TypeMismatch,
    TooManyPixels,
    Malware,
    QuotaExceeded(Error),
    /// Not the fault of the file.
    Unavailable(Error),
}

impl Rejected {
    /// Stable name, safe to show.
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::Empty | Self::UnsupportedType | Self::TypeMismatch | Self::TooManyPixels => {
                "unsupported_type"
            }
            Self::TooLarge => "too_large",
            Self::Malware => "malware",
            Self::QuotaExceeded(_) => "quota_exceeded",
            Self::Unavailable(_) => "not_stored",
        }
    }
}

impl From<Rejected> for Error {
    fn from(rejected: Rejected) -> Self {
        let unsupported = |reason| {
            Error::new(ErrorCode::UnsupportedMediaType).with_details(json!({ "reason": reason }))
        };
        let invalid = |reason| Error::validation(json!({ "file": reason }));
        match rejected {
            Rejected::Empty => invalid("empty"),
            Rejected::TooManyPixels => invalid("too_many_pixels"),
            Rejected::Malware => invalid("malware"),
            Rejected::TooLarge => ErrorCode::PayloadTooLarge.into(),
            Rejected::UnsupportedType => unsupported("unsupported_type"),
            Rejected::TypeMismatch => unsupported("type_mismatch"),
            Rejected::QuotaExceeded(err) => err,
            Rejected::Unavailable(err) => err,
        }
    }
}

impl From<Error> for Rejected {
    fn from(err: Error) -> Self {
        if err.code() == ErrorCode::QuotaExceeded {
            Self::QuotaExceeded(err)
        } else {
            Self::Unavailable(err)
        }
    }
}

/// Say that it may work later. The cause goes to the log here, because the answer hides it.
fn out_of_service(what: &str, err: &Error) -> Rejected {
    warn!(error = %err, "{what} is not available");
    Rejected::Unavailable(ErrorCode::ServiceUnavailable.into())
}

pub struct MediaService {
    pool: PgPool,
    store: Store,
    scanner: Option<Scanner>,
    max_bytes: usize,
    link_key: Option<LinkKey>,
}

impl MediaService {
    pub fn new(pool: PgPool, store: Store, scanner: Option<Scanner>, max_bytes: usize) -> Self {
        Self {
            pool,
            store,
            scanner,
            max_bytes,
            link_key: None,
        }
    }

    /// Without a key there are no links.
    #[must_use]
    pub fn with_link_key(mut self, key: MacKey) -> Self {
        self.link_key = Some(LinkKey::new(key));
        self
    }

    pub fn link_key(&self) -> Option<&LinkKey> {
        self.link_key.as_ref()
    }

    /// Largest file that is accepted.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Check a file and store it. If the caller drops this future, housekeeping removes what is
    /// left.
    pub async fn save(&self, ctx: &TenantContext, file: Incoming) -> Result<MediaFile, Rejected> {
        let data = file.data.into_inner();
        if data.is_empty() {
            return Err(Rejected::Empty);
        }
        if data.len() > self.max_bytes {
            return Err(Rejected::TooLarge);
        }
        let mut found = inspect::detect(&data).map_err(|refusal| match refusal {
            Refusal::UnsupportedType => Rejected::UnsupportedType,
            Refusal::TooManyPixels => Rejected::TooManyPixels,
        })?;
        match inspect::reconcile(found, file.declared_type.as_deref()) {
            Some(better) => found = better,
            None if file.origin == Origin::Upload => return Err(Rejected::TypeMismatch),
            None => {}
        }
        match file.kind {
            Some(MediaKind::Sticker) if found.mime_type == "image/webp" => {
                found.kind = MediaKind::Sticker;
            }
            Some(MediaKind::Document) => found.kind = MediaKind::Document,
            _ => {}
        }
        if let Some(scanner) = &self.scanner {
            let clean = scanner
                .is_clean(&data)
                .await
                .map_err(|e| out_of_service("malware scanner", &e))?;
            if !clean {
                warn!(tenant_id = %ctx.tenant_id(), origin = file.origin.as_str(),
                    "malware found in a media file; refused");
                return Err(Rejected::Malware);
            }
        }

        let size = i64::try_from(data.len()).map_err(|_| Rejected::TooLarge)?;
        let name = file
            .file_name
            .and_then(|n| inspect::clean_name(&n, found.mime_type));
        let key = Key {
            tenant_id: ctx.tenant_id(),
            media_id: new_uuid(),
        };
        let side = |f: fn((u32, u32)) -> u32| found.size.and_then(|s| i32::try_from(f(s)).ok());
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        quota::enforce_amount(&mut tx, ctx, Quota::MaxMediaBytes, size).await?;
        sqlx::query(
            "INSERT INTO media_files (id, tenant_id, origin, kind, mime_type, size_bytes, width,
                                      height, file_name, sha256)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(key.media_id)
        .bind(key.tenant_id)
        .bind(file.origin.as_str())
        .bind(found.kind.as_str())
        .bind(found.mime_type)
        .bind(size)
        .bind(side(|s| s.0))
        .bind(side(|s| s.1))
        .bind(name)
        .bind(Sha256::digest(&data).as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await?;

        let stored = self.store.put(key, data).await;
        let status = if stored.is_ok() { "READY" } else { "DELETING" };
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        let updated = sqlx::query(
            "UPDATE media_files SET status = $3, updated_at = now()
             WHERE tenant_id = $1 AND id = $2 AND status = 'PENDING'",
        )
        .bind(key.tenant_id)
        .bind(key.media_id)
        .bind(status)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Err(e) = stored {
            tx.commit().await?;
            return Err(out_of_service("media storage", &e));
        }
        if updated.rows_affected() != 1 {
            return Err(Error::internal("media file vanished while it was written").into());
        }
        let file = files::get(&mut tx, key.media_id).await?;
        tx.commit().await?;
        Ok(file)
    }

    /// Contents of a file, checked against what was stored. `None` when they are gone.
    pub async fn read(
        &self,
        ctx: &TenantContext,
        file: &MediaFile,
    ) -> Result<Option<Vec<u8>>, Error> {
        if !file.available {
            return Ok(None);
        }
        let key = Key {
            tenant_id: ctx.tenant_id(),
            media_id: file.id,
        };
        let size = usize::try_from(file.size_bytes).map_err(Error::internal)?;
        let Some(data) = self.store.get(key, size).await? else {
            return Ok(None);
        };
        if Sha256::digest(&data).as_slice() != file.sha256 {
            return Err(Error::internal("stored media file is damaged"));
        }
        Ok(Some(data))
    }

    /// Remove files that nobody uses, until `shutdown`. Several workers may do this.
    pub async fn housekeeping(self: Arc<Self>, shutdown: CancellationToken) {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = sleep(HOUSEKEEPING_INTERVAL) => {}
            }
            match self.tidy().await {
                Ok(0) => {}
                Ok(removed) => info!(removed, "media files removed"),
                Err(e) => warn!(error = %e, "cannot tidy media files"),
            }
        }
    }

    /// One round of housekeeping. Returns how many objects were removed.
    pub async fn tidy(&self) -> Result<usize, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::MediaHousekeeping).await?;
        // Writing takes seconds. After an hour nobody is doing it any more.
        sqlx::query(
            "UPDATE media_files SET status = 'DELETING', file_name = NULL, updated_at = now()
             WHERE status = 'PENDING' AND created_at < now() - interval '1 hour'",
        )
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let old: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM media_files
             WHERE status = 'READY' AND kept_at IS NULL AND created_at < now() - interval '1 day'
             ORDER BY created_at LIMIT $1 FOR UPDATE SKIP LOCKED",
        )
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        if !old.is_empty() {
            // After the lock, so that it sees every message that was attached before.
            sqlx::query(
                "UPDATE media_files f
                 SET status = CASE WHEN u.used THEN 'READY' ELSE 'DELETING' END,
                     file_name = CASE WHEN u.used THEN file_name END,
                     kept_at = CASE WHEN u.used THEN now() END, updated_at = now()
                 FROM (SELECT i.id, EXISTS (SELECT 1 FROM messages m
                                            WHERE m.tenant_id = i.tenant_id AND m.media_id = i.id)
                              AS used
                       FROM media_files i WHERE i.id = ANY($1)) u
                 WHERE f.id = u.id",
            )
            .bind(&old)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await?;

        let mut tx = platform_tx(&self.pool, PlatformAccess::MediaHousekeeping).await?;
        let gone: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT tenant_id, id FROM media_files WHERE status = 'DELETING'
             ORDER BY updated_at LIMIT $1",
        )
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await?;
        let mut removed = Vec::new();
        let mut failed = Vec::new();
        let mut failure = None;
        let mut in_a_row = 0;
        for (tenant_id, media_id) in gone {
            match self
                .store
                .delete(Key {
                    tenant_id,
                    media_id,
                })
                .await
            {
                Ok(()) => {
                    in_a_row = 0;
                    removed.push(media_id);
                }
                Err(e) => {
                    failure = Some(e);
                    failed.push(media_id);
                    in_a_row += 1;
                    // Most likely the storage is down, and the others would fail as well.
                    if in_a_row == MAX_FAILURES {
                        break;
                    }
                }
            }
        }
        if !removed.is_empty() || !failed.is_empty() {
            let mut tx = platform_tx(&self.pool, PlatformAccess::MediaHousekeeping).await?;
            // One that failed goes to the end of the queue, so that it does not stop the others.
            sqlx::query(
                "UPDATE media_files
                 SET status = CASE WHEN id = ANY($1) THEN 'DELETED' ELSE status END,
                     updated_at = now()
                 WHERE (id = ANY($1) OR id = ANY($2)) AND status = 'DELETING'",
            )
            .bind(&removed)
            .bind(&failed)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
            tx.commit().await?;
        }
        failure.map_or(Ok(removed.len()), Err)
    }
}
