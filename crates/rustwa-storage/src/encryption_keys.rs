//! Repository DEK terbungkus (`encryption_keys`).
//!
//! Semua fungsi memakai koneksi milik pemanggil, di dalam transaksi yang konteks RLS-nya sudah
//! diatur (`app.tenant_id` untuk kunci tenant, `app.platform` untuk kunci platform dan operasi
//! lintas tenant). Tanpa konteks yang tepat operasi gagal, tidak diam-diam melewati baris.
//!
//! Rotasi, rewrap, dan penghancuran kunci adalah aksi sensitif: pemanggil yang mengetahui
//! aktornya wajib menulis entri audit dalam transaksi yang sama.

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_crypto::{
    CryptoError, DEK_ALGORITHM, DataKey, Dek, FieldContext, KeyManagementProvider, WrapContext,
    key_id_of,
};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Kegunaan DEK bawaan: enkripsi kolom.
pub const PURPOSE_DATA: &str = "data";

#[derive(Debug, thiserror::Error)]
pub enum EncryptionKeyError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("encryption key {key_id}: {source}")]
    Key {
        key_id: Uuid,
        #[source]
        source: CryptoError,
    },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Tidak ada, atau milik tenant lain (tersembunyi oleh RLS).
    #[error("encryption key {0} is unknown")]
    UnknownKey(Uuid),
    #[error("encryption key {0} was destroyed; its data is permanently unreadable")]
    Destroyed(Uuid),
    /// Kunci pemilik ini sudah dihancurkan; membuat yang baru harus menjadi keputusan eksplisit.
    #[error("encryption keys of this owner were destroyed")]
    OwnerShredded,
    #[error("row-level security context does not allow this key operation")]
    ContextRequired,
}

impl From<EncryptionKeyError> for Error {
    fn from(err: EncryptionKeyError) -> Self {
        Error::new(ErrorCode::InternalError).with_source(err)
    }
}

type Result<T> = std::result::Result<T, EncryptionKeyError>;

#[derive(sqlx::FromRow)]
struct KeyRow {
    id: Uuid,
    tenant_id: Option<Uuid>,
    purpose: String,
    version: i32,
    kms_provider: String,
    kms_key_ref: String,
    wrapped_dek: Option<Vec<u8>>,
}

const COLUMNS: &str = "id, tenant_id, purpose, version, kms_provider, kms_key_ref, wrapped_dek";

impl KeyRow {
    fn context(&self) -> WrapContext<'_> {
        WrapContext {
            key_id: self.id,
            tenant_id: self.tenant_id,
            purpose: &self.purpose,
            version: self.version,
        }
    }

    fn is_wrapped_by(&self, kms: &dyn KeyManagementProvider) -> bool {
        self.kms_provider == kms.provider() && self.kms_key_ref == kms.key_ref()
    }

    fn error(&self, source: CryptoError) -> EncryptionKeyError {
        EncryptionKeyError::Key {
            key_id: self.id,
            source,
        }
    }

    async fn unwrap(&self, kms: &dyn KeyManagementProvider) -> Result<DataKey> {
        Ok(DataKey::new(
            self.id,
            self.tenant_id,
            self.unwrap_dek(kms).await?,
        ))
    }

    async fn unwrap_dek(&self, kms: &dyn KeyManagementProvider) -> Result<Dek> {
        let wrapped = self
            .wrapped_dek
            .as_deref()
            .ok_or(EncryptionKeyError::Destroyed(self.id))?;
        if !kms.can_unwrap(&self.kms_provider, &self.kms_key_ref) {
            return Err(self.error(CryptoError::KekMismatch {
                expected: format!("{}:{}", kms.provider(), kms.key_ref()),
                found: format!("{}:{}", self.kms_provider, self.kms_key_ref),
            }));
        }
        kms.unwrap(wrapped, self.context())
            .await
            .map_err(|e| self.error(e))
    }
}

/// Pastikan RLS tidak menyembunyikan kunci pemilik ini. `owner` `None` = butuh akses platform.
async fn ensure_context(conn: &mut PgConnection, owner: Option<Uuid>) -> Result<()> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT NOT row_security_active('encryption_keys')
             OR COALESCE(current_setting('app.platform', true), '') = 'on'
             OR COALESCE($1 = NULLIF(current_setting('app.tenant_id', true), '')::uuid, false)",
    )
    .bind(owner)
    .fetch_one(conn)
    .await?;
    if allowed {
        Ok(())
    } else {
        Err(EncryptionKeyError::ContextRequired)
    }
}

/// Serialkan pembuatan, rotasi, dan penghancuran kunci per pemilik sampai transaksi selesai.
async fn lock_owner(conn: &mut PgConnection, tenant_id: Option<Uuid>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "rustwa:encryption_keys:{}",
            tenant_id.unwrap_or_default()
        ))
        .execute(conn)
        .await?;
    Ok(())
}

async fn find_active(
    conn: &mut PgConnection,
    tenant_id: Option<Uuid>,
    purpose: &str,
) -> Result<Option<KeyRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM encryption_keys
         WHERE tenant_id IS NOT DISTINCT FROM $1 AND purpose = $2 AND status = 'active'"
    )))
    .bind(tenant_id)
    .bind(purpose)
    .fetch_optional(conn)
    .await?)
}

/// Buat versi berikutnya. Pemanggil sudah memegang [`lock_owner`] dan tidak ada kunci aktif.
async fn create_next(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    tenant_id: Option<Uuid>,
    purpose: &str,
) -> Result<DataKey> {
    let (version, shredded): (i32, bool) = sqlx::query_as(
        "SELECT COALESCE(max(version) FILTER (WHERE purpose = $2), 0) + 1,
                COALESCE(bool_or(status = 'destroyed'), false)
         FROM encryption_keys WHERE tenant_id IS NOT DISTINCT FROM $1",
    )
    .bind(tenant_id)
    .bind(purpose)
    .fetch_one(&mut *conn)
    .await?;
    if shredded {
        return Err(EncryptionKeyError::OwnerShredded);
    }
    let id = new_uuid();
    let dek = Dek::generate()?;
    let context = WrapContext {
        key_id: id,
        tenant_id,
        purpose,
        version,
    };
    let wrapped = kms.wrap(&dek, context).await?;
    sqlx::query(
        "INSERT INTO encryption_keys
            (id, scope, tenant_id, purpose, version, algorithm, kms_provider, kms_key_ref,
             wrapped_dek)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(id)
    .bind(if tenant_id.is_some() {
        "tenant"
    } else {
        "platform"
    })
    .bind(tenant_id)
    .bind(purpose)
    .bind(version)
    .bind(DEK_ALGORITHM)
    .bind(kms.provider())
    .bind(kms.key_ref())
    .bind(wrapped)
    .execute(conn)
    .await?;
    Ok(DataKey::new(id, tenant_id, dek))
}

/// Ambil DEK aktif, atau buat bila belum ada. `tenant_id` `None` = DEK platform.
///
/// Aman dipanggil bersamaan: hanya satu kunci yang dibuat, pemanggil lain menunggu lalu memakai
/// kunci yang sama.
pub async fn get_or_create_active(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    tenant_id: Option<Uuid>,
    purpose: &str,
) -> Result<DataKey> {
    ensure_context(&mut *conn, tenant_id).await?;
    if let Some(row) = find_active(&mut *conn, tenant_id, purpose).await? {
        return row.unwrap(kms).await;
    }
    let mut tx = conn.begin().await?;
    lock_owner(&mut tx, tenant_id).await?;
    let key = match find_active(&mut tx, tenant_id, purpose).await? {
        Some(row) => row.unwrap(kms).await?,
        None => create_next(&mut tx, kms, tenant_id, purpose).await?,
    };
    tx.commit().await?;
    Ok(key)
}

/// Muat DEK menurut `key_id` (termasuk yang sudah `retiring`) untuk dekripsi.
pub async fn load(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    key_id: Uuid,
) -> Result<DataKey> {
    let row: Option<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM encryption_keys WHERE id = $1"
    )))
    .bind(key_id)
    .fetch_optional(conn)
    .await?;
    row.ok_or(EncryptionKeyError::UnknownKey(key_id))?
        .unwrap(kms)
        .await
}

/// Dekripsi satu nilai kolom memakai kunci yang ditunjuk ciphertext-nya.
pub async fn decrypt_field(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    context: &FieldContext<'_>,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let key = load(conn, kms, key_id_of(ciphertext)?).await?;
    Ok(key.decrypt(context, ciphertext)?)
}

/// Rotasi DEK: kunci baru menjadi aktif, kunci lama `retiring` dan tetap bisa mendekripsi.
/// Data lama tidak dienkripsi ulang oleh fungsi ini.
pub async fn rotate(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    tenant_id: Option<Uuid>,
    purpose: &str,
) -> Result<DataKey> {
    ensure_context(&mut *conn, tenant_id).await?;
    let mut tx = conn.begin().await?;
    lock_owner(&mut tx, tenant_id).await?;
    sqlx::query(
        "UPDATE encryption_keys SET status = 'retiring', retired_at = now()
         WHERE tenant_id IS NOT DISTINCT FROM $1 AND purpose = $2 AND status = 'active'",
    )
    .bind(tenant_id)
    .bind(purpose)
    .execute(&mut *tx)
    .await?;
    let key = create_next(&mut tx, kms, tenant_id, purpose).await?;
    tx.commit().await?;
    Ok(key)
}

/// Crypto-shredding: hancurkan semua DEK tenant (semua kegunaan dan versi). Tidak bisa dibatalkan.
/// Mengembalikan jumlah kunci yang dihancurkan.
///
/// Ini menghapus DEK terbungkus dari database aktif. Salinannya masih ada di backup, WAL, dan
/// halaman tabel yang belum di-VACUUM, dan tetap bisa dibuka oleh pemegang master key; lihat
/// `docs/security/key-management.md`.
pub async fn destroy_tenant_keys(conn: &mut PgConnection, tenant_id: Uuid) -> Result<u64> {
    ensure_context(&mut *conn, Some(tenant_id)).await?;
    let mut tx = conn.begin().await?;
    lock_owner(&mut tx, Some(tenant_id)).await?;
    let done = sqlx::query(
        "UPDATE encryption_keys
         SET status = 'destroyed', wrapped_dek = NULL, destroyed_at = now()
         WHERE tenant_id = $1 AND status <> 'destroyed'",
    )
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(done.rows_affected())
}

/// Rotasi KEK: bungkus ulang semua DEK dari `old` ke `new`. DEK (dan semua data) tidak berubah.
/// Mengembalikan jumlah DEK yang dibungkus ulang; baris yang sudah memakai `new` dilewati,
/// sehingga aman diulang.
///
/// Atomik: satu DEK yang tidak bisa dibuka (atau dibungkus KEK ketiga) membatalkan semuanya.
/// Butuh konteks platform. Proses yang masih memegang KEK lama tidak bisa membuka DEK setelah ini,
/// dan DEK baru yang dibuatnya akan terbungkus KEK lama; hentikan dulu, atau ulangi rewrap.
pub async fn rewrap_all(
    conn: &mut PgConnection,
    old: &dyn KeyManagementProvider,
    new: &dyn KeyManagementProvider,
) -> Result<u64> {
    ensure_context(&mut *conn, None).await?;
    let mut tx = conn.begin().await?;
    // Tahan pembuatan kunci baru agar tidak ada DEK yang lolos dari rewrap.
    sqlx::query("LOCK TABLE encryption_keys IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let rows: Vec<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM encryption_keys WHERE status <> 'destroyed' ORDER BY id"
    )))
    .fetch_all(&mut *tx)
    .await?;
    let mut rewrapped = 0;
    for row in rows.iter().filter(|r| !r.is_wrapped_by(new)) {
        rewrap_row(&mut tx, old, new, row).await?;
        rewrapped += 1;
    }
    tx.commit().await?;
    Ok(rewrapped)
}

async fn rewrap_row(
    conn: &mut PgConnection,
    from: &dyn KeyManagementProvider,
    to: &dyn KeyManagementProvider,
    row: &KeyRow,
) -> Result<()> {
    let dek = row.unwrap_dek(from).await?;
    let wrapped = to.wrap(&dek, row.context()).await?;
    sqlx::query(
        "UPDATE encryption_keys
         SET wrapped_dek = $2, kms_provider = $3, kms_key_ref = $4, rewrapped_at = now()
         WHERE id = $1",
    )
    .bind(row.id)
    .bind(wrapped)
    .bind(to.provider())
    .bind(to.key_ref())
    .execute(conn)
    .await?;
    Ok(())
}

/// Result of one [`rewrap_batch`].
#[derive(Debug, Default)]
pub struct RewrapBatch {
    pub rewrapped: u64,
    /// Keys that could not be opened. They are unchanged.
    pub failed: Vec<(Uuid, EncryptionKeyError)>,
}

/// Rewrap up to `limit` DEKs that are not wrapped by the current KEK of `kms`, which must also
/// open the old one (see `rustwa_crypto::KeyRing`). `skip` lists keys that failed before.
///
/// Meant for running servers: only the rows of this batch are locked, and rows locked by someone
/// else are left for a later call, so it neither blocks readers nor deadlocks with key
/// destruction. Commit after each batch; the work continues where it stopped. An empty result does
/// not prove that nothing is left: check [`kek_usage`]. Needs a platform context.
pub async fn rewrap_batch(
    conn: &mut PgConnection,
    kms: &dyn KeyManagementProvider,
    skip: &[Uuid],
    limit: i64,
) -> Result<RewrapBatch> {
    ensure_context(&mut *conn, None).await?;
    let mut tx = conn.begin().await?;
    let rows: Vec<KeyRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM encryption_keys
         WHERE status <> 'destroyed' AND (kms_provider, kms_key_ref) <> ($1, $2)
           AND id <> ALL($3)
         ORDER BY id LIMIT $4 FOR UPDATE SKIP LOCKED"
    )))
    .bind(kms.provider())
    .bind(kms.key_ref())
    .bind(skip)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let mut batch = RewrapBatch::default();
    for row in &rows {
        match rewrap_row(&mut tx, kms, kms, row).await {
            Ok(()) => batch.rewrapped += 1,
            Err(e @ EncryptionKeyError::Database(_)) => return Err(e),
            Err(e) => batch.failed.push((row.id, e)),
        }
    }
    tx.commit().await?;
    Ok(batch)
}

/// How many usable (not destroyed) DEKs one KEK wraps.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct KekUsage {
    pub provider: String,
    pub key_ref: String,
    pub keys: i64,
}

/// Which KEKs the stored DEKs depend on. Needs a platform context.
pub async fn kek_usage(conn: &mut PgConnection) -> Result<Vec<KekUsage>> {
    ensure_context(&mut *conn, None).await?;
    Ok(sqlx::query_as(
        "SELECT kms_provider AS provider, kms_key_ref AS key_ref, count(*) AS keys
         FROM encryption_keys WHERE status <> 'destroyed'
         GROUP BY 1, 2 ORDER BY 1, 2",
    )
    .fetch_all(conn)
    .await?)
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::Engine as _;
    use rustwa_crypto::{FileKms, KeyRing, MasterKey};
    use sqlx::{PgPool, Postgres, Transaction};

    use super::*;
    use crate::test_support::TestDb;

    fn kms(b: u8) -> FileKms {
        let encoded = base64::engine::general_purpose::STANDARD.encode([b; 32]);
        FileKms::new(&MasterKey::from_base64(encoded.as_bytes()).unwrap())
    }

    /// Transaksi sebagai role aplikasi (bukan superuser, tunduk RLS) dengan hak DML penuh.
    pub(crate) async fn app_role_tx(db: &TestDb) -> Transaction<'static, Postgres> {
        let mut tx = db.pool().begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rwtest_app', 0))")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DO $$ BEGIN
                 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rwtest_app') THEN
                     CREATE ROLE rwtest_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
                 END IF;
             EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
             END $$;
             GRANT USAGE ON SCHEMA \"{schema}\" TO rwtest_app;
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA \"{schema}\"
                 TO rwtest_app;",
            schema = db.schema()
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        let mut tx = db.pool().begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE rwtest_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    }

    async fn tenant(pool: &PgPool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenants (id, plan_id, name, slug)
             SELECT $1, id, 'Test', $2 FROM plans LIMIT 1",
        )
        .bind(id)
        .bind(format!("t-{}", id.simple()))
        .execute(pool)
        .await
        .unwrap();
        id
    }

    fn field(tenant_id: Option<Uuid>) -> FieldContext<'static> {
        FieldContext {
            tenant_id,
            table: "webhook_endpoints",
            column: "secret",
            record_id: Uuid::nil(),
        }
    }

    #[tokio::test]
    async fn concurrent_creation_yields_one_active_key() {
        let db = TestDb::new().await;
        let t = tenant(db.pool()).await;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let pool = db.pool().clone();
            tasks.spawn(async move {
                let mut tx = pool.begin().await.unwrap();
                let k = get_or_create_active(&mut tx, &kms(1), Some(t), PURPOSE_DATA)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
                k.id()
            });
        }
        let ids = tasks.join_all().await;
        assert!(ids.iter().all(|id| *id == ids[0]));
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM encryption_keys")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows, 1);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn rotation_and_rewrap_keep_old_data_readable() {
        let db = TestDb::new().await;
        let t = tenant(db.pool()).await;
        let (old, new) = (kms(1), kms(2));
        let mut c = db.pool().acquire().await.unwrap();
        let ctx = field(Some(t));

        let k1 = get_or_create_active(&mut c, &old, Some(t), PURPOSE_DATA)
            .await
            .unwrap();
        let ct1 = k1.encrypt(&ctx, b"one").unwrap();
        let k2 = rotate(&mut c, &old, Some(t), PURPOSE_DATA).await.unwrap();
        assert_ne!(k1.id(), k2.id());
        let active = get_or_create_active(&mut c, &old, Some(t), PURPOSE_DATA)
            .await
            .unwrap();
        assert_eq!(active.id(), k2.id());
        let ct2 = k2.encrypt(&ctx, b"two").unwrap();
        // Kunci platform memakai jalur yang sama.
        let kp = get_or_create_active(&mut c, &old, None, PURPOSE_DATA)
            .await
            .unwrap();
        let ctp = kp.encrypt(&field(None), b"platform").unwrap();

        assert_eq!(rewrap_all(&mut c, &old, &new).await.unwrap(), 3);
        assert_eq!(rewrap_all(&mut c, &old, &new).await.unwrap(), 0);
        for (context, ct, plain) in [
            (&ctx, &ct1, &b"one"[..]),
            (&ctx, &ct2, b"two"),
            (&field(None), &ctp, b"platform"),
        ] {
            let got = decrypt_field(&mut c, &new, context, ct).await.unwrap();
            assert_eq!(got.as_slice(), plain);
        }
        assert!(matches!(
            decrypt_field(&mut c, &old, &ctx, &ct1).await,
            Err(EncryptionKeyError::Key {
                source: CryptoError::KekMismatch { .. },
                ..
            })
        ));
        drop(c);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn failed_rewrap_changes_nothing() {
        let db = TestDb::new().await;
        let (a, b) = (tenant(db.pool()).await, tenant(db.pool()).await);
        let mut c = db.pool().acquire().await.unwrap();
        for (t, k) in [(a, kms(1)), (b, kms(3))] {
            get_or_create_active(&mut c, &k, Some(t), PURPOSE_DATA)
                .await
                .unwrap();
        }
        assert!(rewrap_all(&mut c, &kms(1), &kms(2)).await.is_err());
        get_or_create_active(&mut c, &kms(1), Some(a), PURPOSE_DATA)
            .await
            .unwrap();
        drop(c);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn batches_rewrap_while_both_keys_are_readable() {
        let db = TestDb::new().await;
        let ring = KeyRing::new(kms(2), kms(1));
        let mut data = Vec::new();
        let mut c = db.pool().acquire().await.unwrap();
        for _ in 0..5 {
            let t = tenant(db.pool()).await;
            let k = get_or_create_active(&mut c, &kms(1), Some(t), PURPOSE_DATA)
                .await
                .unwrap();
            data.push((t, k.id(), k.encrypt(&field(Some(t)), b"x").unwrap()));
        }
        // A destroyed key has nothing to rewrap; a damaged one is reported and left alone.
        destroy_tenant_keys(&mut c, data[0].0).await.unwrap();
        sqlx::query("UPDATE encryption_keys SET wrapped_dek = sha256('x') WHERE id = $1")
            .bind(data[1].1)
            .execute(&mut *c)
            .await
            .unwrap();

        // A key that is in use elsewhere is skipped instead of waited for.
        let mut other = db.pool().begin().await.unwrap();
        sqlx::query("SELECT id FROM encryption_keys WHERE id = $1 FOR UPDATE")
            .bind(data[2].1)
            .execute(&mut *other)
            .await
            .unwrap();
        let first = rewrap_batch(&mut c, &ring, &[], 2).await.unwrap();
        assert_eq!((first.rewrapped, first.failed.len()), (1, 1));
        assert_eq!(first.failed[0].0, data[1].1);
        for (t, _, ct) in &data[2..] {
            decrypt_field(&mut c, &ring, &field(Some(*t)), ct)
                .await
                .unwrap();
        }
        other.rollback().await.unwrap();

        let skip = [data[1].1];
        let second = rewrap_batch(&mut c, &ring, &skip, 100).await.unwrap();
        assert_eq!((second.rewrapped, second.failed.len()), (2, 0));
        let third = rewrap_batch(&mut c, &ring, &skip, 100).await.unwrap();
        assert_eq!((third.rewrapped, third.failed.len()), (0, 0));
        for (t, _, ct) in &data[2..] {
            decrypt_field(&mut c, &kms(2), &field(Some(*t)), ct)
                .await
                .unwrap();
        }
        let mut usage = kek_usage(&mut c).await.unwrap();
        usage.sort_by_key(|u| u.keys);
        assert_eq!(
            usage
                .iter()
                .map(|u| (u.key_ref.as_str(), u.keys))
                .collect::<Vec<_>>(),
            [(kms(1).key_ref(), 1), (kms(2).key_ref(), 3)]
        );
        drop(c);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn wrong_context_unknown_and_shredded_keys_fail() {
        let db = TestDb::new().await;
        let (a, b) = (tenant(db.pool()).await, tenant(db.pool()).await);
        let k = kms(1);
        let mut c = db.pool().acquire().await.unwrap();
        let key_a = get_or_create_active(&mut c, &k, Some(a), PURPOSE_DATA)
            .await
            .unwrap();
        let ct = key_a.encrypt(&field(Some(a)), b"secret").unwrap();
        assert!(
            decrypt_field(&mut c, &k, &field(Some(b)), &ct)
                .await
                .is_err()
        );

        let mut unknown = ct.clone();
        unknown[2..18].copy_from_slice(Uuid::now_v7().as_bytes());
        assert!(matches!(
            decrypt_field(&mut c, &k, &field(Some(a)), &unknown).await,
            Err(EncryptionKeyError::UnknownKey(_))
        ));

        let key_b = get_or_create_active(&mut c, &k, Some(b), PURPOSE_DATA)
            .await
            .unwrap();
        rotate(&mut c, &k, Some(a), PURPOSE_DATA).await.unwrap();
        assert_eq!(destroy_tenant_keys(&mut c, a).await.unwrap(), 2);
        assert!(matches!(
            decrypt_field(&mut c, &k, &field(Some(a)), &ct).await,
            Err(EncryptionKeyError::Destroyed(id)) if id == key_a.id()
        ));
        // Tidak ada kunci baru yang dibuat diam-diam untuk tenant yang sudah dihancurkan.
        for result in [
            get_or_create_active(&mut c, &k, Some(a), PURPOSE_DATA).await,
            rotate(&mut c, &k, Some(a), "other").await,
        ] {
            assert!(matches!(result, Err(EncryptionKeyError::OwnerShredded)));
        }
        // Tidak bisa dihidupkan lagi, dan tenant lain tidak terpengaruh.
        assert!(
            sqlx::query("UPDATE encryption_keys SET status = 'active' WHERE tenant_id = $1")
                .bind(a)
                .execute(&mut *c)
                .await
                .is_err()
        );
        load(&mut c, &k, key_b.id()).await.unwrap();
        drop(c);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn rls_isolates_keys_under_the_application_role() {
        let db = TestDb::new().await;
        let (a, b) = (tenant(db.pool()).await, tenant(db.pool()).await);
        let k = kms(1);
        let mut c = db.pool().acquire().await.unwrap();
        let key_b = get_or_create_active(&mut c, &k, Some(b), PURPOSE_DATA)
            .await
            .unwrap();
        drop(c);

        let mut tx = app_role_tx(&db).await;
        // Tanpa konteks: gagal, bukan "0 kunci diproses".
        assert!(matches!(
            get_or_create_active(&mut tx, &k, Some(a), PURPOSE_DATA).await,
            Err(EncryptionKeyError::ContextRequired)
        ));
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(a.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        get_or_create_active(&mut tx, &k, Some(a), PURPOSE_DATA)
            .await
            .unwrap();
        assert!(matches!(
            load(&mut tx, &k, key_b.id()).await,
            Err(EncryptionKeyError::UnknownKey(_))
        ));
        for result in [
            destroy_tenant_keys(&mut tx, b).await,
            rewrap_all(&mut tx, &k, &kms(2)).await,
        ] {
            assert!(matches!(result, Err(EncryptionKeyError::ContextRequired)));
        }
        // Policy database sendiri menolak penulisan lintas tenant.
        let mut sp = tx.begin().await.unwrap();
        assert!(create_next(&mut sp, &k, Some(b), "other").await.is_err());
        sp.rollback().await.unwrap();

        sqlx::query("SELECT set_config('app.platform', 'on', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(rewrap_all(&mut tx, &k, &kms(2)).await.unwrap(), 2);
        let ring = KeyRing::new(kms(3), kms(2));
        let batch = rewrap_batch(&mut tx, &ring, &[], 10).await.unwrap();
        assert_eq!(batch.rewrapped, 2);
        tx.rollback().await.unwrap();
        db.cleanup().await;
    }
}
