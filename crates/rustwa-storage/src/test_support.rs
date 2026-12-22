//! Helper database untuk test: setiap test mendapat **schema PostgreSQL sementara** sendiri
//! (migrasi dijalankan di dalamnya), sehingga test independen dan bisa berjalan paralel.
//!
//! URL diambil dari `RUSTWA_TEST_DATABASE_URL`, default `postgres://localhost/rustwa_test`
//! (user = user OS). Schema bernama `rwtest_<uuidv7>`; schema yatim (test panic) yang lebih
//! tua dari 1 jam dibersihkan otomatis saat test berikutnya dimulai.

use std::time::Duration;

use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};
use uuid::Uuid;

use crate::{MIGRATOR, PoolSettings, connect_with, parse_url};

/// Default URL database test.
pub const DEFAULT_TEST_DATABASE_URL: &str = "postgres://localhost/rustwa_test";
const SCHEMA_PREFIX: &str = "rwtest_";

/// URL database test efektif.
pub fn test_database_url() -> String {
    std::env::var("RUSTWA_TEST_DATABASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TEST_DATABASE_URL.to_owned())
}

/// Database test terisolasi (schema sementara).
pub struct TestDb {
    pool: PgPool,
    schema: String,
    base: PgConnectOptions,
}

impl TestDb {
    /// Buat schema baru + jalankan semua migrasi.
    ///
    /// # Panics
    /// Panic bila database test tidak bisa dihubungi (pesan menyebutkan env yang perlu diatur).
    pub async fn new() -> Self {
        Self::try_new().await.unwrap_or_else(|e| {
            panic!(
                "cannot prepare test database ({e}). Set RUSTWA_TEST_DATABASE_URL \
                 (default {DEFAULT_TEST_DATABASE_URL}) to a reachable PostgreSQL database."
            )
        })
    }

    async fn try_new() -> Result<Self, sqlx::Error> {
        let base = parse_url(&test_database_url()).map_err(|e| match e {
            crate::StorageError::Database(e) => e,
            crate::StorageError::Migrate(e) => sqlx::Error::Migrate(Box::new(e)),
        })?;
        let schema = format!("{SCHEMA_PREFIX}{}", Uuid::now_v7().simple());

        let mut admin = PgConnection::connect_with(&base).await?;
        drop_stale_schemas(&mut admin).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA \"{schema}\"")))
            .execute(&mut admin)
            .await?;
        admin.close().await?;

        let options = base.clone().options([("search_path", schema.as_str())]);
        let pool = connect_with(
            options,
            &PoolSettings {
                max_connections: 5,
                acquire_timeout: Duration::from_secs(10),
            },
        )
        .await
        .map_err(|e| match e {
            crate::StorageError::Database(e) => e,
            crate::StorageError::Migrate(e) => sqlx::Error::Migrate(Box::new(e)),
        })?;
        MIGRATOR
            .run(&pool)
            .await
            .map_err(|e| sqlx::Error::Migrate(Box::new(e)))?;
        Ok(Self { pool, schema, base })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Nama schema sementara.
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Opsi koneksi yang menunjuk ke schema test (untuk membuat pool/listener tambahan).
    pub fn connect_options(&self) -> PgConnectOptions {
        self.base
            .clone()
            .options([("search_path", self.schema.as_str())])
    }

    /// Tutup pool dan hapus schema.
    pub async fn cleanup(self) {
        self.pool.close().await;
        if let Ok(mut admin) = PgConnection::connect_with(&self.base).await {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP SCHEMA IF EXISTS \"{}\" CASCADE",
                self.schema
            )))
            .execute(&mut admin)
            .await;
            let _ = admin.close().await;
        }
    }
}

async fn drop_stale_schemas(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let names: Vec<String> =
        sqlx::query_scalar("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'rwtest\\_%'")
            .fetch_all(&mut *conn)
            .await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    for name in names {
        let Some(uuid) = name
            .strip_prefix(SCHEMA_PREFIX)
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            continue;
        };
        let Some(ts) = uuid.get_timestamp() else {
            continue;
        };
        let (secs, _) = ts.to_unix();
        if now.saturating_sub(secs) > 3600 {
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                "DROP SCHEMA IF EXISTS \"{name}\" CASCADE"
            )))
            .execute(&mut *conn)
            .await;
        }
    }
    Ok(())
}
