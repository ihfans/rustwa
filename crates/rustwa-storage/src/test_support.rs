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
/// Unprivileged role for tests with row-level security in effect.
pub const APP_ROLE: &str = "rwtest_app";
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

    /// Pool that runs as [`APP_ROLE`], a role without superuser rights or `BYPASSRLS` that holds
    /// the same table rights as `rustwa_app` in production. Use it to test with row-level
    /// security in effect; the default pool may be a superuser, which bypasses it.
    pub async fn app_pool(&self) -> PgPool {
        self.try_app_pool()
            .await
            .unwrap_or_else(|e| panic!("cannot prepare the {APP_ROLE} role: {e}"))
    }

    async fn try_app_pool(&self) -> Result<PgPool, sqlx::Error> {
        let schema = &self.schema;
        let mut tx = self.pool.begin().await?;
        // Roles are cluster-wide: serialize creation between parallel tests.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('rustwa-test-app-role'))")
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
                    CREATE ROLE {APP_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS;
                END IF;
             END $$;
             GRANT USAGE ON SCHEMA \"{schema}\" TO {APP_ROLE};
             GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA \"{schema}\" TO {APP_ROLE};
             REVOKE UPDATE, DELETE ON \"{schema}\".audit_logs, \"{schema}\".audit_checkpoints
                FROM {APP_ROLE};
             REVOKE DELETE ON \"{schema}\".audit_chain_heads, \"{schema}\".encryption_keys
                FROM {APP_ROLE};
             GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA \"{schema}\" TO {APP_ROLE};"
        )))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(10))
            .after_connect(|conn, _| {
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(format!("SET ROLE {APP_ROLE}")))
                        .execute(conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(self.connect_options())
            .await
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Must match sections 6 and 7 of `deploy/postgres/roles.sql`.
    #[tokio::test]
    async fn app_role_has_the_production_table_rights() {
        let db = TestDb::new().await;
        let pool = db.app_pool().await;
        for (table, denied) in [
            ("audit_logs", &["UPDATE", "DELETE", "TRUNCATE"][..]),
            ("audit_checkpoints", &["UPDATE", "DELETE", "TRUNCATE"]),
            ("audit_chain_heads", &["DELETE", "TRUNCATE"]),
            ("encryption_keys", &["DELETE", "TRUNCATE"]),
            ("users", &["TRUNCATE"]),
        ] {
            for right in ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"] {
                let allowed: bool = sqlx::query_scalar("SELECT has_table_privilege($1, $2)")
                    .bind(table)
                    .bind(right)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                assert_eq!(allowed, !denied.contains(&right), "{right} on {table}");
            }
        }
        pool.close().await;
        db.cleanup().await;
    }
}
