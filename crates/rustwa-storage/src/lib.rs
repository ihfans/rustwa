//! Akses PostgreSQL: pool koneksi, migrasi tertanam, dan repository dasar.
//!
//! Query memakai API runtime `sqlx::query`/`query_as` dengan bind parameter (bukan makro
//! compile-time) agar build tidak memerlukan database maupun folder `.sqlx`.

pub mod audit;
pub mod audit_chain;
pub mod encryption_keys;
pub mod setup;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::time::Duration;

use rustwa_core::{Error, ErrorCode};
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

pub use sqlx::PgPool;

/// Migrasi tertanam dari folder `migrations/` di root repo.
pub static MIGRATOR: Migrator = sqlx::migrate!("../../migrations");

/// Error lapisan storage.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl From<StorageError> for Error {
    fn from(err: StorageError) -> Self {
        let code = match &err {
            StorageError::Database(sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed) => {
                ErrorCode::ServiceUnavailable
            }
            StorageError::Database(sqlx::Error::Io(_)) => ErrorCode::ServiceUnavailable,
            _ => ErrorCode::InternalError,
        };
        Error::new(code).with_source(err)
    }
}

/// Opsi pool database.
#[derive(Debug, Clone)]
pub struct PoolSettings {
    pub max_connections: u32,
    pub acquire_timeout: Duration,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(5),
        }
    }
}

/// Parse URL database tanpa membocorkan isinya di pesan error.
pub fn parse_url(url: &str) -> Result<PgConnectOptions, StorageError> {
    url.parse::<PgConnectOptions>()
        .map(|o| o.application_name("rustwa"))
        .map_err(StorageError::from)
}

/// Buka pool koneksi PostgreSQL (koneksi pertama dibuat segera untuk validasi).
pub async fn connect(url: &str, settings: &PoolSettings) -> Result<PgPool, StorageError> {
    connect_with(parse_url(url)?, settings).await
}

/// Buka pool dari `PgConnectOptions`.
pub async fn connect_with(
    options: PgConnectOptions,
    settings: &PoolSettings,
) -> Result<PgPool, StorageError> {
    let pool = PgPoolOptions::new()
        .max_connections(settings.max_connections)
        .acquire_timeout(settings.acquire_timeout)
        .idle_timeout(Some(Duration::from_secs(600)))
        .connect_with(options)
        .await?;
    Ok(pool)
}

/// Jalankan semua migrasi yang belum diterapkan (memakai advisory lock - aman multi-instance).
pub async fn migrate(pool: &PgPool) -> Result<(), StorageError> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Cek konektivitas database (`SELECT 1`).
pub async fn ping(pool: &PgPool) -> Result<(), StorageError> {
    sqlx::query("SELECT 1").execute(pool).await?;
    Ok(())
}

/// Database role of the application, with the attributes that switch off row-level security.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DatabaseRole {
    pub name: String,
    pub superuser: bool,
    pub bypass_rls: bool,
}

impl DatabaseRole {
    pub async fn current(pool: &PgPool) -> Result<Self, StorageError> {
        Ok(sqlx::query_as(
            "SELECT rolname::text AS name, rolsuper AS superuser, rolbypassrls AS bypass_rls
             FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(pool)
        .await?)
    }

    /// Whether row-level security applies to this role.
    pub fn is_restricted(&self) -> bool {
        !self.superuser && !self.bypass_rls
    }
}

/// Versi migrasi terbaru yang tertanam di binary.
pub fn latest_embedded_migration() -> Option<i64> {
    MIGRATOR.iter().map(|m| m.version).max()
}

/// Apakah semua migrasi tertanam sudah diterapkan di database.
pub async fn migrations_up_to_date(pool: &PgPool) -> Result<bool, StorageError> {
    let Some(latest) = latest_embedded_migration() else {
        return Ok(true);
    };
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await?;
    Ok(applied.is_some_and(|v| v >= latest))
}
