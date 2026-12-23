//! Status setup instance dan token setup sekali pakai.
//!
//! Alur:
//! 1. Saat start (mode api/all) dan instance belum di-setup, [`ensure_token`] menerbitkan token
//!    CSPRNG (berlaku 1 jam). Hanya hash SHA-256 yang disimpan; token mentah dicetak ke log oleh
//!    pemanggil. Token baru juga bisa diterbitkan lewat `rustwa-server setup-token`.
//! 2. `POST /v1/setup/verify` memanggil [`verify_token`]: perbandingan constant-time, token
//!    langsung dihanguskan, status menjadi `token_verified`, dan diterbitkan *setup session*
//!    singkat untuk langkah berikutnya (pembuatan admin pertama).
//! 3. Pembuatan admin pertama memanggil [`lock_session`] lalu [`mark_completed`] dalam satu
//!    transaksi.

use std::net::IpAddr;
use std::time::Duration;

use rustwa_core::token::{DEFAULT_TOKEN_BYTES, constant_time_eq, generate_token, hash_token};
use rustwa_core::{Error, ErrorCode};
use serde::Serialize;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use crate::StorageError;
use crate::audit::{self, ActorType, NewAuditEntry};

/// Masa berlaku token setup (1 jam).
pub const SETUP_TOKEN_TTL: Duration = Duration::from_secs(60 * 60);
/// Masa berlaku sesi setup setelah token diverifikasi.
pub const SETUP_SESSION_TTL: Duration = Duration::from_secs(30 * 60);
/// Prefiks token setup (mudah dikenali secret scanner).
pub const SETUP_TOKEN_PREFIX: &str = "rwsetup_";
/// Prefiks sesi setup.
pub const SETUP_SESSION_PREFIX: &str = "rwsetupsess_";

/// Status setup instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupStatus {
    Pending,
    TokenVerified,
    Completed,
}

impl SetupStatus {
    fn parse(s: &str) -> Self {
        match s {
            "completed" => SetupStatus::Completed,
            "token_verified" => SetupStatus::TokenVerified,
            _ => SetupStatus::Pending,
        }
    }
}

/// Hasil [`ensure_token`].
#[derive(Debug)]
pub enum EnsureOutcome {
    /// Setup sudah selesai - tidak ada token.
    Completed,
    /// Token baru diterbitkan; pemanggil wajib mencetaknya (sekali) ke log/konsol.
    Issued {
        token: String,
        expires_at: OffsetDateTime,
    },
    /// Token aktif sudah ada (mis. diterbitkan proses lain / sebelum restart).
    AlreadyIssued { expires_at: OffsetDateTime },
    /// Token sudah diverifikasi dan sesi setup masih aktif.
    SessionActive { expires_at: OffsetDateTime },
}

/// Sesi setup yang dikembalikan setelah token valid.
#[derive(Debug, Clone)]
pub struct SetupSession {
    pub token: String,
    pub expires_at: OffsetDateTime,
}

/// Konteks permintaan untuk audit.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta<'a> {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<&'a str>,
    pub request_id: Option<&'a str>,
}

#[derive(sqlx::FromRow)]
struct SetupRow {
    status: String,
    token_hash: Option<Vec<u8>>,
    token_used_at: Option<OffsetDateTime>,
    token_expires_at: Option<OffsetDateTime>,
    token_expired: bool,
    setup_session_expires_at: Option<OffsetDateTime>,
    session_active: bool,
}

async fn lock_row(tx: &mut Transaction<'_, Postgres>) -> Result<SetupRow, StorageError> {
    // Baris singleton dibuat oleh migrasi; INSERT .. ON CONFLICT menjaga bila terhapus manual.
    sqlx::query("INSERT INTO instance_setup (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
        .execute(&mut **tx)
        .await?;
    let row = sqlx::query_as::<_, SetupRow>(
        "SELECT status, token_hash, token_used_at, token_expires_at,
                coalesce(token_expires_at <= now(), true) AS token_expired,
                setup_session_expires_at,
                coalesce(status = 'token_verified' AND setup_session_expires_at > now(), false)
                    AS session_active
         FROM instance_setup WHERE id = 1 FOR UPDATE",
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(row)
}

fn interval_secs(d: Duration) -> f64 {
    d.as_secs_f64()
}

async fn issue_token(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<(String, OffsetDateTime), StorageError> {
    let token = generate_token(SETUP_TOKEN_PREFIX, DEFAULT_TOKEN_BYTES);
    let hash = hash_token(&token);
    let expires_at: OffsetDateTime = sqlx::query_scalar(
        "UPDATE instance_setup SET
            status = 'pending',
            token_hash = $1,
            token_issued_at = now(),
            token_expires_at = now() + make_interval(secs => $2),
            token_used_at = NULL,
            setup_session_hash = NULL,
            setup_session_expires_at = NULL,
            failed_attempts = 0,
            updated_at = now()
         WHERE id = 1
         RETURNING token_expires_at",
    )
    .bind(hash.as_slice())
    .bind(interval_secs(SETUP_TOKEN_TTL))
    .fetch_one(&mut **tx)
    .await?;
    audit::insert(
        &mut **tx,
        &NewAuditEntry::new(ActorType::System, "setup.token_issued")
            .resource("instance_setup", None),
    )
    .await?;
    Ok((token, expires_at))
}

/// Status setup saat ini.
pub async fn status(pool: &PgPool) -> Result<SetupStatus, StorageError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM instance_setup WHERE id = 1")
            .fetch_optional(pool)
            .await?;
    Ok(status.map_or(SetupStatus::Pending, |s| SetupStatus::parse(&s)))
}

/// Pastikan ada token setup aktif bila instance belum di-setup.
/// Tidak menerbitkan ulang bila token aktif atau sesi setup masih berlaku.
pub async fn ensure_token(pool: &PgPool) -> Result<EnsureOutcome, StorageError> {
    let mut tx = pool.begin().await?;
    let row = lock_row(&mut tx).await?;
    let status = SetupStatus::parse(&row.status);
    let outcome = if status == SetupStatus::Completed {
        EnsureOutcome::Completed
    } else if row.session_active {
        EnsureOutcome::SessionActive {
            expires_at: row
                .setup_session_expires_at
                .unwrap_or_else(OffsetDateTime::now_utc),
        }
    } else if row.token_hash.is_some() && row.token_used_at.is_none() && !row.token_expired {
        EnsureOutcome::AlreadyIssued {
            expires_at: row.token_expires_at.unwrap_or_else(OffsetDateTime::now_utc),
        }
    } else {
        let (token, expires_at) = issue_token(&mut tx).await?;
        EnsureOutcome::Issued { token, expires_at }
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Terbitkan token baru tanpa syarat (perintah CLI `setup-token`), menggantikan token lama.
/// Gagal dengan `SETUP_ALREADY_COMPLETED` bila setup sudah selesai.
pub async fn regenerate_token(pool: &PgPool) -> Result<(String, OffsetDateTime), Error> {
    let mut tx = pool.begin().await.map_err(StorageError::from)?;
    let row = lock_row(&mut tx).await?;
    if SetupStatus::parse(&row.status) == SetupStatus::Completed {
        return Err(ErrorCode::SetupAlreadyCompleted.into());
    }
    let issued = issue_token(&mut tx).await?;
    tx.commit().await.map_err(StorageError::from)?;
    Ok(issued)
}

/// Verifikasi token setup (constant-time). Token dihanguskan bila valid.
pub async fn verify_token(
    pool: &PgPool,
    token: &str,
    meta: &RequestMeta<'_>,
) -> Result<SetupSession, Error> {
    let mut tx = pool.begin().await.map_err(StorageError::from)?;
    let row = lock_row(&mut tx).await?;

    if SetupStatus::parse(&row.status) == SetupStatus::Completed {
        return Err(ErrorCode::SetupAlreadyCompleted.into());
    }

    let candidate = hash_token(token.trim());
    let matches = row
        .token_hash
        .as_deref()
        .is_some_and(|stored| constant_time_eq(&candidate, stored));
    let usable = matches && row.token_used_at.is_none();

    let audit_entry = |action: &str| {
        let mut entry = NewAuditEntry::new(ActorType::Anonymous, action)
            .resource("instance_setup", None)
            .ip(meta.ip)
            .user_agent(meta.user_agent);
        if let Some(rid) = meta.request_id {
            entry.metadata = serde_json::json!({ "request_id": rid });
        }
        entry
    };

    if !usable {
        sqlx::query(
            "UPDATE instance_setup SET failed_attempts = failed_attempts + 1, updated_at = now() WHERE id = 1",
        )
        .execute(&mut *tx)
        .await
        .map_err(StorageError::from)?;
        audit::insert(&mut *tx, &audit_entry("setup.token_rejected")).await?;
        tx.commit().await.map_err(StorageError::from)?;
        return Err(ErrorCode::SetupTokenInvalid.into());
    }

    if row.token_expired {
        audit::insert(&mut *tx, &audit_entry("setup.token_expired")).await?;
        tx.commit().await.map_err(StorageError::from)?;
        return Err(ErrorCode::SetupTokenExpired.into());
    }

    let session = generate_token(SETUP_SESSION_PREFIX, DEFAULT_TOKEN_BYTES);
    let session_hash = hash_token(&session);
    let expires_at: OffsetDateTime = sqlx::query_scalar(
        "UPDATE instance_setup SET
            status = 'token_verified',
            token_used_at = now(),
            setup_session_hash = $1,
            setup_session_expires_at = now() + make_interval(secs => $2),
            updated_at = now()
         WHERE id = 1
         RETURNING setup_session_expires_at",
    )
    .bind(session_hash.as_slice())
    .bind(interval_secs(SETUP_SESSION_TTL))
    .fetch_one(&mut *tx)
    .await
    .map_err(StorageError::from)?;
    audit::insert(&mut *tx, &audit_entry("setup.token_verified")).await?;
    tx.commit().await.map_err(StorageError::from)?;

    Ok(SetupSession {
        token: session,
        expires_at,
    })
}

/// Validasi sesi setup (dipakai langkah pembuatan admin pertama di Fase 2).
pub async fn verify_session(pool: &PgPool, session_token: &str) -> Result<bool, StorageError> {
    let row: Option<(Option<Vec<u8>>, bool)> = sqlx::query_as(
        "SELECT setup_session_hash,
                coalesce(status = 'token_verified' AND setup_session_expires_at > now(), false)
         FROM instance_setup WHERE id = 1",
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.is_some_and(|(hash, active)| {
        active
            && hash
                .as_deref()
                .is_some_and(|h| constant_time_eq(&hash_token(session_token), h))
    }))
}

fn check_session(
    (status, hash, unexpired): (String, Option<Vec<u8>>, bool),
    session_token: &str,
) -> Result<(), Error> {
    let status = SetupStatus::parse(&status);
    if status == SetupStatus::Completed {
        return Err(ErrorCode::SetupAlreadyCompleted.into());
    }
    let matches = status == SetupStatus::TokenVerified
        && hash
            .as_deref()
            .is_some_and(|h| constant_time_eq(&hash_token(session_token), h));
    match (matches, unexpired) {
        (true, true) => Ok(()),
        (true, false) => Err(ErrorCode::SetupTokenExpired.into()),
        (false, _) => Err(ErrorCode::SetupTokenInvalid.into()),
    }
}

/// Check a setup session without locking, to reject bad requests before expensive work.
pub async fn precheck_session(pool: &PgPool, session_token: &str) -> Result<(), Error> {
    let row = sqlx::query_as(
        "SELECT status, setup_session_hash, coalesce(setup_session_expires_at > now(), false)
         FROM instance_setup WHERE id = 1",
    )
    .fetch_one(pool)
    .await
    .map_err(StorageError::from)?;
    check_session(row, session_token)
}

/// Lock the setup row and check the setup session again inside the transaction that creates the
/// first admin. Concurrent callers wait here, then see the completed status.
pub async fn lock_session(conn: &mut PgConnection, session_token: &str) -> Result<(), Error> {
    let row = sqlx::query_as(
        "SELECT status, setup_session_hash, coalesce(setup_session_expires_at > now(), false)
         FROM instance_setup WHERE id = 1 FOR UPDATE",
    )
    .fetch_one(conn)
    .await
    .map_err(StorageError::from)?;
    check_session(row, session_token)
}

/// Tandai setup selesai (dipanggil dalam transaksi pembuatan admin pertama).
pub async fn complete(tx: &mut Transaction<'_, Postgres>) -> Result<(), StorageError> {
    mark_completed(tx).await
}

/// Same as [`complete`] for callers that hold a plain connection inside a transaction.
pub async fn mark_completed(conn: &mut PgConnection) -> Result<(), StorageError> {
    sqlx::query(
        "UPDATE instance_setup SET
            status = 'completed',
            completed_at = now(),
            token_hash = NULL,
            setup_session_hash = NULL,
            setup_session_expires_at = NULL,
            updated_at = now()
         WHERE id = 1",
    )
    .execute(&mut *conn)
    .await?;
    audit::insert(
        &mut *conn,
        &NewAuditEntry::new(ActorType::System, "setup.completed").resource("instance_setup", None),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDb;

    #[tokio::test]
    async fn full_setup_flow() {
        let db = TestDb::new().await;
        let pool = db.pool();

        assert_eq!(status(pool).await.unwrap(), SetupStatus::Pending);

        let EnsureOutcome::Issued { token, expires_at } = ensure_token(pool).await.unwrap() else {
            panic!("expected token to be issued");
        };
        assert!(token.starts_with(SETUP_TOKEN_PREFIX));
        let ttl = expires_at - OffsetDateTime::now_utc();
        assert!(ttl > time::Duration::minutes(59) && ttl <= time::Duration::minutes(60));

        // Token aktif tidak diterbitkan ulang.
        assert!(matches!(
            ensure_token(pool).await.unwrap(),
            EnsureOutcome::AlreadyIssued { .. }
        ));

        // Token salah ditolak & dicatat.
        let err = verify_token(pool, "rwsetup_wrong", &RequestMeta::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SetupTokenInvalid);

        // Token benar diterima sekali.
        let meta = RequestMeta {
            ip: Some("127.0.0.1".parse().unwrap()),
            user_agent: Some("test"),
            request_id: Some("req_x"),
        };
        let session = verify_token(pool, &token, &meta).await.unwrap();
        assert!(session.token.starts_with(SETUP_SESSION_PREFIX));
        assert_eq!(status(pool).await.unwrap(), SetupStatus::TokenVerified);
        assert!(verify_session(pool, &session.token).await.unwrap());
        assert!(!verify_session(pool, "rwsetupsess_nope").await.unwrap());

        // Sekali pakai.
        let err = verify_token(pool, &token, &meta).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::SetupTokenInvalid);

        // Sesi aktif → tidak menerbitkan token baru.
        assert!(matches!(
            ensure_token(pool).await.unwrap(),
            EnsureOutcome::SessionActive { .. }
        ));

        // Selesai.
        let mut tx = pool.begin().await.unwrap();
        complete(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(status(pool).await.unwrap(), SetupStatus::Completed);
        assert!(matches!(
            ensure_token(pool).await.unwrap(),
            EnsureOutcome::Completed
        ));
        assert_eq!(
            regenerate_token(pool).await.unwrap_err().code(),
            ErrorCode::SetupAlreadyCompleted
        );
        assert_eq!(
            verify_token(pool, &token, &meta).await.unwrap_err().code(),
            ErrorCode::SetupAlreadyCompleted
        );

        let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(audit_count >= 4);

        db.cleanup().await;
    }

    #[tokio::test]
    async fn expired_token_is_rejected_and_reissued() {
        let db = TestDb::new().await;
        let pool = db.pool();
        let (token, _) = regenerate_token(pool).await.unwrap();
        sqlx::query("UPDATE instance_setup SET token_expires_at = now() - interval '1 second'")
            .execute(pool)
            .await
            .unwrap();
        let err = verify_token(pool, &token, &RequestMeta::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::SetupTokenExpired);
        // Token kedaluwarsa → ensure_token menerbitkan yang baru.
        let EnsureOutcome::Issued {
            token: new_token, ..
        } = ensure_token(pool).await.unwrap()
        else {
            panic!("expected new token");
        };
        assert_ne!(token, new_token);
        // Token lama tidak lagi berlaku.
        assert_eq!(
            verify_token(pool, &token, &RequestMeta::default())
                .await
                .unwrap_err()
                .code(),
            ErrorCode::SetupTokenInvalid
        );
        assert!(
            verify_token(pool, &new_token, &RequestMeta::default())
                .await
                .is_ok()
        );
        db.cleanup().await;
    }

    #[tokio::test]
    async fn audit_logs_are_append_only() {
        let db = TestDb::new().await;
        let pool = db.pool();
        audit::insert(pool, &NewAuditEntry::new(ActorType::System, "test.event"))
            .await
            .unwrap();
        let err = sqlx::query("UPDATE audit_logs SET action = 'tampered'")
            .execute(pool)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("append-only"));
        let err = sqlx::query("DELETE FROM audit_logs")
            .execute(pool)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("append-only"));
        db.cleanup().await;
    }

    #[tokio::test]
    async fn migrations_report_up_to_date() {
        let db = TestDb::new().await;
        assert!(crate::migrations_up_to_date(db.pool()).await.unwrap());
        crate::ping(db.pool()).await.unwrap();
        db.cleanup().await;
    }
}
