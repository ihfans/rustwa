//! Operasi antrian (enqueue, claim, complete, fail, lease, dead-letter).

use std::time::Duration;

use rustwa_core::new_uuid;
use rustwa_observability::names;
use serde::Serialize;
use sqlx::{PgExecutor, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

/// Kanal `LISTEN/NOTIFY` untuk membangunkan worker; payload = nama antrian.
pub const NOTIFY_CHANNEL: &str = "rustwa_jobs";
/// Batas ukuran payload (byte JSON) - sama dengan CHECK di database.
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_ERROR_CHARS: usize = 2000;

/// Error modul jobs.
#[derive(Debug, thiserror::Error)]
pub enum JobsError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("invalid job: {0}")]
    Invalid(String),
    #[error("failed to serialize job payload: {0}")]
    Serialize(#[from] serde_json::Error),
}

impl From<JobsError> for rustwa_core::Error {
    fn from(err: JobsError) -> Self {
        let code = match err {
            JobsError::Invalid(_) => rustwa_core::ErrorCode::ValidationError,
            _ => rustwa_core::ErrorCode::InternalError,
        };
        rustwa_core::Error::new(code).with_source(err)
    }
}

/// Prioritas antrian. Angka kecil = didahulukan. Transaksional/OTP > pesan satuan > kampanye.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// OTP / transaksional.
    Critical,
    High,
    /// Default (mis. pesan satuan).
    Normal,
    Low,
    /// Kampanye / blast.
    Bulk,
}

impl Priority {
    pub const fn value(self) -> i16 {
        match self {
            Priority::Critical => 0,
            Priority::High => 2,
            Priority::Normal => 4,
            Priority::Low => 6,
            Priority::Bulk => 8,
        }
    }
}

/// Status job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Running,
    Succeeded,
    Dead,
    Cancelled,
}

impl JobStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            JobStatus::Pending => "pending",
            JobStatus::Running => "running",
            JobStatus::Succeeded => "succeeded",
            JobStatus::Dead => "dead",
            JobStatus::Cancelled => "cancelled",
        }
    }
}

impl TryFrom<String> for JobStatus {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Ok(match value.as_str() {
            "pending" => JobStatus::Pending,
            "running" => JobStatus::Running,
            "succeeded" => JobStatus::Succeeded,
            "dead" => JobStatus::Dead,
            "cancelled" => JobStatus::Cancelled,
            other => return Err(format!("unknown job status {other:?}")),
        })
    }
}

/// Job tersimpan.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Job {
    pub id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub queue: String,
    pub kind: String,
    pub priority: i16,
    pub payload: serde_json::Value,
    #[sqlx(try_from = "String")]
    pub status: JobStatus,
    pub attempts: i32,
    pub max_attempts: i32,
    pub run_at: OffsetDateTime,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub last_error: Option<String>,
    pub dedup_key: Option<String>,
    pub completed_at: Option<OffsetDateTime>,
    pub dead_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Job baru untuk di-enqueue.
#[derive(Debug, Clone)]
pub struct NewJob {
    queue: String,
    kind: String,
    payload: serde_json::Value,
    priority: Priority,
    run_at: Option<OffsetDateTime>,
    max_attempts: i32,
    tenant_id: Option<Uuid>,
    dedup_key: Option<String>,
}

impl NewJob {
    /// Buat job dengan payload yang bisa diserialisasi ke JSON.
    pub fn new(
        queue: impl Into<String>,
        kind: impl Into<String>,
        payload: impl Serialize,
    ) -> Result<Self, JobsError> {
        Ok(Self {
            queue: queue.into(),
            kind: kind.into(),
            payload: serde_json::to_value(payload)?,
            priority: Priority::Normal,
            run_at: None,
            max_attempts: 5,
            tenant_id: None,
            dedup_key: None,
        })
    }

    #[must_use]
    pub fn priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    /// Jalankan tidak lebih awal dari `at`.
    #[must_use]
    pub fn run_at(mut self, at: OffsetDateTime) -> Self {
        self.run_at = Some(at);
        self
    }

    /// Tunda eksekusi selama `delay`.
    #[must_use]
    pub fn delay(mut self, delay: Duration) -> Self {
        let far_future = OffsetDateTime::new_utc(time::Date::MAX, time::Time::MIDNIGHT);
        self.run_at = Some(
            time::Duration::try_from(delay)
                .ok()
                .and_then(|d| OffsetDateTime::now_utc().checked_add(d))
                .unwrap_or(far_future),
        );
        self
    }

    #[must_use]
    pub fn max_attempts(mut self, max_attempts: i32) -> Self {
        self.max_attempts = max_attempts;
        self
    }

    #[must_use]
    pub fn tenant(mut self, tenant_id: Uuid) -> Self {
        self.tenant_id = Some(tenant_id);
        self
    }

    /// Kunci idempotensi: selama ada job aktif (`pending`/`running`) dengan `(queue, dedup_key)`
    /// yang sama, enqueue berikutnya tidak membuat job baru.
    #[must_use]
    pub fn dedup_key(mut self, key: impl Into<String>) -> Self {
        self.dedup_key = Some(key.into());
        self
    }

    fn validate(&self) -> Result<(), JobsError> {
        let queue_ok = !self.queue.is_empty()
            && self.queue.len() <= 64
            && self.queue.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
            });
        if !queue_ok {
            return Err(JobsError::Invalid(format!(
                "queue name {:?} must match [a-z0-9_.-]{{1,64}}",
                self.queue
            )));
        }
        if self.kind.is_empty() || self.kind.len() > 128 {
            return Err(JobsError::Invalid("kind must be 1..=128 chars".into()));
        }
        if !(1..=100).contains(&self.max_attempts) {
            return Err(JobsError::Invalid("max_attempts must be 1..=100".into()));
        }
        if self
            .dedup_key
            .as_ref()
            .is_some_and(|k| k.is_empty() || k.len() > 200)
        {
            return Err(JobsError::Invalid("dedup_key must be 1..=200 chars".into()));
        }
        if self.payload.to_string().len() > MAX_PAYLOAD_BYTES {
            return Err(JobsError::Invalid(format!(
                "payload exceeds {MAX_PAYLOAD_BYTES} bytes"
            )));
        }
        Ok(())
    }
}

/// Hasil enqueue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    Created(Uuid),
    /// Sudah ada job aktif dengan `dedup_key` yang sama (ID-nya bila terlihat).
    Duplicate(Option<Uuid>),
}

impl EnqueueOutcome {
    pub fn id(&self) -> Option<Uuid> {
        match self {
            EnqueueOutcome::Created(id) => Some(*id),
            EnqueueOutcome::Duplicate(id) => *id,
        }
    }
    pub fn is_created(&self) -> bool {
        matches!(self, EnqueueOutcome::Created(_))
    }
}

/// Hasil pencatatan kegagalan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOutcome {
    /// Dijadwalkan ulang.
    Retrying { run_at: OffsetDateTime },
    /// Dipindah ke dead-letter.
    Dead,
    /// Lease sudah tidak dimiliki worker ini (direap / diambil worker lain).
    LeaseLost,
}

/// Kedalaman antrian per (queue, priority, status).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct QueueDepth {
    pub queue: String,
    pub priority: i16,
    pub status: String,
    pub count: i64,
}

fn truncate_error(msg: &str) -> String {
    msg.chars().take(MAX_ERROR_CHARS).collect()
}

/// Enqueue memakai executor apa pun (pool, koneksi, atau **transaksi** - untuk pola outbox:
/// job hanya terlihat bila transaksi bisnis commit).
pub async fn enqueue_in<'e>(
    executor: impl PgExecutor<'e>,
    job: &NewJob,
) -> Result<EnqueueOutcome, JobsError> {
    job.validate()?;
    let id = new_uuid();
    let row: Option<(Uuid, bool)> = sqlx::query_as(
        "WITH ins AS (
            INSERT INTO jobs (id, tenant_id, queue, kind, priority, payload, max_attempts, run_at, dedup_key)
            VALUES ($1, $2, $3, $4, $5, $6, $7, coalesce($8, now()), $9)
            ON CONFLICT (queue, dedup_key)
                WHERE dedup_key IS NOT NULL AND status IN ('pending', 'running')
                DO NOTHING
            RETURNING id
         )
         SELECT ins.id, true AS created
           FROM ins CROSS JOIN LATERAL (SELECT pg_notify($10, $3)) AS n
         UNION ALL
         SELECT j.id, false AS created
           FROM jobs j
          WHERE $9::text IS NOT NULL AND j.queue = $3 AND j.dedup_key = $9
            AND j.status IN ('pending', 'running')
            AND NOT EXISTS (SELECT 1 FROM ins)
         LIMIT 1",
    )
    .bind(id)
    .bind(job.tenant_id)
    .bind(&job.queue)
    .bind(&job.kind)
    .bind(job.priority.value())
    .bind(&job.payload)
    .bind(job.max_attempts)
    .bind(job.run_at)
    .bind(job.dedup_key.as_deref())
    .bind(NOTIFY_CHANNEL)
    .fetch_optional(executor)
    .await?;

    let outcome = match row {
        Some((id, true)) => {
            metrics::counter!(names::JOBS_ENQUEUED_TOTAL, "queue" => job.queue.clone())
                .increment(1);
            EnqueueOutcome::Created(id)
        }
        Some((id, false)) => EnqueueOutcome::Duplicate(Some(id)),
        None => EnqueueOutcome::Duplicate(None),
    };
    Ok(outcome)
}

/// Handle antrian (murah di-clone).
#[derive(Debug, Clone)]
pub struct JobQueue {
    pool: PgPool,
}

impl JobQueue {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Enqueue di luar transaksi.
    pub async fn enqueue(&self, job: &NewJob) -> Result<EnqueueOutcome, JobsError> {
        enqueue_in(&self.pool, job).await
    }

    /// Ambil job berdasarkan ID.
    pub async fn get(&self, id: Uuid) -> Result<Option<Job>, JobsError> {
        Ok(sqlx::query_as::<_, Job>("SELECT * FROM jobs WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?)
    }

    /// Klaim hingga `limit` job siap jalan dari `queues` untuk `worker_id` dengan lease `lease`.
    /// Aman dipanggil paralel oleh banyak worker (`FOR UPDATE SKIP LOCKED`).
    pub async fn claim(
        &self,
        queues: &[String],
        limit: usize,
        worker_id: &str,
        lease: Duration,
    ) -> Result<Vec<Job>, JobsError> {
        if limit == 0 || queues.is_empty() {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut jobs = sqlx::query_as::<_, Job>(
            "WITH next AS (
                SELECT id FROM jobs
                 WHERE status = 'pending' AND queue = ANY($1) AND run_at <= now()
                 ORDER BY priority, run_at, id
                 LIMIT $2
                 FOR UPDATE SKIP LOCKED
             )
             UPDATE jobs j SET
                status = 'running',
                attempts = j.attempts + 1,
                lease_owner = $3,
                lease_expires_at = now() + make_interval(secs => $4),
                updated_at = now()
             FROM next WHERE j.id = next.id
             RETURNING j.*",
        )
        .bind(queues)
        .bind(limit)
        .bind(worker_id)
        .bind(lease.as_secs_f64())
        .fetch_all(&self.pool)
        .await?;
        jobs.sort_by_key(|j| (j.priority, j.run_at, j.id));
        Ok(jobs)
    }

    /// Perpanjang lease (heartbeat). `false` bila lease tidak lagi dimiliki.
    pub async fn extend_lease(
        &self,
        id: Uuid,
        worker_id: &str,
        lease: Duration,
    ) -> Result<bool, JobsError> {
        let res = sqlx::query(
            "UPDATE jobs SET lease_expires_at = now() + make_interval(secs => $3), updated_at = now()
              WHERE id = $1 AND lease_owner = $2 AND status = 'running'",
        )
        .bind(id)
        .bind(worker_id)
        .bind(lease.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Tandai sukses. `false` bila lease sudah hilang.
    pub async fn complete(&self, id: Uuid, worker_id: &str) -> Result<bool, JobsError> {
        let res = sqlx::query(
            "UPDATE jobs SET status = 'succeeded', completed_at = now(), lease_owner = NULL,
                    lease_expires_at = NULL, last_error = NULL, updated_at = now()
              WHERE id = $1 AND lease_owner = $2 AND status = 'running'",
        )
        .bind(id)
        .bind(worker_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Catat kegagalan. `permanent = true` atau percobaan habis → `dead`; selain itu dijadwalkan
    /// ulang setelah `retry_in`.
    pub async fn fail(
        &self,
        id: Uuid,
        worker_id: &str,
        error: &str,
        retry_in: Duration,
        permanent: bool,
    ) -> Result<FailOutcome, JobsError> {
        let row: Option<(String, OffsetDateTime)> = sqlx::query_as(
            "UPDATE jobs SET
                status = CASE WHEN $4 OR attempts >= max_attempts THEN 'dead' ELSE 'pending' END,
                dead_at = CASE WHEN $4 OR attempts >= max_attempts THEN now() ELSE NULL END,
                run_at = CASE WHEN $4 OR attempts >= max_attempts THEN run_at
                              ELSE now() + make_interval(secs => $5) END,
                last_error = $3,
                lease_owner = NULL,
                lease_expires_at = NULL,
                updated_at = now()
              WHERE id = $1 AND lease_owner = $2 AND status = 'running'
              RETURNING status, run_at",
        )
        .bind(id)
        .bind(worker_id)
        .bind(truncate_error(error))
        .bind(permanent)
        .bind(retry_in.as_secs_f64())
        .fetch_optional(&self.pool)
        .await?;
        Ok(match row {
            None => FailOutcome::LeaseLost,
            Some((status, _)) if status == "dead" => FailOutcome::Dead,
            Some((_, run_at)) => FailOutcome::Retrying { run_at },
        })
    }

    /// Reaper visibility timeout: job `running` yang lease-nya kedaluwarsa dikembalikan ke
    /// `pending` (atau `dead` bila percobaan habis). Mengembalikan (requeued, dead).
    pub async fn reap_expired_leases(&self) -> Result<(u64, u64), JobsError> {
        let statuses: Vec<String> = sqlx::query_scalar(
            "UPDATE jobs SET
                status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'pending' END,
                dead_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
                last_error = 'lease expired (worker crashed or timed out)',
                lease_owner = NULL,
                lease_expires_at = NULL,
                run_at = now(),
                updated_at = now()
              WHERE status = 'running' AND lease_expires_at < now()
              RETURNING status",
        )
        .fetch_all(&self.pool)
        .await?;
        let dead = statuses.iter().filter(|s| *s == "dead").count() as u64;
        Ok((statuses.len() as u64 - dead, dead))
    }

    /// Lepas semua lease milik `worker_id` (saat shutdown). Percobaan yang terpotong tidak dihitung.
    pub async fn release_owned(&self, worker_id: &str) -> Result<u64, JobsError> {
        let res = sqlx::query(
            "UPDATE jobs SET status = 'pending', attempts = greatest(attempts - 1, 0),
                    lease_owner = NULL, lease_expires_at = NULL, run_at = now(),
                    last_error = 'released on worker shutdown', updated_at = now()
              WHERE lease_owner = $1 AND status = 'running'",
        )
        .bind(worker_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Daftar job di dead-letter.
    pub async fn list_dead(&self, queue: &str, limit: i64) -> Result<Vec<Job>, JobsError> {
        Ok(sqlx::query_as::<_, Job>(
            "SELECT * FROM jobs WHERE status = 'dead' AND queue = $1 ORDER BY dead_at DESC LIMIT $2",
        )
        .bind(queue)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?)
    }

    /// Kembalikan job dead-letter ke antrian (percobaan direset).
    pub async fn retry_dead(&self, id: Uuid) -> Result<bool, JobsError> {
        let res = sqlx::query(
            "UPDATE jobs SET status = 'pending', attempts = 0, dead_at = NULL, run_at = now(),
                    updated_at = now()
              WHERE id = $1 AND status = 'dead'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 1 {
            sqlx::query("SELECT pg_notify($1, queue) FROM jobs WHERE id = $2")
                .bind(NOTIFY_CHANNEL)
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        Ok(res.rows_affected() == 1)
    }

    /// Batalkan job yang masih `pending`.
    pub async fn cancel(&self, id: Uuid) -> Result<bool, JobsError> {
        let res = sqlx::query(
            "UPDATE jobs SET status = 'cancelled', completed_at = now(), updated_at = now()
              WHERE id = $1 AND status = 'pending'",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Hapus job `succeeded`/`cancelled` yang selesai lebih lama dari `older_than` (maks `limit`).
    pub async fn purge_finished(&self, older_than: Duration, limit: i64) -> Result<u64, JobsError> {
        let res = sqlx::query(
            "DELETE FROM jobs WHERE id IN (
                SELECT id FROM jobs
                 WHERE status IN ('succeeded', 'cancelled')
                   AND completed_at < now() - make_interval(secs => $1)
                 LIMIT $2
             )",
        )
        .bind(older_than.as_secs_f64())
        .bind(limit.max(1))
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Statistik kedalaman antrian (pending/running/dead).
    pub async fn depth(&self) -> Result<Vec<QueueDepth>, JobsError> {
        Ok(sqlx::query_as::<_, QueueDepth>(
            "SELECT queue, priority, status, count(*) AS count FROM jobs
              WHERE status IN ('pending', 'running', 'dead')
              GROUP BY queue, priority, status
              ORDER BY queue, priority, status",
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
