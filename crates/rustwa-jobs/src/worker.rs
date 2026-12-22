//! Worker antrian: konkurensi terbatas, heartbeat lease, retry/backoff, graceful shutdown.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use rustwa_observability::names;
use serde::de::DeserializeOwned;
use sqlx::postgres::PgListener;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, info_span, warn};

use crate::backoff::BackoffPolicy;
use crate::queue::{FailOutcome, Job, JobQueue, JobsError, NOTIFY_CHANNEL};

/// Error yang dikembalikan handler job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    /// Gagal sementara — dicoba lagi dengan backoff kebijakan worker.
    Retry(String),
    /// Gagal sementara — dicoba lagi setelah `delay` (mis. dari header `Retry-After`).
    RetryAfter { delay: Duration, message: String },
    /// Gagal permanen — langsung ke dead-letter.
    Permanent(String),
}

impl JobError {
    pub fn retry(msg: impl Into<String>) -> Self {
        Self::Retry(msg.into())
    }
    pub fn permanent(msg: impl Into<String>) -> Self {
        Self::Permanent(msg.into())
    }
    fn message(&self) -> &str {
        match self {
            JobError::Retry(m) | JobError::Permanent(m) => m,
            JobError::RetryAfter { message, .. } => message,
        }
    }
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for JobError {}

/// Konteks eksekusi job untuk handler.
#[derive(Debug, Clone)]
pub struct JobContext {
    pub job: Job,
    /// Dibatalkan saat batas waktu shutdown habis — handler panjang sebaiknya memantau ini.
    pub shutdown: CancellationToken,
}

impl JobContext {
    /// Deserialisasi payload; payload tidak valid = error permanen.
    pub fn payload<T: DeserializeOwned>(&self) -> Result<T, JobError> {
        serde_json::from_value(self.job.payload.clone())
            .map_err(|e| JobError::permanent(format!("invalid payload: {e}")))
    }
}

/// Future hasil handler.
pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<(), JobError>> + Send + 'static>>;

/// Handler untuk satu `kind` job.
pub trait JobHandler: Send + Sync + 'static {
    fn handle(&self, ctx: JobContext) -> HandlerFuture;
}

impl<F, Fut> JobHandler for F
where
    F: Fn(JobContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), JobError>> + Send + 'static,
{
    fn handle(&self, ctx: JobContext) -> HandlerFuture {
        Box::pin(self(ctx))
    }
}

/// Registry `kind` → handler.
#[derive(Clone, Default)]
pub struct HandlerRegistry {
    handlers: HashMap<String, Arc<dyn JobHandler>>,
}

impl fmt::Debug for HandlerRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandlerRegistry")
            .field("kinds", &self.handlers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Daftarkan handler. Mendaftarkan `kind` yang sama dua kali menimpa yang lama.
    #[must_use]
    pub fn register(mut self, kind: impl Into<String>, handler: impl JobHandler) -> Self {
        self.handlers.insert(kind.into(), Arc::new(handler));
        self
    }

    pub fn get(&self, kind: &str) -> Option<Arc<dyn JobHandler>> {
        self.handlers.get(kind).cloned()
    }

    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.handlers.keys().map(String::as_str)
    }
}

/// Konfigurasi worker.
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    /// ID unik worker (dipakai sebagai `lease_owner`).
    pub worker_id: String,
    pub queues: Vec<String>,
    pub concurrency: usize,
    /// Durasi lease / visibility timeout; diperpanjang otomatis tiap `lease/3`.
    pub lease: Duration,
    /// Interval polling bila tidak ada notifikasi.
    pub poll_interval: Duration,
    /// Interval tugas pemeliharaan (reaper lease, purge, metrik kedalaman).
    pub maintenance_interval: Duration,
    /// Batas tunggu job berjalan saat shutdown.
    pub shutdown_grace: Duration,
    pub backoff: BackoffPolicy,
    /// Retensi job sukses/dibatalkan sebelum dihapus.
    pub finished_retention: Duration,
    /// Gunakan `LISTEN/NOTIFY` untuk bangun lebih cepat.
    pub use_notify: bool,
}

impl WorkerConfig {
    pub fn new(queues: Vec<String>, concurrency: usize) -> Self {
        Self {
            worker_id: default_worker_id(),
            queues,
            concurrency: concurrency.max(1),
            lease: Duration::from_secs(60),
            poll_interval: Duration::from_secs(2),
            maintenance_interval: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(30),
            backoff: BackoffPolicy::default(),
            finished_retention: Duration::from_secs(7 * 24 * 60 * 60),
            use_notify: true,
        }
    }
}

/// `host-pid-acak` — cukup unik antar proses & restart.
pub fn default_worker_id() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "worker".into());
    let host: String = host.chars().take(40).collect();
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    format!(
        "{host}-{}-{}",
        std::process::id(),
        &suffix[suffix.len() - 8..]
    )
}

/// Worker antrian.
pub struct Worker {
    queue: JobQueue,
    registry: Arc<HandlerRegistry>,
    config: WorkerConfig,
}

impl Worker {
    pub fn new(queue: JobQueue, registry: HandlerRegistry, config: WorkerConfig) -> Self {
        Self {
            queue,
            registry: Arc::new(registry),
            config,
        }
    }

    pub fn worker_id(&self) -> &str {
        &self.config.worker_id
    }

    /// Jalankan sampai `shutdown` dibatalkan, lalu shutdown anggun: berhenti klaim, tunggu job
    /// berjalan hingga `shutdown_grace`, batalkan sisanya, dan lepas lease-nya.
    pub async fn run(self, shutdown: CancellationToken) -> Result<(), JobsError> {
        let cfg = self.config.clone();
        info!(
            worker_id = %cfg.worker_id,
            queues = ?cfg.queues,
            concurrency = cfg.concurrency,
            kinds = ?self.registry.kinds().collect::<Vec<_>>(),
            "job worker started"
        );

        let wake = Arc::new(Notify::new());
        let listener_task = cfg.use_notify.then(|| {
            tokio::spawn(listen_for_jobs(
                self.queue.pool().clone(),
                cfg.queues.clone(),
                wake.clone(),
            ))
        });

        let semaphore = Arc::new(Semaphore::new(cfg.concurrency));
        let mut tasks: JoinSet<()> = JoinSet::new();
        let mut next_maintenance = Instant::now();
        let mut seen_depth_labels = HashSet::new();
        // Token terpisah: job tidak langsung dibatalkan saat shutdown, hanya bila grace habis.
        let job_shutdown = CancellationToken::new();

        loop {
            if shutdown.is_cancelled() {
                break;
            }
            if Instant::now() >= next_maintenance {
                self.maintenance(&mut seen_depth_labels).await;
                next_maintenance = Instant::now() + cfg.maintenance_interval;
            }

            let free = semaphore.available_permits();
            let mut claimed_full_batch = false;
            if free > 0 {
                match self
                    .queue
                    .claim(&cfg.queues, free, &cfg.worker_id, cfg.lease)
                    .await
                {
                    Ok(jobs) => {
                        claimed_full_batch = jobs.len() == free;
                        for job in jobs {
                            let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                                // Tidak seharusnya terjadi (hanya loop ini yang mengambil permit);
                                // bila terjadi, lease akan kedaluwarsa dan job direap.
                                warn!(job_id = %job.id, "no free worker slot for claimed job");
                                continue;
                            };
                            tasks.spawn(run_job(
                                self.queue.clone(),
                                self.registry.clone(),
                                cfg.clone(),
                                job,
                                permit,
                                job_shutdown.clone(),
                            ));
                        }
                    }
                    Err(e) => error!(error = %e, "failed to claim jobs"),
                }
            }

            while let Some(res) = tasks.try_join_next() {
                log_join_result(res);
            }

            // Batch penuh & masih ada slot → kemungkinan masih ada job menunggu, klaim lagi.
            if claimed_full_batch && semaphore.available_permits() > 0 {
                continue;
            }

            tokio::select! {
                () = shutdown.cancelled() => break,
                () = wake.notified() => {}
                () = tokio::time::sleep(cfg.poll_interval) => {}
                Some(res) = tasks.join_next(), if !tasks.is_empty() => log_join_result(res),
            }
        }

        info!(
            worker_id = %cfg.worker_id,
            in_flight = tasks.len(),
            "job worker stopping; waiting for running jobs"
        );
        if let Some(t) = listener_task {
            t.abort();
        }

        let drained = tokio::time::timeout(cfg.shutdown_grace, async {
            while let Some(res) = tasks.join_next().await {
                log_join_result(res);
            }
        })
        .await;
        if drained.is_err() {
            warn!(
                remaining = tasks.len(),
                "shutdown grace period elapsed; cancelling remaining jobs"
            );
            job_shutdown.cancel();
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        match self.queue.release_owned(&cfg.worker_id).await {
            Ok(0) => {}
            Ok(n) => warn!(released = n, "released leases of unfinished jobs"),
            Err(e) => error!(error = %e, "failed to release job leases"),
        }
        info!(worker_id = %cfg.worker_id, "job worker stopped");
        Ok(())
    }

    async fn maintenance(&self, seen: &mut HashSet<(String, String, String)>) {
        match self.queue.reap_expired_leases().await {
            Ok((0, 0)) => {}
            Ok((requeued, dead)) => {
                warn!(requeued, dead, "reaped jobs with expired leases");
                if dead > 0 {
                    metrics::counter!(names::JOBS_DEAD_TOTAL, "reason" => "lease_expired")
                        .increment(dead);
                }
            }
            Err(e) => error!(error = %e, "lease reaper failed"),
        }
        match self
            .queue
            .purge_finished(self.config.finished_retention, 1000)
            .await
        {
            Ok(0) => {}
            Ok(n) => debug!(purged = n, "purged finished jobs"),
            Err(e) => error!(error = %e, "job purge failed"),
        }
        match self.queue.depth().await {
            Ok(rows) => {
                let mut current = HashSet::new();
                for row in rows {
                    let key = (row.queue, row.priority.to_string(), row.status);
                    set_depth_gauge(&key, row.count as f64);
                    current.insert(key);
                }
                for key in seen.difference(&current) {
                    set_depth_gauge(key, 0.0);
                }
                seen.extend(current);
            }
            Err(e) => error!(error = %e, "queue depth query failed"),
        }
    }
}

fn set_depth_gauge(key: &(String, String, String), value: f64) {
    metrics::gauge!(
        names::JOBS_QUEUE_DEPTH,
        "queue" => key.0.clone(),
        "priority" => key.1.clone(),
        "status" => key.2.clone()
    )
    .set(value);
}

fn log_join_result(res: Result<(), tokio::task::JoinError>) {
    if let Err(e) = res
        && !e.is_cancelled()
    {
        error!(error = %e, "job task failed unexpectedly");
    }
}

/// Task `LISTEN` (dibatalkan lewat `abort` saat shutdown, jadi `recv` tidak perlu cancel-safe).
async fn listen_for_jobs(pool: sqlx::PgPool, queues: Vec<String>, wake: Arc<Notify>) {
    loop {
        let mut listener = match PgListener::connect_with(&pool).await {
            Ok(l) => l,
            Err(e) => {
                warn!(error = %e, "job listener connect failed; relying on polling");
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
        };
        if let Err(e) = listener.listen(NOTIFY_CHANNEL).await {
            warn!(error = %e, "LISTEN failed; relying on polling");
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        loop {
            match listener.recv().await {
                Ok(n) => {
                    if queues.iter().any(|q| q == n.payload()) {
                        wake.notify_one();
                    }
                }
                Err(e) => {
                    warn!(error = %e, "job listener error; reconnecting");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    break;
                }
            }
        }
    }
}

async fn run_job(
    queue: JobQueue,
    registry: Arc<HandlerRegistry>,
    cfg: WorkerConfig,
    job: Job,
    permit: OwnedSemaphorePermit,
    shutdown: CancellationToken,
) {
    let _permit = permit;
    let span = info_span!(
        "job",
        job_id = %job.id,
        kind = %job.kind,
        queue = %job.queue,
        attempt = job.attempts
    );
    async move {
        metrics::gauge!(names::WORKER_BUSY).increment(1.0);
        let started = Instant::now();
        let id = job.id;
        let kind = job.kind.clone();
        let queue_name = job.queue.clone();
        let attempt = u32::try_from(job.attempts).unwrap_or(1);

        let result = match registry.get(&job.kind) {
            None => Err(JobError::permanent(format!(
                "no handler registered for job kind {:?}",
                job.kind
            ))),
            Some(handler) => {
                let ctx = JobContext {
                    job,
                    shutdown: shutdown.clone(),
                };
                let fut = AssertUnwindSafe(handler.handle(ctx)).catch_unwind();
                tokio::select! {
                    res = fut => res.unwrap_or_else(|_| Err(JobError::retry("job handler panicked"))),
                    () = heartbeat(&queue, id, &cfg.worker_id, cfg.lease) => {
                        Err(JobError::retry("heartbeat ended unexpectedly"))
                    }
                }
            }
        };

        let elapsed = started.elapsed().as_secs_f64();
        metrics::histogram!(
            names::JOB_DURATION_SECONDS,
            "queue" => queue_name.clone(),
            "kind" => kind.clone()
        )
        .record(elapsed);

        match result {
            Ok(()) => match queue.complete(id, &cfg.worker_id).await {
                Ok(true) => {
                    metrics::counter!(
                        names::JOBS_COMPLETED_TOTAL,
                        "queue" => queue_name,
                        "kind" => kind
                    )
                    .increment(1);
                    debug!(elapsed_secs = elapsed, "job succeeded");
                }
                Ok(false) => warn!("job finished but its lease was lost; it may run again"),
                Err(e) => error!(error = %e, "failed to mark job as succeeded"),
            },
            Err(err) => {
                let (delay, permanent) = match &err {
                    JobError::Retry(_) => (cfg.backoff.delay(attempt), false),
                    JobError::RetryAfter { delay, .. } => (*delay, false),
                    JobError::Permanent(_) => (Duration::ZERO, true),
                };
                metrics::counter!(
                    names::JOBS_FAILED_TOTAL,
                    "queue" => queue_name,
                    "kind" => kind
                )
                .increment(1);
                match queue
                    .fail(id, &cfg.worker_id, err.message(), delay, permanent)
                    .await
                {
                    Ok(FailOutcome::Retrying { run_at }) => {
                        warn!(error = %err, retry_at = %run_at, "job failed; will retry");
                    }
                    Ok(FailOutcome::Dead) => {
                        metrics::counter!(names::JOBS_DEAD_TOTAL, "reason" => "failed")
                            .increment(1);
                        error!(error = %err, "job moved to dead-letter queue");
                    }
                    Ok(FailOutcome::LeaseLost) => {
                        warn!(error = %err, "job failed but its lease was lost");
                    }
                    Err(e) => error!(error = %e, "failed to record job failure"),
                }
            }
        }
        metrics::gauge!(names::WORKER_BUSY).decrement(1.0);
    }
    .instrument(span)
    .await;
}

/// Perpanjang lease tiap `lease/3` selama job berjalan. Tidak pernah selesai.
async fn heartbeat(queue: &JobQueue, id: uuid::Uuid, worker_id: &str, lease: Duration) {
    let period = (lease / 3).max(Duration::from_millis(100));
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    let mut lease_lost = false;
    loop {
        interval.tick().await;
        if lease_lost {
            continue;
        }
        match queue.extend_lease(id, worker_id, lease).await {
            Ok(true) => {}
            Ok(false) => {
                warn!(job_id = %id, "job lease lost while running");
                lease_lost = true;
            }
            Err(e) => warn!(job_id = %id, error = %e, "failed to extend job lease"),
        }
    }
}
