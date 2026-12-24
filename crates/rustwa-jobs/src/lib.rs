//! Antrian job durable berbasis PostgreSQL (tanpa Redis).
//!
//! - **Enqueue** idempoten opsional (`dedup_key`), bisa di dalam transaksi pemanggil.
//! - **Claim** memakai `FOR UPDATE SKIP LOCKED`, urut `priority` (0 = tertinggi) lalu `run_at`.
//! - **Lease / visibility timeout**: job `running` punya `lease_expires_at`; worker memperpanjang
//!   lease (heartbeat). Lease kedaluwarsa (worker crash) dikembalikan ke `pending` oleh reaper.
//! - **Retry** dengan exponential backoff + jitter; melewati `max_attempts` → `dead` (dead-letter).
//! - **Worker** dengan konkurensi terbatas (semaphore), wake-up via `LISTEN/NOTIFY` + polling,
//!   dan graceful shutdown (berhenti klaim, tunggu job berjalan, lepas lease yang tersisa).

pub mod backoff;
pub mod queue;
pub mod worker;

pub use backoff::BackoffPolicy;
pub use queue::{
    EnqueueOutcome, FailOutcome, Job, JobQueue, JobStatus, JobsError, NOTIFY_CHANNEL, NewJob,
    Priority, QueueDepth,
};
pub use worker::{
    HandlerRegistry, JobContext, JobError, JobHandler, Worker, WorkerConfig, default_worker_id,
};
