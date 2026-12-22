//! Test integrasi antrian job (butuh PostgreSQL; lihat `RUSTWA_TEST_DATABASE_URL`).

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustwa_jobs::{
    BackoffPolicy, EnqueueOutcome, FailOutcome, HandlerRegistry, JobContext, JobError, JobQueue,
    JobStatus, NewJob, Priority, Worker, WorkerConfig,
};
use rustwa_storage::test_support::TestDb;
use serde_json::json;
use tokio_util::sync::CancellationToken;

const LEASE: Duration = Duration::from_secs(30);

fn q() -> Vec<String> {
    vec!["default".to_owned()]
}

async fn wait_until<F, Fut>(timeout: Duration, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !check().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition not met within {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn count_status(queue: &JobQueue, status: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM jobs WHERE status = $1")
        .bind(status)
        .fetch_one(queue.pool())
        .await
        .unwrap()
}

fn fast_config(concurrency: usize) -> WorkerConfig {
    let mut cfg = WorkerConfig::new(q(), concurrency);
    cfg.poll_interval = Duration::from_millis(50);
    cfg.maintenance_interval = Duration::from_millis(200);
    cfg.lease = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(5);
    cfg.backoff = BackoffPolicy {
        base: Duration::ZERO,
        max: Duration::ZERO,
        jitter: false,
    };
    cfg
}

#[tokio::test]
async fn enqueue_claim_complete_with_priority_order() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());

    let bulk = queue
        .enqueue(
            &NewJob::new("default", "test.bulk", json!({}))
                .unwrap()
                .priority(Priority::Bulk),
        )
        .await
        .unwrap();
    let normal = queue
        .enqueue(&NewJob::new("default", "test.normal", json!({})).unwrap())
        .await
        .unwrap();
    let otp = queue
        .enqueue(
            &NewJob::new("default", "test.otp", json!({"code": 1}))
                .unwrap()
                .priority(Priority::Critical),
        )
        .await
        .unwrap();
    // Job tertunda dan antrian lain tidak ikut diklaim.
    queue
        .enqueue(
            &NewJob::new("default", "test.later", json!({}))
                .unwrap()
                .delay(Duration::from_secs(3600)),
        )
        .await
        .unwrap();
    queue
        .enqueue(&NewJob::new("other", "test.other", json!({})).unwrap())
        .await
        .unwrap();

    let claimed = queue.claim(&q(), 10, "w1", LEASE).await.unwrap();
    let ids: Vec<_> = claimed.iter().map(|j| j.id).collect();
    assert_eq!(
        ids,
        vec![otp.id().unwrap(), normal.id().unwrap(), bulk.id().unwrap()]
    );
    for job in &claimed {
        assert_eq!(job.status, JobStatus::Running);
        assert_eq!(job.attempts, 1);
        assert_eq!(job.lease_owner.as_deref(), Some("w1"));
        assert!(job.lease_expires_at.is_some());
    }
    assert!(queue.claim(&q(), 10, "w2", LEASE).await.unwrap().is_empty());

    // Worker lain tidak bisa menyelesaikan job milik w1.
    assert!(!queue.complete(claimed[0].id, "w2").await.unwrap());
    assert!(queue.complete(claimed[0].id, "w1").await.unwrap());
    let done = queue.get(claimed[0].id).await.unwrap().unwrap();
    assert_eq!(done.status, JobStatus::Succeeded);
    assert!(done.completed_at.is_some() && done.lease_owner.is_none());

    assert!(
        queue
            .extend_lease(claimed[1].id, "w1", LEASE)
            .await
            .unwrap()
    );
    assert!(
        !queue
            .extend_lease(claimed[1].id, "w2", LEASE)
            .await
            .unwrap()
    );

    db.cleanup().await;
}

#[tokio::test]
async fn dedup_key_and_validation() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());
    let job = NewJob::new("default", "test.dedup", json!({}))
        .unwrap()
        .dedup_key("k1");

    let first = queue.enqueue(&job).await.unwrap();
    assert!(first.is_created());
    let second = queue.enqueue(&job).await.unwrap();
    assert_eq!(second, EnqueueOutcome::Duplicate(first.id()));

    // Setelah selesai, key boleh dipakai lagi.
    let claimed = queue.claim(&q(), 1, "w", LEASE).await.unwrap();
    assert!(queue.complete(claimed[0].id, "w").await.unwrap());
    assert!(queue.enqueue(&job).await.unwrap().is_created());

    // Validasi input.
    let bad_queue = NewJob::new("Bad Queue", "k", json!({})).unwrap();
    assert!(queue.enqueue(&bad_queue).await.is_err());
    let bad_attempts = NewJob::new("default", "k", json!({}))
        .unwrap()
        .max_attempts(0);
    assert!(queue.enqueue(&bad_attempts).await.is_err());
    let too_big = NewJob::new("default", "k", json!({ "x": "a".repeat(300 * 1024) })).unwrap();
    assert!(queue.enqueue(&too_big).await.is_err());

    db.cleanup().await;
}

#[tokio::test]
async fn concurrent_claims_never_overlap() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());
    for i in 0..40 {
        queue
            .enqueue(&NewJob::new("default", "test.par", json!({ "i": i })).unwrap())
            .await
            .unwrap();
    }
    let mut handles = Vec::new();
    for w in 0..4 {
        let queue = queue.clone();
        handles.push(tokio::spawn(async move {
            let mut ids = Vec::new();
            loop {
                let jobs = queue.claim(&q(), 3, &format!("w{w}"), LEASE).await.unwrap();
                if jobs.is_empty() {
                    break;
                }
                ids.extend(jobs.into_iter().map(|j| j.id));
            }
            ids
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.await.unwrap());
    }
    let unique: HashSet<_> = all.iter().collect();
    assert_eq!(all.len(), 40);
    assert_eq!(unique.len(), 40);
    db.cleanup().await;
}

#[tokio::test]
async fn retry_backoff_then_dead_letter_then_requeue() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());
    let id = queue
        .enqueue(
            &NewJob::new("default", "test.fail", json!({}))
                .unwrap()
                .max_attempts(2),
        )
        .await
        .unwrap()
        .id()
        .unwrap();

    let job = queue.claim(&q(), 1, "w", LEASE).await.unwrap().remove(0);
    let outcome = queue
        .fail(job.id, "w", "boom", Duration::from_secs(60), false)
        .await
        .unwrap();
    let FailOutcome::Retrying { run_at } = outcome else {
        panic!("expected retry, got {outcome:?}");
    };
    assert!(run_at > time::OffsetDateTime::now_utc() + time::Duration::seconds(50));
    // Belum waktunya → tidak bisa diklaim.
    assert!(queue.claim(&q(), 1, "w", LEASE).await.unwrap().is_empty());

    sqlx::query("UPDATE jobs SET run_at = now() WHERE id = $1")
        .bind(id)
        .execute(queue.pool())
        .await
        .unwrap();
    let job = queue.claim(&q(), 1, "w", LEASE).await.unwrap().remove(0);
    assert_eq!(job.attempts, 2);
    assert_eq!(job.last_error.as_deref(), Some("boom"));
    let outcome = queue
        .fail(job.id, "w", "boom again", Duration::ZERO, false)
        .await
        .unwrap();
    assert_eq!(outcome, FailOutcome::Dead);

    let dead = queue.list_dead("default", 10).await.unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].status, JobStatus::Dead);
    assert!(dead[0].dead_at.is_some());

    assert!(queue.retry_dead(id).await.unwrap());
    let job = queue.get(id).await.unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Pending);
    assert_eq!(job.attempts, 0);

    // Error permanen langsung dead walau percobaan tersisa.
    let job = queue.claim(&q(), 1, "w", LEASE).await.unwrap().remove(0);
    let outcome = queue
        .fail(job.id, "w", "invalid", Duration::ZERO, true)
        .await
        .unwrap();
    assert_eq!(outcome, FailOutcome::Dead);
    // Fail tanpa lease → LeaseLost.
    assert_eq!(
        queue
            .fail(job.id, "w", "x", Duration::ZERO, false)
            .await
            .unwrap(),
        FailOutcome::LeaseLost
    );

    // Cancel hanya untuk pending.
    let pending = queue
        .enqueue(&NewJob::new("default", "test.cancel", json!({})).unwrap())
        .await
        .unwrap()
        .id()
        .unwrap();
    assert!(queue.cancel(pending).await.unwrap());
    assert!(!queue.cancel(pending).await.unwrap());

    db.cleanup().await;
}

#[tokio::test]
async fn expired_leases_are_reaped() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());
    queue
        .enqueue(&NewJob::new("default", "test.crash", json!({})).unwrap())
        .await
        .unwrap();
    queue
        .enqueue(
            &NewJob::new("default", "test.crash.last", json!({}))
                .unwrap()
                .max_attempts(1),
        )
        .await
        .unwrap();
    let jobs = queue.claim(&q(), 2, "crashed", LEASE).await.unwrap();
    assert_eq!(jobs.len(), 2);
    sqlx::query("UPDATE jobs SET lease_expires_at = now() - interval '1 second'")
        .execute(queue.pool())
        .await
        .unwrap();
    let (requeued, dead) = queue.reap_expired_leases().await.unwrap();
    assert_eq!((requeued, dead), (1, 1));
    let again = queue.claim(&q(), 5, "w2", LEASE).await.unwrap();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].kind, "test.crash");
    assert_eq!(again[0].attempts, 2);

    // Release saat shutdown tidak menghitung percobaan.
    assert_eq!(queue.release_owned("w2").await.unwrap(), 1);
    let job = queue.get(again[0].id).await.unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Pending);
    assert_eq!(job.attempts, 1);

    let depth = queue.depth().await.unwrap();
    assert!(depth.iter().any(|d| d.status == "dead" && d.count == 1));
    db.cleanup().await;
}

#[tokio::test]
async fn worker_processes_jobs_with_retries_and_dead_letter() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());

    let ok_count = Arc::new(AtomicUsize::new(0));
    let flaky_calls = Arc::new(AtomicUsize::new(0));
    let ok = ok_count.clone();
    let flaky = flaky_calls.clone();
    let registry = HandlerRegistry::new()
        .register("test.ok", move |ctx: JobContext| {
            let ok = ok.clone();
            async move {
                let payload: serde_json::Value = ctx.payload()?;
                assert!(payload.get("n").is_some());
                tokio::time::sleep(Duration::from_millis(10)).await;
                ok.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .register("test.flaky", move |_ctx: JobContext| {
            let flaky = flaky.clone();
            async move {
                if flaky.fetch_add(1, Ordering::SeqCst) < 2 {
                    Err(JobError::retry("transient"))
                } else {
                    Ok(())
                }
            }
        })
        .register("test.always_fails", |_ctx: JobContext| async {
            Err(JobError::retry("still broken"))
        })
        .register("test.panics", |_ctx: JobContext| async {
            panic!("handler bug");
        });

    for n in 0..20 {
        queue
            .enqueue(&NewJob::new("default", "test.ok", json!({ "n": n })).unwrap())
            .await
            .unwrap();
    }
    queue
        .enqueue(&NewJob::new("default", "test.flaky", json!({})).unwrap())
        .await
        .unwrap();
    queue
        .enqueue(
            &NewJob::new("default", "test.always_fails", json!({}))
                .unwrap()
                .max_attempts(3),
        )
        .await
        .unwrap();
    queue
        .enqueue(
            &NewJob::new("default", "test.panics", json!({}))
                .unwrap()
                .max_attempts(1),
        )
        .await
        .unwrap();
    queue
        .enqueue(&NewJob::new("default", "test.unknown_kind", json!({})).unwrap())
        .await
        .unwrap();

    let shutdown = CancellationToken::new();
    let worker = Worker::new(queue.clone(), registry, fast_config(4));
    let handle = tokio::spawn(worker.run(shutdown.clone()));

    wait_until(Duration::from_secs(20), || {
        let queue = queue.clone();
        async move {
            count_status(&queue, "succeeded").await == 21 && count_status(&queue, "dead").await == 3
        }
    })
    .await;
    assert_eq!(ok_count.load(Ordering::SeqCst), 20);
    assert_eq!(flaky_calls.load(Ordering::SeqCst), 3);

    let dead = queue.list_dead("default", 10).await.unwrap();
    let errors: Vec<_> = dead.iter().filter_map(|j| j.last_error.clone()).collect();
    assert!(errors.iter().any(|e| e.contains("still broken")));
    assert!(errors.iter().any(|e| e.contains("panicked")));
    assert!(errors.iter().any(|e| e.contains("no handler registered")));

    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("worker did not stop")
        .unwrap()
        .unwrap();
    db.cleanup().await;
}

#[tokio::test]
async fn graceful_shutdown_waits_for_running_job_and_releases_stuck_ones() {
    let db = TestDb::new().await;
    let queue = JobQueue::new(db.pool().clone());
    let started = Arc::new(AtomicUsize::new(0));
    let s = started.clone();
    let registry = HandlerRegistry::new()
        .register("test.slow", move |_ctx: JobContext| {
            let s = s.clone();
            async move {
                s.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(())
            }
        })
        .register("test.stuck", |ctx: JobContext| async move {
            // Mengabaikan shutdown sampai grace habis.
            tokio::time::sleep(Duration::from_secs(600)).await;
            let _ = ctx;
            Ok(())
        });

    let slow = queue
        .enqueue(&NewJob::new("default", "test.slow", json!({})).unwrap())
        .await
        .unwrap()
        .id()
        .unwrap();
    let stuck = queue
        .enqueue(&NewJob::new("default", "test.stuck", json!({})).unwrap())
        .await
        .unwrap()
        .id()
        .unwrap();

    let mut cfg = fast_config(2);
    cfg.shutdown_grace = Duration::from_secs(2);
    let shutdown = CancellationToken::new();
    let handle = tokio::spawn(Worker::new(queue.clone(), registry, cfg).run(shutdown.clone()));

    wait_until(Duration::from_secs(10), || {
        let queue = queue.clone();
        let started = started.clone();
        async move {
            started.load(Ordering::SeqCst) == 1 && count_status(&queue, "running").await == 2
        }
    })
    .await;
    shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("worker did not stop")
        .unwrap()
        .unwrap();

    // Job lambat selesai dalam masa grace; job macet dilepas kembali ke pending.
    assert_eq!(
        queue.get(slow).await.unwrap().unwrap().status,
        JobStatus::Succeeded
    );
    let stuck = queue.get(stuck).await.unwrap().unwrap();
    assert_eq!(stuck.status, JobStatus::Pending);
    assert_eq!(stuck.attempts, 0);
    assert!(stuck.lease_owner.is_none());
    db.cleanup().await;
}
