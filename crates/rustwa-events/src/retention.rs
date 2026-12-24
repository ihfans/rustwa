//! Removal of old events.

use std::time::Duration;

use rustwa_core::Error;
use rustwa_tenancy::{PlatformAccess, db_err, platform_tx};
use sqlx::PgPool;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

const INTERVAL: Duration = Duration::from_secs(3600);
const BATCH: i64 = 1000;
/// Between batches, so that a large backlog does not keep the database busy.
const PAUSE: Duration = Duration::from_millis(100);

/// Remove events older than `keep` now and every hour, until `stop`. Several workers may run
/// this at the same time.
pub async fn run(pool: PgPool, keep: Duration, stop: CancellationToken) {
    let work = async {
        loop {
            match purge(&pool, keep).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "old events removed"),
                Err(e) => tracing::warn!(error = %e, "cannot remove old events"),
            }
            sleep(INTERVAL).await;
        }
    };
    tokio::select! {
        () = stop.cancelled() => {}
        () = work => {}
    }
}

/// Remove all events older than `keep`, except those that webhooks still need. Returns how many.
pub async fn purge(pool: &PgPool, keep: Duration) -> Result<u64, Error> {
    let mut removed = 0;
    loop {
        let batch = purge_batch(pool, keep).await?;
        removed += batch.unsigned_abs();
        if batch < BATCH {
            return Ok(removed);
        }
        sleep(PAUSE).await;
    }
}

async fn purge_batch(pool: &PgPool, keep: Duration) -> Result<i64, Error> {
    let mut tx = platform_tx(pool, PlatformAccess::EventRetention).await?;
    let removed: i64 = sqlx::query_scalar(
        "WITH old AS (
             SELECT id FROM events e
             WHERE occurred_at < now() - make_interval(secs => $1)
               AND dispatched_at IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM webhook_deliveries d
                               WHERE d.tenant_id = e.tenant_id AND d.event_id = e.id
                                 AND d.status = 'PENDING')
             ORDER BY occurred_at LIMIT $2 FOR UPDATE SKIP LOCKED
         ), removed AS (
             DELETE FROM events WHERE id IN (SELECT id FROM old)
             RETURNING tenant_id, COALESCE(session_id, tenant_id) AS scope_id, seq
         ), marks AS (
             INSERT INTO event_retention_marks AS m (tenant_id, scope_id, purged_seq)
             SELECT tenant_id, scope_id, max(seq) FROM removed
             GROUP BY tenant_id, scope_id ORDER BY tenant_id, scope_id
             ON CONFLICT (tenant_id, scope_id)
             DO UPDATE SET purged_seq = GREATEST(m.purged_seq, EXCLUDED.purged_seq)
         )
         SELECT count(*) FROM removed",
    )
    .bind(keep.as_secs_f64())
    .bind(BATCH)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await?;
    Ok(removed)
}
