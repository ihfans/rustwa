//! Turns events into deliveries and sends them.
//!
//! Any number of dispatchers may run. An event is dispatched in one transaction that creates its
//! deliveries and marks it, so it is neither lost nor dispatched twice. An attempt is claimed
//! under a lease: if its worker disappears, the delivery becomes due again when the lease ends.
//! The attempt was counted when it was claimed, so that this cannot go on forever.

use std::sync::Arc;
use std::time::Duration;

use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, new_uuid};
use rustwa_crypto::KeyManagementProvider;
use rustwa_events::Event;
use rustwa_observability::names;
use rustwa_storage::PgPool;
use rustwa_tenancy::{
    PlatformAccess, PlatformTx, TenantContext, TenantTx, db_err, platform_tx, tenant_tx,
};
use time::OffsetDateTime;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::deliveries::{self, Attempt, MAX_ATTEMPTS};
use crate::sender::{DeliveryError, Outcome, Request, Sender};
use crate::{endpoints, signature};

const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(60);
/// Deliveries given up per round because their webhook is disabled or they broke off too often.
const SWEEP_BATCH: i64 = 500;
/// Pauses before a failed database transaction is tried again. Together with the time a
/// transaction may wait for a connection this stays within the lease.
const DB_RETRY: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(1)];

#[derive(Debug, Clone)]
pub struct DispatcherConfig {
    /// Attempts at the same time in this process.
    pub max_running: usize,
    /// Attempts at the same time for one tenant, over all processes.
    pub max_per_tenant: i64,
    /// Attempts at the same time for one webhook, over all processes.
    pub max_per_webhook: i64,
    /// Events per transaction.
    pub event_batch: i64,
    pub poll_interval: Duration,
    /// Must be longer than [`Sender::timeout`] plus the time for a few queries.
    pub lease: Duration,
}

impl Default for DispatcherConfig {
    fn default() -> Self {
        Self {
            max_running: 64,
            max_per_tenant: 16,
            max_per_webhook: 4,
            // Times [`endpoints::MAX_PER_TENANT`] deliveries at most.
            event_batch: 100,
            poll_interval: Duration::from_secs(1),
            lease: Duration::from_secs(60),
        }
    }
}

pub struct Dispatcher {
    pool: PgPool,
    kms: Option<Arc<dyn KeyManagementProvider>>,
    sender: Sender,
    config: DispatcherConfig,
}

impl Dispatcher {
    /// Without `kms` nothing can be signed: events are still dispatched, and the deliveries wait.
    pub fn new(
        pool: PgPool,
        kms: Option<Arc<dyn KeyManagementProvider>>,
        sender: Sender,
        config: DispatcherConfig,
    ) -> Self {
        Self {
            pool,
            kms,
            sender,
            config,
        }
    }

    /// Run until `shutdown`, then let running attempts finish.
    pub async fn run(self, shutdown: CancellationToken) {
        let this = Arc::new(self);
        let config = &this.config;
        info!(
            max_running = config.max_running,
            "webhook dispatcher started"
        );
        let mut running: JoinSet<()> = JoinSet::new();
        let mut housekeeping = Instant::now();
        while !shutdown.is_cancelled() {
            while running.try_join_next().is_some() {}
            let mut more = false;
            if housekeeping <= Instant::now() {
                housekeeping = Instant::now() + HOUSEKEEPING_INTERVAL;
                if let Err(e) = this.purge_secrets().await {
                    error!(error = %e, "cannot remove expired webhook secrets");
                }
                match this.purge_deleted().await {
                    // The next part right after the events that came in meanwhile.
                    Ok(true) => {
                        housekeeping = Instant::now();
                        more = true;
                    }
                    Ok(false) => {}
                    Err(e) => error!(error = %e, "cannot remove deleted webhooks"),
                }
            }
            match this.dispatch_events().await {
                Ok(n) => more |= n as i64 == config.event_batch,
                Err(e) => error!(error = %e, "cannot dispatch events"),
            }
            let free = config.max_running.saturating_sub(running.len());
            if free > 0 && this.kms.is_some() {
                match this.claim(free).await {
                    Ok(attempts) => {
                        for attempt in attempts {
                            let this = this.clone();
                            running.spawn(async move { this.deliver(attempt).await });
                        }
                    }
                    Err(e) => error!(error = %e, "cannot claim webhook deliveries"),
                }
            }
            if more {
                continue;
            }
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = sleep(config.poll_interval) => {}
                Some(_) = running.join_next(), if !running.is_empty() => {}
            }
        }
        // Whatever does not finish is attempted again after its lease.
        let grace = this.sender.timeout() + Duration::from_secs(5);
        let _ = timeout(grace, async {
            while running.join_next().await.is_some() {}
        })
        .await;
        info!("webhook dispatcher stopped");
    }

    /// Dispatch new events, then make one attempt for whatever is due and wait for the results.
    /// Returns the number of attempts. A single round of [`Self::run`], for tests.
    pub async fn run_once(self: &Arc<Self>) -> Result<usize, Error> {
        self.dispatch_events().await?;
        let mut running = JoinSet::new();
        for attempt in self.claim(self.config.max_running).await? {
            let this = self.clone();
            running.spawn(async move { this.deliver(attempt).await });
        }
        Ok(running.join_all().await.len())
    }

    async fn begin(&self) -> Result<PlatformTx, Error> {
        platform_tx(&self.pool, PlatformAccess::WebhookDispatch).await
    }

    async fn purge_secrets(&self) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        endpoints::purge_expired_secrets(&mut tx).await?;
        tx.commit().await
    }

    /// Remove part of a deleted webhook. Returns whether more may be left.
    pub async fn purge_deleted(&self) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let more = endpoints::purge_deleted(&mut tx).await?;
        tx.commit().await?;
        Ok(more)
    }

    /// Create the deliveries of new events. Returns the number of events.
    pub async fn dispatch_events(&self) -> Result<usize, Error> {
        let mut tx = self.begin().await?;
        let events: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM events WHERE dispatched_at IS NULL
             ORDER BY seq LIMIT $1 FOR UPDATE SKIP LOCKED",
        )
        .bind(self.config.event_batch)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        if events.is_empty() {
            return Ok(0);
        }
        // The lock keeps the webhooks from being deleted before the deliveries refer to them.
        let targets: Vec<(Uuid, Uuid, Uuid)> = sqlx::query_as(
            "SELECT e.id, w.id, w.tenant_id FROM events e
             JOIN webhooks w ON w.tenant_id = e.tenant_id
             WHERE e.id = ANY($1) AND w.enabled AND w.events && ARRAY[e.event_type, '*']
             ORDER BY e.seq, w.id FOR KEY SHARE OF w",
        )
        .bind(&events)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        if !targets.is_empty() {
            let ids: Vec<Uuid> = targets.iter().map(|_| new_uuid()).collect();
            let event_ids: Vec<Uuid> = targets.iter().map(|t| t.0).collect();
            let webhook_ids: Vec<Uuid> = targets.iter().map(|t| t.1).collect();
            let tenant_ids: Vec<Uuid> = targets.iter().map(|t| t.2).collect();
            sqlx::query(
                "INSERT INTO webhook_deliveries (id, event_id, webhook_id, tenant_id,
                                                 next_attempt_at)
                 SELECT *, now() FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[])
                 ON CONFLICT DO NOTHING",
            )
            .bind(ids)
            .bind(event_ids)
            .bind(webhook_ids)
            .bind(tenant_ids)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        sqlx::query("UPDATE events SET dispatched_at = now() WHERE id = ANY($1)")
            .bind(&events)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await?;
        Ok(events.len())
    }

    /// Take up to `limit` due deliveries, within the limits per tenant and webhook. Tenants and
    /// webhooks take turns, so a long backlog of one does not hold up the others. What already
    /// runs counts as a turn: whoever keeps the process waiting goes to the back.
    async fn claim(&self, limit: usize) -> Result<Vec<Attempt>, Error> {
        let mut tx = self.begin().await?;
        let due: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM webhook_deliveries
                            WHERE status = 'PENDING' AND next_attempt_at <= now())",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if !due {
            return Ok(Vec::new());
        }
        // One claim at a time, otherwise the limits would not hold across processes.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('rustwa:webhook_claims', 0))")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sweep(&mut tx).await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "WITH running AS (
                 SELECT tenant_id, webhook_id, count(*) AS n FROM webhook_deliveries
                 WHERE lease_id IS NOT NULL AND next_attempt_at > now()
                 GROUP BY tenant_id, webhook_id
             ),
             due AS (
                 SELECT d.id, w.tenant_id, d.next_attempt_at,
                        d.turn + coalesce(r.n, 0) AS turn
                 FROM webhooks w
                 JOIN tenants t ON t.id = w.tenant_id AND t.status = 'active'
                 LEFT JOIN running r ON r.webhook_id = w.id
                 CROSS JOIN LATERAL (
                     SELECT id, next_attempt_at,
                            row_number() OVER (ORDER BY next_attempt_at, id) AS turn
                     FROM webhook_deliveries
                     WHERE tenant_id = w.tenant_id AND webhook_id = w.id
                       AND status = 'PENDING' AND next_attempt_at <= now()
                     ORDER BY next_attempt_at, id
                     LIMIT greatest($1 - coalesce(r.n, 0), 0)
                 ) d
                 WHERE w.enabled
             ),
             ranked AS (
                 SELECT id, next_attempt_at,
                        row_number() OVER (PARTITION BY tenant_id
                                           ORDER BY turn, next_attempt_at, id)
                        + coalesce((SELECT sum(n) FROM running r
                                    WHERE r.tenant_id = due.tenant_id), 0) AS turn
                 FROM due
             )
             SELECT id FROM ranked WHERE turn <= $2
             ORDER BY turn, next_attempt_at, id LIMIT $3",
        )
        .bind(self.config.max_per_webhook)
        .bind(self.config.max_per_tenant)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        let attempts = sqlx::query_as(
            "UPDATE webhook_deliveries
             SET lease_id = gen_random_uuid(), attempt_count = attempt_count + 1,
                 next_attempt_at = now() + make_interval(secs => $2), updated_at = now()
             WHERE id IN (SELECT id FROM webhook_deliveries
                          WHERE id = ANY($1) AND status = 'PENDING' AND next_attempt_at <= now()
                          FOR UPDATE SKIP LOCKED)
             RETURNING id, webhook_id, event_id, lease_id, attempt_count, single_attempt",
        )
        .bind(ids)
        .bind(self.config.lease.as_secs_f64())
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await?;
        Ok(attempts)
    }

    /// Make one attempt and store its result.
    async fn deliver(&self, attempt: Attempt) {
        let ctx = match with_retry(|| self.context(&attempt)).await {
            Ok(Some(ctx)) => ctx,
            // Disabled or suspended since the claim. The lease ends on its own.
            Ok(None) => return,
            Err(e) => {
                warn!(error = %e, delivery_id = %attempt.id, "cannot start a webhook delivery");
                return;
            }
        };
        let tenant_id = ctx.tenant_id();
        // No transaction is open while the endpoint is contacted.
        let outcome = match with_retry(|| self.prepare(&ctx, &attempt)).await {
            Ok(Some(request)) => self.sender.send(request).await,
            Ok(None) => Outcome::NOT_SUBSCRIBED,
            // Deleted in the meantime.
            Err(e) if e.code() == ErrorCode::NotFound => return,
            Err(e) => {
                error!(error = %e, %tenant_id, delivery_id = %attempt.id,
                       "cannot prepare a webhook delivery");
                Outcome::INTERNAL
            }
        };
        let result = outcome.error.map_or("DELIVERED", DeliveryError::as_str);
        metrics::counter!(names::WEBHOOK_ATTEMPTS_TOTAL, "result" => result).increment(1);
        if let Some(latency) = outcome.latency {
            metrics::histogram!(names::WEBHOOK_ATTEMPT_DURATION_SECONDS)
                .record(latency.as_secs_f64());
        }
        // If this fails the delivery is repeated after its lease: at least once.
        if let Err(e) = with_retry(|| self.store(&ctx, &attempt, &outcome)).await {
            error!(error = %e, %tenant_id, delivery_id = %attempt.id,
                   "cannot store the result of a webhook delivery");
        }
    }

    async fn context(&self, attempt: &Attempt) -> Result<Option<TenantContext>, Error> {
        let mut tx = self.begin().await?;
        let ctx =
            TenantContext::for_webhook_delivery(&mut tx, attempt.id, attempt.lease_id).await?;
        tx.commit().await?;
        Ok(ctx)
    }

    async fn store(
        &self,
        ctx: &TenantContext,
        attempt: &Attempt,
        outcome: &Outcome,
    ) -> Result<(), Error> {
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        deliveries::finish(&mut tx, attempt, outcome).await?;
        tx.commit().await
    }

    /// `None` when the webhook no longer subscribes to the event.
    async fn prepare(
        &self,
        ctx: &TenantContext,
        attempt: &Attempt,
    ) -> Result<Option<Request>, Error> {
        let kms = self
            .kms
            .as_deref()
            .ok_or_else(|| Error::internal("no master key"))?;
        let mut tx = tenant_tx(&self.pool, ctx).await?;
        let webhook = endpoints::get(&mut tx, attempt.webhook_id).await?;
        let secrets = endpoints::signing_secrets(&mut tx, kms, attempt.webhook_id).await?;
        let envelope = match attempt.event_id {
            Some(id) => {
                let event = load_event(&mut tx, id).await?;
                // The address and the subscription come from the same row. Whoever set this
                // address had the right to read messages only if the subscription has them.
                if !endpoints::subscribes(&webhook.events, &event.event_type) {
                    return Ok(None);
                }
                rustwa_messaging::view::envelopes(&mut tx, &[event], true)
                    .await?
                    .pop()
                    .ok_or(ErrorCode::NotFound)?
            }
            None => {
                let delivery = deliveries::get(&mut tx, attempt.webhook_id, attempt.id).await?;
                deliveries::test_envelope(ctx.tenant_id(), &delivery)
            }
        };
        tx.commit().await?;

        let body = serde_json::to_string(&envelope).map_err(Error::internal)?;
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let signature = signature::sign(
            secrets.iter().map(|s| s.expose()),
            timestamp,
            &envelope.id,
            body.as_bytes(),
        );
        let delivery_id = PrefixedId::from_uuid(IdPrefix::WebhookDelivery, attempt.id);
        Ok(Some(Request {
            url: webhook.url,
            headers: vec![
                ("x-rustwa-event-id", envelope.id),
                ("x-rustwa-event-type", envelope.event_type),
                ("x-rustwa-event-version", envelope.version.to_string()),
                ("x-rustwa-delivery-id", delivery_id.to_string()),
                ("x-rustwa-timestamp", timestamp.to_string()),
                ("x-rustwa-signature", signature),
            ],
            body,
        }))
    }
}

/// Try a transaction again that failed because of the database, which is no fault of the
/// endpoint and should not cost one of its attempts.
async fn with_retry<T, F: Future<Output = Result<T, Error>>>(
    run: impl Fn() -> F,
) -> Result<T, Error> {
    for pause in DB_RETRY {
        match run().await {
            Err(e) if e.code().is_server_error() => {
                warn!(error = %e, "a webhook transaction failed; trying again");
                sleep(pause).await;
            }
            other => return other,
        }
    }
    run().await
}

async fn load_event(tx: &mut TenantTx, id: Uuid) -> Result<Event, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(
        "SELECT id, seq, session_id, event_type, event_version, payload, occurred_at
         FROM events WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Give up deliveries that must not be attempted again: what was left behind by a webhook that
/// was disabled at the same moment, and attempts that broke off when no more were allowed.
async fn sweep(tx: &mut PlatformTx) -> Result<(), Error> {
    sqlx::query(
        "UPDATE webhook_deliveries d
         SET status = 'FAILED', next_attempt_at = NULL, lease_id = NULL, updated_at = now(),
             error = CASE WHEN w.enabled THEN $1 ELSE $2 END
         FROM webhooks w
         WHERE w.id = d.webhook_id AND d.id IN (
             SELECT d.id FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id
             WHERE d.status = 'PENDING' AND d.next_attempt_at <= now()
               AND (NOT w.enabled OR (d.lease_id IS NOT NULL
                                      AND (d.single_attempt OR d.attempt_count >= $3)))
             ORDER BY d.next_attempt_at LIMIT $4 FOR UPDATE OF d SKIP LOCKED)",
    )
    .bind(DeliveryError::Internal.as_str())
    .bind(DeliveryError::WebhookDisabled.as_str())
    .bind(MAX_ATTEMPTS)
    .bind(SWEEP_BATCH)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}
