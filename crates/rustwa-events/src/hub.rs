//! What the event streams of one process share: wake-ups, limits, and the settled position.
//!
//! Numbers of events are handed out before commit, so a lower one can appear after a higher one.
//! A position is *settled* once every transaction that may hold a number up to it has ended. It
//! is found without locks:
//!
//! 1. An event with number `n` is visible, so all numbers up to `n` were handed out, each to a
//!    transaction that already had an ID (a trigger on the table sees to that).
//! 2. A new transaction ID `x` is taken. It is higher than all of those.
//! 3. When no transaction below `x` runs any more, `n` is settled.
//!
//! The upper bound of a snapshot (`pg_snapshot_xmax`) cannot replace step 2: it follows the last
//! *completed* transaction, and running ones can be above it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{Semaphore, SemaphorePermit, watch};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::{CancellationToken, DropGuard};
use uuid::Uuid;

use crate::NOTIFY_CHANNEL;

/// Shortest time between two attempts to settle a position. Each takes a transaction ID.
const SETTLE_INTERVAL: Duration = Duration::from_millis(200);
/// Same while a transaction is in the way.
const SETTLE_RETRY_MAX: Duration = Duration::from_secs(2);
const SETTLE_WARN_AFTER: Duration = Duration::from_secs(60);
const RECONNECT_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
pub struct HubLimits {
    /// Open streams in this process.
    pub total: usize,
    /// Open streams of one tenant in this process.
    pub per_tenant: usize,
    /// Open streams of one person or API key in a tenant in this process.
    pub per_caller: usize,
}

/// The process, the tenant, or the caller has as many streams open as allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("too many event streams")]
pub struct TooManyStreams;

/// Shared by all streams of a process. Holds one database connection for `LISTEN`, from the first
/// stream on.
#[derive(Clone)]
pub struct EventHub {
    inner: Arc<Inner>,
}

struct Inner {
    pool: PgPool,
    limits: HubLimits,
    streams: Arc<Mutex<Streams>>,
    /// Highest event number seen by any stream.
    observed: watch::Sender<i64>,
    settled: watch::Sender<i64>,
    /// Leaves database connections to the rest of the API when many streams wake up.
    reads: Semaphore,
    stop: CancellationToken,
    _stop_on_drop: DropGuard,
}

#[derive(Default)]
struct Streams {
    total: usize,
    tenants: HashMap<Uuid, TenantStreams>,
    started: bool,
}

struct TenantStreams {
    count: usize,
    callers: HashMap<Uuid, usize>,
    wake: watch::Sender<()>,
}

fn lock(streams: &Mutex<Streams>) -> MutexGuard<'_, Streams> {
    // Counters stay consistent: nothing in the critical sections panics halfway.
    streams.lock().unwrap_or_else(PoisonError::into_inner)
}

impl EventHub {
    pub fn new(pool: PgPool, limits: HubLimits) -> Self {
        let stop = CancellationToken::new();
        let reads = (pool.options().get_max_connections() / 2).clamp(1, 4);
        Self {
            inner: Arc::new(Inner {
                limits,
                streams: Arc::default(),
                observed: watch::Sender::new(0),
                settled: watch::Sender::new(0),
                reads: Semaphore::new(reads as usize),
                _stop_on_drop: stop.clone().drop_guard(),
                stop,
                pool,
            }),
        }
    }

    /// Take a place for a stream of `caller`, a user or API key, in `tenant_id`. It is given back when the result is dropped.
    /// Subscribe before reading, so that nothing is missed in between.
    pub fn subscribe(&self, tenant_id: Uuid, caller: Uuid) -> Result<Subscription, TooManyStreams> {
        let mut streams = lock(&self.inner.streams);
        let limits = self.inner.limits;
        let (of_tenant, of_caller) = streams.tenants.get(&tenant_id).map_or((0, 0), |t| {
            (t.count, t.callers.get(&caller).copied().unwrap_or(0))
        });
        if streams.total >= limits.total
            || of_tenant >= limits.per_tenant
            || of_caller >= limits.per_caller
        {
            return Err(TooManyStreams);
        }
        if !streams.started {
            streams.started = true;
            self.start();
        }
        streams.total += 1;
        let tenant = streams
            .tenants
            .entry(tenant_id)
            .or_insert_with(|| TenantStreams {
                count: 0,
                callers: HashMap::new(),
                wake: watch::Sender::new(()),
            });
        tenant.count += 1;
        *tenant.callers.entry(caller).or_default() += 1;
        Ok(Subscription {
            streams: self.inner.streams.clone(),
            tenant_id,
            caller,
            wake: tenant.wake.subscribe(),
            settled: self.inner.settled.subscribe(),
        })
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    /// Streams open now.
    pub fn open_streams(&self) -> usize {
        lock(&self.inner.streams).total
    }

    /// Everything up to this number is visible to transactions that start now.
    pub fn settled(&self) -> i64 {
        *self.inner.settled.borrow()
    }

    /// Report the number of a visible event, to have it settled.
    pub fn observe(&self, seq: i64) {
        self.inner.observed.send_if_modified(|seen| {
            let higher = seq > *seen;
            if higher {
                *seen = seq;
            }
            higher
        });
    }

    /// Wait until `seq` is settled. `false` if that takes longer than `limit`.
    pub async fn wait_settled(&self, seq: i64, limit: Duration) -> bool {
        self.observe(seq);
        let mut settled = self.inner.settled.subscribe();
        matches!(
            timeout(limit, settled.wait_for(|s| *s >= seq)).await,
            Ok(Ok(_))
        )
    }

    /// Wait for a turn to use the database. Give it back before waiting for anything else.
    pub async fn turn(&self) -> Option<SemaphorePermit<'_>> {
        // Never closed.
        self.inner.reads.acquire().await.ok()
    }

    fn start(&self) {
        let inner = &self.inner;
        let (stop, pool) = (inner.stop.clone(), inner.pool.clone());
        let streams = inner.streams.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = listen(pool, &streams) => {}
            }
        });
        let (stop, pool) = (inner.stop.clone(), inner.pool.clone());
        let (observed, settled) = (inner.observed.subscribe(), inner.settled.clone());
        tokio::spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = settle(pool, observed, settled) => {}
            }
        });
    }
}

/// Place of one stream.
pub struct Subscription {
    streams: Arc<Mutex<Streams>>,
    tenant_id: Uuid,
    caller: Uuid,
    wake: watch::Receiver<()>,
    settled: watch::Receiver<i64>,
}

impl Subscription {
    /// Forget earlier wake-ups. Call it right before reading.
    pub fn reset(&mut self) {
        self.wake.mark_unchanged();
    }

    /// Wait until the tenant may have new events, or, if `position` is given, until something
    /// beyond it is settled.
    pub async fn changed(&mut self, position: Option<i64>) {
        let beyond = async {
            match position {
                Some(position) => self.settled.wait_for(|s| *s > position).await.is_ok(),
                None => false,
            }
        };
        tokio::select! {
            Ok(()) = self.wake.changed() => {}
            true = beyond => {}
            // The hub is gone.
            else => std::future::pending().await,
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        let mut streams = lock(&self.streams);
        streams.total -= 1;
        if let Some(tenant) = streams.tenants.get_mut(&self.tenant_id) {
            tenant.count -= 1;
            if let Some(n) = tenant.callers.get_mut(&self.caller) {
                *n -= 1;
                if *n == 0 {
                    tenant.callers.remove(&self.caller);
                }
            }
            if tenant.count == 0 {
                streams.tenants.remove(&self.tenant_id);
            }
        }
    }
}

fn wake_all(streams: &Mutex<Streams>) {
    for tenant in lock(streams).tenants.values() {
        tenant.wake.send_replace(());
    }
}

async fn listen(pool: PgPool, streams: &Mutex<Streams>) {
    while !pool.is_closed() {
        match listen_once(&pool, streams).await {
            Err(sqlx::Error::PoolClosed) => return,
            Err(e) => tracing::warn!(error = %e, "event listener failed; relying on polling"),
            Ok(()) => {}
        }
        sleep(RECONNECT_DELAY).await;
    }
}

async fn listen_once(pool: &PgPool, streams: &Mutex<Streams>) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(NOTIFY_CHANNEL).await?;
    // Whatever was announced before.
    wake_all(streams);
    loop {
        match listener.try_recv().await? {
            Some(n) => {
                if let Ok(id) = n.payload().parse::<Uuid>()
                    && let Some(tenant) = lock(streams).tenants.get(&id)
                {
                    tenant.wake.send_replace(());
                }
            }
            // The connection was lost and replaced.
            None => wake_all(streams),
        }
    }
}

async fn settle(pool: PgPool, mut observed: watch::Receiver<i64>, settled: watch::Sender<i64>) {
    loop {
        let done = *settled.borrow();
        let Ok(seq) = observed.wait_for(|o| *o > done).await.map(|o| *o) else {
            return;
        };
        // Taken after the event with this number was seen.
        let bound = match take_xid(&pool).await {
            Ok(xid) => xid,
            Err(e) => {
                tracing::warn!(error = %e, "cannot settle the position of event streams");
                sleep(RECONNECT_DELAY).await;
                continue;
            }
        };
        let started = Instant::now();
        let mut warned = false;
        let mut delay = SETTLE_INTERVAL;
        // A failed query is tried again like a transaction that still runs.
        while !oldest_running_xid(&pool)
            .await
            .is_ok_and(|xid| xid >= bound)
        {
            if !warned && started.elapsed() >= SETTLE_WARN_AFTER {
                warned = true;
                tracing::warn!(
                    "a transaction has been open for over a minute; until it ends, event streams \
                     repeat more events after a reconnect, and those with many new events pause"
                );
            }
            sleep(delay).await;
            delay = (delay * 2).min(SETTLE_RETRY_MAX);
        }
        settled.send_replace(seq);
        sleep(SETTLE_INTERVAL).await;
    }
}

async fn take_xid(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_current_xact_id()::text::bigint")
        .fetch_one(pool)
        .await
}

/// Every transaction below this ID has ended.
async fn oldest_running_xid(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_snapshot_xmin(pg_current_snapshot())::text::bigint")
        .fetch_one(pool)
        .await
}
