//! Keeps sessions connected.
//!
//! The API only records what is wanted. A supervisor in every worker process takes the lease of
//! sessions that need a connection and runs one task for each. A task makes one attempt: it opens
//! the connection, stores what the provider reports, follows commands, and at the end records the
//! outcome and gives the lease back. A retry is a new claim, by any worker, once it is due. All
//! state is in the database, so a restart or a crash loses none of it.
//!
//! The same task sends the messages of its session: see [`Task::deliver`].
//!
//! A worker that cannot renew a lease closes the connection before the lease runs out, so two
//! workers never hold the same session.

use std::collections::{HashMap, VecDeque};
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use futures_util::{FutureExt, StreamExt};
use rustwa_core::Error;
use rustwa_crypto::KeyManagementProvider;
use rustwa_jobs::BackoffPolicy;
use rustwa_media::{Incoming, MediaService, Origin};
use rustwa_messaging::queue::{self, Next, Outgoing};
use rustwa_observability::names;
use rustwa_provider::{
    Capability, CloseReason, ConnectRequest, ConnectionStatus, Content, DeliveryUpdate,
    DisconnectMode, ErrorClass, EventStream, InboundContent, InboundMessage, PairingMethod,
    ProviderConnection, ProviderError, ProviderErrorCode, ProviderEvent, ProviderRegistry,
    Redacted, SendOutcome, SessionRef,
};
use rustwa_storage::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, info_span, warn};
use uuid::Uuid;

use crate::leases::{self, Change, Claim, Fault, Outcome, RetryPolicy};
use crate::sessions::{NOTIFY_CHANNEL, SessionStatus};

/// Leases taken in one query, so that a restart with many sessions does not come in one burst.
const CLAIM_BATCH: usize = 20;
/// Time for the provider to end its events after a disconnect.
const CLOSE_GRACE: Duration = Duration::from_secs(12);
/// Time for sends under way to be answered before the connection is closed.
const SEND_GRACE: Duration = Duration::from_secs(5);
/// Messages of one session handed to the provider at the same time, each to another chat.
const MAX_SENDING: usize = 4;
/// Bulk messages leave room, so that a one-time code never waits for all of them.
const MAX_SENDING_BULK: usize = 3;
/// Longest time a provider can stop the sender of a session with a rate limit.
const MAX_RATE_LIMIT_PAUSE: Duration = Duration::from_secs(600);
/// KiB of media files in memory of the sender, for all sessions of a worker. More than the largest
/// file that can be allowed.
const MEDIA_SEND_KIB: u32 = 128 * 1024;
/// Time to get a media file ready to send, including the wait for memory.
const MEDIA_LOAD_TIMEOUT: Duration = Duration::from_secs(20);
/// Time to store a received file. The message is stored without it afterwards.
const MEDIA_STORE_TIMEOUT: Duration = Duration::from_secs(20);
/// After a file took too long, the next ones are not even tried for this time. They would hold up
/// everything else that happens in the session.
const MEDIA_STORE_PAUSE: Duration = Duration::from_secs(60);
/// Time for all files that are still on their way when the connection closes. Well below
/// `CLOSE_GRACE`, so that no message is lost because of them.
const MEDIA_CLOSE_GRACE: Duration = Duration::from_secs(4);
/// Delivery reports kept until the send they belong to is answered.
const MAX_EARLY_UPDATES: usize = 64;
/// How often to end expired messages and remove old idempotency keys.
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(60);
/// Attempts to store one event before the connection is given up.
const STORE_ATTEMPTS: u32 = 20;
const STORE_RETRY: Duration = Duration::from_secs(1);

/// What storing received files may still cost a connection.
#[derive(Default)]
struct StoreLimits {
    paused_until: Option<Instant>,
    /// Set once the connection closes.
    close_by: Option<Instant>,
}

/// Memory for a file, in units of the semaphore.
fn kib(bytes: i64) -> u32 {
    u32::try_from(bytes / 1024 + 1)
        .unwrap_or(MEDIA_SEND_KIB)
        .min(MEDIA_SEND_KIB)
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Unique per process.
    pub worker_id: String,
    pub max_sessions: usize,
    pub lease: Duration,
    /// How often to look for due sessions when no notification arrives.
    pub poll_interval: Duration,
    pub retry: RetryPolicy,
    /// A connection that lasted this long resets the retry count.
    pub stable_after: Duration,
    /// How often to look whether a provider that was switched off is back.
    pub switched_off_retry: Duration,
    /// How often to look for messages when no notification arrives.
    pub outbox_poll: Duration,
    pub send_retry: rustwa_messaging::RetryPolicy,
    /// Time for all sessions to close on shutdown.
    pub shutdown_grace: Duration,
}

impl SupervisorConfig {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            worker_id: rustwa_jobs::default_worker_id(),
            max_sessions,
            lease: Duration::from_secs(30),
            poll_interval: Duration::from_secs(2),
            // Keeps trying for several hours.
            retry: RetryPolicy {
                backoff: BackoffPolicy {
                    base: Duration::from_secs(2),
                    max: Duration::from_secs(600),
                    jitter: true,
                },
                max_attempts: 30,
            },
            stable_after: Duration::from_secs(60),
            switched_off_retry: Duration::from_secs(60),
            outbox_poll: Duration::from_secs(15),
            send_retry: rustwa_messaging::RetryPolicy::default(),
            shutdown_grace: Duration::from_secs(30),
        }
    }

    fn renew_interval(&self) -> Duration {
        self.lease / 3
    }

    /// How long after the start of a renewal the lease may be relied on. The rest is the time to
    /// close the connection before somebody else can take over.
    fn usable(&self) -> Duration {
        self.lease * 5 / 6
    }
}

pub struct Supervisor {
    shared: Arc<Shared>,
}

struct Shared {
    pool: PgPool,
    kms: Arc<dyn KeyManagementProvider>,
    providers: Arc<ProviderRegistry>,
    media: Arc<MediaService>,
    media_sends: Semaphore,
    config: SupervisorConfig,
    held: Mutex<HashMap<Uuid, Arc<Signals>>>,
    /// Wakes the loop that takes leases.
    wake: Notify,
}

/// Wake the task of a session.
#[derive(Default)]
struct Signals {
    /// There is a command.
    command: Notify,
    /// There is a message to send.
    outbox: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section is a single map operation.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Supervisor {
    pub fn new(
        pool: PgPool,
        kms: Arc<dyn KeyManagementProvider>,
        providers: Arc<ProviderRegistry>,
        media: Arc<MediaService>,
        config: SupervisorConfig,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                pool,
                kms,
                providers,
                media,
                media_sends: Semaphore::new(MEDIA_SEND_KIB as usize),
                config,
                held: Mutex::default(),
                wake: Notify::new(),
            }),
        }
    }

    /// Run until `shutdown`, then close all connections and hand the sessions over.
    pub async fn run(self, shutdown: CancellationToken) {
        let shared = self.shared;
        let config = &shared.config;
        let providers: Vec<&str> = shared.providers.types().map(|t| t.as_str()).collect();
        info!(
            worker_id = %config.worker_id, ?providers, max_sessions = config.max_sessions,
            "session supervisor started"
        );
        let listener = tokio::spawn(listen(shared.clone()));
        let housekeeping = tokio::spawn(housekeeping(shared.pool.clone()));
        let mut tasks: JoinSet<()> = JoinSet::new();

        while !shutdown.is_cancelled() {
            while tasks.try_join_next().is_some() {}
            metrics::gauge!(names::SESSIONS_HELD).set(tasks.len() as f64);
            let free = config.max_sessions.saturating_sub(tasks.len());
            let limit = free.min(CLAIM_BATCH);
            let mut more = false;
            if limit > 0 && !providers.is_empty() {
                let claimed_at = Instant::now();
                let claimed = leases::claim(
                    &shared.pool,
                    &config.worker_id,
                    &providers,
                    i64::try_from(limit).unwrap_or(1),
                    config.lease,
                )
                .await;
                match claimed {
                    Ok(claims) => {
                        more = claims.len() == limit;
                        for claim in claims {
                            let span = info_span!("session", session_id = %claim.session_id,
                                tenant_id = %claim.ctx.tenant_id());
                            let task = Task {
                                signals: Arc::default(),
                                early: Mutex::default(),
                                deadline: Mutex::new(claimed_at + config.usable()),
                                shared: shared.clone(),
                                shutdown: shutdown.clone(),
                                claim,
                            };
                            tasks.spawn(task.run().instrument(span));
                        }
                    }
                    Err(e) => error!(error = %e, "cannot take session leases"),
                }
            }
            if more {
                continue;
            }
            tokio::select! {
                () = shutdown.cancelled() => {}
                () = shared.wake.notified() => {}
                () = sleep(config.poll_interval) => {}
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        listener.abort();
        housekeeping.abort();
        info!(sessions = tasks.len(), "closing sessions");
        let closed = timeout(config.shutdown_grace, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if closed.is_err() {
            warn!(
                remaining = tasks.len(),
                "sessions did not close in time; their leases run out"
            );
            tasks.shutdown().await;
        }
        metrics::gauge!(names::SESSIONS_HELD).set(0.0);
        info!("session supervisor stopped");
    }
}

/// Turn notifications into wake-ups. Without them, commands are noticed at the next poll or
/// renewal.
async fn listen(shared: Arc<Shared>) {
    loop {
        let result: Result<(), sqlx::Error> = async {
            let mut listener = PgListener::connect_with(&shared.pool).await?;
            listener
                .listen_all([NOTIFY_CHANNEL, rustwa_messaging::NOTIFY_CHANNEL])
                .await?;
            loop {
                let notification = listener.recv().await?;
                let held = notification
                    .payload()
                    .parse::<Uuid>()
                    .ok()
                    .and_then(|id| lock(&shared.held).get(&id).cloned());
                let is_message = notification.channel() == rustwa_messaging::NOTIFY_CHANNEL;
                match held {
                    Some(signals) if is_message => signals.outbox.notify_one(),
                    Some(signals) => signals.command.notify_one(),
                    // The session is not open here, or not at all. The message waits.
                    None if is_message => {}
                    None => shared.wake.notify_one(),
                }
            }
        }
        .await;
        if let Err(e) = result {
            warn!(error = %e, "session listener failed; relying on polling");
        }
        sleep(Duration::from_secs(5)).await;
    }
}

async fn housekeeping(pool: PgPool) {
    loop {
        sleep(HOUSEKEEPING_INTERVAL).await;
        match queue::sweep(&pool).await {
            Ok(0) => {}
            Ok(ended) => info!(ended, "expired messages ended"),
            Err(e) => warn!(error = %e, "cannot end expired messages"),
        }
        if let Err(e) = rustwa_messaging::idempotency::purge(&pool).await {
            warn!(error = %e, "cannot remove old idempotency keys");
        }
    }
}

/// Why this worker closes a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Intent {
    /// Somebody else may hold the session by now: let go without touching it.
    LeaseLost,
    Stop {
        logout: bool,
    },
    Restart,
    Shutdown,
    TenantSuspended,
    SwitchedOff,
}

/// How the event stream ended.
enum End {
    Closed {
        reason: CloseReason,
        connected_since: Option<Instant>,
    },
    /// An event could not be stored.
    NotStored,
    LeaseLost,
}

/// Why the sender of a session stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SenderEnd {
    /// It was told to, and every send is answered and stored.
    Drained,
    NotStored,
    LeaseLost,
}

const TENANT_SUSPENDED: Fault = Fault::new("TENANT_SUSPENDED", None);
const SWITCHED_OFF: Fault = Fault::new("PROVIDER_DISABLED", Some("switched_off"));
const NOT_STORED: Fault = Fault::new("INTERNAL_ERROR", Some("not_stored"));
const CRASHED: Fault = Fault::new("INTERNAL_ERROR", Some("crashed"));

/// One attempt for one session.
struct Task {
    shared: Arc<Shared>,
    claim: Claim,
    signals: Arc<Signals>,
    /// Delivery reports that came before the answer to their send.
    early: Mutex<VecDeque<DeliveryUpdate>>,
    /// Until when the lease may be relied on.
    deadline: Mutex<Instant>,
    shutdown: CancellationToken,
}

impl Task {
    async fn run(self) {
        let id = self.claim.session_id;
        lock(&self.shared.held).insert(id, self.signals.clone());
        // A panic, for example in a provider, ends this attempt only.
        let outcome = AssertUnwindSafe(self.attempt())
            .catch_unwind()
            .await
            .unwrap_or_else(|_| {
                error!("session task panicked");
                Some(failed(CRASHED))
            });
        match outcome {
            None => warn!("session lease lost; connection closed"),
            Some(outcome) => self.finish(&outcome).await,
        }
        let mut held = lock(&self.shared.held);
        if held.get(&id).is_some_and(|s| Arc::ptr_eq(s, &self.signals)) {
            held.remove(&id);
        }
        drop(held);
        // The session may be due again at once, and a slot is free.
        self.shared.wake.notify_one();
    }

    async fn finish(&self, outcome: &Outcome) {
        let cause = match outcome {
            Outcome::Closed { .. } => "closed",
            Outcome::Failed { .. } => "failed",
            Outcome::Paused { .. } => "paused",
            Outcome::Ended { .. } => "ended",
        };
        metrics::counter!(names::SESSION_ATTEMPTS_ENDED_TOTAL, "cause" => cause).increment(1);
        info!(?outcome, "session connection ended");
        let shared = &self.shared;
        loop {
            let done = leases::finish(
                &shared.pool,
                &*shared.kms,
                &self.claim,
                outcome,
                &shared.config.retry,
            )
            .await;
            match done {
                Ok(true) => return,
                Ok(false) => return warn!("session lease lost before the outcome was stored"),
                Err(e) if Instant::now() + STORE_RETRY < self.deadline() => {
                    warn!(error = %e, "cannot store the outcome of a session; trying again");
                    sleep(STORE_RETRY).await;
                }
                Err(e) => {
                    // The next worker finds the expired lease and tidies up.
                    return error!(error = %e, "cannot store the outcome of a session");
                }
            }
        }
    }

    fn deadline(&self) -> Instant {
        *lock(&self.deadline)
    }

    /// `None` when the lease is lost.
    async fn attempt(&self) -> Option<Outcome> {
        if !self.claim.wanted {
            return Some(Outcome::Closed { logout: None });
        }
        if !self.claim.tenant_active {
            return Some(self.closed_by(Intent::TenantSuspended, None));
        }
        let mut keeper = pin!(self.keep());
        let opened = tokio::select! {
            biased;
            intent = &mut keeper => {
                return (intent != Intent::LeaseLost).then(|| self.closed_by(intent, None));
            }
            opened = self.open() => opened,
        };
        let (connection, events) = match opened {
            Ok(Some(open)) => open,
            Ok(None) => return None,
            Err(outcome) => return Some(outcome),
        };

        let online = watch::Sender::new(false);
        let drain = CancellationToken::new();
        let mut pump = pin!(self.pump(events, &online, &drain));
        let mut sender = pin!(self.deliver(&connection, online.subscribe(), &drain));
        let intent = tokio::select! {
            end = &mut pump => {
                // A closed connection answers all open sends. Store those answers.
                drain.cancel();
                // A renewal under way may hold the lock on the session row that the sender
                // needs, so it has to go on.
                let storing = async {
                    let mut keeping = true;
                    loop {
                        tokio::select! {
                            end = &mut sender => return end,
                            intent = &mut keeper, if keeping => {
                                if intent == Intent::LeaseLost {
                                    return SenderEnd::LeaseLost;
                                }
                                keeping = false;
                            }
                        }
                    }
                };
                let stored = timeout_at(self.deadline(), storing).await;
                if stored == Ok(SenderEnd::LeaseLost) {
                    return None;
                }
                return self.ended(end, None);
            }
            // It only stops on its own when it has to.
            end = &mut sender => {
                return (end != SenderEnd::LeaseLost).then(|| failed(NOT_STORED));
            }
            intent = &mut keeper => intent,
        };
        debug!(?intent, "closing session connection");
        if intent == Intent::LeaseLost {
            return None;
        }
        let mode = if intent == (Intent::Stop { logout: true }) {
            DisconnectMode::Logout
        } else {
            DisconnectMode::KeepSession
        };
        // Let sends under way finish, otherwise nobody knows whether they arrived.
        drain.cancel();
        let left = self.deadline().saturating_duration_since(Instant::now());
        let mut sent = None;
        let mut closed = None;
        let draining = async {
            tokio::select! {
                end = &mut sender => sent = Some(end),
                end = &mut pump => closed = Some(end),
            }
        };
        // A slow one becomes unknown when the connection closes.
        let _ = timeout(SEND_GRACE.min(left / 2), draining).await;
        // Keep storing events meanwhile: new credentials may be among them.
        let closing = async {
            tokio::join!(
                connection.disconnect(mode),
                async {
                    match closed {
                        Some(end) => end,
                        None => pump.await,
                    }
                },
                async {
                    match sent {
                        Some(end) => end,
                        None => sender.await,
                    }
                },
            )
        };
        match timeout_at(self.deadline().min(Instant::now() + CLOSE_GRACE), closing).await {
            Ok((_, _, SenderEnd::LeaseLost)) => None,
            Ok((result, end, _)) => self.ended(end, Some((intent, result))),
            Err(_) => {
                warn!("provider did not end its events after disconnect");
                let result = Err(ProviderErrorCode::Timeout.into());
                Some(self.closed_by(intent, Some(result)))
            }
        }
    }

    /// Renew the lease until there is a reason to close the connection.
    async fn keep(&self) -> Intent {
        let config = &self.shared.config;
        let claim = &self.claim;
        let session = SessionRef {
            tenant_id: claim.ctx.tenant_id(),
            session_id: claim.session_id,
        };
        loop {
            if self.shutdown.is_cancelled() {
                return Intent::Shutdown;
            }
            let started = Instant::now();
            let renewal = leases::renew(&self.shared.pool, claim, config.lease);
            match timeout_at(self.deadline(), renewal).await {
                Err(_) | Ok(Ok(None)) => return Intent::LeaseLost,
                Ok(Err(e)) => {
                    warn!(error = %e, "cannot renew the lease of a session; trying again");
                    if Instant::now() + STORE_RETRY >= self.deadline() {
                        return Intent::LeaseLost;
                    }
                    sleep(STORE_RETRY).await;
                    continue;
                }
                Ok(Ok(Some(orders))) => {
                    *lock(&self.deadline) = started + config.usable();
                    if !orders.wanted {
                        return Intent::Stop {
                            logout: orders.logout_requested,
                        };
                    }
                    if !orders.tenant_active {
                        return Intent::TenantSuspended;
                    }
                    if orders.generation != claim.generation {
                        return Intent::Restart;
                    }
                }
            }
            let enabled = self
                .shared
                .providers
                .check_enabled(claim.provider_type, session)
                .await;
            // An unreadable switch stops sends, but is no reason to drop the connection.
            if enabled.is_err_and(|e| e.code() == ProviderErrorCode::Disabled) {
                return Intent::SwitchedOff;
            }
            tokio::select! {
                () = self.shutdown.cancelled() => {}
                () = self.signals.command.notified() => {}
                () = sleep(config.renew_interval()) => {}
            }
        }
    }

    /// `Ok(None)` when the lease is lost.
    async fn open(&self) -> Result<Option<(ProviderConnection, EventStream)>, Outcome> {
        let shared = &self.shared;
        let claim = &self.claim;
        let opening = match leases::begin(&shared.pool, &*shared.kms, claim).await {
            Ok(Some(opening)) => opening,
            Ok(None) => return Ok(None),
            Err(e) => {
                error!(error = %e, "cannot prepare a session connection");
                return Err(failed(Fault::new(e.code().as_str(), Some("not_loaded"))));
            }
        };
        if !opening.account_active {
            return Err(Outcome::Ended {
                status: SessionStatus::AuthenticationRequired,
                fault: Fault::new("PROVIDER_AUTH_FAILED", Some("account_not_active")),
                forget: false,
            });
        }
        let capabilities = shared
            .providers
            .capabilities(claim.provider_type)
            .map_err(|e| refused(&e, shared.config.switched_off_retry))?;
        let mut request = ConnectRequest::new(SessionRef {
            tenant_id: claim.ctx.tenant_id(),
            session_id: claim.session_id,
        });
        request.account_credentials = opening.account_credentials;
        request.pairing = match opening.code_for {
            Some(phone) => Some(PairingMethod::Code { phone }),
            None if capabilities.contains(Capability::PairingQr) => Some(PairingMethod::Qr),
            // Providers without pairing work with the account credentials alone.
            None => None,
        };
        request.session_credentials = opening.reference;
        shared
            .providers
            .connect(claim.provider_type, request)
            .await
            .map(Some)
            .map_err(|e| refused(&e, shared.config.switched_off_retry))
    }

    /// Store what the provider reports until the connection ends.
    async fn pump(
        &self,
        mut events: EventStream,
        online: &watch::Sender<bool>,
        closing: &CancellationToken,
    ) -> End {
        let mut limits = StoreLimits::default();
        let mut connected_since = None;
        while let Some(event) = events.recv().await {
            let change = match event {
                ProviderEvent::StatusChanged(status) => {
                    let status = match status {
                        ConnectionStatus::Connecting => SessionStatus::Connecting,
                        ConnectionStatus::WaitingForPairing => SessionStatus::WaitingForPairing,
                        ConnectionStatus::Connected => SessionStatus::Connected,
                        ConnectionStatus::Reconnecting => SessionStatus::Reconnecting,
                        // `Closed` follows as an event of its own.
                        _ => continue,
                    };
                    if status == SessionStatus::Connected {
                        connected_since.get_or_insert_with(Instant::now);
                    } else {
                        connected_since = None;
                    }
                    Change::Status(status)
                }
                ProviderEvent::Pairing(data) => Change::Pairing(data),
                ProviderEvent::Paired(identity) => Change::Paired(identity),
                ProviderEvent::CredentialsUpdated(secret) => Change::Credentials(secret),
                ProviderEvent::Closed(reason) => {
                    return End::Closed {
                        reason,
                        connected_since,
                    };
                }
                ProviderEvent::MessageReceived(mut message) => {
                    let media = self.store_media(&mut message, closing, &mut limits).await;
                    Change::Received(message, media)
                }
                ProviderEvent::DeliveryUpdated(update) => match self.delivered(update).await {
                    Ok(true) => continue,
                    Ok(false) => return End::LeaseLost,
                    Err(e) => {
                        error!(error = %e, "delivery report cannot be stored; closing the connection");
                        return End::NotStored;
                    }
                },
                // Say so instead of losing it silently.
                _ => {
                    warn!("provider event of an unknown kind not stored");
                    continue;
                }
            };
            match self.store(&change).await {
                Ok(true) => {
                    if let Change::Status(status) = change {
                        online.send_replace(status == SessionStatus::Connected);
                    }
                }
                Ok(false) => return End::LeaseLost,
                Err(e) => {
                    error!(error = %e, "session event cannot be stored; closing the connection");
                    return End::NotStored;
                }
            }
        }
        End::Closed {
            reason: CloseReason::ConnectionLost,
            connected_since,
        }
    }

    /// Store the file of a received message, if it has one. Problems with the file never cost the
    /// message.
    async fn store_media(
        &self,
        message: &mut InboundMessage,
        closing: &CancellationToken,
        limits: &mut StoreLimits,
    ) -> Option<queue::ReceivedMedia> {
        let InboundContent::Media(media) = &mut message.content else {
            return None;
        };
        let data = std::mem::replace(&mut media.data, Redacted::new(Arc::from([])));
        let paused = limits.paused_until.is_some_and(|t| Instant::now() < t);
        if data.is_empty() || paused {
            return Some(Err("not_stored"));
        }
        let file = Incoming {
            data,
            origin: Origin::Inbound,
            declared_type: Some(media.mime_type.clone()),
            file_name: media.file_name.clone(),
            kind: Some(media.kind),
        };
        let saving = self.shared.media.save(&self.claim.ctx, file);
        let closed = async {
            closing.cancelled().await;
            let end = limits.close_by.get_or_insert_with(|| {
                let now = Instant::now();
                let left = self.deadline().saturating_duration_since(now);
                now + MEDIA_CLOSE_GRACE.min(left / 4)
            });
            sleep_until(*end).await;
        };
        let saved = tokio::select! {
            saved = timeout(MEDIA_STORE_TIMEOUT, saving) => saved,
            () = closed => {
                warn!("received media file not stored before the connection closed");
                return Some(Err("not_stored"));
            }
        };
        Some(match saved {
            Ok(Ok(file)) => Ok(file.id),
            Ok(Err(rejected)) => {
                let reason = rejected.reason();
                warn!(reason, "received media file not stored");
                Err(reason)
            }
            Err(_) => {
                warn!("received media file not stored in time");
                limits.paused_until = Some(Instant::now() + MEDIA_STORE_PAUSE);
                Err("not_stored")
            }
        })
    }

    async fn store(&self, change: &Change) -> Result<bool, Error> {
        let shared = &self.shared;
        persist(|| leases::apply(&shared.pool, &*shared.kms, &self.claim, change)).await
    }

    /// Store a delivery report. Returns `false` when the lease is lost.
    async fn delivered(&self, update: DeliveryUpdate) -> Result<bool, Error> {
        // Keep it before looking for the message: the send may be answered right after, and then
        // finds it here.
        {
            let mut early = lock(&self.early);
            if early.len() >= MAX_EARLY_UPDATES {
                early.pop_front();
            }
            early.push_back(update.clone());
        }
        let applied =
            persist(|| leases::apply_delivery(&self.shared.pool, &self.claim, &update)).await?;
        if applied == Some(true) {
            lock(&self.early).retain(|u| *u != update);
        }
        Ok(applied.is_some())
    }

    /// Send the queued messages of the session while it is connected, until `drain`.
    ///
    /// The outcome of each send is stored as part of it. A worker that dies in between leaves the
    /// message as `PROCESSING`, which the next one turns into `UNKNOWN`.
    async fn deliver(
        &self,
        connection: &ProviderConnection,
        mut online: watch::Receiver<bool>,
        drain: &CancellationToken,
    ) -> SenderEnd {
        let mut sending = FuturesUnordered::new();
        // Message and whether it is a bulk message.
        let mut in_flight: Vec<(Uuid, bool)> = Vec::new();
        let mut paused_until: Option<Instant> = None;
        let mut failures = 0;
        let mut finished = Vec::new();
        loop {
            for (id, done) in finished.drain(..) {
                in_flight.retain(|(other, _)| *other != id);
                match done {
                    Ok(None) => {}
                    Ok(Some(pause)) => paused_until = Some(Instant::now() + pause),
                    Err(end) => return end,
                }
            }
            let now = Instant::now();
            let mut wait = self.shared.config.outbox_poll;
            if let Some(until) = paused_until.filter(|until| *until > now) {
                wait = wait.min(until - now);
            } else if *online.borrow_and_update()
                && !drain.is_cancelled()
                && sending.len() < MAX_SENDING
            {
                let bulk = in_flight.iter().filter(|(_, bulk)| *bulk).count();
                let ids: Vec<Uuid> = in_flight.iter().map(|(id, _)| *id).collect();
                let mut next = pin!(leases::next_message(
                    &self.shared.pool,
                    &self.claim,
                    bulk < MAX_SENDING_BULK,
                    (failures > 0).then_some(&ids),
                ));
                // The sends must go on meanwhile: one that is storing its outcome holds the lock
                // on the session row that this query waits for.
                let next = loop {
                    tokio::select! {
                        next = &mut next => break next,
                        Some(done) = sending.next(), if !sending.is_empty() => finished.push(done),
                    }
                };
                match next {
                    Ok(Some(Next::Send(outgoing))) => {
                        failures = 0;
                        in_flight.push((outgoing.id, outgoing.bulk));
                        sending.push(self.send(connection, outgoing, drain));
                        continue;
                    }
                    Ok(Some(Next::Idle(due))) => {
                        failures = 0;
                        wait = wait.min(due.unwrap_or(wait));
                    }
                    Ok(None) => return SenderEnd::LeaseLost,
                    Err(e) => {
                        failures += 1;
                        if failures >= STORE_ATTEMPTS {
                            error!(error = %e, "cannot read messages; closing the connection");
                            return SenderEnd::NotStored;
                        }
                        warn!(error = %e, "cannot read messages; trying again");
                        wait = STORE_RETRY;
                    }
                }
            }
            if !finished.is_empty() {
                continue;
            }
            if drain.is_cancelled() && sending.is_empty() {
                return SenderEnd::Drained;
            }
            tokio::select! {
                Some(done) = sending.next(), if !sending.is_empty() => finished.push(done),
                () = drain.cancelled(), if !drain.is_cancelled() => {}
                () = self.signals.outbox.notified() => {}
                Ok(()) = online.changed() => {}
                () = sleep(wait) => {}
            }
        }
    }

    /// Hand a message to the provider, with its file.
    async fn hand_over(
        &self,
        connection: &ProviderConnection,
        outgoing: &mut Outgoing,
        closing: &CancellationToken,
    ) -> SendOutcome {
        let shared = &self.shared;
        let (Some(file), Content::Media(media)) = (&outgoing.media, &mut outgoing.message.content)
        else {
            return connection.send(&outgoing.message).await;
        };
        let loading = async {
            // Held until the provider has answered, because the file is in memory until then.
            let permit = shared
                .media_sends
                .acquire_many(kib(file.size_bytes))
                .await
                .map_err(Error::internal)?;
            let data = shared.media.read(&self.claim.ctx, file).await?;
            Ok::<_, Error>((permit, data))
        };
        let unavailable = |code| {
            SendOutcome::NotSent(ProviderError::new(code).with_reason(queue::MEDIA_UNAVAILABLE))
        };
        let loaded = tokio::select! {
            loaded = timeout(MEDIA_LOAD_TIMEOUT, loading) => loaded,
            // The provider does not have the message yet, so it can wait for the next connection.
            () = closing.cancelled() => return unavailable(ProviderErrorCode::Unavailable),
        };
        let _permit = match loaded {
            Ok(Ok((permit, Some(data)))) => {
                media.data = Redacted::new(data.into());
                permit
            }
            Ok(Ok((_, None))) => return unavailable(ProviderErrorCode::InvalidRequest),
            Ok(Err(e)) => {
                warn!(error = %e, message_id = %outgoing.id, "cannot read a media file");
                return unavailable(ProviderErrorCode::Unavailable);
            }
            Err(_) => {
                warn!(message_id = %outgoing.id, "media file not ready in time");
                return unavailable(ProviderErrorCode::Unavailable);
            }
        };
        connection.send(&outgoing.message).await
    }

    /// Send one message and store the outcome. `Some` time to pause when the provider asks for it.
    async fn send(
        &self,
        connection: &ProviderConnection,
        mut outgoing: Box<Outgoing>,
        closing: &CancellationToken,
    ) -> (Uuid, Result<Option<Duration>, SenderEnd>) {
        let shared = &self.shared;
        let (id, attempt) = (outgoing.id, outgoing.attempt);
        let outcome = self.hand_over(connection, &mut outgoing, closing).await;
        // A file can be large, and storing the outcome can take a while.
        drop(outgoing);
        let (label, pause) = match &outcome {
            SendOutcome::Accepted(_) => ("accepted", None),
            SendOutcome::Unknown(_) => ("unknown", None),
            SendOutcome::NotSent(err) => (
                "not_sent",
                err.retry_after()
                    .filter(|_| err.code() == ProviderErrorCode::RateLimited)
                    .map(|pause| pause.min(MAX_RATE_LIMIT_PAUSE)),
            ),
        };
        metrics::counter!(names::MESSAGE_SENDS_TOTAL, "outcome" => label).increment(1);
        let policy = &shared.config.send_retry;
        let stored = persist(|| {
            leases::record_send(
                &shared.pool,
                &self.claim,
                id,
                attempt,
                &outcome,
                policy,
                || self.early_reports(id, &outcome),
            )
        });
        let result = match stored.await {
            Ok(true) => {
                lock(&self.early).retain(|update| !is_about(update, id, &outcome));
                Ok(pause)
            }
            Ok(false) => Err(SenderEnd::LeaseLost),
            Err(e) => {
                error!(error = %e, message_id = %id, "outcome of a send cannot be stored");
                Err(SenderEnd::NotStored)
            }
        };
        (id, result)
    }

    /// Delivery reports that were faster than the answer to this send.
    fn early_reports(&self, id: Uuid, outcome: &SendOutcome) -> Vec<DeliveryUpdate> {
        let early = lock(&self.early);
        let matching = early.iter().filter(|u| is_about(u, id, outcome));
        matching.cloned().collect()
    }

    /// Outcome once the events have ended. `closing` when this worker closed the connection.
    fn ended(
        &self,
        end: End,
        closing: Option<(Intent, Result<(), ProviderError>)>,
    ) -> Option<Outcome> {
        let (reason, connected_since) = match end {
            End::LeaseLost => return None,
            End::NotStored => return Some(failed(NOT_STORED)),
            End::Closed {
                reason,
                connected_since,
            } => (reason, connected_since),
        };
        if reason == CloseReason::LoggedOut {
            return Some(logged_out(None));
        }
        if let Some((intent, result)) = closing {
            return Some(self.closed_by(intent, Some(result)));
        }
        Some(match reason {
            CloseReason::PairingTimedOut => Outcome::Ended {
                status: SessionStatus::AuthenticationRequired,
                fault: Fault::new("PROVIDER_AUTH_FAILED", Some("pairing_timed_out")),
                forget: false,
            },
            _ => Outcome::Failed {
                fault: Fault::new("PROVIDER_UNAVAILABLE", Some("connection_lost")),
                stable: connected_since
                    .is_some_and(|since| since.elapsed() >= self.shared.config.stable_after),
                at_least: None,
            },
        })
    }

    /// Outcome of closing on our own. `result` is that of the disconnect, `None` when there was
    /// no connection yet.
    fn closed_by(&self, intent: Intent, result: Option<Result<(), ProviderError>>) -> Outcome {
        match intent {
            Intent::TenantSuspended => Outcome::Paused {
                fault: TENANT_SUSPENDED,
                // Suspended tenants are skipped anyway until they are active again.
                retry: Duration::ZERO,
            },
            Intent::SwitchedOff => Outcome::Paused {
                fault: SWITCHED_OFF,
                retry: self.shared.config.switched_off_retry,
            },
            Intent::Stop { logout: true } => Outcome::Closed {
                logout: result.map(|r| r.map_err(|e| Fault::from(&e))),
            },
            Intent::Stop { logout: false }
            | Intent::Restart
            | Intent::Shutdown
            | Intent::LeaseLost => Outcome::Closed { logout: None },
        }
    }
}

/// Whether a delivery report belongs to the send with this outcome.
fn is_about(update: &DeliveryUpdate, id: Uuid, outcome: &SendOutcome) -> bool {
    let external_id = match outcome {
        SendOutcome::Accepted(accepted) => Some(&accepted.external_id),
        SendOutcome::Unknown(unknown) => unknown.external_id.as_ref(),
        SendOutcome::NotSent(_) => None,
    };
    update.client_ref == Some(id) || Some(&update.external_id) == external_id
}

/// Run a database operation until it works or it is time to give up. It must be safe to repeat.
async fn persist<T, F>(operation: impl Fn() -> F) -> Result<T, Error>
where
    F: Future<Output = Result<T, Error>>,
{
    let mut attempt = 1;
    loop {
        match operation().await {
            Err(e) if attempt < STORE_ATTEMPTS => {
                warn!(error = %e, attempt, "cannot store a session event; trying again");
                attempt += 1;
                sleep(STORE_RETRY).await;
            }
            done => return done,
        }
    }
}

fn failed(fault: Fault) -> Outcome {
    Outcome::Failed {
        fault,
        stable: false,
        at_least: None,
    }
}

fn logged_out(reason: Option<&'static str>) -> Outcome {
    Outcome::Ended {
        status: SessionStatus::BannedOrLoggedOut,
        fault: Fault::new("SESSION_LOGGED_OUT", reason),
        forget: true,
    }
}

/// Outcome of a connect that the provider or the registry refused.
fn refused(err: &ProviderError, switched_off_retry: Duration) -> Outcome {
    let fault = Fault::from(err);
    match err.code() {
        ProviderErrorCode::LoggedOut => logged_out(err.reason()),
        ProviderErrorCode::Disabled => Outcome::Paused {
            fault,
            retry: switched_off_retry,
        },
        ProviderErrorCode::AuthFailed => Outcome::Ended {
            status: SessionStatus::AuthenticationRequired,
            fault,
            forget: false,
        },
        _ if err.class() == ErrorClass::Permanent => Outcome::Ended {
            status: SessionStatus::Failed,
            fault,
            forget: false,
        },
        _ => Outcome::Failed {
            fault,
            stable: false,
            at_least: err.retry_after(),
        },
    }
}
