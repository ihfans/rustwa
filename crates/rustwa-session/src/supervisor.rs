//! Keeps sessions connected.
//!
//! The API only records what is wanted. A supervisor in every worker process takes the lease of
//! sessions that need a connection and runs one task for each. A task makes one attempt: it opens
//! the connection, stores what the provider reports, follows commands, and at the end records the
//! outcome and gives the lease back. A retry is a new claim, by any worker, once it is due. All
//! state is in the database, so a restart or a crash loses none of it.
//!
//! A worker that cannot renew a lease closes the connection before the lease runs out, so two
//! workers never hold the same session.

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures_util::FutureExt;
use rustwa_core::Error;
use rustwa_crypto::KeyManagementProvider;
use rustwa_jobs::BackoffPolicy;
use rustwa_observability::names;
use rustwa_provider::{
    Capability, CloseReason, ConnectRequest, ConnectionStatus, DisconnectMode, ErrorClass,
    EventStream, PairingMethod, ProviderConnection, ProviderError, ProviderErrorCode,
    ProviderEvent, ProviderRegistry, SessionRef,
};
use rustwa_storage::PgPool;
use sqlx::postgres::PgListener;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, error, info, info_span, warn};
use uuid::Uuid;

use crate::leases::{self, Change, Claim, Fault, Outcome, RetryPolicy};
use crate::sessions::{NOTIFY_CHANNEL, SessionStatus};

/// Leases taken in one query, so that a restart with many sessions does not come in one burst.
const CLAIM_BATCH: usize = 20;
/// Time for the provider to end its events after a disconnect.
const CLOSE_GRACE: Duration = Duration::from_secs(12);
/// Attempts to store one event before the connection is given up.
const STORE_ATTEMPTS: u32 = 20;
const STORE_RETRY: Duration = Duration::from_secs(1);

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
    config: SupervisorConfig,
    /// Wakes the task of a session when a command for it arrives.
    held: Mutex<HashMap<Uuid, Arc<Notify>>>,
    /// Wakes the loop that takes leases.
    wake: Notify,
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
        config: SupervisorConfig,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                pool,
                kms,
                providers,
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
                                nudge: Arc::default(),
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
            listener.listen(NOTIFY_CHANNEL).await?;
            loop {
                let notification = listener.recv().await?;
                let held = notification
                    .payload()
                    .parse::<Uuid>()
                    .ok()
                    .and_then(|id| lock(&shared.held).get(&id).cloned());
                match held {
                    Some(nudge) => nudge.notify_one(),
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

const TENANT_SUSPENDED: Fault = Fault::new("TENANT_SUSPENDED", None);
const SWITCHED_OFF: Fault = Fault::new("PROVIDER_DISABLED", Some("switched_off"));
const NOT_STORED: Fault = Fault::new("INTERNAL_ERROR", Some("not_stored"));
const CRASHED: Fault = Fault::new("INTERNAL_ERROR", Some("crashed"));

/// One attempt for one session.
struct Task {
    shared: Arc<Shared>,
    claim: Claim,
    nudge: Arc<Notify>,
    /// Until when the lease may be relied on.
    deadline: Mutex<Instant>,
    shutdown: CancellationToken,
}

impl Task {
    async fn run(self) {
        let id = self.claim.session_id;
        lock(&self.shared.held).insert(id, self.nudge.clone());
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
        if held.get(&id).is_some_and(|n| Arc::ptr_eq(n, &self.nudge)) {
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

        let mut pump = pin!(self.pump(events));
        let intent = tokio::select! {
            end = &mut pump => return self.ended(end, None),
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
        // Keep storing events meanwhile: new credentials may be among them.
        let closing = async { tokio::join!(connection.disconnect(mode), &mut pump) };
        match timeout_at(self.deadline().min(Instant::now() + CLOSE_GRACE), closing).await {
            Ok((result, end)) => self.ended(end, Some((intent, result))),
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
                () = self.nudge.notified() => {}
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
    async fn pump(&self, mut events: EventStream) -> End {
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
                // There is no message store yet. Say so instead of losing them silently.
                other => {
                    warn!(event = event_name(&other), "provider event not stored");
                    continue;
                }
            };
            match self.store(&change).await {
                Ok(true) => {}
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

    async fn store(&self, change: &Change) -> Result<bool, Error> {
        let mut attempt = 1;
        loop {
            let done = leases::apply(&self.shared.pool, &*self.shared.kms, &self.claim, change);
            match done.await {
                Err(e) if attempt < STORE_ATTEMPTS => {
                    warn!(error = %e, attempt, "cannot store a session event; trying again");
                    attempt += 1;
                    sleep(STORE_RETRY).await;
                }
                done => return done,
            }
        }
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

fn event_name(event: &ProviderEvent) -> &'static str {
    match event {
        ProviderEvent::MessageReceived(_) => "message_received",
        ProviderEvent::DeliveryUpdated(_) => "delivery_updated",
        _ => "other",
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
