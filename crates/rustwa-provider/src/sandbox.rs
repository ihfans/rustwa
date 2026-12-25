//! Sandbox: a simulated WhatsApp for development and CI. It opens no network connection and never
//! delivers anything to anybody.
//!
//! It is easy to recognize: the provider type is `sandbox`, diagnostics say `simulated`, message
//! IDs start with `sandbox-`, the QR payload starts with `RUSTWA-SANDBOX`, and the pairing code is
//! [`PAIRING_CODE`].
//!
//! Everything runs on Tokio time and derives from [`SandboxConfig::seed`], so the same steps give
//! the same result, also with paused time.
//!
//! # Magic recipients
//!
//! The country code +999 is not assigned to anybody. These numbers trigger a scenario; every other
//! recipient behaves like [`numbers::READ`].
//!
//! | Number | Result |
//! | --- | --- |
//! | `+999000000001` | accepted, sent, delivered, read |
//! | `+999000000002` | accepted, sent, delivered, never read |
//! | `+999000000003` | accepted, sent, never delivered |
//! | `+999000000010` | not sent: `RECIPIENT_UNREACHABLE` |
//! | `+999000000011` | not sent: `MESSAGE_REJECTED` |
//! | `+999000000012` | not sent: `PROVIDER_RATE_LIMITED`, retry after 30 seconds |
//! | `+999000000013` | not sent: `PROVIDER_UNAVAILABLE` |
//! | `+999000000014` | first attempt `PROVIDER_UNAVAILABLE`, the next one succeeds |
//! | `+999000000015` | accepted, then delivery fails |
//! | `+999000000020` | unknown after `answer_timeout`, never delivered |
//! | `+999000000021` | unknown after `answer_timeout`, but delivered and read |
//! | `+999000000022` | connection lost while waiting: unknown, session closed |
//! | `+999000000030` | delivered and read, then the recipient answers; a media file comes back |
//! | `+999000000031` | accepted only after `slow_latency` |
//! | `+999000000040` | the phone unlinks the session: `SESSION_LOGGED_OUT` |
//! | `+999000000041` | connection drops and comes back: `SESSION_NOT_CONNECTED` |

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustwa_core::SecretBytes;
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    Accepted, AccountIdentity, BoxFuture, Capability, CapabilitySet, CloseReason, ConnectRequest,
    Connected, Connection, ConnectionStatus, Content, DeliveryStatus, DeliveryUpdate,
    DisconnectMode, EventSender, InboundContent, InboundMessage, Media, OutboundMessage,
    PairingData, PairingKind, PairingMethod, PhoneNumber, Provider, ProviderError,
    ProviderErrorCode, ProviderEvent, ProviderType, Recipient, SendOutcome, UnknownOutcome,
    UnknownReason, event_channel,
};

/// Magic recipients, see the [module documentation](self).
pub mod numbers {
    pub const READ: &str = "+999000000001";
    pub const DELIVERED_ONLY: &str = "+999000000002";
    pub const SENT_ONLY: &str = "+999000000003";
    pub const UNREACHABLE: &str = "+999000000010";
    pub const REJECTED: &str = "+999000000011";
    pub const RATE_LIMITED: &str = "+999000000012";
    pub const UNAVAILABLE: &str = "+999000000013";
    pub const FAILS_ONCE: &str = "+999000000014";
    pub const DELIVERY_FAILS: &str = "+999000000015";
    pub const UNKNOWN_LOST: &str = "+999000000020";
    pub const UNKNOWN_DELIVERED: &str = "+999000000021";
    pub const CONNECTION_LOST: &str = "+999000000022";
    pub const REPLIES: &str = "+999000000030";
    pub const SLOW: &str = "+999000000031";
    pub const LOGS_OUT: &str = "+999000000040";
    pub const RECONNECTS: &str = "+999000000041";
}

/// Pairing code of every sandbox session.
pub const PAIRING_CODE: &str = "SANDBOX0";
/// Number of the simulated phone.
pub const OWN_NUMBER: &str = "+999000000000";
const QR_PREFIX: &str = "RUSTWA-SANDBOX:NOT-A-REAL-CODE";
const CREDENTIALS_PREFIX: &str = "rustwa-sandbox-credentials";
const EVENT_CAPACITY: usize = 256;

/// When a pairing completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingScript {
    /// The simulated phone scans by itself after this time.
    CompleteAfter(Duration),
    /// Waits for [`SandboxControl::complete_pairing`] until the pairing times out.
    Manual,
}

/// Behaviour of the sandbox. Plain values, so a test can state exactly what it needs.
#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// Drives `jitter` and `failure_percent`.
    pub seed: u64,
    /// Time reported at the moment of connecting, for reproducible timestamps. `None` = now.
    pub start_time: Option<OffsetDateTime>,
    pub capabilities: CapabilitySet,
    pub pairing: PairingScript,
    /// How long one QR code or pairing code is valid before the next one is issued.
    pub pairing_data_lifetime: Duration,
    pub pairing_timeout: Duration,
    /// Time to connect, and to come back after a dropped connection.
    pub connect_delay: Duration,
    /// Time until a send is answered, plus up to `jitter`.
    pub latency: Duration,
    pub jitter: Duration,
    pub slow_latency: Duration,
    /// The simulated provider gives up on its own answer after this time.
    pub answer_timeout: Duration,
    /// Time between sent, delivered, read, and a reply.
    pub receipt_interval: Duration,
    /// Share of sends (0 to 100) to ordinary recipients that fail with `PROVIDER_UNAVAILABLE`.
    pub failure_percent: u8,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            start_time: None,
            capabilities: CapabilitySet::all(),
            pairing: PairingScript::CompleteAfter(Duration::from_secs(3)),
            pairing_data_lifetime: Duration::from_secs(20),
            pairing_timeout: Duration::from_secs(120),
            connect_delay: Duration::from_millis(200),
            latency: Duration::from_millis(100),
            jitter: Duration::ZERO,
            slow_latency: Duration::from_secs(5),
            answer_timeout: Duration::from_secs(10),
            receipt_interval: Duration::from_millis(500),
            failure_percent: 0,
        }
    }
}

#[derive(Default)]
struct Shared {
    /// Remote control of the open connections, by session. The number tells an old connection
    /// from its successor.
    open: Mutex<HashMap<Uuid, (u64, SandboxControl)>>,
    logged_out: Mutex<HashSet<Vec<u8>>>,
    counter: Mutex<u64>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the data consistent, even when it panics.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn next(&self) -> u64 {
        let mut counter = lock(&self.counter);
        *counter += 1;
        *counter
    }
}

/// The sandbox provider. Sessions are independent of each other. Which credentials were logged
/// out is remembered for the lifetime of this value only.
#[derive(Default)]
pub struct SandboxProvider {
    config: SandboxConfig,
    shared: Arc<Shared>,
}

impl SandboxProvider {
    pub fn new(config: SandboxConfig) -> Self {
        Self {
            config,
            shared: Arc::default(),
        }
    }

    /// The phone side of an open connection, `None` when the session is not open.
    pub fn control(&self, session_id: Uuid) -> Option<SandboxControl> {
        lock(&self.shared.open)
            .get(&session_id)
            .map(|(_, control)| control.clone())
    }

    fn open(&self, request: ConnectRequest) -> Result<Connected, ProviderError> {
        let session_id = request.session.session_id;
        if let Some(credentials) = &request.session_credentials {
            let owner = format!("{CREDENTIALS_PREFIX}:{}:", session_id.simple());
            if !credentials.expose().starts_with(owner.as_bytes()) {
                return Err(ProviderErrorCode::AuthFailed.into());
            }
            if lock(&self.shared.logged_out).contains(credentials.expose()) {
                return Err(ProviderErrorCode::LoggedOut.into());
            }
        } else if request.pairing.is_none() {
            return Err(
                ProviderError::new(ProviderErrorCode::AuthFailed).with_reason("pairing_required")
            );
        }

        let id = self.shared.next();
        let status = if request.session_credentials.is_some() {
            ConnectionStatus::Connecting
        } else {
            ConnectionStatus::WaitingForPairing
        };
        let (commands, inbox) = mpsc::unbounded_channel();
        let line = Line {
            commands,
            stop: request.cancel.child_token(),
            state: Arc::new(Mutex::new(State {
                status,
                close_reason: None,
                credentials: request.session_credentials.clone(),
            })),
            shared: Arc::clone(&self.shared),
        };
        let done = CancellationToken::new();
        let (events, stream) = event_channel(EVENT_CAPACITY);
        let control = SandboxControl(line.clone());
        lock(&self.shared.open).insert(session_id, (id, control));

        let started = Instant::now();
        let start_time = self
            .config
            .start_time
            .unwrap_or_else(OffsetDateTime::now_utc);
        let actor = Actor {
            id,
            session_id,
            config: self.config.clone(),
            line: line.clone(),
            pairing: request.pairing,
            events,
            started,
            start_time,
            timeline: BTreeMap::new(),
            steps: 0,
            pending: HashMap::new(),
            messages: 0,
            failed_once: HashSet::new(),
        };
        tokio::spawn(actor.run(inbox, done.clone()));
        Ok(Connected {
            connection: Arc::new(SandboxConnection { line, done }),
            events: stream,
        })
    }
}

impl Provider for SandboxProvider {
    fn provider_type(&self) -> ProviderType {
        ProviderType::Sandbox
    }

    fn capabilities(&self) -> CapabilitySet {
        self.config.capabilities
    }

    fn connect(&self, request: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        Box::pin(async move { self.open(request) })
    }
}

struct State {
    status: ConnectionStatus,
    /// First reason wins.
    close_reason: Option<CloseReason>,
    credentials: Option<SecretBytes>,
}

/// What a connection and its remote controls share with the task.
#[derive(Clone)]
struct Line {
    commands: mpsc::UnboundedSender<Command>,
    stop: CancellationToken,
    state: Arc<Mutex<State>>,
    shared: Arc<Shared>,
}

impl Line {
    fn stop(&self, reason: CloseReason) {
        lock(&self.state).close_reason.get_or_insert(reason);
        self.stop.cancel();
    }

    fn revoke_credentials(&self) {
        let credentials = lock(&self.state).credentials.clone();
        if let Some(credentials) = credentials {
            lock(&self.shared.logged_out).insert(credentials.expose().to_vec());
        }
    }
}

enum Command {
    Send(OutboundMessage, oneshot::Sender<SendOutcome>),
    CompletePairing,
    Receive {
        from: PhoneNumber,
        name: Option<String>,
        content: InboundContent,
    },
}

/// Plays the part of the phone and of other people. All methods are ignored once the connection is
/// closed.
#[derive(Clone)]
pub struct SandboxControl(Line);

impl SandboxControl {
    fn command(&self, command: Command) {
        // Fails only when the connection is closed.
        let _ = self.0.commands.send(command);
    }

    /// Scan the QR code or type the pairing code.
    pub fn complete_pairing(&self) {
        self.command(Command::CompletePairing);
    }

    /// Somebody writes to this session.
    pub fn receive_text(&self, from: PhoneNumber, name: Option<String>, text: impl Into<String>) {
        self.command(Command::Receive {
            from,
            name,
            content: InboundContent::Text(text.into().into()),
        });
    }

    /// Somebody sends a file to this session.
    pub fn receive_media(&self, from: PhoneNumber, media: Media) {
        self.command(Command::Receive {
            from,
            name: None,
            content: InboundContent::Media(media),
        });
    }

    /// Unlink the session from the phone.
    pub fn log_out(&self) {
        self.0.revoke_credentials();
        self.0.stop(CloseReason::LoggedOut);
    }

    /// End the connection as a network failure would.
    pub fn lose_connection(&self) {
        self.0.stop(CloseReason::ConnectionLost);
    }
}

struct SandboxConnection {
    line: Line,
    done: CancellationToken,
}

impl Drop for SandboxConnection {
    fn drop(&mut self) {
        self.line.stop(CloseReason::Cancelled);
    }
}

fn closed_error(line: &Line) -> ProviderError {
    match lock(&line.state).close_reason {
        Some(CloseReason::LoggedOut) => ProviderErrorCode::LoggedOut.into(),
        _ => ProviderErrorCode::NotConnected.into(),
    }
}

impl Connection for SandboxConnection {
    fn status(&self) -> ConnectionStatus {
        if self.line.stop.is_cancelled() {
            return ConnectionStatus::Closed;
        }
        lock(&self.line.state).status
    }

    fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            let command = Command::Send(message.clone(), reply);
            if self.line.stop.is_cancelled() || self.line.commands.send(command).is_err() {
                return SendOutcome::NotSent(closed_error(&self.line));
            }
            answer.await.unwrap_or_else(|_| {
                SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::ConnectionLost))
            })
        })
    }

    fn disconnect(&self, mode: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>> {
        Box::pin(async move {
            if mode == DisconnectMode::Logout {
                self.line.revoke_credentials();
            }
            self.line.stop(CloseReason::Requested);
            self.done.cancelled().await;
            Ok(())
        })
    }
}

/// Something that happens at a set time.
enum Step {
    Emit(ProviderEvent),
    Status(ConnectionStatus),
    IssuePairingData,
    CompletePairing,
    Answer(u64, SendOutcome),
    Close(CloseReason),
}

/// Task behind one connection. All waiting happens in `run` and `emit`, both of which stop at once
/// when the connection ends.
struct Actor {
    id: u64,
    session_id: Uuid,
    config: SandboxConfig,
    line: Line,
    /// Taken when the pairing completes.
    pairing: Option<PairingMethod>,
    events: EventSender,
    started: Instant,
    start_time: OffsetDateTime,
    /// Ordered by time, then by insertion.
    timeline: BTreeMap<(Instant, u64), Step>,
    steps: u64,
    /// Sends without an answer so far.
    pending: HashMap<u64, oneshot::Sender<SendOutcome>>,
    messages: u64,
    failed_once: HashSet<Uuid>,
}

impl Actor {
    async fn run(mut self, mut inbox: mpsc::UnboundedReceiver<Command>, done: CancellationToken) {
        let _done = done.drop_guard();
        let stop = self.line.stop.clone();
        let status = lock(&self.line.state).status;
        self.emit(ProviderEvent::StatusChanged(status)).await;
        if status == ConnectionStatus::Connecting {
            self.pairing = None;
            self.after(
                self.config.connect_delay,
                Step::Status(ConnectionStatus::Connected),
            );
        } else {
            self.after(Duration::ZERO, Step::IssuePairingData);
            self.after(
                self.config.pairing_timeout,
                Step::Close(CloseReason::PairingTimedOut),
            );
            if let PairingScript::CompleteAfter(delay) = self.config.pairing {
                self.after(delay, Step::CompletePairing);
            }
        }

        loop {
            let next = self.timeline.first_key_value().map(|((at, _), _)| *at);
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                Some(command) = inbox.recv() => self.command(command),
                () = tokio::time::sleep_until(next.unwrap_or_else(Instant::now)),
                    if next.is_some() =>
                {
                    if let Some((_, step)) = self.timeline.pop_first() {
                        self.step(step).await;
                    }
                }
            }
        }

        let reason = {
            let mut state = lock(&self.line.state);
            state.status = ConnectionStatus::Closed;
            *state.close_reason.get_or_insert(CloseReason::Cancelled)
        };
        {
            let mut open = lock(&self.line.shared.open);
            if open
                .get(&self.session_id)
                .is_some_and(|(id, _)| *id == self.id)
            {
                open.remove(&self.session_id);
            }
        }
        // These were handed over but never answered.
        for (_, reply) in self.pending.drain() {
            let outcome = UnknownOutcome::new(UnknownReason::ConnectionLost);
            let _ = reply.send(SendOutcome::Unknown(outcome));
        }
        // These were never looked at.
        inbox.close();
        while let Ok(command) = inbox.try_recv() {
            if let Command::Send(_, reply) = command {
                let _ = reply.send(SendOutcome::NotSent(closed_error(&self.line)));
            }
        }
        self.events.close(reason);
    }

    async fn emit(&self, event: ProviderEvent) {
        tokio::select! {
            biased;
            () = self.line.stop.cancelled() => {}
            delivered = self.events.send(event) => if !delivered {
                self.line.stop(CloseReason::Cancelled);
            }
        }
    }

    async fn set_status(&self, status: ConnectionStatus) {
        lock(&self.line.state).status = status;
        self.emit(ProviderEvent::StatusChanged(status)).await;
    }

    fn after(&mut self, delay: Duration, step: Step) {
        self.steps += 1;
        self.timeline
            .insert((Instant::now() + delay, self.steps), step);
    }

    fn time_after(&self, delay: Duration) -> OffsetDateTime {
        self.start_time + (Instant::now() + delay).duration_since(self.started)
    }

    async fn step(&mut self, step: Step) {
        match step {
            Step::Emit(event) => self.emit(event).await,
            Step::Status(status) => self.set_status(status).await,
            Step::Answer(id, outcome) => {
                if let Some(reply) = self.pending.remove(&id) {
                    let _ = reply.send(outcome);
                }
            }
            Step::Close(reason) => self.line.stop(reason),
            Step::IssuePairingData => {
                let (kind, payload) = match &self.pairing {
                    None => return,
                    Some(PairingMethod::Qr) => (
                        PairingKind::Qr,
                        format!("{QR_PREFIX}:{}:{}", self.session_id.simple(), self.steps),
                    ),
                    Some(PairingMethod::Code { .. }) => (PairingKind::Code, PAIRING_CODE.into()),
                };
                let valid_for = self.config.pairing_data_lifetime;
                // Scheduled first: `emit` may wait for a slow consumer.
                self.after(valid_for, Step::IssuePairingData);
                self.emit(ProviderEvent::Pairing(PairingData {
                    kind,
                    payload: payload.into(),
                    valid_for,
                }))
                .await;
            }
            Step::CompletePairing => self.complete_pairing().await,
        }
    }

    async fn complete_pairing(&mut self) {
        let Some(method) = self.pairing.take() else {
            return;
        };
        self.timeline.clear();
        let credentials = SecretBytes::new(format!(
            "{CREDENTIALS_PREFIX}:{}:{}",
            self.session_id.simple(),
            self.id
        ));
        lock(&self.line.state).credentials = Some(credentials.clone());
        let phone = match method {
            PairingMethod::Code { phone } => Some(phone),
            PairingMethod::Qr => OWN_NUMBER.parse().ok(),
        };
        self.emit(ProviderEvent::CredentialsUpdated(credentials))
            .await;
        self.emit(ProviderEvent::Paired(AccountIdentity { phone }))
            .await;
        self.set_status(ConnectionStatus::Connecting).await;
        self.after(
            self.config.connect_delay,
            Step::Status(ConnectionStatus::Connected),
        );
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Send(message, reply) => self.send(&message, reply),
            Command::CompletePairing => self.after(Duration::ZERO, Step::CompletePairing),
            Command::Receive {
                from,
                name,
                content,
            } => {
                if lock(&self.line.state).status == ConnectionStatus::Connected {
                    self.receive(Duration::ZERO, from, name, content);
                }
            }
        }
    }

    fn receive(
        &mut self,
        delay: Duration,
        from: PhoneNumber,
        name: Option<String>,
        content: InboundContent,
    ) {
        if !self
            .config
            .capabilities
            .contains(Capability::ReceiveMessages)
        {
            return;
        }
        self.messages += 1;
        let mut message = InboundMessage::new(
            format!("sandbox-in-{}-{}", self.id, self.messages),
            from,
            content,
            self.time_after(delay),
        );
        if let Some(name) = name {
            message = message.with_sender_name(name);
        }
        self.after(delay, Step::Emit(ProviderEvent::MessageReceived(message)));
    }

    fn random(&self, purpose: u64) -> u64 {
        // SplitMix64: reproducible, and nothing here needs to be unpredictable.
        let mut z = self
            .config
            .seed
            .wrapping_add(self.messages.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            .wrapping_add(purpose.wrapping_mul(0xD1B5_4A32_D192_ED03));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn latency(&self) -> Duration {
        let jitter = u64::try_from(self.config.jitter.as_millis()).unwrap_or(u64::MAX);
        self.config.latency
            + Duration::from_millis(self.random(1) % jitter.saturating_add(1).max(1))
    }

    fn receipts(
        &mut self,
        start: Duration,
        external_id: &str,
        client_ref: Uuid,
        statuses: &[DeliveryStatus],
    ) -> Duration {
        let mut at = start;
        for status in statuses {
            if *status == DeliveryStatus::Read
                && !self.config.capabilities.contains(Capability::ReadReceipts)
            {
                continue;
            }
            let update = DeliveryUpdate {
                external_id: external_id.to_owned(),
                client_ref: Some(client_ref),
                status: *status,
                at: self.time_after(at),
            };
            self.after(at, Step::Emit(ProviderEvent::DeliveryUpdated(update)));
            at += self.config.receipt_interval;
        }
        at
    }

    fn send(&mut self, message: &OutboundMessage, reply: oneshot::Sender<SendOutcome>) {
        use DeliveryStatus::{Delivered, Failed, Read, Sent};

        if lock(&self.line.state).status != ConnectionStatus::Connected {
            let _ = reply.send(SendOutcome::NotSent(ProviderErrorCode::NotConnected.into()));
            return;
        }
        self.messages += 1;
        let id = self.messages;
        let external_id = format!("sandbox-{}-{}-{id}", message.client_ref.simple(), self.id);
        let number = match &message.to {
            Recipient::Phone(phone) => phone.as_str(),
            Recipient::Group(_) => numbers::READ,
        };
        let not_sent = |code| SendOutcome::NotSent(ProviderError::new(code));
        let accepted = SendOutcome::Accepted(Accepted {
            external_id: external_id.clone(),
        });
        let unknown = SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::Timeout));

        let mut delay = self.latency();
        let mut receipts: &[DeliveryStatus] = &[];
        let outcome = match number {
            numbers::UNREACHABLE => not_sent(ProviderErrorCode::RecipientUnreachable),
            numbers::REJECTED => not_sent(ProviderErrorCode::Rejected),
            numbers::RATE_LIMITED => SendOutcome::NotSent(
                ProviderError::new(ProviderErrorCode::RateLimited)
                    .with_retry_after(Duration::from_secs(30)),
            ),
            numbers::UNAVAILABLE => not_sent(ProviderErrorCode::Unavailable),
            // `insert` is false on the second attempt.
            numbers::FAILS_ONCE if self.failed_once.insert(message.client_ref) => {
                not_sent(ProviderErrorCode::Unavailable)
            }
            numbers::UNKNOWN_LOST => {
                delay = self.config.answer_timeout;
                unknown
            }
            numbers::UNKNOWN_DELIVERED => {
                delay = self.config.answer_timeout;
                receipts = &[Sent, Delivered, Read];
                unknown
            }
            numbers::CONNECTION_LOST => {
                // The answer never comes; closing resolves the send as unknown.
                self.pending.insert(id, reply);
                self.after(delay, Step::Close(CloseReason::ConnectionLost));
                return;
            }
            numbers::LOGS_OUT => {
                self.line.revoke_credentials();
                self.pending.insert(id, reply);
                self.after(
                    delay,
                    Step::Answer(id, not_sent(ProviderErrorCode::LoggedOut)),
                );
                self.after(delay, Step::Close(CloseReason::LoggedOut));
                return;
            }
            numbers::RECONNECTS => {
                self.after(delay, Step::Status(ConnectionStatus::Reconnecting));
                self.after(
                    delay + self.config.connect_delay,
                    Step::Status(ConnectionStatus::Connected),
                );
                not_sent(ProviderErrorCode::NotConnected)
            }
            numbers::SENT_ONLY => {
                receipts = &[Sent];
                accepted
            }
            numbers::DELIVERED_ONLY => {
                receipts = &[Sent, Delivered];
                accepted
            }
            numbers::DELIVERY_FAILS => {
                receipts = &[Sent, Failed(ProviderErrorCode::RecipientUnreachable)];
                accepted
            }
            _ if number != numbers::READ
                && number != numbers::FAILS_ONCE
                && number != numbers::REPLIES
                && number != numbers::SLOW
                && self.random(2) % 100 < u64::from(self.config.failure_percent) =>
            {
                not_sent(ProviderErrorCode::Unavailable)
            }
            _ => {
                if number == numbers::SLOW {
                    delay = self.config.slow_latency;
                }
                receipts = &[Sent, Delivered, Read];
                accepted
            }
        };
        self.pending.insert(id, reply);
        self.after(delay, Step::Answer(id, outcome));
        let end = self.receipts(delay, &external_id, message.client_ref, receipts);
        if number == numbers::REPLIES
            && let Recipient::Phone(from) = &message.to
        {
            let content = match &message.content {
                Content::Media(media) => InboundContent::Media(media.clone()),
                _ => InboundContent::Text(
                    "This is an automatic reply from the RustWa sandbox.".into(),
                ),
            };
            self.receive(end, from.clone(), Some("Sandbox contact".into()), content);
        }
    }
}
