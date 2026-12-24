//! Contract tests that every provider implementation has to pass.
//!
//! Implement [`Harness`] for the provider, then call [`run`] in a test. Each check opens its own
//! sessions and panics with a description when the contract is broken. With a simulated backend,
//! use paused Tokio time.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rustwa_core::{SecretBytes, new_uuid};
use tokio::time::timeout;

use crate::{
    BoxFuture, Button, Capability, CapabilitySet, CloseReason, ConnectRequest, Connected,
    Connection, ConnectionStatus, Content, DeliveryStatus, DisconnectMode, ErrorClass, EventStream,
    InboundContent, Media, MediaKind, OutboundMessage, PhoneNumber, Provider, ProviderConnection,
    ProviderError, ProviderErrorCode, ProviderEvent, ProviderRegistry, ProviderType, Recipient,
    SendOutcome, SessionRef, StaticSwitch, Timeouts,
};

const SECRET_TEXT: &str = "contract-secret-text";

/// How the suite drives one provider and the world behind it.
pub trait Harness {
    fn provider(&self) -> Arc<dyn Provider>;

    /// Request that leads to a connection for a new session, with pairing if the provider pairs.
    fn request(&self, session: SessionRef) -> ConnectRequest;

    /// Complete the pairing that is waiting. Not called for providers without pairing.
    fn complete_pairing(&self, _session: SessionRef) {}

    /// Recipient that accepts messages and reads them.
    fn deliverable(&self) -> PhoneNumber;

    /// Recipient for which the provider refuses the message.
    fn refused(&self) -> PhoneNumber;

    /// Recipient for which the provider never says what happened.
    fn unanswered(&self) -> PhoneNumber;

    /// Somebody writes to the session. Return `false` if this cannot be simulated.
    fn receive_text(&self, _session: SessionRef, _from: PhoneNumber, _text: &str) -> bool {
        false
    }

    /// End the session from the phone. Return `false` if this cannot be simulated.
    fn log_out_remotely(&self, _session: SessionRef) -> bool {
        false
    }

    /// One message per kind of content. Override it when the backend needs existing groups,
    /// templates, or messages.
    fn samples(&self) -> Vec<OutboundMessage> {
        samples(&self.deliverable())
    }

    /// Longest time to wait for anything.
    fn patience(&self) -> Duration {
        Duration::from_secs(60)
    }
}

/// Run every check.
pub async fn run(harness: &dyn Harness) {
    connects_and_reports_in_order(harness).await;
    credentials_replace_pairing(harness).await;
    cancelling_and_dropping_close(harness).await;
    disconnect_is_idempotent(harness).await;
    logout_voids_credentials(harness).await;
    declared_capabilities_work(harness).await;
    missing_capabilities_are_refused_first(harness).await;
    the_switch_blocks_connect_and_send(harness).await;
    receipts_never_go_backwards(harness).await;
    refusals_are_not_sent(harness).await;
    missing_answers_are_unknown(harness).await;
    closing_answers_pending_sends(harness).await;
    inbound_messages_arrive(harness).await;
    remote_logout_is_reported(harness).await;
}

pub fn samples(to: &PhoneNumber) -> Vec<OutboundMessage> {
    let phone = Recipient::Phone(to.clone());
    let make = |to: &Recipient, content, reply_to: Option<&str>| OutboundMessage {
        client_ref: new_uuid(),
        to: to.clone(),
        content,
        reply_to: reply_to.map(str::to_owned),
    };
    let text = || Content::Text(SECRET_TEXT.into());
    vec![
        make(&phone, text(), None),
        make(&phone, text(), Some("earlier-message")),
        make(&Recipient::Group("sample-group".into()), text(), None),
        make(
            &phone,
            Content::Media(Media {
                kind: MediaKind::Document,
                mime_type: "text/plain".into(),
                data: Arc::<[u8]>::from(SECRET_TEXT.as_bytes()).into(),
                file_name: Some("note.txt".into()),
                caption: None,
            }),
            None,
        ),
        make(
            &phone,
            Content::Location {
                latitude: (-6.2).into(),
                longitude: 106.8.into(),
                name: None,
            },
            None,
        ),
        make(
            &phone,
            Content::Contact {
                name: "Sample".into(),
                phone: to.clone(),
            },
            None,
        ),
        make(
            &phone,
            Content::Buttons {
                body: SECRET_TEXT.into(),
                buttons: vec![Button {
                    id: "yes".into(),
                    title: "Yes".into(),
                }],
            },
            None,
        ),
        make(
            &phone,
            Content::Template {
                name: "sample".into(),
                language: "en".into(),
                variables: vec![SECRET_TEXT.into()],
            },
            None,
        ),
        make(
            &phone,
            Content::Reaction {
                external_id: "earlier-message".into(),
                emoji: "👍".into(),
            },
            None,
        ),
    ]
}

/// Counts calls that reach the provider, and can hide capabilities.
struct Spy {
    inner: Arc<dyn Provider>,
    capabilities: CapabilitySet,
    connects: AtomicUsize,
    sends: Arc<AtomicUsize>,
}

struct SpyConnection {
    inner: Arc<dyn Connection>,
    sends: Arc<AtomicUsize>,
}

impl Provider for Spy {
    fn provider_type(&self) -> ProviderType {
        self.inner.provider_type()
    }

    fn capabilities(&self) -> CapabilitySet {
        self.capabilities
    }

    fn connect(&self, request: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let Connected { connection, events } = self.inner.connect(request).await?;
            Ok(Connected {
                connection: Arc::new(SpyConnection {
                    inner: connection,
                    sends: Arc::clone(&self.sends),
                }),
                events,
            })
        })
    }
}

impl Connection for SpyConnection {
    fn status(&self) -> ConnectionStatus {
        self.inner.status()
    }

    fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        self.inner.send(message)
    }

    fn disconnect(&self, mode: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>> {
        self.inner.disconnect(mode)
    }
}

struct World<'a> {
    harness: &'a dyn Harness,
    registry: ProviderRegistry,
    provider_type: ProviderType,
    switch: Arc<StaticSwitch>,
    spy: Arc<Spy>,
}

struct Open {
    connection: ProviderConnection,
    events: EventStream,
    session: SessionRef,
    credentials: Option<SecretBytes>,
}

impl<'a> World<'a> {
    fn new(harness: &'a dyn Harness) -> Self {
        let capabilities = harness.provider().capabilities();
        Self::with_capabilities(harness, capabilities)
    }

    fn with_capabilities(harness: &'a dyn Harness, capabilities: CapabilitySet) -> Self {
        let inner = harness.provider();
        let provider_type = inner.provider_type();
        let spy = Arc::new(Spy {
            inner,
            capabilities,
            connects: AtomicUsize::new(0),
            sends: Arc::default(),
        });
        let switch = Arc::new(StaticSwitch::default());
        let patience = harness.patience();
        let mut registry = ProviderRegistry::new(switch.clone()).with_timeouts(Timeouts {
            connect: patience,
            send: patience,
            disconnect: patience,
            switch: patience,
        });
        registry.register(spy.clone());
        Self {
            harness,
            registry,
            provider_type,
            switch,
            spy,
        }
    }

    async fn within<T>(&self, what: &str, future: impl Future<Output = T>) -> T {
        timeout(self.harness.patience(), future)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    async fn connect(
        &self,
        request: ConnectRequest,
    ) -> Result<(ProviderConnection, EventStream), ProviderError> {
        let connect = self.registry.connect(self.provider_type, request);
        self.within("connect", connect).await
    }

    /// Next event, checked for leaks.
    async fn event(&self, events: &mut EventStream) -> Option<ProviderEvent> {
        let event = self.within("next event", events.recv()).await;
        let debug = format!("{event:?}");
        let secret = match &event {
            Some(ProviderEvent::Pairing(data)) => data.payload.expose().to_owned(),
            Some(ProviderEvent::CredentialsUpdated(c)) => {
                String::from_utf8_lossy(c.expose()).into_owned()
            }
            _ => SECRET_TEXT.to_owned(),
        };
        assert!(!secret.is_empty(), "empty secret in {debug}");
        assert!(!debug.contains(&secret), "secret in Debug output");
        event
    }

    /// Wait for the first `Connected`, completing the pairing on the way.
    async fn until_connected(&self, events: &mut EventStream, session: SessionRef) -> Seen {
        let mut seen = Seen::default();
        loop {
            match self.event(events).await {
                Some(ProviderEvent::Pairing(_)) => {
                    if !seen.pairing {
                        self.harness.complete_pairing(session);
                    }
                    seen.pairing = true;
                }
                Some(ProviderEvent::Paired(_)) => {
                    assert!(seen.pairing, "paired without pairing data");
                    seen.paired = true;
                }
                Some(ProviderEvent::CredentialsUpdated(c)) => seen.credentials = Some(c),
                Some(ProviderEvent::StatusChanged(ConnectionStatus::Connected)) => return seen,
                Some(ProviderEvent::StatusChanged(_)) => {}
                other => panic!("unexpected event before connected: {other:?}"),
            }
        }
    }

    async fn open(&self) -> Open {
        let session = new_session();
        let (connection, mut events) = self
            .connect(self.harness.request(session))
            .await
            .expect("connect");
        let seen = self.until_connected(&mut events, session).await;
        Open {
            connection,
            events,
            session,
            credentials: seen.credentials,
        }
    }

    /// Read to the end and return the reason. Nothing may follow it.
    async fn until_closed(&self, events: &mut EventStream) -> CloseReason {
        loop {
            match self.event(events).await {
                Some(ProviderEvent::Closed(reason)) => {
                    assert!(self.event(events).await.is_none(), "event after Closed");
                    return reason;
                }
                Some(_) => {}
                None => panic!("the stream ended without Closed"),
            }
        }
    }
}

#[derive(Default)]
struct Seen {
    pairing: bool,
    paired: bool,
    credentials: Option<SecretBytes>,
}

fn new_session() -> SessionRef {
    SessionRef {
        tenant_id: new_uuid(),
        session_id: new_uuid(),
    }
}

fn text(to: PhoneNumber) -> OutboundMessage {
    OutboundMessage::text(new_uuid(), to, SECRET_TEXT)
}

pub async fn connects_and_reports_in_order(harness: &dyn Harness) {
    let w = World::new(harness);
    let session = new_session();
    let request = harness.request(session);
    let pairs = request.pairing.is_some();
    let (connection, mut events) = w.connect(request).await.expect("connect");
    let seen = w.until_connected(&mut events, session).await;
    assert_eq!(
        (seen.pairing, seen.paired),
        (pairs, pairs),
        "pairing events"
    );
    assert_eq!(seen.credentials.is_some(), pairs, "credentials to store");
    assert_eq!(connection.status(), ConnectionStatus::Connected);
    let diagnostics = connection.diagnostics();
    assert_eq!(diagnostics.simulated, w.provider_type.is_simulated());
}

pub async fn credentials_replace_pairing(harness: &dyn Harness) {
    let w = World::new(harness);
    let mut open = w.open().await;
    let Some(credentials) = open.credentials.take() else {
        return;
    };
    let keep = open.connection.disconnect(DisconnectMode::KeepSession);
    w.within("disconnect", keep).await.expect("disconnect");
    let mut request = harness.request(open.session);
    request.pairing = None;
    request.session_credentials = Some(credentials);
    let (_connection, mut events) = w.connect(request).await.expect("connect again");
    let seen = w.until_connected(&mut events, open.session).await;
    assert!(!seen.pairing, "asked for pairing despite valid credentials");

    let mut request = harness.request(new_session());
    request.pairing = None;
    request.session_credentials = Some(SecretBytes::new(*b"damaged"));
    let err = w.connect(request).await.expect_err("damaged credentials");
    assert_eq!(err.code(), ProviderErrorCode::AuthFailed);
}

pub async fn cancelling_and_dropping_close(harness: &dyn Harness) {
    let w = World::new(harness);
    // While connecting or pairing.
    let request = harness.request(new_session());
    let cancel = request.cancel.clone();
    let (connection, mut events) = w.connect(request).await.expect("connect");
    cancel.cancel();
    assert_eq!(w.until_closed(&mut events).await, CloseReason::Cancelled);
    assert_eq!(connection.status(), ConnectionStatus::Closed);

    let Open {
        connection,
        mut events,
        ..
    } = w.open().await;
    drop(connection);
    assert_eq!(w.until_closed(&mut events).await, CloseReason::Cancelled);
}

pub async fn disconnect_is_idempotent(harness: &dyn Harness) {
    let w = World::new(harness);
    let mut open = w.open().await;
    for _ in 0..2 {
        let done = open.connection.disconnect(DisconnectMode::KeepSession);
        w.within("disconnect", done).await.expect("disconnect");
    }
    assert_eq!(open.connection.status(), ConnectionStatus::Closed);
    assert_eq!(
        w.until_closed(&mut open.events).await,
        CloseReason::Requested
    );
    match open.connection.send(&text(harness.deliverable())).await {
        SendOutcome::NotSent(err) => assert_eq!(err.code(), ProviderErrorCode::NotConnected),
        other => panic!("send on a closed connection: {other:?}"),
    }
}

pub async fn logout_voids_credentials(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    let Some(credentials) = open.credentials else {
        return;
    };
    let logout = open.connection.disconnect(DisconnectMode::Logout);
    w.within("logout", logout).await.expect("logout");
    let mut request = harness.request(open.session);
    request.pairing = None;
    request.session_credentials = Some(credentials);
    let code = match w.connect(request).await {
        Err(err) => err.code(),
        Ok((_connection, mut events)) => {
            // A provider may find out only after connecting.
            assert_eq!(w.until_closed(&mut events).await, CloseReason::LoggedOut);
            ProviderErrorCode::LoggedOut
        }
    };
    assert!(
        matches!(
            code,
            ProviderErrorCode::LoggedOut | ProviderErrorCode::AuthFailed
        ),
        "{code:?}"
    );
}

pub async fn declared_capabilities_work(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    let offered = w.spy.capabilities;
    for message in harness.samples() {
        if message.required_capabilities().minus(offered).is_empty() {
            match open.connection.send(&message).await {
                SendOutcome::Accepted(_) => {}
                other => panic!("{:?}: {other:?}", message.required_capabilities()),
            }
        }
    }
}

pub async fn missing_capabilities_are_refused_first(harness: &dyn Harness) {
    let offered = harness.provider().capabilities();
    for message in harness.samples() {
        let needed = message.required_capabilities();
        // Also hide what the provider does offer, to cover every kind of message.
        for hidden in needed.iter() {
            let w = World::with_capabilities(harness, offered.without(hidden));
            let open = w.open().await;
            match open.connection.send(&message).await {
                SendOutcome::NotSent(err) => {
                    assert_eq!(err.code(), ProviderErrorCode::CapabilityNotSupported);
                    assert!(err.missing().contains(hidden));
                }
                other => panic!("{hidden}: {other:?}"),
            }
            assert_eq!(w.spy.sends.load(Ordering::SeqCst), 0, "{hidden}");
        }
    }
}

pub async fn the_switch_blocks_connect_and_send(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    let connects = w.spy.connects.load(Ordering::SeqCst);
    w.switch.set(w.provider_type, false);
    let err = w
        .connect(harness.request(new_session()))
        .await
        .expect_err("switched off");
    assert_eq!(err.code(), ProviderErrorCode::Disabled);
    assert_eq!(w.spy.connects.load(Ordering::SeqCst), connects);

    let message = text(harness.deliverable());
    match open.connection.send(&message).await {
        SendOutcome::NotSent(err) => assert_eq!(err.code(), ProviderErrorCode::Disabled),
        other => panic!("sent although switched off: {other:?}"),
    }
    assert_eq!(w.spy.sends.load(Ordering::SeqCst), 0);
    w.switch.set(w.provider_type, true);
    assert!(matches!(
        open.connection.send(&message).await,
        SendOutcome::Accepted(_)
    ));
    // A disabled provider can still be shut down.
    w.switch.set(w.provider_type, false);
    let done = open.connection.disconnect(DisconnectMode::KeepSession);
    w.within("disconnect", done).await.expect("disconnect");
}

fn rank(status: DeliveryStatus) -> u8 {
    match status {
        DeliveryStatus::Sent => 1,
        DeliveryStatus::Delivered => 2,
        DeliveryStatus::Read => 3,
        DeliveryStatus::Failed(_) => 4,
    }
}

pub async fn receipts_never_go_backwards(harness: &dyn Harness) {
    let w = World::new(harness);
    let mut open = w.open().await;
    let message = text(harness.deliverable());
    let SendOutcome::Accepted(accepted) = open.connection.send(&message).await else {
        panic!("not accepted");
    };
    let last = if w.spy.capabilities.contains(Capability::ReadReceipts) {
        DeliveryStatus::Read
    } else {
        DeliveryStatus::Delivered
    };
    let mut reached = 0;
    while reached < rank(last) {
        match w.event(&mut open.events).await {
            Some(ProviderEvent::DeliveryUpdated(update)) => {
                assert_eq!(update.external_id, accepted.external_id);
                assert!(update.client_ref.is_none_or(|r| r == message.client_ref));
                assert!(rank(update.status) > reached, "{:?}", update.status);
                reached = rank(update.status);
            }
            Some(ProviderEvent::Closed(reason)) => panic!("closed: {reason:?}"),
            _ => {}
        }
    }
    assert_eq!(reached, rank(last), "delivery failed");
    assert_eq!(open.connection.diagnostics().messages_accepted, 1);

    // Nothing may follow the last state.
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(open.connection);
    while let Some(event) = w.event(&mut open.events).await {
        assert!(
            !matches!(event, ProviderEvent::DeliveryUpdated(_)),
            "receipt after the last state: {event:?}"
        );
    }
}

pub async fn refusals_are_not_sent(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    match open.connection.send(&text(harness.refused())).await {
        SendOutcome::NotSent(err) => assert_eq!(err.class(), ErrorClass::Permanent, "{err}"),
        other => panic!("refused message: {other:?}"),
    }
    // One bad message does not harm the connection.
    assert_eq!(open.connection.status(), ConnectionStatus::Connected);
    let diagnostics = open.connection.diagnostics();
    assert_eq!(diagnostics.messages_not_sent, 1);
    assert!(diagnostics.last_error.is_some());
}

pub async fn missing_answers_are_unknown(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    let outcome = open.connection.send(&text(harness.unanswered())).await;
    assert!(matches!(outcome, SendOutcome::Unknown(_)), "{outcome:?}");
    assert_eq!(open.connection.diagnostics().messages_unknown, 1);
}

pub async fn closing_answers_pending_sends(harness: &dyn Harness) {
    let w = World::new(harness);
    let open = w.open().await;
    let message = text(harness.unanswered());
    let (outcome, ()) = w
        .within("pending send", async {
            tokio::join!(open.connection.send(&message), async {
                // Let the message reach the provider first.
                tokio::time::sleep(Duration::from_millis(50)).await;
                open.connection
                    .disconnect(DisconnectMode::KeepSession)
                    .await
                    .expect("disconnect");
            })
        })
        .await;
    assert!(matches!(outcome, SendOutcome::Unknown(_)), "{outcome:?}");
}

pub async fn inbound_messages_arrive(harness: &dyn Harness) {
    let w = World::new(harness);
    let mut open = w.open().await;
    let from = harness.deliverable();
    if !w.spy.capabilities.contains(Capability::ReceiveMessages)
        || !harness.receive_text(open.session, from.clone(), SECRET_TEXT)
    {
        return;
    }
    loop {
        match w.event(&mut open.events).await {
            Some(ProviderEvent::MessageReceived(message)) => {
                assert_eq!(message.sender, from);
                assert!(!message.external_id.is_empty());
                assert_eq!(message.content, InboundContent::Text(SECRET_TEXT.into()));
                return;
            }
            Some(ProviderEvent::Closed(reason)) => panic!("closed: {reason:?}"),
            _ => {}
        }
    }
}

pub async fn remote_logout_is_reported(harness: &dyn Harness) {
    let w = World::new(harness);
    let mut open = w.open().await;
    if !harness.log_out_remotely(open.session) {
        return;
    }
    assert_eq!(
        w.until_closed(&mut open.events).await,
        CloseReason::LoggedOut
    );
    assert!(matches!(
        open.connection.send(&text(harness.deliverable())).await,
        SendOutcome::NotSent(_)
    ));
}
