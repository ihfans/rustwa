//! The sandbox under the shared contract, plus its own scenarios. Time is paused throughout.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustwa_core::new_uuid;
use rustwa_provider::contract::{self, Harness};
use rustwa_provider::sandbox::{
    OWN_NUMBER, PAIRING_CODE, PairingScript, SandboxConfig, SandboxProvider, numbers,
};
use rustwa_provider::{
    Capability, CapabilitySet, CloseReason, ConnectRequest, ConnectionStatus, DeliveryStatus,
    EventStream, InboundContent, OutboundMessage, PairingKind, PairingMethod, PhoneNumber,
    Provider, ProviderConnection, ProviderErrorCode, ProviderEvent, ProviderRegistry, ProviderType,
    SendOutcome, SessionRef, StaticSwitch, UnknownReason,
};
use time::OffsetDateTime;
use tokio::time::Instant;

struct SandboxHarness(Arc<SandboxProvider>);

impl Harness for SandboxHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        self.0.clone()
    }
    fn request(&self, session: SessionRef) -> ConnectRequest {
        qr_request(session)
    }
    fn complete_pairing(&self, session: SessionRef) {
        self.0
            .control(session.session_id)
            .unwrap()
            .complete_pairing();
    }
    fn deliverable(&self) -> PhoneNumber {
        phone(numbers::READ)
    }
    fn refused(&self) -> PhoneNumber {
        phone(numbers::REJECTED)
    }
    fn unanswered(&self) -> PhoneNumber {
        phone(numbers::UNKNOWN_LOST)
    }
    fn receive_text(&self, session: SessionRef, from: PhoneNumber, text: &str) -> bool {
        self.0
            .control(session.session_id)
            .unwrap()
            .receive_text(from, None, text);
        true
    }
    fn log_out_remotely(&self, session: SessionRef) -> bool {
        self.0.control(session.session_id).unwrap().log_out();
        true
    }
}

fn phone(s: &str) -> PhoneNumber {
    s.parse().unwrap()
}

fn qr_request(session: SessionRef) -> ConnectRequest {
    let mut request = ConnectRequest::new(session);
    request.pairing = Some(PairingMethod::Qr);
    request
}

fn session() -> SessionRef {
    SessionRef {
        tenant_id: new_uuid(),
        session_id: new_uuid(),
    }
}

fn registry(config: SandboxConfig) -> (ProviderRegistry, Arc<SandboxProvider>) {
    let provider = Arc::new(SandboxProvider::new(config));
    let mut registry = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
    registry.register(provider.clone());
    (registry, provider)
}

async fn open(config: SandboxConfig) -> (ProviderConnection, EventStream, Arc<SandboxProvider>) {
    let (registry, provider) = registry(config);
    let (connection, mut events) = registry
        .connect(ProviderType::Sandbox, qr_request(session()))
        .await
        .unwrap();
    while connection.status() != ConnectionStatus::Connected {
        events.recv().await.unwrap();
    }
    (connection, events, provider)
}

async fn send(connection: &ProviderConnection, to: &str) -> SendOutcome {
    let message = OutboundMessage::text(new_uuid(), phone(to), "hello");
    connection.send(&message).await
}

fn error_code(outcome: SendOutcome) -> ProviderErrorCode {
    match outcome {
        SendOutcome::NotSent(err) => err.code(),
        other => panic!("{other:?}"),
    }
}

/// Everything that happens to a session within the next minute.
async fn drain(events: &mut EventStream) -> Vec<ProviderEvent> {
    let mut out = Vec::new();
    let end = Instant::now() + Duration::from_secs(60);
    while let Ok(Some(event)) = tokio::time::timeout_at(end, events.recv()).await {
        out.push(event);
    }
    out
}

fn receipts(events: &[ProviderEvent]) -> Vec<DeliveryStatus> {
    events
        .iter()
        .filter_map(|e| match e {
            ProviderEvent::DeliveryUpdated(update) => Some(update.status),
            _ => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn passes_the_provider_contract() {
    for config in [
        SandboxConfig {
            pairing: PairingScript::Manual,
            ..SandboxConfig::default()
        },
        SandboxConfig {
            capabilities: CapabilitySet::of(&[Capability::SendText, Capability::PairingQr]),
            jitter: Duration::from_millis(40),
            ..SandboxConfig::default()
        },
    ] {
        contract::run(&SandboxHarness(Arc::new(SandboxProvider::new(config)))).await;
    }
}

#[tokio::test(start_paused = true)]
async fn magic_recipients_do_what_the_documentation_says() {
    use DeliveryStatus::{Delivered, Failed, Read, Sent};
    let (c, mut events, _) = open(SandboxConfig::default()).await;

    let failed = Failed(ProviderErrorCode::RecipientUnreachable);
    for (to, expected) in [
        (numbers::READ, vec![Sent, Delivered, Read]),
        (numbers::DELIVERED_ONLY, vec![Sent, Delivered]),
        (numbers::SENT_ONLY, vec![Sent]),
        (numbers::DELIVERY_FAILS, vec![Sent, failed]),
        ("+6281234567890", vec![Sent, Delivered, Read]),
    ] {
        let SendOutcome::Accepted(accepted) = send(&c, to).await else {
            panic!("{to}");
        };
        assert!(accepted.external_id.starts_with("sandbox-"));
        assert_eq!(receipts(&drain(&mut events).await), expected, "{to}");
    }

    for (to, expected) in [
        (
            numbers::UNREACHABLE,
            ProviderErrorCode::RecipientUnreachable,
        ),
        (numbers::REJECTED, ProviderErrorCode::Rejected),
        (numbers::RATE_LIMITED, ProviderErrorCode::RateLimited),
        (numbers::UNAVAILABLE, ProviderErrorCode::Unavailable),
    ] {
        assert_eq!(error_code(send(&c, to).await), expected);
        assert!(drain(&mut events).await.is_empty(), "{to}");
    }

    let retried = OutboundMessage::text(new_uuid(), phone(numbers::FAILS_ONCE), "hello");
    assert_eq!(
        error_code(c.send(&retried).await),
        ProviderErrorCode::Unavailable
    );
    assert!(matches!(c.send(&retried).await, SendOutcome::Accepted(_)));
    drain(&mut events).await;

    let start = Instant::now();
    assert!(matches!(
        send(&c, numbers::SLOW).await,
        SendOutcome::Accepted(_)
    ));
    assert_eq!(start.elapsed().as_secs(), 5);
    drain(&mut events).await;

    assert!(matches!(
        send(&c, numbers::REPLIES).await,
        SendOutcome::Accepted(_)
    ));
    let last = drain(&mut events).await.pop();
    let Some(ProviderEvent::MessageReceived(reply)) = last else {
        panic!("{last:?}");
    };
    assert_eq!(reply.sender, phone(numbers::REPLIES));
    assert!(matches!(reply.content, InboundContent::Text(t) if t.contains("sandbox")));

    assert_eq!(
        error_code(send(&c, numbers::RECONNECTS).await),
        ProviderErrorCode::NotConnected
    );
    let seen = format!("{:?}", drain(&mut events).await);
    assert_eq!(
        seen,
        "[StatusChanged(Reconnecting), StatusChanged(Connected)]"
    );

    assert_eq!(
        error_code(send(&c, numbers::LOGS_OUT).await),
        ProviderErrorCode::LoggedOut
    );
    let last = drain(&mut events).await.pop();
    assert!(matches!(
        last,
        Some(ProviderEvent::Closed(CloseReason::LoggedOut))
    ));
}

#[tokio::test(start_paused = true)]
async fn unknown_results_can_be_reconciled_by_client_ref() {
    let (c, mut events, _) = open(SandboxConfig::default()).await;
    for (to, delivered) in [(numbers::UNKNOWN_LOST, 0), (numbers::UNKNOWN_DELIVERED, 3)] {
        let message = OutboundMessage::text(new_uuid(), phone(to), "hello");
        let SendOutcome::Unknown(unknown) = c.send(&message).await else {
            panic!("{to}");
        };
        assert_eq!(unknown.reason, UnknownReason::Timeout);
        let seen = drain(&mut events).await;
        assert_eq!(receipts(&seen).len(), delivered);
        for event in seen {
            let ProviderEvent::DeliveryUpdated(update) = event else {
                panic!("{event:?}");
            };
            assert_eq!(update.client_ref, Some(message.client_ref));
        }
    }
    let SendOutcome::Unknown(unknown) = send(&c, numbers::CONNECTION_LOST).await else {
        panic!("connection lost");
    };
    assert_eq!(unknown.reason, UnknownReason::ConnectionLost);
    assert!(matches!(
        drain(&mut events).await[..],
        [ProviderEvent::Closed(CloseReason::ConnectionLost)]
    ));
}

#[tokio::test(start_paused = true)]
async fn pairing_data_rotates_and_expires() {
    let (registry, _) = registry(SandboxConfig {
        pairing: PairingScript::Manual,
        ..SandboxConfig::default()
    });
    let start = Instant::now();
    let (_connection, mut events) = registry
        .connect(ProviderType::Sandbox, qr_request(session()))
        .await
        .unwrap();
    let mut codes = Vec::new();
    loop {
        match events.recv().await.unwrap() {
            ProviderEvent::Pairing(data) => {
                assert_eq!(data.kind, PairingKind::Qr);
                assert!(data.payload.expose().starts_with("RUSTWA-SANDBOX"));
                codes.push(data.payload.expose().to_owned());
            }
            ProviderEvent::Closed(reason) => {
                assert_eq!(reason, CloseReason::PairingTimedOut);
                break;
            }
            _ => {}
        }
    }
    assert_eq!(start.elapsed().as_secs(), 120);
    assert_eq!(codes.len(), 6);
    codes.dedup();
    assert_eq!(codes.len(), 6);
}

#[tokio::test(start_paused = true)]
async fn pairing_code_names_the_phone() {
    let (registry, _) = registry(SandboxConfig::default());
    for (method, code, own) in [
        (PairingMethod::Qr, None, OWN_NUMBER),
        (
            PairingMethod::Code {
                phone: phone("+6281234567890"),
            },
            Some(PAIRING_CODE),
            "+6281234567890",
        ),
    ] {
        let mut request = ConnectRequest::new(session());
        request.pairing = Some(method);
        let (_connection, mut events) = registry
            .connect(ProviderType::Sandbox, request)
            .await
            .unwrap();
        loop {
            match events.recv().await.unwrap() {
                ProviderEvent::Pairing(data) if code.is_some() => {
                    assert_eq!(Some(data.payload.expose()), code);
                }
                ProviderEvent::Paired(identity) => {
                    assert_eq!(identity.phone, Some(phone(own)));
                    break;
                }
                ProviderEvent::Closed(reason) => panic!("{reason:?}"),
                _ => {}
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_seed_decides_random_failures_and_latency() {
    async fn trace(seed: u64) -> Vec<(bool, Duration)> {
        let (c, _events, _) = open(SandboxConfig {
            seed,
            failure_percent: 50,
            jitter: Duration::from_millis(500),
            start_time: Some(OffsetDateTime::UNIX_EPOCH),
            ..SandboxConfig::default()
        })
        .await;
        let mut out = Vec::new();
        for _ in 0..40 {
            let start = Instant::now();
            let outcome = send(&c, "+6281234567890").await;
            out.push((matches!(outcome, SendOutcome::Accepted(_)), start.elapsed()));
        }
        out
    }
    let first = trace(7).await;
    assert_eq!(first, trace(7).await);
    assert_ne!(first, trace(8).await);
    let accepted = first.iter().filter(|(ok, _)| *ok).count();
    assert!((8..=32).contains(&accepted), "{accepted}");
}

#[tokio::test(start_paused = true)]
async fn timestamps_follow_the_configured_clock() {
    let (c, mut events, _) = open(SandboxConfig {
        start_time: Some(OffsetDateTime::UNIX_EPOCH),
        ..SandboxConfig::default()
    })
    .await;
    let _ = send(&c, numbers::SENT_ONLY).await;
    let seen = drain(&mut events).await;
    let [ProviderEvent::DeliveryUpdated(update)] = &seen[..] else {
        panic!("{seen:?}");
    };
    // 3 s until the scan, 200 ms to connect, 100 ms latency.
    let at = (update.at - OffsetDateTime::UNIX_EPOCH).whole_milliseconds();
    assert!((3300..3320).contains(&at), "{at}");
}

#[tokio::test(start_paused = true)]
async fn a_consumer_that_never_reads_cannot_block_closing() {
    let (c, events, provider) = open(SandboxConfig::default()).await;
    let session_id = c.session().session_id;
    let control = provider.control(session_id).unwrap();
    for _ in 0..1000 {
        control.receive_text(phone(numbers::READ), None, "flood");
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    c.disconnect(rustwa_provider::DisconnectMode::KeepSession)
        .await
        .unwrap();
    assert!(provider.control(session_id).is_none());
    drop(events);
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn logs_contain_no_content_numbers_or_pairing_data() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (c, mut events, _) = open(SandboxConfig::default()).await;
    for to in [
        numbers::READ,
        numbers::REJECTED,
        numbers::UNKNOWN_LOST,
        numbers::REPLIES,
        numbers::LOGS_OUT,
    ] {
        let message = OutboundMessage::text(new_uuid(), phone(to), "s3cret-content");
        let _ = c.send(&message).await;
    }
    drain(&mut events).await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("MESSAGE_REJECTED") && log.contains("RESULT_UNKNOWN"),
        "{log}"
    );
    for leak in ["s3cret", "99900000", "SANDBOX:", "sandbox-credentials"] {
        assert!(!log.contains(leak), "{leak} in {log}");
    }
}
