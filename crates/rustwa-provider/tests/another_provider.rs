//! A second, very different provider that exists only here: no pairing, one capability, one
//! request per message, no connection behind it. It passes the same contract and works with the
//! same application code as the sandbox. Broken variants prove that the contract notices.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustwa_core::{SecretBytes, new_uuid};
use rustwa_provider::contract::{self, Harness};
use rustwa_provider::sandbox::{SandboxConfig, SandboxProvider};
use rustwa_provider::{
    Accepted, BoxFuture, Capability, CapabilitySet, CloseReason, ConnectRequest, Connected,
    Connection, ConnectionStatus, DeliveryStatus, DeliveryUpdate, DisconnectMode, EventSender,
    OutboundMessage, PairingMethod, PhoneNumber, Provider, ProviderError, ProviderErrorCode,
    ProviderEvent, ProviderRegistry, ProviderSwitch, ProviderType, Recipient, SendOutcome,
    SessionRef, StaticSwitch, SwitchState, Timeouts, UnknownOutcome, UnknownReason, event_channel,
};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;

const TOKEN: &[u8] = b"tiny-access-token";
const GOOD: &str = "+15550000001";
const REFUSED: &str = "+15550000002";
const SILENT: &str = "+15550000003";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flaw {
    None,
    HangsOnConnect,
    HangsOnSend,
    EmptyMessageId,
    UnknownReportedAsError,
    TimeoutReportedAsNotSent,
    SilenceReportedAsFailure,
    ReceiptsBackwards,
    IgnoresCancellation,
}

struct Tiny {
    flaw: Flaw,
    last_cancel: Mutex<Option<CancellationToken>>,
}

struct TinyConnection {
    flaw: Flaw,
    stop: CancellationToken,
    reason: Arc<Mutex<CloseReason>>,
    events: Arc<Mutex<Option<EventSender>>>,
}

fn tiny(flaw: Flaw) -> Arc<Tiny> {
    Arc::new(Tiny {
        flaw,
        last_cancel: Mutex::default(),
    })
}

impl Provider for Tiny {
    fn provider_type(&self) -> ProviderType {
        ProviderType::CloudOfficial
    }

    fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::of(&[Capability::SendText])
    }

    fn connect(&self, request: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        *self.last_cancel.lock().unwrap() = Some(request.cancel.clone());
        let flaw = self.flaw;
        Box::pin(async move {
            if flaw == Flaw::HangsOnConnect {
                std::future::pending::<()>().await;
            }
            if request
                .account_credentials
                .as_ref()
                .map(SecretBytes::expose)
                != Some(TOKEN)
            {
                return Err(ProviderErrorCode::AuthFailed.into());
            }
            let (sender, stream) = event_channel(16);
            sender
                .send(ProviderEvent::StatusChanged(ConnectionStatus::Connected))
                .await;
            let connection = TinyConnection {
                flaw,
                stop: CancellationToken::new(),
                reason: Arc::new(Mutex::new(CloseReason::Cancelled)),
                events: Arc::new(Mutex::new(Some(sender))),
            };
            let (stop, reason, events) = (
                connection.stop.clone(),
                Arc::clone(&connection.reason),
                Arc::clone(&connection.events),
            );
            tokio::spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = request.cancel.cancelled(), if flaw != Flaw::IgnoresCancellation => {
                        stop.cancel();
                    }
                }
                if let Some(events) = events.lock().unwrap().take() {
                    events.close(*reason.lock().unwrap());
                }
            });
            Ok(Connected {
                connection: Arc::new(connection),
                events: stream,
            })
        })
    }
}

impl TinyConnection {
    async fn request(&self, message: &OutboundMessage) -> SendOutcome {
        if self.flaw == Flaw::HangsOnSend {
            std::future::pending::<()>().await;
        }
        let Recipient::Phone(to) = &message.to else {
            return SendOutcome::NotSent(ProviderErrorCode::CapabilityNotSupported.into());
        };
        match to.as_str() {
            REFUSED => SendOutcome::NotSent(
                ProviderError::new(ProviderErrorCode::Rejected).with_provider_code(131_026),
            ),
            SILENT => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                match self.flaw {
                    Flaw::TimeoutReportedAsNotSent => {
                        SendOutcome::NotSent(ProviderErrorCode::Timeout.into())
                    }
                    Flaw::SilenceReportedAsFailure => {
                        SendOutcome::NotSent(ProviderErrorCode::Unavailable.into())
                    }
                    Flaw::UnknownReportedAsError => {
                        SendOutcome::NotSent(ProviderErrorCode::ResultUnknown.into())
                    }
                    _ => SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::Timeout)),
                }
            }
            _ if self.flaw == Flaw::EmptyMessageId => SendOutcome::Accepted(Accepted {
                external_id: String::new(),
            }),
            _ => {
                let external_id = format!("tiny-{}", message.client_ref);
                let mut statuses = [DeliveryStatus::Sent, DeliveryStatus::Delivered];
                if self.flaw == Flaw::ReceiptsBackwards {
                    statuses.reverse();
                }
                let sender = self.events.lock().unwrap().take();
                if let Some(sender) = sender {
                    for status in statuses {
                        sender
                            .send(ProviderEvent::DeliveryUpdated(DeliveryUpdate {
                                external_id: external_id.clone(),
                                client_ref: None,
                                status,
                                at: OffsetDateTime::now_utc(),
                            }))
                            .await;
                    }
                    *self.events.lock().unwrap() = Some(sender);
                }
                SendOutcome::Accepted(Accepted { external_id })
            }
        }
    }
}

impl Connection for TinyConnection {
    fn status(&self) -> ConnectionStatus {
        if self.stop.is_cancelled() {
            ConnectionStatus::Closed
        } else {
            ConnectionStatus::Connected
        }
    }

    fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome> {
        Box::pin(async move {
            if self.stop.is_cancelled() {
                return SendOutcome::NotSent(ProviderErrorCode::NotConnected.into());
            }
            tokio::select! {
                outcome = self.request(message) => outcome,
                () = self.stop.cancelled() => {
                    SendOutcome::Unknown(UnknownOutcome::new(UnknownReason::ConnectionLost))
                }
            }
        })
    }

    fn disconnect(&self, _: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>> {
        *self.reason.lock().unwrap() = CloseReason::Requested;
        self.stop.cancel();
        Box::pin(async { Ok(()) })
    }
}

struct TinyHarness(Arc<Tiny>);

impl Harness for TinyHarness {
    fn provider(&self) -> Arc<dyn Provider> {
        self.0.clone()
    }
    fn request(&self, session: SessionRef) -> ConnectRequest {
        tiny_request(session)
    }
    fn deliverable(&self) -> PhoneNumber {
        GOOD.parse().unwrap()
    }
    fn refused(&self) -> PhoneNumber {
        REFUSED.parse().unwrap()
    }
    fn unanswered(&self) -> PhoneNumber {
        SILENT.parse().unwrap()
    }
}

fn tiny_request(session: SessionRef) -> ConnectRequest {
    let mut request = ConnectRequest::new(session);
    request.account_credentials = Some(SecretBytes::new(TOKEN));
    request
}

fn session() -> SessionRef {
    SessionRef {
        tenant_id: new_uuid(),
        session_id: new_uuid(),
    }
}

fn hello(to: &str) -> OutboundMessage {
    OutboundMessage::text(new_uuid(), to.parse().unwrap(), "hello")
}

#[tokio::test(start_paused = true)]
async fn passes_the_provider_contract() {
    contract::run(&TinyHarness(tiny(Flaw::None))).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "NotSent")]
async fn the_contract_notices_silence_reported_as_failure() {
    let harness = TinyHarness(tiny(Flaw::SilenceReportedAsFailure));
    contract::missing_answers_are_unknown(&harness).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "receipt after the last state")]
async fn the_contract_notices_receipts_out_of_order() {
    let harness = TinyHarness(tiny(Flaw::ReceiptsBackwards));
    contract::receipts_never_go_backwards(&harness).await;
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "timed out")]
async fn the_contract_notices_ignored_cancellation() {
    let harness = TinyHarness(tiny(Flaw::IgnoresCancellation));
    contract::cancelling_and_dropping_close(&harness).await;
}

/// Application code: it knows the registry and neutral types, and no provider.
async fn notify(
    registry: &ProviderRegistry,
    provider: ProviderType,
    request: ConnectRequest,
    to: &str,
) -> Result<DeliveryStatus, ProviderError> {
    let (connection, mut events) = registry.connect(provider, request).await?;
    let mut message_id = None;
    while let Some(event) = events.recv().await {
        match event {
            ProviderEvent::StatusChanged(ConnectionStatus::Connected) => {
                message_id = match connection.send(&hello(to)).await {
                    SendOutcome::Accepted(accepted) => Some(accepted.external_id),
                    SendOutcome::NotSent(err) => return Err(err),
                    SendOutcome::Unknown(unknown) => return Err(unknown.error()),
                };
            }
            ProviderEvent::DeliveryUpdated(update)
                if Some(&update.external_id) == message_id.as_ref()
                    && update.status == DeliveryStatus::Delivered =>
            {
                return Ok(update.status);
            }
            _ => {}
        }
    }
    Err(ProviderErrorCode::NotConnected.into())
}

#[tokio::test(start_paused = true)]
async fn application_code_does_not_change_with_the_provider() {
    let mut registry = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
    registry.register(Arc::new(SandboxProvider::new(SandboxConfig::default())));
    registry.register(tiny(Flaw::None));
    assert_eq!(registry.types().count(), 2);

    let mut paired = ConnectRequest::new(session());
    paired.pairing = Some(PairingMethod::Qr);
    for (provider, request) in [
        (ProviderType::Sandbox, paired),
        (ProviderType::CloudOfficial, tiny_request(session())),
    ] {
        let status = notify(&registry, provider, request, GOOD).await;
        assert_eq!(status, Ok(DeliveryStatus::Delivered), "{provider}");
    }
}

struct Unreadable;

impl ProviderSwitch for Unreadable {
    fn state(&self, _: ProviderType, _: SessionRef) -> BoxFuture<'_, SwitchState> {
        Box::pin(async { SwitchState::Unreadable })
    }
}

fn registry_with(provider: Arc<Tiny>) -> ProviderRegistry {
    let mut registry =
        ProviderRegistry::new(Arc::new(StaticSwitch::default())).with_timeouts(Timeouts::default());
    registry.register(provider);
    registry
}

#[tokio::test(start_paused = true)]
async fn connecting_is_refused_or_bounded() {
    let registry = registry_with(tiny(Flaw::None));
    let connect = |provider, request| registry.connect(provider, request);

    let err = connect(ProviderType::WebUnofficial, ConnectRequest::new(session()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ProviderErrorCode::Disabled);
    assert_eq!(err.reason(), Some("provider_not_installed"));

    let mut pairing = tiny_request(session());
    pairing.pairing = Some(PairingMethod::Qr);
    let err = connect(ProviderType::CloudOfficial, pairing)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ProviderErrorCode::CapabilityNotSupported);
    assert_eq!(err.missing(), CapabilitySet::of(&[Capability::PairingQr]));

    // An unreadable switch blocks, but is worth another try.
    let mut registry = ProviderRegistry::new(Arc::new(Unreadable));
    registry.register(tiny(Flaw::None));
    let err = registry
        .connect(ProviderType::CloudOfficial, tiny_request(session()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ProviderErrorCode::Unavailable);

    let provider = tiny(Flaw::HangsOnConnect);
    let err = registry_with(provider.clone())
        .connect(ProviderType::CloudOfficial, tiny_request(session()))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ProviderErrorCode::Timeout);
    // The provider was told to stop whatever it had started.
    let cancel = provider.last_cancel.lock().unwrap().clone().unwrap();
    assert!(cancel.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn unclear_answers_become_unknown() {
    for (flaw, to, reason) in [
        (Flaw::HangsOnSend, GOOD, UnknownReason::Timeout),
        (Flaw::EmptyMessageId, GOOD, UnknownReason::UnclearAnswer),
        (
            Flaw::UnknownReportedAsError,
            SILENT,
            UnknownReason::UnclearAnswer,
        ),
        (
            Flaw::TimeoutReportedAsNotSent,
            SILENT,
            UnknownReason::Timeout,
        ),
    ] {
        let (connection, _events) = registry_with(tiny(flaw))
            .connect(ProviderType::CloudOfficial, tiny_request(session()))
            .await
            .unwrap();
        match connection.send(&hello(to)).await {
            SendOutcome::Unknown(unknown) => assert_eq!(unknown.reason, reason, "{flaw:?}"),
            other => panic!("{flaw:?}: {other:?}"),
        }
        let diagnostics = serde_json::to_value(connection.diagnostics()).unwrap();
        assert_eq!(
            diagnostics,
            serde_json::json!({
                "provider_type": "cloud_official",
                "simulated": false,
                "capabilities": ["send_text"],
                "status": "connected",
                "messages_accepted": 0,
                "messages_not_sent": 0,
                "messages_unknown": 1,
                "last_error": "RESULT_UNKNOWN",
            })
        );
    }
}
