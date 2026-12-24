//! What the sandbox and the registry log. In a process of its own: other tests that log without a
//! subscriber at the same moment can make `tracing` skip the events this one waits for.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustwa_core::new_uuid;
use rustwa_provider::sandbox::{SandboxConfig, SandboxProvider, numbers};
use rustwa_provider::{
    ConnectRequest, ConnectionStatus, OutboundMessage, PairingMethod, ProviderRegistry,
    ProviderType, SessionRef, StaticSwitch,
};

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

    let mut registry = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
    registry.register(Arc::new(SandboxProvider::new(SandboxConfig::default())));
    let mut request = ConnectRequest::new(SessionRef {
        tenant_id: new_uuid(),
        session_id: new_uuid(),
    });
    request.pairing = Some(PairingMethod::Qr);
    let (c, mut events) = registry
        .connect(ProviderType::Sandbox, request)
        .await
        .unwrap();
    while c.status() != ConnectionStatus::Connected {
        events.recv().await.unwrap();
    }
    for to in [
        numbers::READ,
        numbers::REJECTED,
        numbers::UNKNOWN_LOST,
        numbers::REPLIES,
        numbers::LOGS_OUT,
    ] {
        let message = OutboundMessage::text(new_uuid(), to.parse().unwrap(), "s3cret-content");
        let _ = c.send(&message).await;
    }
    // Everything that happens within the next minute.
    let _ = tokio::time::timeout(Duration::from_secs(60), async {
        while events.recv().await.is_some() {}
    })
    .await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        log.contains("MESSAGE_REJECTED") && log.contains("RESULT_UNKNOWN"),
        "{log}"
    );
    for leak in ["s3cret", "99900000", "SANDBOX:", "sandbox-credentials"] {
        assert!(!log.contains(leak), "{leak} in {log}");
    }
}
