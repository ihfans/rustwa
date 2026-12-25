//! The bot token never reaches a log. In a process of its own: see `sandbox_logs.rs` of
//! `rustwa-provider`.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

use common::{FakeTelegram, token};
use rustwa_alerts::telegram::Telegram;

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

#[tokio::test]
async fn logs_and_errors_do_not_contain_the_token() {
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let api = FakeTelegram::start().await;
    let mut errors = String::new();
    for status in [200, 302, 400, 401, 500] {
        api.answer_with(status);
        let telegram = Telegram::new(Some(&api.url)).unwrap();
        let result = telegram.send(&token().into(), "1", "hello").await;
        errors.push_str(&format!("{result:?}"));
    }
    // Nobody listens; and plain HTTP where TLS is expected.
    let tls = api.url.replace("http://", "https://");
    for base in ["http://127.0.0.1:1", tls.as_str()] {
        let telegram = Telegram::new(Some(base)).unwrap();
        let result = telegram.send(&token().into(), "1", "hello").await;
        errors.push_str(&format!("{:?}", result.unwrap_err()));
    }
    assert!(
        errors.contains("TlsFailed") && errors.contains("ConnectFailed"),
        "{errors}"
    );
    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("telegram request failed"), "{log}");
    for text in [&log, &errors] {
        assert!(!text.contains("t0ps3cret"), "{text}");
    }
}
