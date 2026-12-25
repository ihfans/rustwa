//! Sending a message with the Telegram Bot API.
//!
//! The host is fixed, so unlike a webhook this cannot be pointed at anything else. The token is
//! part of the address of a request: no error or log entry here contains an address.

use std::error::Error as StdError;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderValue};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustwa_core::{Error, SecretString};
use serde::Deserialize;
use serde_json::json;
use tracing::debug;
use url::Url;

pub const API_URL: &str = "https://api.telegram.org";
const USER_AGENT: &str = "RustWa-Alerts/1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// For a whole request.
const TIMEOUT: Duration = Duration::from_secs(10);
/// Of an answer that is read. More is not needed to understand an error.
const MAX_ANSWER: usize = 8 * 1024;
/// Longest pause that Telegram can ask for.
const MAX_RETRY_AFTER: u64 = 3600;

/// Why a message was not sent. The names are part of the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelegramError {
    Timeout,
    ConnectFailed,
    TlsFailed,
    /// Telegram does not know the bot.
    TokenInvalid,
    /// The chat does not exist, or the bot was never added to it.
    ChatNotFound,
    /// The bot was blocked or removed, or may not write there.
    Blocked,
    RateLimited {
        retry_after: Option<Duration>,
    },
    /// Refused for another reason.
    Rejected,
    /// Telegram has a problem.
    Unavailable,
}

impl TelegramError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::ConnectFailed => "CONNECT_FAILED",
            Self::TlsFailed => "TLS_FAILED",
            Self::TokenInvalid => "BOT_TOKEN_INVALID",
            Self::ChatNotFound => "CHAT_NOT_FOUND",
            Self::Blocked => "BOT_BLOCKED",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::Rejected => "REJECTED",
            Self::Unavailable => "TELEGRAM_UNAVAILABLE",
        }
    }

    /// Trying again cannot help until a person changes something.
    pub const fn is_permanent(self) -> bool {
        matches!(
            self,
            Self::TokenInvalid | Self::ChatNotFound | Self::Blocked | Self::Rejected
        )
    }
}

/// `123456789:AA...`. Only characters that need no escaping in an address.
pub(crate) fn is_token(token: &str) -> bool {
    token.split_once(':').is_some_and(|(id, key)| {
        (1..=20).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_digit())
            && (20..=100).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    })
}

/// A number, negative for groups, or the `@name` of a public channel.
pub(crate) fn is_chat_id(id: &str) -> bool {
    if let Some(name) = id.strip_prefix('@') {
        return (4..=32).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    let digits = id.strip_prefix('-').unwrap_or(id);
    (1..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Cheap to clone.
#[derive(Clone)]
pub struct Telegram {
    client: reqwest::Client,
    base: Arc<str>,
}

impl Telegram {
    /// `base` replaces [`API_URL`] in tests.
    pub fn new(base: Option<&str>) -> Result<Self, Error> {
        let base = base.unwrap_or(API_URL).trim_end_matches('/');
        // The roots are compiled in: a minimal container image may not have any.
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        // Marked as deprecated only for its lack of post-quantum key exchange. It is the provider
        // of the whole workspace, and works in a static binary.
        #[allow(deprecated)]
        let provider = ring::default_provider();
        let tls = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(Error::internal)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(base.starts_with("https://"))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .http1_only()
            .pool_max_idle_per_host(0)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|e| Error::internal(e.without_url()))?;
        Ok(Self {
            client,
            base: base.into(),
        })
    }

    /// Send `text` as it is, without any markup.
    pub async fn send(
        &self,
        token: &SecretString,
        chat_id: &str,
        text: &str,
    ) -> Result<(), TelegramError> {
        if !is_token(token.expose()) {
            return Err(TelegramError::TokenInvalid);
        }
        let url = Url::parse(&format!("{}/bot{}/sendMessage", self.base, token.expose()))
            .map_err(|_| TelegramError::TokenInvalid)?;
        let body = json!({
            "chat_id": chat_id,
            "text": text,
            "link_preview_options": { "is_disabled": true },
        });
        let mut response = self
            .client
            .post(url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(body.to_string())
            .send()
            .await
            .map_err(classify)?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let mut answer = Vec::new();
        while answer.len() < MAX_ANSWER {
            // The status says enough when the rest does not arrive.
            let Ok(Some(chunk)) = response.chunk().await else {
                break;
            };
            answer.extend_from_slice(&chunk);
        }
        Err(refusal(status, &answer))
    }
}

fn refusal(status: u16, answer: &[u8]) -> TelegramError {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Answer {
        description: String,
        parameters: Parameters,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Parameters {
        retry_after: Option<u64>,
    }
    let answer: Answer = serde_json::from_slice(answer).unwrap_or_default();
    match status {
        // An unknown bot is "Not Found", a revoked token "Unauthorized".
        401 | 404 => TelegramError::TokenInvalid,
        403 => TelegramError::Blocked,
        429 => TelegramError::RateLimited {
            retry_after: answer
                .parameters
                .retry_after
                .map(|s| Duration::from_secs(s.min(MAX_RETRY_AFTER))),
        },
        400 if answer.description.contains("chat not found") => TelegramError::ChatNotFound,
        400..=499 => TelegramError::Rejected,
        _ => TelegramError::Unavailable,
    }
}

fn classify(error: reqwest::Error) -> TelegramError {
    let kind = if error.is_timeout() {
        TelegramError::Timeout
    } else if is_tls(&error) {
        TelegramError::TlsFailed
    } else {
        TelegramError::ConnectFailed
    };
    // Without the address, which contains the token.
    debug!(error = ?error.without_url(), code = kind.as_str(), "telegram request failed");
    kind
}

fn is_tls(error: &(dyn StdError + 'static)) -> bool {
    let mut next = Some(error);
    while let Some(e) = next {
        if e.is::<rustls::Error>() {
            return true;
        }
        // An I/O error does not name the error it wraps as its source.
        next = match e.downcast_ref::<io::Error>().and_then(io::Error::get_ref) {
            Some(inner) => Some(inner),
            None => e.source(),
        };
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_and_chats() {
        let key = "A".repeat(35);
        assert!(is_token(&format!("123:{key}")));
        for bad in [
            "".to_owned(),
            key.clone(),
            format!("x1:{key}"),
            format!("123:{key}/../x"),
            format!("123:{key}?a"),
            "123:short".to_owned(),
        ] {
            assert!(!is_token(&bad), "{bad}");
        }
        for good in ["1", "-1001234567890", "@my_channel"] {
            assert!(is_chat_id(good), "{good}");
        }
        for bad in ["", "-", "@", "12a", "@a b c d", "--1", "+1"] {
            assert!(!is_chat_id(bad), "{bad}");
        }
    }

    #[test]
    fn refusals_have_stable_names() {
        let limited =
            br#"{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":7}}"#;
        assert_eq!(
            refusal(429, limited),
            TelegramError::RateLimited {
                retry_after: Some(Duration::from_secs(7))
            }
        );
        let missing = br#"{"ok":false,"description":"Bad Request: chat not found"}"#;
        assert_eq!(refusal(400, missing), TelegramError::ChatNotFound);
        assert_eq!(refusal(400, b"<html>"), TelegramError::Rejected);
        assert_eq!(refusal(401, b""), TelegramError::TokenInvalid);
        assert_eq!(refusal(403, b""), TelegramError::Blocked);
        assert_eq!(refusal(302, b""), TelegramError::Unavailable);
        assert_eq!(refusal(502, b""), TelegramError::Unavailable);
    }
}
