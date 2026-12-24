//! SMTP delivery.

use std::time::Duration;

use lettre::address::Envelope;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use percent_encoding::percent_decode_str;
use rustwa_core::SecretString;
use url::Url;

use crate::Email;

const TIMEOUT: Duration = Duration::from_secs(30);

/// How to reach the mail server.
///
/// `smtps://` uses TLS from the start, `smtp://` requires STARTTLS. `smtp://host?tls=none` sends
/// in clear text, for a relay on the same host or a private network, and refuses a login.
#[derive(Debug, Clone)]
pub struct SmtpSettings {
    pub url: SecretString,
    /// Overrides a password in the URL.
    pub password: Option<SecretString>,
    /// Sender, `name <address>` or just the address.
    pub from: String,
}

/// Errors never contain the server's answer, because that often repeats the recipient address.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    #[error("invalid mail settings: {0}")]
    Settings(&'static str),
    #[error("the message cannot be sent: {0}")]
    Message(&'static str),
    #[error("the mail server refused the message (code {0})")]
    Refused(String),
    #[error("mail delivery failed: {0}")]
    Unavailable(String),
}

impl MailError {
    /// Trying again cannot help.
    pub fn is_permanent(&self) -> bool {
        matches!(self, MailError::Message(_) | MailError::Refused(_))
    }
}

/// Whether mail can be addressed to `address` at all. Says nothing about the mailbox existing.
pub fn is_deliverable_address(address: &str) -> bool {
    address.parse::<Address>().is_ok()
}

/// Cheap to clone; connections are pooled.
#[derive(Clone)]
pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl Mailer {
    pub fn new(settings: &SmtpSettings) -> Result<Self, MailError> {
        let url = Url::parse(settings.url.expose())
            .map_err(|_| MailError::Settings("RUSTWA_SMTP_URL is not a valid URL"))?;
        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(MailError::Settings("RUSTWA_SMTP_URL has no host"))?;
        let decode = |s: &str| {
            percent_decode_str(s)
                .decode_utf8()
                .map(|s| s.into_owned())
                .map_err(|_| MailError::Settings("RUSTWA_SMTP_URL has an invalid login"))
        };
        let user = decode(url.username())?;
        let password = match &settings.password {
            Some(p) => Some(p.expose().to_owned()),
            None => url.password().map(decode).transpose()?,
        };
        let tls = url.query_pairs().find(|(k, _)| k == "tls").map(|(_, v)| v);
        let plain = match tls.as_deref() {
            None => false,
            Some("none") if url.scheme() == "smtp" => true,
            Some(_) => {
                return Err(MailError::Settings(
                    "RUSTWA_SMTP_URL has an unknown tls option",
                ));
            }
        };
        type Transport = AsyncSmtpTransport<Tokio1Executor>;
        let tls_failed = |_| MailError::Settings("TLS cannot be set up for this mail host");
        let mut builder = match url.scheme() {
            "smtps" => Transport::relay(host).map_err(tls_failed)?,
            "smtp" if plain => Transport::builder_dangerous(host),
            "smtp" => Transport::starttls_relay(host).map_err(tls_failed)?,
            _ => {
                return Err(MailError::Settings(
                    "RUSTWA_SMTP_URL must start with smtp:// or smtps://",
                ));
            }
        };
        if let Some(port) = url.port() {
            builder = builder.port(port);
        }
        match (user.is_empty(), password) {
            (true, None) => {}
            (true, Some(_)) => {
                return Err(MailError::Settings("the mail login has no user name"));
            }
            (false, None) => return Err(MailError::Settings("the mail login has no password")),
            (false, Some(_)) if plain => {
                return Err(MailError::Settings(
                    "a mail login needs TLS; remove tls=none or the login",
                ));
            }
            (false, Some(password)) => {
                builder = builder.credentials(Credentials::new(user, password));
            }
        }
        let from = settings
            .from
            .parse()
            .map_err(|_| MailError::Settings("RUSTWA_MAIL_FROM is not an email address"))?;
        Ok(Self {
            transport: builder.timeout(Some(TIMEOUT)).build(),
            from,
        })
    }

    pub async fn send(&self, email: &Email) -> Result<(), MailError> {
        let to: Address = email
            .to
            .parse()
            .map_err(|_| MailError::Message("invalid recipient address"))?;
        let envelope = Envelope::new(Some(self.from.email.clone()), vec![to.clone()])
            .map_err(|_| MailError::Message("invalid envelope"))?;
        let message = lettre::Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, to))
            .subject(email.subject())
            .envelope(envelope)
            .header(ContentType::TEXT_PLAIN)
            .body(email.body())
            .map_err(|_| MailError::Message("the message cannot be built"))?;
        match self.transport.send(message).await {
            Ok(_) => Ok(()),
            Err(e) => Err(match e.status() {
                // 53x is about our own login, which an operator can correct.
                Some(code) if e.is_permanent() && !code.to_string().starts_with("53") => {
                    MailError::Refused(code.to_string())
                }
                Some(code) => MailError::Unavailable(format!("code {code}")),
                None if e.is_timeout() => MailError::Unavailable("timeout".into()),
                None if e.is_tls() => MailError::Unavailable("TLS error".into()),
                None => MailError::Unavailable("connection error".into()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Message;
    use rustwa_i18n::Locale;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn settings(url: &str) -> SmtpSettings {
        SmtpSettings {
            url: url.into(),
            password: None,
            from: "RustWa <wa@example.com>".into(),
        }
    }

    #[tokio::test]
    async fn settings_are_checked() {
        for good in [
            "smtps://u:p%40ss@mail.example.com",
            "smtp://u:p@mail.example.com:587",
            "smtp://localhost:25?tls=none",
        ] {
            assert!(Mailer::new(&settings(good)).is_ok(), "{good}");
        }
        for bad in [
            "http://mail.example.com",
            "smtp://u:p@mail.example.com?tls=none",
            "smtp://mail.example.com?tls=maybe",
            "smtps://mail.example.com?tls=none",
            "smtp://u@mail.example.com",
            "smtp:",
            "nonsense",
        ] {
            assert!(Mailer::new(&settings(bad)).is_err(), "{bad}");
        }
        let mut s = settings("smtp://u@mail.example.com");
        s.password = Some("p".into());
        assert!(Mailer::new(&s).is_ok());
        s.from = "nobody".into();
        assert!(Mailer::new(&s).is_err());
    }

    /// One SMTP conversation; answers RCPT with `rcpt` and returns what it received.
    async fn deliver(rcpt: &'static str) -> (Result<(), MailError>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            let mut seen = String::new();
            let mut in_data = false;
            write.write_all(b"220 test\r\n").await.unwrap();
            while let Ok(Some(line)) = lines.next_line().await {
                seen.push_str(&line);
                seen.push('\n');
                let answer = match line.split(' ').next().unwrap() {
                    "." if in_data => {
                        in_data = false;
                        "250 ok"
                    }
                    _ if in_data => continue,
                    "RCPT" => rcpt,
                    "DATA" => {
                        in_data = true;
                        "354 go"
                    }
                    "QUIT" => break,
                    _ => "250 ok",
                };
                let _ = write.write_all(format!("{answer}\r\n").as_bytes()).await;
            }
            seen
        });
        let mailer = Mailer::new(&settings(&format!("smtp://127.0.0.1:{port}?tls=none"))).unwrap();
        let result = mailer
            .send(&Email {
                to: "adam@example.com".into(),
                locale: Locale::En,
                message: Message::PasswordReset {
                    link: "https://wa.example.com/reset-password#token=abc".into(),
                },
            })
            .await;
        drop(mailer);
        let seen = tokio::time::timeout(Duration::from_secs(5), server).await;
        (result, seen.unwrap().unwrap())
    }

    #[tokio::test]
    async fn sends_a_message() {
        let (result, seen) = deliver("250 ok").await;
        result.unwrap();
        assert!(seen.contains("RCPT TO:<adam@example.com>"), "{seen}");
        assert!(seen.contains("Subject: Reset your password"), "{seen}");
    }

    #[tokio::test]
    async fn refusals_do_not_repeat_the_address() {
        let (result, _) = deliver("550 no such user adam@example.com").await;
        let e = result.unwrap_err();
        assert!(e.is_permanent());
        assert!(!e.to_string().contains("adam"), "{e}");
        let (result, _) = deliver("451 greylisted adam@example.com").await;
        let e = result.unwrap_err();
        assert!(!e.is_permanent());
        assert!(!e.to_string().contains("adam"), "{e}");
    }
}
