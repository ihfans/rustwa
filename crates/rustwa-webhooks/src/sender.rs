//! One HTTP request to an endpoint that is not trusted.
//!
//! The host name is resolved once per attempt, every address is checked, and the connection goes
//! to those addresses only: a name that changes its mind in between gains nothing. There are no
//! redirects, proxies, cookies, retries, or reused connections, and the answer is never read
//! beyond its status.

use std::error::Error as StdError;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustwa_core::Error;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::debug;
use url::{Host, Url};

use crate::AddressPolicy;

const USER_AGENT: &str = "RustWa-Webhooks/1";

/// Why an attempt failed. The names are part of the public API; they say nothing about the
/// network the server is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryError {
    /// No answer in time.
    Timeout,
    ConnectFailed,
    TlsFailed,
    /// The host has an address that is not public, or none at all. Which of the two would tell
    /// about names in the network of the server, so both have the same name.
    AddressNotAllowed,
    DnsFailed,
    /// Answered with something other than 2xx.
    HttpStatus,
    /// Answered with a redirect, which is not followed.
    Redirect,
    /// The webhook was disabled before the delivery succeeded.
    WebhookDisabled,
    /// The webhook no longer subscribes to this event.
    NotSubscribed,
    /// The attempt broke off on this side.
    Internal,
}

impl DeliveryError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "TIMEOUT",
            Self::ConnectFailed => "CONNECT_FAILED",
            Self::TlsFailed => "TLS_FAILED",
            Self::AddressNotAllowed | Self::DnsFailed => "ADDRESS_NOT_ALLOWED",
            Self::HttpStatus => "HTTP_STATUS",
            Self::Redirect => "REDIRECT",
            Self::WebhookDisabled => "WEBHOOK_DISABLED",
            Self::NotSubscribed => "NOT_SUBSCRIBED",
            Self::Internal => "INTERNAL_ERROR",
        }
    }
}

/// Result of one attempt.
#[derive(Debug, Clone, Copy)]
pub struct Outcome {
    pub response_code: Option<u16>,
    pub latency: Option<Duration>,
    /// `None` = delivered.
    pub error: Option<DeliveryError>,
}

impl Outcome {
    /// Nothing was sent, for a reason on this side.
    pub const INTERNAL: Self = Self {
        response_code: None,
        latency: None,
        error: Some(DeliveryError::Internal),
    };
    /// Nothing was sent, because the webhook no longer wants it.
    pub const NOT_SUBSCRIBED: Self = Self {
        response_code: None,
        latency: None,
        error: Some(DeliveryError::NotSubscribed),
    };
}

pub type Lookup = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

/// Finds the addresses of a host name.
pub trait Resolver: Send + Sync {
    fn lookup(&self, host: &str) -> Lookup;
}

/// Lookups that may run at the same time, including those nobody waits for any more: a lookup
/// cannot be interrupted, and it uses a thread that the rest of the process needs too (password
/// hashing, for example). Half of the threads tokio has for such work.
const MAX_LOOKUPS: usize = 256;

/// The resolver of the operating system.
pub struct SystemResolver {
    lookups: Arc<Semaphore>,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self {
            lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        }
    }
}

impl Resolver for SystemResolver {
    fn lookup(&self, host: &str) -> Lookup {
        let host = host.to_owned();
        let lookups = self.lookups.clone();
        Box::pin(async move {
            let permit = lookups.acquire_owned().await.map_err(io::Error::other)?;
            tokio::task::spawn_blocking(move || {
                // Until the lookup has really ended, not just until the attempt times out.
                let _permit = permit;
                let found = (host.as_str(), 0).to_socket_addrs()?;
                Ok(found.map(|a| a.ip()).collect())
            })
            .await
            .map_err(io::Error::other)?
        })
    }
}

/// Answers every lookup of the HTTP client with the addresses that were checked.
struct Pinned(Vec<SocketAddr>);

impl Resolve for Pinned {
    fn resolve(&self, _: Name) -> Resolving {
        let addresses: Addrs = Box::new(self.0.clone().into_iter());
        Box::pin(async move { Ok(addresses) })
    }
}

/// A signed request.
pub struct Request {
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

pub struct Sender {
    policy: AddressPolicy,
    resolver: Arc<dyn Resolver>,
    tls: ClientConfig,
    connect_timeout: Duration,
    timeout: Duration,
}

impl Sender {
    pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
    /// For a whole attempt, including the lookup.
    pub const TIMEOUT: Duration = Duration::from_secs(10);

    pub fn new(policy: AddressPolicy) -> Result<Self, Error> {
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
        Ok(Self {
            policy,
            resolver: Arc::new(SystemResolver::default()),
            tls,
            connect_timeout: Self::CONNECT_TIMEOUT,
            timeout: Self::TIMEOUT,
        })
    }

    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Longest time an attempt can take.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub async fn send(&self, request: Request) -> Outcome {
        let start = Instant::now();
        let result = timeout(self.timeout, self.attempt(request))
            .await
            .unwrap_or(Err(DeliveryError::Timeout));
        let (response_code, error) = match result {
            Ok(status) => {
                let error = match status {
                    200..=299 => None,
                    300..=399 => Some(DeliveryError::Redirect),
                    _ => Some(DeliveryError::HttpStatus),
                };
                (Some(status), error)
            }
            Err(e) => (None, Some(e)),
        };
        // How long a lookup took says something about the network of the server.
        let contacted = !matches!(
            error,
            Some(DeliveryError::AddressNotAllowed | DeliveryError::DnsFailed)
        );
        Outcome {
            response_code,
            latency: contacted.then(|| start.elapsed()),
            error,
        }
    }

    async fn attempt(&self, request: Request) -> Result<u16, DeliveryError> {
        // Again: the settings may be stricter than when the endpoint was saved.
        let url = self
            .policy
            .parse_url(&request.url)
            .map_err(|_| DeliveryError::AddressNotAllowed)?;
        let addresses = self.addresses(&url).await?;
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(self.tls.clone())
            .dns_resolver(Pinned(addresses))
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .referer(false)
            .http1_only()
            .pool_max_idle_per_host(0)
            .connect_timeout(self.connect_timeout)
            .timeout(self.timeout)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| DeliveryError::Internal)?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (name, value) in request.headers {
            let value = HeaderValue::try_from(value).map_err(|_| DeliveryError::Internal)?;
            headers.insert(name, value);
        }
        let response = client
            .post(url)
            .headers(headers)
            .body(request.body)
            .send()
            .await
            .map_err(|e| {
                let kind = classify(&e);
                // Without the URL, which may contain a token.
                debug!(error = ?e.without_url(), code = kind.as_str(), "webhook attempt failed");
                kind
            })?;
        Ok(response.status().as_u16())
    }

    /// Addresses of the endpoint, all of them allowed. One bad address spoils the rest: whoever
    /// controls the name would only have to wait for its turn.
    async fn addresses(&self, url: &Url) -> Result<Vec<SocketAddr>, DeliveryError> {
        let found = match url.host() {
            Some(Host::Ipv4(ip)) => vec![IpAddr::V4(ip)],
            Some(Host::Ipv6(ip)) => vec![IpAddr::V6(ip)],
            Some(Host::Domain(host)) => self
                .resolver
                .lookup(host)
                .await
                .map_err(|_| DeliveryError::DnsFailed)?,
            None => return Err(DeliveryError::DnsFailed),
        };
        if found.is_empty() {
            return Err(DeliveryError::DnsFailed);
        }
        if !found.iter().all(|ip| self.policy.allows(*ip)) {
            return Err(DeliveryError::AddressNotAllowed);
        }
        let port = url.port_or_known_default().unwrap_or(443);
        Ok(found
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }
}

fn classify(error: &reqwest::Error) -> DeliveryError {
    if error.is_timeout() {
        DeliveryError::Timeout
    } else if is_tls(error) {
        DeliveryError::TlsFailed
    } else {
        DeliveryError::ConnectFailed
    }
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
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// Gives one answer per lookup, then repeats the last one.
    struct Script {
        answers: Vec<Vec<&'static str>>,
        lookups: AtomicUsize,
    }

    impl Script {
        fn new(answers: &[&[&'static str]]) -> Arc<Self> {
            Arc::new(Self {
                answers: answers.iter().map(|a| a.to_vec()).collect(),
                lookups: AtomicUsize::new(0),
            })
        }
    }

    impl Resolver for Script {
        fn lookup(&self, _: &str) -> Lookup {
            let n = self.lookups.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers[n.min(self.answers.len() - 1)]
                .iter()
                .map(|ip| ip.parse().unwrap())
                .collect();
            Box::pin(async move { Ok(answer) })
        }
    }

    /// Answers every connection with `response` and records the requests. An empty response
    /// keeps the connection open in silence.
    async fn server(response: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 65536];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                log.lock().unwrap().push(text);
                let _ = socket.write_all(response.as_bytes()).await;
                if response.is_empty() {
                    open.push(socket);
                }
            }
        });
        (port, seen)
    }

    fn local() -> Sender {
        Sender::new(AddressPolicy {
            allow_http: true,
            allowed_networks: vec!["127.0.0.0/8".parse().unwrap()],
        })
        .unwrap()
    }

    fn request(url: String) -> Request {
        Request {
            url,
            headers: vec![("X-RustWa-Event-Id", "evt_1".into())],
            body: "{}".into(),
        }
    }

    #[tokio::test]
    async fn names_with_a_private_address_are_refused() {
        for answer in [
            &["10.0.0.1"][..],
            &["127.0.0.1"],
            &["169.254.169.254"],
            &["::1"],
            &["::ffff:10.0.0.1"],
            &["64:ff9b::a00:1"],
            // One is enough, wherever it is.
            &["1.1.1.1", "192.168.0.1"],
            &["fd00::1", "2606:4700:4700::1111"],
        ] {
            let resolver = Script::new(&[answer]);
            let sender = Sender::new(AddressPolicy::default())
                .unwrap()
                .with_resolver(resolver.clone());
            let out = sender.send(request("https://rebind.example/".into())).await;
            assert_eq!(
                out.error,
                Some(DeliveryError::AddressNotAllowed),
                "{answer:?}"
            );
            assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1);
        }
        let sender = Sender::new(AddressPolicy::default()).unwrap();
        for url in [
            "https://127.0.0.1/",
            "http://example.com/",
            "https://localhost/",
        ] {
            let out = sender.send(request(url.into())).await;
            assert_eq!(out.error, Some(DeliveryError::AddressNotAllowed), "{url}");
        }
    }

    /// The name points to a forbidden address as soon as it has been checked.
    #[tokio::test]
    async fn the_connection_goes_to_the_checked_address() {
        let (port, seen) = server("HTTP/1.1 204 No Content\r\n\r\n").await;
        let resolver = Script::new(&[&["127.0.0.1"], &["10.0.0.1"]]);
        let sender = local().with_resolver(resolver.clone());
        let url = format!("http://Rebind.example:{port}/hook?a=b");
        let out = sender.send(request(url.clone())).await;
        assert_eq!((out.response_code, out.error), (Some(204), None));
        assert_eq!(resolver.lookups.load(Ordering::SeqCst), 1);
        let seen = seen.lock().unwrap()[0].to_lowercase();
        assert!(seen.starts_with("post /hook?a=b http/1.1\r\n"), "{seen}");
        assert!(seen.contains(&format!("host: rebind.example:{port}\r\n")));
        assert!(seen.contains("x-rustwa-event-id: evt_1\r\n"));
        assert!(seen.contains("content-type: application/json\r\n"));

        // Each attempt looks again.
        let out = sender.send(request(url)).await;
        assert_eq!(out.error, Some(DeliveryError::AddressNotAllowed));
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let (target, reached) = server("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        let response = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://127.0.0.1:{target}/\r\n\
             set-cookie: a=b\r\ncontent-length: 0\r\n\r\n"
        );
        let (port, seen) = server(response.leak()).await;
        let sender = local();
        for _ in 0..2 {
            let out = sender
                .send(request(format!("http://127.0.0.1:{port}/")))
                .await;
            assert_eq!(out.response_code, Some(307));
            assert_eq!(out.error, Some(DeliveryError::Redirect));
        }
        assert!(reached.lock().unwrap().is_empty());
        assert!(!seen.lock().unwrap()[1].to_lowercase().contains("cookie"));
    }

    #[tokio::test]
    async fn failures_have_stable_names() {
        let (port, _) = server("HTTP/1.1 500 Oops\r\ncontent-length: 0\r\n\r\n").await;
        let out = local()
            .send(request(format!("http://127.0.0.1:{port}/")))
            .await;
        assert_eq!(out.response_code, Some(500));
        assert_eq!(out.error, Some(DeliveryError::HttpStatus));

        // Speaks HTTP where TLS is expected.
        let out = local()
            .send(request(format!("https://127.0.0.1:{port}/")))
            .await;
        assert_eq!(
            (out.response_code, out.error),
            (None, Some(DeliveryError::TlsFailed))
        );

        let (silent, _) = server("").await;
        for scheme in ["http", "https"] {
            let sender = local().with_timeout(Duration::from_millis(200));
            let out = sender
                .send(request(format!("{scheme}://127.0.0.1:{silent}/")))
                .await;
            assert_eq!(out.error, Some(DeliveryError::Timeout), "{scheme}");
            assert!(out.latency.unwrap() < Duration::from_secs(2));
        }

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let out = local()
            .send(request(format!("http://127.0.0.1:{port}/")))
            .await;
        assert_eq!(out.error, Some(DeliveryError::ConnectFailed));

        let nowhere = local().with_resolver(Script::new(&[&[]]));
        let out = nowhere
            .send(request("https://nowhere.example/".into()))
            .await;
        assert_eq!(out.error, Some(DeliveryError::DnsFailed));
    }
}
