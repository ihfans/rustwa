use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;

use rustwa_core::SecretBytes;
use serde::{Serialize, Serializer};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    CapabilitySet, ConnectionStatus, EventStream, OutboundMessage, PhoneNumber, ProviderError,
    SendOutcome,
};

/// Boxed future, which keeps the traits usable as `dyn`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Kind of provider. The names are stored in the database and shown in the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ProviderType {
    /// WhatsApp Business Platform (Cloud API) by Meta.
    CloudOfficial,
    /// WhatsApp Web protocol. Unofficial, not approved by Meta.
    WebUnofficial,
    /// Built-in simulation. Never sends anything.
    Sandbox,
}

impl ProviderType {
    pub const ALL: &'static [ProviderType] =
        &[Self::CloudOfficial, Self::WebUnofficial, Self::Sandbox];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudOfficial => "cloud_official",
            Self::WebUnofficial => "web_unofficial",
            Self::Sandbox => "sandbox",
        }
    }

    /// Whether messages only pretend to be sent.
    pub const fn is_simulated(self) -> bool {
        matches!(self, Self::Sandbox)
    }
}

impl fmt::Display for ProviderType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderType {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        Self::ALL
            .iter()
            .copied()
            .find(|t| t.as_str() == s)
            .ok_or(())
    }
}

impl Serialize for ProviderType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The session a connection belongs to. Both IDs come from the database, never from a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionRef {
    pub tenant_id: Uuid,
    pub session_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingMethod {
    Qr,
    /// Pairing code for the phone with this number.
    Code {
        phone: PhoneNumber,
    },
}

/// Everything needed to open a connection.
#[derive(Debug, Clone)]
pub struct ConnectRequest {
    pub session: SessionRef,
    /// Decrypted credentials of the provider account, for example an access token.
    pub account_credentials: Option<SecretBytes>,
    /// Last value of [`ProviderEvent::CredentialsUpdated`](crate::ProviderEvent::CredentialsUpdated)
    /// of this session.
    pub session_credentials: Option<SecretBytes>,
    /// How to link a phone when there are no session credentials. Ignored otherwise.
    pub pairing: Option<PairingMethod>,
    /// Ends the connection, at any time, including while connecting.
    pub cancel: CancellationToken,
}

impl ConnectRequest {
    pub fn new(session: SessionRef) -> Self {
        Self {
            session,
            account_credentials: None,
            session_credentials: None,
            pairing: None,
            cancel: CancellationToken::new(),
        }
    }
}

/// An open connection and its events.
pub struct Connected {
    pub connection: Arc<dyn Connection>,
    pub events: EventStream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisconnectMode {
    /// Keep the credentials valid, to connect again later.
    KeepSession,
    /// Unlink the phone. The credentials are void afterwards.
    Logout,
}

/// A way to reach WhatsApp.
///
/// Application code does not call this directly but through
/// [`ProviderRegistry`](crate::ProviderRegistry), which has already checked the switch and the
/// pairing capability.
pub trait Provider: Send + Sync {
    fn provider_type(&self) -> ProviderType;

    /// Only what really works. An operation outside this set is refused before it gets here.
    fn capabilities(&self) -> CapabilitySet;

    /// Open a connection.
    ///
    /// Returns as soon as the connection has its own life; pairing and progress are reported as
    /// events. Fails with `AuthFailed` or `LoggedOut` when the credentials are known to be void.
    ///
    /// Dropping the future or cancelling `request.cancel` must leave nothing running.
    fn connect(&self, request: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>>;
}

/// One open connection. All methods may be called concurrently.
///
/// The connection lives until it is disconnected, cancelled, dropped, or ended by the other side.
/// Whatever the cause, it then stops all its tasks, answers every pending `send`, and ends its
/// events with `Closed`. It is not reused; connecting again creates a new one.
pub trait Connection: Send + Sync {
    fn status(&self) -> ConnectionStatus;

    /// Hand one message to the provider.
    ///
    /// - `Accepted` only with the ID assigned by the provider.
    /// - `NotSent` only if the message certainly did not leave.
    /// - `Unknown` for everything else, such as a timeout or a connection lost while waiting.
    ///
    /// No retries inside: that decision belongs to the caller. The future may be dropped when the
    /// deadline passes; the message may still arrive then.
    fn send<'a>(&'a self, message: &'a OutboundMessage) -> BoxFuture<'a, SendOutcome>;

    /// Close the connection. Calling it again, or on a closed connection, succeeds.
    fn disconnect(&self, mode: DisconnectMode) -> BoxFuture<'_, Result<(), ProviderError>>;
}
