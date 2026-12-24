//! Provider abstraction: one interface for every way to reach WhatsApp.
//! See `docs/adr/0005-provider-abstraction-capability-model.md`.
//!
//! Application code talks to [`ProviderRegistry`] and [`ProviderConnection`] only. They check the
//! content, the capabilities, and the provider switch before anything reaches an implementation,
//! and they bound every call in time. An implementation provides [`Provider`] and [`Connection`]
//! and translates its protocol into the neutral types of this crate; types of third-party
//! libraries never appear here.
//!
//! Three rules run through all types:
//!
//! - The result of a send is a [`SendOutcome`], not a `Result`: "unknown" is neither success nor
//!   failure, and `?` cannot turn it into one.
//! - Personal data, pairing data, and credentials are wrapped, so `Debug` never prints them.
//! - Errors carry stable codes and static reasons only, no free text from a library or a server.

mod capability;
#[cfg(feature = "test-support")]
pub mod contract;
mod error;
mod event;
mod message;
mod provider;
mod redacted;
mod registry;
pub mod sandbox;
mod switch;

pub use capability::{Capability, CapabilitySet};
pub use error::{ErrorClass, ProviderError, ProviderErrorCode};
pub use event::{
    AccountIdentity, CloseReason, ConnectionStatus, DeliveryStatus, DeliveryUpdate, EventSender,
    EventStream, InboundContent, InboundMessage, PairingData, PairingKind, ProviderEvent,
    event_channel,
};
pub use message::{
    Accepted, Button, Content, MAX_MEDIA_BYTES, MAX_TEXT_CHARS, Media, MediaKind, OutboundMessage,
    PhoneNumber, Recipient, SendOutcome, UnknownOutcome, UnknownReason,
};
pub use provider::{
    BoxFuture, ConnectRequest, Connected, Connection, DisconnectMode, PairingMethod, Provider,
    ProviderType, SessionRef,
};
pub use redacted::Redacted;
pub use registry::{Diagnostics, ProviderConnection, ProviderRegistry, Timeouts};
pub use switch::{ProviderSwitch, StaticSwitch, SwitchState};
