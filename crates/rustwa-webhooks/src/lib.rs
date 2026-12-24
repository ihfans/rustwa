//! Signed delivery of events to the HTTP endpoints of a tenant.
//!
//! Delivery is at least once and in no particular order: receivers recognize repetitions by the
//! event ID. Nothing here runs a database transaction while it waits for an endpoint, so a slow
//! endpoint costs a task and never a connection.
//!
//! Endpoints are chosen by tenants and therefore untrusted. [`address`] decides which addresses
//! may be contacted, and [`sender`] connects to exactly the addresses that were checked.

pub mod address;
pub mod deliveries;
pub mod dispatcher;
pub mod endpoints;
pub mod sender;
pub mod signature;

pub use address::AddressPolicy;
pub use dispatcher::{Dispatcher, DispatcherConfig};
pub use sender::Sender;

use rustwa_core::{Error, ErrorCode};

/// Event type of a test, which is sent to one webhook and is not part of the event log.
pub const TEST_EVENT: &str = "webhook.test";

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}

fn invalid(field: &str) -> Error {
    Error::validation(serde_json::json!({ field: "invalid" }))
}
