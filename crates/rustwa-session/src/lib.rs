//! Provider accounts and WhatsApp sessions of a tenant.
//!
//! All functions take a [`TenantTx`](rustwa_tenancy::TenantTx), so row-level security applies on
//! top of the explicit tenant filters. Credentials never appear in the row types. They are written
//! and read by separate functions, encrypted with the data key of the tenant and bound to tenant,
//! table, column, and row.
//!
//! Creating, deleting, and replacing credentials are sensitive actions: the caller, who knows the
//! actor, writes the audit entry in the same transaction.

pub mod accounts;
mod secret;
pub mod sessions;

use rustwa_core::{Error, ErrorCode};

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}

fn invalid(field: &str) -> Error {
    Error::validation(serde_json::json!({ field: "invalid" }))
}
