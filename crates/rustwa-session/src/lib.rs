//! Provider accounts and WhatsApp sessions of a tenant.
//!
//! All functions take a [`TenantTx`](rustwa_tenancy::TenantTx), so row-level security applies on
//! top of the explicit tenant filters. Credentials never appear in the row types. They are written
//! and read by separate functions, encrypted with the data key of the tenant and bound to tenant,
//! table, column, and row.
//!
//! The functions in [`sessions`] record what is wanted; the [`Supervisor`] of a worker process makes
//! it happen. The two only meet in the database, so they may run on different hosts.
//!
//! Creating, deleting, and replacing credentials are sensitive actions: the caller, who knows the
//! actor, writes the audit entry in the same transaction.

pub mod accounts;
mod leases;
mod secret;
pub mod sessions;
mod supervisor;

pub use leases::RetryPolicy;
pub use supervisor::{Supervisor, SupervisorConfig};

use rustwa_core::{Error, ErrorCode};

fn conflict(reason: &str) -> Error {
    Error::new(ErrorCode::Conflict).with_details(serde_json::json!({ "reason": reason }))
}

fn invalid(field: &str) -> Error {
    Error::validation(serde_json::json!({ field: "invalid" }))
}
