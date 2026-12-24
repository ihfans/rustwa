//! Multi-tenancy: trusted tenant context, scoped transactions, roles and permissions, quotas.
//!
//! Rules enforced by the types in this crate:
//!
//! - A [`TenantContext`] exists only after the database confirmed a membership or an API key.
//!   It has no public constructor and cannot be deserialized.
//! - Tenant tables are reached through [`TenantTx`], which sets `app.tenant_id` for the
//!   transaction (row-level security) and exposes the tenant ID for explicit filters.
//! - Cross-tenant access goes through [`platform_tx`] only, and names its reason.

pub mod audit_view;
mod context;
pub mod invitations;
pub mod members;
mod permission;
pub mod quota;
mod scope;
pub mod security;
pub mod tenants;
pub mod users;

pub use context::{ApiKeyAccess, PlatformActor, TenantAccess, TenantContext, TenantStatus};
pub use permission::{Permission, PlatformRole, TenantRole, tenant_permissions};
pub use scope::{PlatformAccess, PlatformTx, TenantTx, UserTx, platform_tx, tenant_tx, user_tx};

use rustwa_core::Error;
use rustwa_storage::StorageError;

/// Map a database error to the application error (details go to the log only).
pub fn db_err(err: sqlx::Error) -> Error {
    StorageError::from(err).into()
}

/// Whether `err` is a unique constraint violation.
pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|e| e.is_unique_violation())
}

/// Page of rows ordered by ID, plus the ID to continue from.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next: Option<uuid::Uuid>,
}

impl<T> Page<T> {
    /// Build a page from a query that fetched `limit + 1` rows.
    pub fn from_overfetch(mut items: Vec<T>, limit: i64, id: impl Fn(&T) -> uuid::Uuid) -> Self {
        let limit = usize::try_from(limit).unwrap_or(0);
        let has_more = items.len() > limit;
        items.truncate(limit);
        let next = if has_more { items.last().map(id) } else { None };
        Self { items, next }
    }
}
