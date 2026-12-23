//! Identity: password hashing and policy, login sessions, API keys, and login throttling.
//!
//! Tokens are opaque 256-bit (or larger) random values. The database stores only SHA-256 hashes
//! of tokens and Argon2id hashes of passwords.
//!
//! Audit entries are written as the last step of a transaction: appending locks the head of the
//! hash chain until commit. Tenant entries come before platform entries.

pub mod api_keys;
mod device;
mod login;
pub mod password;
pub mod sessions;
mod setup;
pub mod throttle;

use std::net::IpAddr;

use rustwa_core::{Error, IdPrefix, PrefixedId};
use rustwa_storage::PgPool;
use rustwa_storage::audit::{ActorType, NewAuditEntry};
use uuid::Uuid;

pub use login::normalize_email;
pub use password::{PasswordHasher, PasswordPolicyError};
pub use setup::FirstAdmin;

/// Identity operations. Cheap to clone.
#[derive(Clone)]
pub struct AuthService {
    pool: PgPool,
    hasher: PasswordHasher,
}

impl AuthService {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            hasher: PasswordHasher::new(),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// Where a request came from, for the audit log and the session list.
#[derive(Debug, Clone, Default)]
pub struct ClientMeta {
    pub ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

impl ClientMeta {
    /// Start an audit entry carrying the request details. Callers must not add secrets, emails,
    /// or names to the metadata.
    pub fn audit(&self, actor: ActorType, actor_id: Option<String>, action: &str) -> NewAuditEntry {
        let mut entry = NewAuditEntry::new(actor, action)
            .ip(self.ip)
            .user_agent(self.user_agent.as_deref());
        entry.actor_id = actor_id;
        if let Some(rid) = &self.request_id {
            entry.metadata = serde_json::json!({ "request_id": rid });
        }
        entry
    }

    /// Audit entry of a signed-in person.
    pub fn user_audit(&self, user_id: Uuid, action: &str) -> NewAuditEntry {
        self.audit(ActorType::User, Some(user_ref(user_id)), action)
    }
}

/// Add a metadata field to an audit entry.
pub fn with_meta(mut entry: NewAuditEntry, key: &str, value: serde_json::Value) -> NewAuditEntry {
    if let Some(map) = entry.metadata.as_object_mut() {
        map.insert(key.to_owned(), value);
    }
    entry
}

pub(crate) fn user_ref(id: Uuid) -> String {
    PrefixedId::from_uuid(IdPrefix::User, id).to_string()
}

pub(crate) fn storage_err(e: rustwa_storage::StorageError) -> Error {
    e.into()
}
