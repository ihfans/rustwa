//! Identity: password hashing and policy, login sessions, API keys, and login throttling.
//!
//! Tokens are opaque 256-bit (or larger) random values. The database stores only SHA-256 hashes
//! of tokens and Argon2id hashes of passwords.
//!
//! Audit entries are written as the last step of a transaction: appending locks the head of the
//! hash chain until commit. Tenant entries come before platform entries.

pub mod api_keys;
mod device;
pub mod invitations;
mod login;
pub mod mail;
pub mod mfa;
pub mod password;
pub mod password_reset;
pub mod sessions;
mod setup;
pub mod throttle;

use std::net::IpAddr;
use std::sync::Arc;

use rustwa_core::{Error, IdPrefix, PrefixedId};
use rustwa_crypto::KeyManagementProvider;
use rustwa_storage::PgPool;
use rustwa_storage::audit::{ActorType, NewAuditEntry};
use url::{Host, Url};
use uuid::Uuid;
use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

pub use login::{LoginOutcome, MfaChallenge, StepUp, normalize_email};
pub use password::{PasswordHasher, PasswordPolicyError};
pub use setup::FirstAdmin;

/// Identity operations. Cheap to clone.
#[derive(Clone)]
pub struct AuthService {
    pool: PgPool,
    hasher: PasswordHasher,
    webauthn: Option<Arc<Webauthn>>,
    kms: Option<Arc<dyn KeyManagementProvider>>,
    /// Address of the dashboard.
    site: Option<Url>,
    /// A mail server is configured.
    mail: bool,
}

impl AuthService {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            hasher: PasswordHasher::new(),
            webauthn: None,
            kms: None,
            site: None,
            mail: false,
        }
    }

    /// Enable passkeys for the site at `public_url`. They stay unavailable when browsers would
    /// refuse them there: without HTTPS (except on localhost) or on a bare IP address.
    /// `also` is a second address that accepts the same passkeys. It has to be on the same host or
    /// a subdomain, otherwise browsers refuse them there.
    /// `any_port` accepts every port of the host, for development servers.
    #[must_use]
    pub fn with_passkeys(mut self, public_url: &Url, also: Option<&Url>, any_port: bool) -> Self {
        self.webauthn = passkey_site(public_url, also, any_port).map(Arc::new);
        self
    }

    /// Enable encrypted secrets, which authenticator apps need.
    #[must_use]
    pub fn with_kms(mut self, kms: Option<Arc<dyn KeyManagementProvider>>) -> Self {
        self.kms = kms;
        self
    }

    pub fn passkeys_available(&self) -> bool {
        self.webauthn.is_some()
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn passkey_site(public_url: &Url, also: Option<&Url>, any_port: bool) -> Option<Webauthn> {
    let Some(Host::Domain(host)) = public_url.host() else {
        return None;
    };
    let local = host == "localhost" || host.ends_with(".localhost");
    if public_url.scheme() != "https" && !local {
        return None;
    }
    let origin = Url::parse(&public_url.origin().ascii_serialization()).ok()?;
    WebauthnBuilder::new(host, &origin)
        .map(|b| match also {
            Some(url) => b.append_allowed_origin(url),
            None => b,
        })
        .and_then(|b| b.rp_name("RustWa").allow_any_port(any_port).build())
        .inspect_err(|e| tracing::error!(error = %e, "passkeys are unavailable"))
        .ok()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkeys_need_a_secure_named_host() {
        for (url, ok) in [
            ("https://wa.example.com/app", true),
            ("http://localhost:8080", true),
            ("http://wa.example.com", false),
            ("https://192.0.2.1", false),
            ("http://127.0.0.1:8080", false),
        ] {
            let url = Url::parse(url).unwrap();
            assert_eq!(passkey_site(&url, None, false).is_some(), ok, "{url}");
        }
    }
}
