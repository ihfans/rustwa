//! Audit log dasar (append-only). Hash chain tamper-evident menyusul di Fase 2
//! (kolom `prev_hash`/`entry_hash` sudah tersedia).

use rustwa_core::new_uuid;
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::StorageError;

/// Jenis aktor audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorType {
    Anonymous,
    System,
    User,
    ApiKey,
    PlatformUser,
}

impl ActorType {
    pub const fn as_str(self) -> &'static str {
        match self {
            ActorType::Anonymous => "anonymous",
            ActorType::System => "system",
            ActorType::User => "user",
            ActorType::ApiKey => "api_key",
            ActorType::PlatformUser => "platform_user",
        }
    }
}

/// Entri audit baru.
#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub tenant_id: Option<Uuid>,
    pub actor_type: ActorType,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub reason: Option<String>,
    pub ip: Option<std::net::IpAddr>,
    pub user_agent: Option<String>,
    pub metadata: serde_json::Value,
}

impl NewAuditEntry {
    pub fn new(actor_type: ActorType, action: impl Into<String>) -> Self {
        Self {
            tenant_id: None,
            actor_type,
            actor_id: None,
            action: action.into(),
            resource_type: None,
            resource_id: None,
            reason: None,
            ip: None,
            user_agent: None,
            metadata: serde_json::json!({}),
        }
    }

    #[must_use]
    pub fn ip(mut self, ip: Option<std::net::IpAddr>) -> Self {
        self.ip = ip;
        self
    }

    #[must_use]
    pub fn user_agent(mut self, ua: Option<&str>) -> Self {
        self.user_agent = ua.map(|s| truncate(s, 512));
        self
    }

    #[must_use]
    pub fn resource(mut self, resource_type: &str, resource_id: Option<&str>) -> Self {
        self.resource_type = Some(resource_type.to_owned());
        self.resource_id = resource_id.map(str::to_owned);
        self
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Tulis satu entri audit. Gunakan executor transaksi agar atomik dengan aksi yang diaudit.
pub async fn insert<'e>(
    executor: impl PgExecutor<'e>,
    entry: &NewAuditEntry,
) -> Result<Uuid, StorageError> {
    let id = new_uuid();
    sqlx::query(
        "INSERT INTO audit_logs
            (id, tenant_id, actor_type, actor_id, action, resource_type, resource_id,
             reason, ip, user_agent, metadata)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)",
    )
    .bind(id)
    .bind(entry.tenant_id)
    .bind(entry.actor_type.as_str())
    .bind(entry.actor_id.as_deref())
    .bind(&entry.action)
    .bind(entry.resource_type.as_deref())
    .bind(entry.resource_id.as_deref())
    .bind(entry.reason.as_deref())
    .bind(entry.ip.map(|ip| ip.to_string()))
    .bind(entry.user_agent.as_deref())
    .bind(&entry.metadata)
    .execute(executor)
    .await?;
    Ok(id)
}
