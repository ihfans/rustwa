//! Audit log append-only dengan hash chain per partisi (satu per tenant, satu untuk platform).
//! Encoding, verifikasi, dan checkpoint ada di [`crate::audit_chain`].

use rustwa_core::new_uuid;
use sqlx::{Acquire, Postgres};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::StorageError;
use crate::audit_chain::{ChainedEntry, Partition, truncate_to_micros};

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

/// Tulis satu entri audit dan sambungkan ke hash chain partisinya. Panggil di dalam transaksi
/// aksi yang diaudit agar keduanya atomik; bila diberi pool, entri ditulis dalam transaksinya
/// sendiri.
///
/// Baris kepala chain terkunci sampai transaksi terluar selesai, jadi transaksi teraudit pada
/// partisi yang sama berjalan bergantian. Karena itu tulis audit sedekat mungkin dengan commit,
/// dan bila satu transaksi menulis ke dua partisi, tulis partisi tenant dulu baru platform
/// (urutan yang konsisten mencegah deadlock).
pub async fn insert<'c>(
    connection: impl Acquire<'c, Database = Postgres>,
    entry: &NewAuditEntry,
) -> Result<Uuid, StorageError> {
    insert_at(connection, entry, None).await
}

/// `created_at` `None` = jam database.
pub(crate) async fn insert_at<'c>(
    connection: impl Acquire<'c, Database = Postgres>,
    entry: &NewAuditEntry,
    created_at: Option<OffsetDateTime>,
) -> Result<Uuid, StorageError> {
    let partition = Partition::from(entry.tenant_id);
    let ip = entry.ip.map(|ip| ip.to_string());
    // Transaksi baru untuk pool, savepoint bila sudah di dalam transaksi.
    let mut tx = connection.begin().await?;

    sqlx::query("INSERT INTO audit_chain_heads (partition_id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(partition.id())
        .execute(&mut *tx)
        .await?;
    // PostgreSQL menormalkan jsonb dan inet. Hash dihitung atas bentuk yang benar-benar tersimpan
    // agar verifikasi menghasilkan byte yang sama.
    let (last_seq, last_hash, now, metadata, ip): (
        i64,
        Option<Vec<u8>>,
        OffsetDateTime,
        String,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT last_seq, last_hash, clock_timestamp(), $2::jsonb::text, $3::inet::text
         FROM audit_chain_heads WHERE partition_id = $1 FOR UPDATE",
    )
    .bind(partition.id())
    .bind(&entry.metadata)
    .bind(ip)
    .fetch_one(&mut *tx)
    .await?;

    let row = ChainedEntry {
        id: new_uuid(),
        tenant_id: entry.tenant_id,
        actor_type: entry.actor_type.as_str().to_owned(),
        actor_id: entry.actor_id.clone(),
        action: entry.action.clone(),
        resource_type: entry.resource_type.clone(),
        resource_id: entry.resource_id.clone(),
        reason: entry.reason.clone(),
        ip,
        user_agent: entry.user_agent.clone(),
        metadata,
        created_at: truncate_to_micros(created_at.unwrap_or(now)),
        chain_seq: last_seq + 1,
        prev_hash: last_hash.unwrap_or_else(|| partition.genesis_hash().to_vec()),
    };
    let entry_hash = row.hash();

    sqlx::query(
        "INSERT INTO audit_logs
            (id, tenant_id, actor_type, actor_id, action, resource_type, resource_id,
             reason, ip, user_agent, metadata, created_at, chain_seq, prev_hash, entry_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11::jsonb, $12, $13, $14, $15)",
    )
    .bind(row.id)
    .bind(row.tenant_id)
    .bind(&row.actor_type)
    .bind(row.actor_id.as_deref())
    .bind(&row.action)
    .bind(row.resource_type.as_deref())
    .bind(row.resource_id.as_deref())
    .bind(row.reason.as_deref())
    .bind(row.ip.as_deref())
    .bind(row.user_agent.as_deref())
    .bind(&row.metadata)
    .bind(row.created_at)
    .bind(row.chain_seq)
    .bind(&row.prev_hash)
    .bind(entry_hash.as_slice())
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE audit_chain_heads SET last_seq = $2, last_hash = $3 WHERE partition_id = $1",
    )
    .bind(partition.id())
    .bind(row.chain_seq)
    .bind(entry_hash.as_slice())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.id)
}
