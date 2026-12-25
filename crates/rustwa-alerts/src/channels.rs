//! Where the alerts of a tenant go.

use rustwa_core::{Error, ErrorCode, SecretString, new_uuid};
use rustwa_crypto::{FieldContext, KeyManagementProvider};
use rustwa_storage::encryption_keys::{self, PURPOSE_DATA};
use rustwa_tenancy::{TenantTx, db_err};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{AlertType, invalid, telegram};

pub const MAX_PER_TENANT: i64 = 20;
const MAX_NAME_CHARS: usize = 120;
/// An address belongs to somebody who never asked for it, so tests cannot come in quick
/// succession.
const EMAIL_TEST_PAUSE_SECONDS: f64 = 30.0;

const COLUMNS: &str = "id, name, channel_type, enabled, events, destination, last_error,
    last_success_at, last_failure_at, created_at, updated_at";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Channel {
    pub id: Uuid,
    pub name: String,
    /// `email` | `telegram`
    pub channel_type: String,
    pub enabled: bool,
    pub events: Vec<String>,
    /// Masked.
    pub destination: String,
    pub last_error: Option<String>,
    pub last_success_at: Option<OffsetDateTime>,
    pub last_failure_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl Channel {
    pub fn is_email(&self) -> bool {
        self.channel_type == EMAIL
    }
}

pub const EMAIL: &str = "email";
pub const TELEGRAM: &str = "telegram";

/// How to reach a destination, checked. `Debug` hides the bot token.
#[derive(Debug, Clone)]
pub enum Target {
    Email {
        address: String,
    },
    Telegram {
        bot_token: SecretString,
        chat_id: String,
    },
}

impl Target {
    pub fn email(address: &str) -> Result<Self, Error> {
        let address = address.trim();
        if !(3..=254).contains(&address.chars().count())
            || !rustwa_notifications::is_deliverable_address(address)
        {
            return Err(invalid("address"));
        }
        Ok(Self::Email {
            address: address.to_owned(),
        })
    }

    pub fn telegram(bot_token: &SecretString, chat_id: &str) -> Result<Self, Error> {
        let token = bot_token.expose().trim();
        let chat_id = chat_id.trim();
        if !telegram::is_token(token) {
            return Err(invalid("bot_token"));
        }
        if !telegram::is_chat_id(chat_id) {
            return Err(invalid("chat_id"));
        }
        Ok(Self::Telegram {
            bot_token: token.into(),
            chat_id: chat_id.to_owned(),
        })
    }

    pub const fn channel_type(&self) -> &'static str {
        match self {
            Self::Email { .. } => EMAIL,
            Self::Telegram { .. } => TELEGRAM,
        }
    }

    /// Enough to recognize it, not enough to use it.
    fn masked(&self) -> String {
        match self {
            Self::Email { address } => {
                let (local, domain) = address.rsplit_once('@').unwrap_or((address, ""));
                let first: String = local.chars().take(1).collect();
                format!("{first}***@{domain}")
            }
            Self::Telegram { chat_id, .. } => {
                // ASCII only.
                let shown = if chat_id.len() > 6 {
                    &chat_id[chat_id.len() - 4..]
                } else {
                    ""
                };
                format!("chat ...{shown}")
            }
        }
    }
}

/// What the encrypted column holds.
#[derive(Deserialize)]
struct StoredTelegram {
    bot_token: SecretString,
    chat_id: String,
}

fn context(tenant_id: Uuid, id: Uuid) -> FieldContext<'static> {
    FieldContext {
        tenant_id: Some(tenant_id),
        table: "notification_channels",
        column: "encrypted_config",
        record_id: id,
    }
}

/// Secrets cannot be stored or read without the master key.
fn require(kms: Option<&dyn KeyManagementProvider>) -> Result<&dyn KeyManagementProvider, Error> {
    kms.ok_or_else(|| {
        Error::new(ErrorCode::ServiceUnavailable)
            .with_details(json!({ "reason": "master_key_missing" }))
    })
}

/// Columns that hold a target.
struct Stored {
    address: Option<String>,
    encrypted_config: Option<Vec<u8>>,
    config_key_id: Option<Uuid>,
}

async fn seal(
    tx: &mut TenantTx,
    kms: Option<&dyn KeyManagementProvider>,
    id: Uuid,
    target: &Target,
) -> Result<Stored, Error> {
    let (bot_token, chat_id) = match target {
        Target::Email { address } => {
            return Ok(Stored {
                address: Some(address.clone()),
                encrypted_config: None,
                config_key_id: None,
            });
        }
        Target::Telegram { bot_token, chat_id } => (bot_token, chat_id),
    };
    #[derive(Serialize)]
    struct Plain<'a> {
        bot_token: &'a str,
        chat_id: &'a str,
    }
    let plain = Plain {
        bot_token: bot_token.expose(),
        chat_id,
    };
    // Wiped when it is dropped.
    let plain = SecretString::from(serde_json::to_string(&plain).map_err(Error::internal)?);
    let tenant_id = tx.tenant_id();
    let kms = require(kms)?;
    let key = encryption_keys::get_or_create_active(tx, kms, Some(tenant_id), PURPOSE_DATA).await?;
    let ciphertext = key
        .encrypt(&context(tenant_id, id), plain.expose().as_bytes())
        .map_err(Error::internal)?;
    Ok(Stored {
        address: None,
        encrypted_config: Some(ciphertext),
        config_key_id: Some(key.id()),
    })
}

fn parse_name(raw: &str) -> Result<&str, Error> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(invalid("name"));
    }
    Ok(name)
}

fn parse_events(events: &[String]) -> Result<Vec<String>, Error> {
    let mut events = events.to_vec();
    events.sort_unstable();
    events.dedup();
    if events.is_empty() || events.iter().any(|e| AlertType::from_name(e).is_none()) {
        return Err(invalid("events"));
    }
    Ok(events)
}

pub struct NewChannel<'a> {
    pub name: &'a str,
    pub target: &'a Target,
    pub events: &'a [String],
    /// Whose language and time zone the messages use. `None` = those of the tenant.
    pub created_by: Option<Uuid>,
}

pub async fn create(
    tx: &mut TenantTx,
    kms: Option<&dyn KeyManagementProvider>,
    new: &NewChannel<'_>,
) -> Result<Channel, Error> {
    let name = parse_name(new.name)?;
    let events = parse_events(new.events)?;
    let tenant_id = tx.tenant_id();
    // Makes the limit exact.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('rustwa:notification_channels:' || $1, 0))",
    )
    .bind(tenant_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let existing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_channels WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(db_err)?;
    if existing >= MAX_PER_TENANT {
        return Err(Error::new(ErrorCode::QuotaExceeded).with_details(
            json!({ "quota": "max_notification_channels", "limit": MAX_PER_TENANT }),
        ));
    }
    let id = new_uuid();
    let stored = seal(tx, kms, id, new.target).await?;
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO notification_channels (id, tenant_id, name, channel_type, events, address,
                                            encrypted_config, config_key_id, destination, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING {COLUMNS}"
    )))
    .bind(id)
    .bind(tenant_id)
    .bind(name)
    .bind(new.target.channel_type())
    .bind(events)
    .bind(stored.address)
    .bind(stored.encrypted_config)
    .bind(stored.config_key_id)
    .bind(new.target.masked())
    .bind(new.created_by)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Newest first. There are never more than [`MAX_PER_TENANT`].
pub async fn list(tx: &mut TenantTx) -> Result<Vec<Channel>, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM notification_channels WHERE tenant_id = $1 ORDER BY id DESC"
    )))
    .bind(tenant_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Channel, Error> {
    select(tx, id, "").await
}

/// Load a channel and keep others from changing it until the transaction ends.
pub async fn lock(tx: &mut TenantTx, id: Uuid) -> Result<Channel, Error> {
    select(tx, id, "FOR NO KEY UPDATE").await
}

async fn select(tx: &mut TenantTx, id: Uuid, lock: &'static str) -> Result<Channel, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM notification_channels WHERE tenant_id = $1 AND id = $2 {lock}"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// What to change; `None` keeps the current value.
#[derive(Debug, Default)]
pub struct Changes<'a> {
    pub name: Option<&'a str>,
    pub enabled: Option<bool>,
    pub events: Option<&'a [String]>,
    /// Of the same type as before. Forgets the results of earlier attempts.
    pub target: Option<Target>,
}

/// Change a channel that the caller has [`lock`]ed.
pub async fn update(
    tx: &mut TenantTx,
    kms: Option<&dyn KeyManagementProvider>,
    current: &Channel,
    changes: &Changes<'_>,
) -> Result<Channel, Error> {
    let name = changes.name.map(parse_name).transpose()?;
    let events = changes.events.map(parse_events).transpose()?;
    let stored = match &changes.target {
        Some(target) if target.channel_type() != current.channel_type => {
            return Err(invalid("config"));
        }
        Some(target) => Some(seal(tx, kms, current.id, target).await?),
        None => None,
    };
    let moved = stored.is_some();
    let (address, encrypted_config, config_key_id) = stored.map_or((None, None, None), |s| {
        (s.address, s.encrypted_config, s.config_key_id)
    });
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE notification_channels
         SET name = coalesce($3, name), enabled = coalesce($4, enabled),
             events = coalesce($5, events),
             address = coalesce($6, address),
             encrypted_config = coalesce($7, encrypted_config),
             config_key_id = coalesce($8, config_key_id),
             destination = coalesce($9, destination),
             last_error = CASE WHEN $10 THEN NULL ELSE last_error END,
             last_success_at = CASE WHEN $10 THEN NULL ELSE last_success_at END,
             last_failure_at = CASE WHEN $10 THEN NULL ELSE last_failure_at END,
             updated_at = clock_timestamp()
         WHERE tenant_id = $1 AND id = $2 RETURNING {COLUMNS}"
    )))
    .bind(tenant_id)
    .bind(current.id)
    .bind(name)
    .bind(changes.enabled)
    .bind(events)
    .bind(address)
    .bind(encrypted_config)
    .bind(config_key_id)
    .bind(changes.target.as_ref().map(Target::masked))
    .bind(moved)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Delete a channel. What waits for it is dropped when its turn comes.
pub async fn delete(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query("DELETE FROM notification_channels WHERE tenant_id = $1 AND id = $2")
        .bind(tenant_id)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(())
}

/// Note that a channel is being tested. `RATE_LIMITED` when an email channel was tested a moment
/// ago.
pub async fn start_test(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let channel = lock(tx, id).await?;
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "UPDATE notification_channels SET last_test_at = now()
         WHERE tenant_id = $1 AND id = $2
           AND (NOT $3 OR last_test_at IS NULL
                OR last_test_at <= now() - make_interval(secs => $4))",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(channel.is_email())
    .bind(EMAIL_TEST_PAUSE_SECONDS)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(ErrorCode::RateLimited.into());
    }
    Ok(())
}

/// Where a channel really leads. Only for sending; never return it from an endpoint.
pub async fn load_target(
    tx: &mut TenantTx,
    kms: Option<&dyn KeyManagementProvider>,
    id: Uuid,
) -> Result<Target, Error> {
    let tenant_id = tx.tenant_id();
    let (address, config): (Option<String>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT address, encrypted_config FROM notification_channels
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    if let Some(address) = address {
        return Ok(Target::Email { address });
    }
    let config = config.ok_or_else(|| Error::internal("a channel has no destination"))?;
    let context = context(tenant_id, id);
    let plain = encryption_keys::decrypt_field(tx, require(kms)?, &context, &config).await?;
    // Not the error itself, which can quote the contents.
    let stored: StoredTelegram = serde_json::from_slice(&plain)
        .map_err(|_| Error::internal("the stored configuration of a channel is not valid"))?;
    Ok(Target::Telegram {
        bot_token: stored.bot_token,
        chat_id: stored.chat_id,
    })
}

/// Remember how an attempt went, `None` = delivered. `version` is the `updated_at` of the channel
/// at the start of the attempt: the result says nothing about a channel that was changed since.
pub async fn record_result(
    tx: &mut TenantTx,
    id: Uuid,
    version: OffsetDateTime,
    error: Option<&str>,
) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE notification_channels
         SET last_error = $4,
             last_success_at = CASE WHEN $4::text IS NULL THEN now() ELSE last_success_at END,
             last_failure_at = CASE WHEN $4::text IS NULL THEN last_failure_at ELSE now() END
         WHERE tenant_id = $1 AND id = $2 AND updated_at = $3",
    )
    .bind(tenant_id)
    .bind(id)
    .bind(version)
    .bind(error)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_are_masked() {
        let email = |a| Target::email(a).unwrap().masked();
        assert_eq!(email("ops@example.com"), "o***@example.com");
        assert_eq!(email(" a@b.co "), "a***@b.co");
        let token = SecretString::from(format!("123:{}", "S".repeat(35)));
        let chat = |id| Target::telegram(&token, id).unwrap().masked();
        assert_eq!(chat("-1001234567890"), "chat ...7890");
        assert_eq!(chat("1234"), "chat ...");
        let target = Target::telegram(&token, "1234567").unwrap();
        assert!(!format!("{target:?}").contains("SSS"));
    }

    #[test]
    fn destinations_are_checked() {
        for bad in [
            "",
            "ops",
            "ops@",
            "a b@example.com",
            "x@y\r\nBcc: z@example.com",
        ] {
            assert!(Target::email(bad).is_err(), "{bad}");
        }
        assert!(Target::telegram(&"nope".into(), "1").is_err());
    }

    #[test]
    fn subscriptions() {
        let events = |names: &[&str]| -> Vec<String> { names.iter().map(|&n| n.into()).collect() };
        let twice = events(&["webhook.disabled", "session.recovered", "session.recovered"]);
        assert_eq!(
            parse_events(&twice).unwrap(),
            ["session.recovered", "webhook.disabled"]
        );
        for bad in [&[][..], &["*"], &["session.created"]] {
            assert!(parse_events(&events(bad)).is_err(), "{bad:?}");
        }
    }
}
