//! Webhooks of a tenant and their signing secrets.

use rustwa_core::token::generate_token;
use rustwa_core::{Error, ErrorCode, SecretString, new_uuid};
use rustwa_crypto::{FieldContext, KeyManagementProvider};
use rustwa_events::EventType;
use rustwa_storage::encryption_keys::{self, PURPOSE_DATA};
use rustwa_tenancy::{Page, TenantTx, db_err};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::deliveries;
use crate::invalid;

/// Subscribes to every event type, including those of later versions.
pub const ALL_EVENTS: &str = "*";
pub const DEFAULT_OVERLAP_SECONDS: i64 = 24 * 3600;
pub const MAX_OVERLAP_SECONDS: i64 = 7 * 24 * 3600;

/// Webhooks of one tenant, whatever its quota says: each event is copied to all of them.
pub const MAX_PER_TENANT: i64 = 100;
/// Deliveries of deleted webhooks that are removed per transaction.
const PURGE_BATCH: i64 = 5000;

const MAX_DESCRIPTION_CHARS: usize = 200;
const SECRET_PREFIX: &str = "whsec_";
const SECRET_BYTES: usize = 32;
const HINT_CHARS: usize = 4;

const TABLE: &str = "webhooks";
const SECRET: &str = "encrypted_secret";
const PREVIOUS_SECRET: &str = "encrypted_previous_secret";

const COLUMNS: &str = "id, url, description, events, enabled, disabled_reason, failing_since,
    secret_hint,
    CASE WHEN previous_secret_expires_at > now() THEN previous_secret_expires_at END
        AS previous_secret_expires_at,
    created_at, updated_at";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Webhook {
    pub id: Uuid,
    /// May contain a token of the receiver: not for logs.
    pub url: String,
    pub description: Option<String>,
    pub events: Vec<String>,
    pub enabled: bool,
    /// `user` | `failing`
    pub disabled_reason: Option<String>,
    pub failing_since: Option<OffsetDateTime>,
    pub secret_hint: String,
    pub previous_secret_expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Whether a subscription contains the contents of messages. Only somebody who may read
/// messages may ask for that.
pub fn includes_messages(events: &[String]) -> bool {
    events
        .iter()
        .any(|e| e == ALL_EVENTS || e.starts_with("message."))
}

/// Whether a subscription contains events of this type.
pub fn subscribes(events: &[String], event_type: &str) -> bool {
    events.iter().any(|e| e == ALL_EVENTS || e == event_type)
}

/// A subscription is `["*"]` or a list of known event types.
fn parse_events(events: &[String]) -> Result<Vec<String>, Error> {
    let mut events = events.to_vec();
    events.sort_unstable();
    events.dedup();
    let known = |name: &String| EventType::ALL.iter().any(|t| t.as_str() == name);
    if events == [ALL_EVENTS] || (!events.is_empty() && events.iter().all(known)) {
        Ok(events)
    } else {
        Err(invalid("events"))
    }
}

/// `None` when it is empty.
fn parse_description(raw: &str) -> Result<Option<String>, Error> {
    let text = raw.trim();
    if text.chars().count() > MAX_DESCRIPTION_CHARS || text.chars().any(char::is_control) {
        return Err(invalid("description"));
    }
    Ok((!text.is_empty()).then(|| text.to_owned()))
}

fn new_secret() -> SecretString {
    generate_token(SECRET_PREFIX, SECRET_BYTES).into()
}

fn hint(secret: &SecretString) -> &str {
    let secret = secret.expose();
    // ASCII only.
    &secret[secret.len() - HINT_CHARS..]
}

fn context(tenant_id: Uuid, column: &'static str, id: Uuid) -> FieldContext<'static> {
    FieldContext {
        tenant_id: Some(tenant_id),
        table: TABLE,
        column,
        record_id: id,
    }
}

async fn encrypt(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    column: &'static str,
    id: Uuid,
    secret: &SecretString,
) -> Result<(Vec<u8>, Uuid), Error> {
    let tenant_id = tx.tenant_id();
    let key = encryption_keys::get_or_create_active(tx, kms, Some(tenant_id), PURPOSE_DATA).await?;
    let ciphertext = key
        .encrypt(&context(tenant_id, column, id), secret.expose().as_bytes())
        .map_err(Error::internal)?;
    Ok((ciphertext, key.id()))
}

async fn decrypt(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    column: &'static str,
    id: Uuid,
    ciphertext: &[u8],
) -> Result<SecretString, Error> {
    let context = context(tx.tenant_id(), column, id);
    let plain = encryption_keys::decrypt_field(tx, kms, &context, ciphertext).await?;
    let text = std::str::from_utf8(&plain).map_err(Error::internal)?;
    Ok(text.into())
}

/// Input of [`create`]. The URL was checked with [`crate::AddressPolicy::parse_url`].
pub struct NewWebhook<'a> {
    pub url: &'a str,
    pub description: Option<&'a str>,
    pub events: &'a [String],
}

/// Create a webhook. The secret cannot be read again later. The caller enforces the quota
/// first, whose lock also makes the limit here exact.
pub async fn create(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    new: &NewWebhook<'_>,
) -> Result<(Webhook, SecretString), Error> {
    let events = parse_events(new.events)?;
    let description = parse_description(new.description.unwrap_or_default())?;
    let id = new_uuid();
    let tenant_id = tx.tenant_id();
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM webhooks WHERE tenant_id = $1 AND deleted_at IS NULL",
    )
    .bind(tenant_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if existing >= MAX_PER_TENANT {
        return Err(Error::new(ErrorCode::QuotaExceeded)
            .with_details(json!({ "quota": "max_webhooks", "limit": MAX_PER_TENANT })));
    }
    let secret = new_secret();
    let (ciphertext, key_id) = encrypt(tx, kms, SECRET, id, &secret).await?;
    let webhook = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "INSERT INTO webhooks (id, tenant_id, url, description, events, encrypted_secret,
                               secret_key_id, secret_hint)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {COLUMNS}"
    )))
    .bind(id)
    .bind(tenant_id)
    .bind(new.url)
    .bind(description)
    .bind(events)
    .bind(ciphertext)
    .bind(key_id)
    .bind(hint(&secret))
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok((webhook, secret))
}

pub async fn get(tx: &mut TenantTx, id: Uuid) -> Result<Webhook, Error> {
    select(tx, id, "").await
}

/// Load a webhook and keep others from changing it until the transaction ends. Always taken
/// before the rows of its deliveries.
pub async fn lock(tx: &mut TenantTx, id: Uuid) -> Result<Webhook, Error> {
    select(tx, id, "FOR NO KEY UPDATE").await
}

async fn select(tx: &mut TenantTx, id: Uuid, lock: &'static str) -> Result<Webhook, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM webhooks
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL {lock}"
    )))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Newest first.
pub async fn list(
    tx: &mut TenantTx,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Webhook>, Error> {
    let tenant_id = tx.tenant_id();
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM webhooks
         WHERE tenant_id = $1 AND deleted_at IS NULL AND ($2::uuid IS NULL OR id < $2)
         ORDER BY id DESC LIMIT $3"
    )))
    .bind(tenant_id)
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |w: &Webhook| w.id))
}

/// What to change; `None` keeps the current value.
#[derive(Debug, Default)]
pub struct Changes {
    /// Checked with [`crate::AddressPolicy::parse_url`].
    pub url: Option<String>,
    /// Empty = remove.
    pub description: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
}

/// Change a webhook that the caller has [`lock`]ed. Disabling it gives up its deliveries;
/// enabling it or changing its address forgives earlier failures.
pub async fn update(
    tx: &mut TenantTx,
    current: &Webhook,
    changes: Changes,
) -> Result<Webhook, Error> {
    let tenant_id = tx.tenant_id();
    let events = match &changes.events {
        Some(events) => parse_events(events)?,
        None => current.events.clone(),
    };
    let description = match &changes.description {
        Some(text) => parse_description(text)?,
        None => current.description.clone(),
    };
    let enabled = changes.enabled.unwrap_or(current.enabled);
    let url = changes.url.unwrap_or_else(|| current.url.clone());
    let forgive = (enabled && !current.enabled) || url != current.url;
    if enabled != current.enabled {
        // Also before enabling: nothing from before may be left.
        deliveries::cancel_pending(tx, current.id).await?;
    } else if events != current.events {
        // What waits for the old subscription must not reach whoever the new one is for.
        deliveries::cancel_unsubscribed(tx, current.id, &events).await?;
    }
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE webhooks
         SET url = $3, description = $4, events = $5, enabled = $6,
             disabled_reason = CASE WHEN $6 THEN NULL ELSE coalesce(disabled_reason, 'user') END,
             failing_since = CASE WHEN $7 THEN NULL ELSE failing_since END,
             failure_count = CASE WHEN $7 THEN 0 ELSE failure_count END,
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2 RETURNING {COLUMNS}"
    )))
    .bind(tenant_id)
    .bind(current.id)
    .bind(url)
    .bind(description)
    .bind(events)
    .bind(enabled)
    .bind(forgive)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Delete a webhook. It is gone for its tenant at once; [`purge_deleted`] removes the rest, which
/// can be a lot.
pub async fn delete(tx: &mut TenantTx, id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "UPDATE webhooks
         SET deleted_at = now(), enabled = false,
             disabled_reason = coalesce(disabled_reason, 'user'), updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL",
    )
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

#[derive(sqlx::FromRow)]
struct SecretRow {
    encrypted_secret: Vec<u8>,
    encrypted_previous_secret: Option<Vec<u8>>,
}

/// Secrets that sign now, the current one first.
pub async fn signing_secrets(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
) -> Result<Vec<SecretString>, Error> {
    let tenant_id = tx.tenant_id();
    let row: SecretRow = sqlx::query_as(
        "SELECT encrypted_secret,
                CASE WHEN previous_secret_expires_at > now() THEN encrypted_previous_secret END
                    AS encrypted_previous_secret
         FROM webhooks WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or(ErrorCode::NotFound)?;
    let mut secrets = vec![decrypt(tx, kms, SECRET, id, &row.encrypted_secret).await?];
    if let Some(previous) = row.encrypted_previous_secret {
        secrets.push(decrypt(tx, kms, PREVIOUS_SECRET, id, &previous).await?);
    }
    Ok(secrets)
}

/// Replace the secret of a webhook. The old one keeps signing next to it for `overlap_seconds`;
/// one from before that stops at once.
pub async fn rotate_secret(
    tx: &mut TenantTx,
    kms: &dyn KeyManagementProvider,
    id: Uuid,
    overlap_seconds: i64,
) -> Result<(Webhook, SecretString), Error> {
    if !(0..=MAX_OVERLAP_SECONDS).contains(&overlap_seconds) {
        return Err(invalid("overlap_seconds"));
    }
    lock(tx, id).await?;
    let tenant_id = tx.tenant_id();
    let previous = if overlap_seconds > 0 {
        // The ciphertext is bound to its column, so the value moves by way of its plain text.
        let old = signing_secrets(tx, kms, id).await?;
        Some(encrypt(tx, kms, PREVIOUS_SECRET, id, &old[0]).await?)
    } else {
        None
    };
    let (previous, previous_key_id) = previous.unzip();
    let secret = new_secret();
    let (ciphertext, key_id) = encrypt(tx, kms, SECRET, id, &secret).await?;
    let webhook = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE webhooks
         SET encrypted_secret = $3, secret_key_id = $4, secret_hint = $5,
             encrypted_previous_secret = $6, previous_secret_key_id = $7,
             previous_secret_expires_at =
                 CASE WHEN $6::bytea IS NOT NULL THEN now() + make_interval(secs => $8) END,
             updated_at = now()
         WHERE tenant_id = $1 AND id = $2 RETURNING {COLUMNS}"
    )))
    .bind(tenant_id)
    .bind(id)
    .bind(ciphertext)
    .bind(key_id)
    .bind(hint(&secret))
    .bind(previous)
    .bind(previous_key_id)
    .bind(overlap_seconds as f64)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok((webhook, secret))
}

/// Remove the next part of a deleted webhook. Returns whether more may be left.
pub(crate) async fn purge_deleted(tx: &mut rustwa_tenancy::PlatformTx) -> Result<bool, Error> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM webhooks WHERE deleted_at IS NOT NULL
         ORDER BY id LIMIT 1 FOR NO KEY UPDATE SKIP LOCKED",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some(id) = id else { return Ok(false) };
    let removed = sqlx::query(
        "DELETE FROM webhook_deliveries WHERE id IN
             (SELECT d.id FROM webhook_deliveries d JOIN webhooks w
                  ON w.tenant_id = d.tenant_id AND w.id = d.webhook_id
              WHERE w.id = $1 LIMIT $2)",
    )
    .bind(id)
    .bind(PURGE_BATCH)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?
    .rows_affected();
    if removed < PURGE_BATCH as u64 {
        sqlx::query("DELETE FROM webhooks WHERE id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(true)
}

/// Forget secrets whose overlap has ended. Returns how many.
pub(crate) async fn purge_expired_secrets(
    tx: &mut rustwa_tenancy::PlatformTx,
) -> Result<u64, Error> {
    let done = sqlx::query(
        "UPDATE webhooks
         SET encrypted_previous_secret = NULL, previous_secret_key_id = NULL,
             previous_secret_expires_at = NULL
         WHERE id IN (SELECT id FROM webhooks WHERE previous_secret_expires_at <= now()
                      ORDER BY id LIMIT 500 FOR NO KEY UPDATE SKIP LOCKED)",
    )
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(done.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(names: &[&str]) -> Vec<String> {
        names.iter().map(|&n| n.to_owned()).collect()
    }

    #[test]
    fn subscriptions() {
        assert_eq!(parse_events(&events(&["*"])).unwrap(), ["*"]);
        assert_eq!(
            parse_events(&events(&[
                "session.created",
                "message.sent",
                "message.sent"
            ]))
            .unwrap(),
            ["message.sent", "session.created"]
        );
        for bad in [
            &[][..],
            &["*", "message.sent"],
            &["message.*"],
            &["webhook.test"],
            &[""],
        ] {
            assert!(parse_events(&events(bad)).is_err(), "{bad:?}");
        }
        assert!(includes_messages(&events(&["*"])));
        assert!(includes_messages(&events(&[
            "session.created",
            "message.read"
        ])));
        assert!(!includes_messages(&events(&[
            "session.created",
            "webhook.failed"
        ])));
    }

    #[test]
    fn secrets_have_256_bits_and_a_short_hint() {
        let secret = new_secret();
        assert_eq!(secret.expose().len(), 6 + 64);
        assert!(secret.expose().ends_with(hint(&secret)));
        assert_ne!(new_secret().expose(), secret.expose());
    }
}
