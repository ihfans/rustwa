//! Deliveries of events to webhooks: history, tests, retries, and the result of an attempt.

use std::time::Duration;

use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, new_uuid};
use rustwa_events::EventType;
use rustwa_storage::audit::{self, ActorType, NewAuditEntry};
use rustwa_tenancy::{Page, TenantTx, db_err};
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;
use uuid::Uuid;

use crate::sender::{DeliveryError, Outcome};
use crate::{TEST_EVENT, conflict, endpoints};

/// Pause after each failed attempt. The last attempt has none.
const RETRY_AFTER: [Duration; 7] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(2 * 3600),
    Duration::from_secs(6 * 3600),
];
pub const MAX_ATTEMPTS: i32 = RETRY_AFTER.len() as i32 + 1;

/// A webhook is disabled when every attempt failed for this long, and there were at least this
/// many: a single event that could not be delivered says little.
const DISABLE_AFTER: time::Duration = time::Duration::hours(24);
const DISABLE_MIN_FAILURES: i32 = 10;

/// Finished tests that are kept per webhook. Other deliveries go together with their event.
const KEPT_TESTS: i64 = 20;

/// How long to wait after failed attempt number `attempt`, `None` = that was the last one.
fn retry_after(attempt: i32) -> Option<Duration> {
    let index = usize::try_from(attempt).ok()?.checked_sub(1)?;
    let base = *RETRY_AFTER.get(index)?;
    // Up to a tenth more, so that what failed together does not come back together.
    Some(base.mul_f64(1.0 + rand::random::<f64>() / 10.0))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    Pending,
    Delivered,
    /// Given up. A person can retry it.
    Failed,
}

impl DeliveryStatus {
    pub const ALL: &'static [Self] = &[Self::Pending, Self::Delivered, Self::Failed];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Delivered => "DELIVERED",
            Self::Failed => "FAILED",
        }
    }

    pub fn from_name(raw: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|s| s.as_str() == raw)
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Delivery {
    pub id: Uuid,
    pub webhook_id: Uuid,
    /// `None` for a test.
    pub event_id: Option<Uuid>,
    pub event_type: String,
    pub status: String,
    pub attempt_count: i32,
    pub response_code: Option<i32>,
    pub latency_ms: Option<i32>,
    pub error: Option<String>,
    /// `None` while an attempt runs, and when there will be none.
    pub next_attempt_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

const SELECT: &str = "SELECT d.id, d.webhook_id, d.event_id,
        coalesce(e.event_type, 'webhook.test') AS event_type, d.status, d.attempt_count,
        d.response_code, d.latency_ms, d.error,
        CASE WHEN d.lease_id IS NULL THEN d.next_attempt_at END AS next_attempt_at,
        d.created_at, d.updated_at
    FROM webhook_deliveries d
    LEFT JOIN events e ON e.tenant_id = d.tenant_id AND e.id = d.event_id";

impl Delivery {
    /// ID of the event in the body and headers. A test has no event and uses its own ID, so that
    /// a repeated test is recognized like any other event.
    pub fn public_event_id(&self) -> String {
        PrefixedId::from_uuid(IdPrefix::Event, self.event_id.unwrap_or(self.id)).to_string()
    }
}

pub async fn get(tx: &mut TenantTx, webhook_id: Uuid, id: Uuid) -> Result<Delivery, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE d.tenant_id = $1 AND d.webhook_id = $2 AND d.id = $3"
    )))
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| ErrorCode::NotFound.into())
}

/// Deliveries to one webhook, newest first.
pub async fn list(
    tx: &mut TenantTx,
    webhook_id: Uuid,
    status: Option<DeliveryStatus>,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Delivery>, Error> {
    let tenant_id = tx.tenant_id();
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE d.tenant_id = $1 AND d.webhook_id = $2
           AND ($3::text IS NULL OR d.status = $3) AND ($4::uuid IS NULL OR d.id < $4)
         ORDER BY d.id DESC LIMIT $5"
    )))
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(status.map(DeliveryStatus::as_str))
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |d: &Delivery| d.id))
}

/// Queue a test for a webhook. It is attempted once. While one is waiting, that one is returned.
pub async fn test(tx: &mut TenantTx, webhook_id: Uuid) -> Result<Delivery, Error> {
    let tenant_id = tx.tenant_id();
    if !endpoints::lock(tx, webhook_id).await?.enabled {
        return Err(conflict("webhook_disabled"));
    }
    let waiting: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM webhook_deliveries
         WHERE tenant_id = $1 AND webhook_id = $2 AND event_id IS NULL AND status = 'PENDING'
         LIMIT 1",
    )
    .bind(tenant_id)
    .bind(webhook_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    if let Some(id) = waiting {
        return get(tx, webhook_id, id).await;
    }
    sqlx::query(
        "DELETE FROM webhook_deliveries WHERE tenant_id = $1 AND id IN
             (SELECT id FROM webhook_deliveries
              WHERE tenant_id = $1 AND webhook_id = $2 AND event_id IS NULL
              ORDER BY id DESC OFFSET $3)",
    )
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(KEPT_TESTS - 1)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    let id = new_uuid();
    sqlx::query(
        "INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, single_attempt,
                                         next_attempt_at)
         VALUES ($1, $2, $3, true, now())",
    )
    .bind(id)
    .bind(tenant_id)
    .bind(webhook_id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    get(tx, webhook_id, id).await
}

/// Send a finished delivery once more, whether it failed or not. The caller checks that the person
/// may read messages if it is about one.
pub async fn retry(tx: &mut TenantTx, webhook_id: Uuid, id: Uuid) -> Result<Delivery, Error> {
    let tenant_id = tx.tenant_id();
    let webhook = endpoints::lock(tx, webhook_id).await?;
    let current = get(tx, webhook_id, id).await?;
    if !webhook.enabled {
        return Err(conflict("webhook_disabled"));
    }
    if current.event_id.is_some() && !endpoints::subscribes(&webhook.events, &current.event_type) {
        return Err(conflict("not_subscribed"));
    }
    let done = sqlx::query(
        "UPDATE webhook_deliveries
         SET status = 'PENDING', single_attempt = true, next_attempt_at = now(), updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND status <> 'PENDING'",
    )
    .bind(tenant_id)
    .bind(current.id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(conflict("delivery_pending"));
    }
    get(tx, webhook_id, id).await
}

/// Give up what waits for a webhook. Running attempts end on their own.
pub(crate) async fn cancel_pending(tx: &mut TenantTx, webhook_id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE webhook_deliveries
         SET status = 'FAILED', error = $3, next_attempt_at = NULL, lease_id = NULL,
             updated_at = now()
         WHERE tenant_id = $1 AND webhook_id = $2 AND status = 'PENDING'
           AND (lease_id IS NULL OR next_attempt_at <= now())",
    )
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(DeliveryError::WebhookDisabled.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Give up what waits for a webhook that no longer subscribes to it.
pub(crate) async fn cancel_unsubscribed(
    tx: &mut TenantTx,
    webhook_id: Uuid,
    events: &[String],
) -> Result<(), Error> {
    if events.iter().any(|e| e == endpoints::ALL_EVENTS) {
        return Ok(());
    }
    let tenant_id = tx.tenant_id();
    sqlx::query(
        "UPDATE webhook_deliveries d
         SET status = 'FAILED', error = $4, next_attempt_at = NULL, lease_id = NULL,
             updated_at = now()
         FROM events e
         WHERE d.tenant_id = $1 AND d.webhook_id = $2 AND d.status = 'PENDING'
           AND (d.lease_id IS NULL OR d.next_attempt_at <= now())
           AND e.tenant_id = d.tenant_id AND e.id = d.event_id AND e.event_type <> ALL ($3)",
    )
    .bind(tenant_id)
    .bind(webhook_id)
    .bind(events)
    .bind(DeliveryError::NotSubscribed.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// An attempt that was started by the dispatcher.
#[derive(Debug, Clone, Copy, sqlx::FromRow)]
pub(crate) struct Attempt {
    pub id: Uuid,
    pub webhook_id: Uuid,
    pub event_id: Option<Uuid>,
    pub lease_id: Uuid,
    /// Number of this attempt, starting at 1.
    pub attempt_count: i32,
    pub single_attempt: bool,
}

/// Store the result of an attempt and decide what follows. Returns `false` when the attempt no
/// longer counts, because it took too long and somebody else has taken over.
pub(crate) async fn finish(
    tx: &mut TenantTx,
    attempt: &Attempt,
    outcome: &Outcome,
) -> Result<bool, Error> {
    let tenant_id = tx.tenant_id();
    let webhook = match endpoints::lock(tx, attempt.webhook_id).await {
        Err(e) if e.code() == ErrorCode::NotFound => return Ok(false),
        other => other?,
    };
    let retry = outcome
        .error
        .filter(|e| {
            webhook.enabled && !attempt.single_attempt && *e != DeliveryError::NotSubscribed
        })
        .and_then(|_| retry_after(attempt.attempt_count));
    let status = match (outcome.error, retry) {
        (None, _) => DeliveryStatus::Delivered,
        (Some(_), Some(_)) => DeliveryStatus::Pending,
        (Some(_), None) => DeliveryStatus::Failed,
    };
    let latency = outcome
        .latency
        .map(|l| i32::try_from(l.as_millis()).unwrap_or(i32::MAX));
    let done = sqlx::query(
        "UPDATE webhook_deliveries
         SET status = $4, response_code = $5, latency_ms = $6, error = $7, lease_id = NULL,
             next_attempt_at = now() + make_interval(secs => $8), updated_at = now()
         WHERE tenant_id = $1 AND id = $2 AND lease_id = $3",
    )
    .bind(tenant_id)
    .bind(attempt.id)
    .bind(attempt.lease_id)
    .bind(status.as_str())
    .bind(outcome.response_code.map(i32::from))
    .bind(latency)
    .bind(outcome.error.map(DeliveryError::as_str))
    .bind(retry.map(|r| r.as_secs_f64()))
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Ok(false);
    }
    // Tests are for trying things out, and problems of this server are not the endpoint's.
    let counts = attempt.event_id.is_some()
        && !matches!(
            outcome.error,
            Some(DeliveryError::Internal | DeliveryError::NotSubscribed)
        );
    if webhook.enabled && counts {
        record_health(tx, &webhook, outcome.error.is_none()).await?;
    }
    Ok(true)
}

/// Keep track of how long a webhook has been failing, and disable it when that is too long.
async fn record_health(
    tx: &mut TenantTx,
    webhook: &endpoints::Webhook,
    success: bool,
) -> Result<(), Error> {
    let id = webhook.id;
    let tenant_id = tx.tenant_id();
    if success {
        sqlx::query(
            "UPDATE webhooks SET failing_since = NULL, failure_count = 0
             WHERE tenant_id = $1 AND id = $2 AND failing_since IS NOT NULL",
        )
        .bind(tenant_id)
        .bind(id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        return Ok(());
    }
    let (since, failures, now): (OffsetDateTime, i32, OffsetDateTime) = sqlx::query_as(
        "UPDATE webhooks
         SET failing_since = coalesce(failing_since, now()), failure_count = failure_count + 1
         WHERE tenant_id = $1 AND id = $2 RETURNING failing_since, failure_count, now()",
    )
    .bind(tenant_id)
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if now - since < DISABLE_AFTER || failures < DISABLE_MIN_FAILURES {
        return Ok(());
    }

    sqlx::query(
        "UPDATE webhooks SET enabled = false, disabled_reason = 'failing', updated_at = now()
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(id)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    cancel_pending(tx, id).await?;
    // Cannot go round in circles: the webhook that failed no longer receives anything, so every
    // such event leaves one webhook less to fail.
    let webhook_id = PrefixedId::from_uuid(IdPrefix::Webhook, id).to_string();
    let detail = json!({
        "webhook_id": webhook_id,
        "reason": "failing",
        "failing_since": since.format(&Rfc3339).map_err(Error::internal)?,
    });
    rustwa_events::insert_for_tenant(tx, EventType::WebhookFailed, &detail).await?;
    // Only the host: the rest of the address may contain a token.
    let url = Url::parse(&webhook.url).ok();
    let host = url.as_ref().and_then(Url::host_str).unwrap_or_default();
    rustwa_alerts::inbox::webhook_disabled(tx, id, host).await?;
    let mut entry = NewAuditEntry::new(ActorType::System, "webhook.disabled")
        .resource("webhook", Some(&webhook_id));
    entry.tenant_id = Some(tenant_id);
    entry.metadata = json!({ "reason": "failing", "failures": failures });
    audit::insert(&mut **tx, &entry).await?;
    tracing::info!(%tenant_id, webhook_id, "webhook disabled after failing for a day");
    Ok(())
}

/// The event of a test as the receiver sees it.
pub(crate) fn test_envelope(tenant_id: Uuid, delivery: &Delivery) -> rustwa_events::Envelope {
    let webhook_id = PrefixedId::from_uuid(IdPrefix::Webhook, delivery.webhook_id).to_string();
    rustwa_events::Envelope {
        id: delivery.public_event_id(),
        event_type: TEST_EVENT.to_owned(),
        version: rustwa_events::EVENT_VERSION,
        tenant_id: PrefixedId::from_uuid(IdPrefix::Tenant, tenant_id).to_string(),
        session_id: None,
        occurred_at: delivery.created_at,
        data: json!({ "webhook_id": webhook_id }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule() {
        let expected = [10, 30, 120, 600, 1800, 7200, 21600];
        for (i, seconds) in expected.into_iter().enumerate() {
            for _ in 0..50 {
                let wait = retry_after(i as i32 + 1).unwrap().as_secs_f64();
                assert!(
                    (seconds as f64..=seconds as f64 * 1.1).contains(&wait),
                    "{wait}"
                );
            }
        }
        assert_eq!(retry_after(MAX_ATTEMPTS), None);
        assert_eq!(MAX_ATTEMPTS, 8);
        assert_eq!(retry_after(0), None);
        assert_eq!(retry_after(i32::MAX), None);
    }
}
