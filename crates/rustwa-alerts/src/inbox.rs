//! Alerts as the dashboard shows them, and who has read them.

use std::time::Duration;

use rustwa_core::{Error, ErrorCode, new_uuid};
use rustwa_tenancy::{Page, PlatformAccess, TenantTx, db_err, platform_tx};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{AlertType, delivery};

/// How long alerts are kept.
pub const RETENTION: Duration = Duration::from_secs(90 * 24 * 3600);
const PURGE_BATCH: i64 = 1000;
const MAX_SUBJECT_CHARS: usize = 255;

/// An alert to give.
#[derive(Debug, Clone)]
pub struct NewAlert {
    pub tenant_id: Uuid,
    pub alert: AlertType,
    pub session_id: Option<Uuid>,
    pub webhook_id: Option<Uuid>,
    /// Name of the session, or host of the webhook.
    pub subject: String,
    pub reason: Option<String>,
}

/// Put alerts into the inbox and queue them for every channel that wants them, in the transaction
/// of the caller: a tenant's own, or one with cross-tenant access.
pub async fn publish(conn: &mut PgConnection, alerts: &[NewAlert]) -> Result<(), Error> {
    if alerts.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = alerts.iter().map(|_| new_uuid()).collect();
    let subjects: Vec<String> = alerts
        .iter()
        .map(|a| match a.subject.trim() {
            "" => "?".to_owned(),
            subject => subject.chars().take(MAX_SUBJECT_CHARS).collect(),
        })
        .collect();
    sqlx::query(
        "INSERT INTO notifications (id, tenant_id, event_type, session_id, webhook_id, subject,
                                    reason)
         SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::uuid[], $5::uuid[],
                              $6::text[], $7::text[])",
    )
    .bind(&ids)
    .bind(alerts.iter().map(|a| a.tenant_id).collect::<Vec<_>>())
    .bind(alerts.iter().map(|a| a.alert.as_str()).collect::<Vec<_>>())
    .bind(alerts.iter().map(|a| a.session_id).collect::<Vec<_>>())
    .bind(alerts.iter().map(|a| a.webhook_id).collect::<Vec<_>>())
    .bind(subjects)
    .bind(
        alerts
            .iter()
            .map(|a| a.reason.as_deref())
            .collect::<Vec<_>>(),
    )
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    let targets: Vec<(Uuid, Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT c.tenant_id, c.id, n.id, c.channel_type FROM notifications n
         JOIN notification_channels c ON c.tenant_id = n.tenant_id
         WHERE n.id = ANY($1) AND c.enabled AND n.event_type = ANY(c.events)
         ORDER BY n.id, c.id",
    )
    .bind(&ids)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    for (tenant_id, channel_id, notification_id, channel_type) in targets {
        delivery::enqueue(
            conn,
            tenant_id,
            &channel_type,
            &delivery::AlertJob {
                channel_id,
                notification_id: Some(notification_id),
            },
        )
        .await?;
    }
    Ok(())
}

/// Tell that a webhook was turned off, in the transaction that does it.
pub async fn webhook_disabled(tx: &mut TenantTx, id: Uuid, host: &str) -> Result<(), Error> {
    let alert = NewAlert {
        tenant_id: tx.tenant_id(),
        alert: AlertType::WebhookDisabled,
        session_id: None,
        webhook_id: Some(id),
        subject: host.to_owned(),
        reason: None,
    };
    publish(tx, &[alert]).await
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Notification {
    pub id: Uuid,
    pub event_type: String,
    pub session_id: Option<Uuid>,
    pub webhook_id: Option<Uuid>,
    pub subject: String,
    pub reason: Option<String>,
    pub created_at: OffsetDateTime,
    /// By the person who asks.
    pub read: bool,
}

/// Newest first. Without a `reader` everything is unread.
pub async fn list(
    tx: &mut TenantTx,
    reader: Option<Uuid>,
    limit: i64,
    cursor: Option<Uuid>,
) -> Result<Page<Notification>, Error> {
    let tenant_id = tx.tenant_id();
    let rows = sqlx::query_as(
        "SELECT id, event_type, session_id, webhook_id, subject, reason, created_at,
                coalesce(id <= (SELECT read_up_to FROM notification_reads
                                WHERE tenant_id = $1 AND user_id = $2), false) AS read
         FROM notifications
         WHERE tenant_id = $1 AND ($3::uuid IS NULL OR id < $3)
         ORDER BY id DESC LIMIT $4",
    )
    .bind(tenant_id)
    .bind(reader)
    .bind(cursor)
    .bind(limit + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(Page::from_overfetch(rows, limit, |n: &Notification| n.id))
}

pub async fn unread_count(tx: &mut TenantTx, reader: Uuid) -> Result<i64, Error> {
    let tenant_id = tx.tenant_id();
    sqlx::query_scalar(
        "SELECT count(*) FROM notifications
         WHERE tenant_id = $1
           AND id > coalesce((SELECT read_up_to FROM notification_reads
                              WHERE tenant_id = $1 AND user_id = $2),
                             '00000000-0000-0000-0000-000000000000')",
    )
    .bind(tenant_id)
    .bind(reader)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

/// Mark everything up to this notification as read. Never makes something unread again.
pub async fn mark_read(tx: &mut TenantTx, reader: Uuid, up_to: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        "INSERT INTO notification_reads AS r (tenant_id, user_id, read_up_to)
         SELECT tenant_id, $2, id FROM notifications WHERE tenant_id = $1 AND id = $3
         ON CONFLICT (tenant_id, user_id)
         DO UPDATE SET read_up_to = greatest(r.read_up_to, EXCLUDED.read_up_to),
                       updated_at = now()",
    )
    .bind(tenant_id)
    .bind(reader)
    .bind(up_to)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(())
}

/// Remove alerts older than `keep`. Returns how many.
pub async fn purge(pool: &PgPool, keep: Duration) -> Result<u64, Error> {
    let mut removed = 0;
    loop {
        let mut tx = platform_tx(pool, PlatformAccess::Alerts).await?;
        let batch = sqlx::query(
            "DELETE FROM notifications WHERE id IN (
                 SELECT id FROM notifications
                 WHERE created_at < now() - make_interval(secs => $1)
                 ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
        )
        .bind(keep.as_secs_f64())
        .bind(PURGE_BATCH)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        tx.commit().await?;
        removed += batch;
        if batch < PURGE_BATCH as u64 {
            return Ok(removed);
        }
    }
}
