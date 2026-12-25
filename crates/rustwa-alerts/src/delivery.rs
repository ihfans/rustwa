//! Carrying alerts to the channels: one job per alert and channel.
//!
//! A job holds only IDs. Address, token, and text are read right before sending, and no
//! transaction is open while a mail server or Telegram is contacted. Each kind of channel has a
//! queue and a worker of its own, so that an outage of one takes no slots from the other, or from
//! the email about accounts.

use std::time::Duration;

use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId, SecretString};
use rustwa_crypto::KeyManagementProvider;
use rustwa_i18n::{Locale, alert_labels, alert_text, error_message};
use rustwa_jobs::queue::enqueue_in;
use rustwa_jobs::{
    BackoffPolicy, HandlerRegistry, JobContext, JobError, JobQueue, NewJob, Priority, Worker,
    WorkerConfig,
};
use rustwa_notifications::{Email, MailError, Mailer, Message};
use rustwa_storage::PgPool;
use rustwa_tenancy::{PlatformAccess, TenantContext, TenantTx, db_err, platform_tx, tenant_tx};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use std::sync::Arc;
use time::OffsetDateTime;
use tracing::warn;
use url::Url;
use uuid::Uuid;

use crate::channels::{self, EMAIL, Target};
use crate::telegram::{Telegram, TelegramError};

/// Kind of the jobs that carry an [`AlertJob`].
pub const ALERT_JOB: &str = "alert.deliver";
pub const EMAIL_QUEUE: &str = "alerts-email";
pub const TELEGRAM_QUEUE: &str = "alerts-telegram";

/// With [`BACKOFF`] the last attempt is about three hours after the first.
const MAX_ATTEMPTS: i32 = 15;
const BACKOFF: BackoffPolicy = BackoffPolicy {
    base: Duration::from_secs(5),
    max: Duration::from_secs(1800),
    jitter: true,
};
const CONCURRENCY: usize = 8;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Of a name inside a message.
const MAX_NAME_CHARS: usize = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertJob {
    pub channel_id: Uuid,
    /// `None` for a test.
    pub notification_id: Option<Uuid>,
}

/// Queue a delivery in the transaction of the caller. The same one is not queued twice.
pub(crate) async fn enqueue(
    conn: &mut PgConnection,
    tenant_id: Uuid,
    channel_type: &str,
    job: &AlertJob,
) -> Result<(), Error> {
    let queue = if channel_type == EMAIL {
        EMAIL_QUEUE
    } else {
        TELEGRAM_QUEUE
    };
    let about = job
        .notification_id
        .map_or_else(|| "test".to_owned(), |id| id.to_string());
    let new = NewJob::new(queue, ALERT_JOB, job)?
        .tenant(tenant_id)
        .priority(Priority::High)
        .max_attempts(if job.notification_id.is_some() {
            MAX_ATTEMPTS
        } else {
            3
        })
        .dedup_key(format!("{}:{about}", job.channel_id));
    enqueue_in(conn, &new).await?;
    Ok(())
}

/// Queue a test message to an email channel.
pub async fn enqueue_email_test(tx: &mut TenantTx, channel_id: Uuid) -> Result<(), Error> {
    let tenant_id = tx.tenant_id();
    let job = AlertJob {
        channel_id,
        notification_id: None,
    };
    enqueue(tx, tenant_id, EMAIL, &job).await
}

/// A finished text, without any markup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub title: String,
    pub text: String,
}

/// What an alert says, in the language and time zone of whoever set up the channel.
#[derive(Debug, sqlx::FromRow)]
struct About {
    event_type: String,
    session_id: Option<Uuid>,
    webhook_id: Option<Uuid>,
    subject: String,
    reason: Option<String>,
}

/// Names are chosen by other people. Nothing in them may break a line, reverse the direction of
/// the text, or fill the message.
fn plain(name: &str) -> String {
    let mut clean: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                                | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .take(MAX_NAME_CHARS + 1)
        .collect();
    if clean.chars().count() > MAX_NAME_CHARS {
        clean = clean.chars().take(MAX_NAME_CHARS).collect::<String>() + "...";
    }
    clean
}

fn compose(about: Option<&About>, locale: Locale, at: &str, site: &Url) -> Result<Text, Error> {
    let kind = about.map_or("test", |a| a.event_type.as_str());
    let template =
        alert_text(kind, locale).ok_or_else(|| Error::internal("an alert has no text"))?;
    let (time, reason) = alert_labels(locale);
    let mut text = format!("{}\n\n{time}: {at}\n", template.text);
    let Some(about) = about else {
        return Ok(Text {
            title: template.title.to_owned(),
            text,
        });
    };
    if let Some(message) = about
        .reason
        .as_deref()
        .and_then(|code| error_message(code, locale))
    {
        text.push_str(&format!("{reason}: {message}\n"));
    }
    let page = match (about.session_id, about.webhook_id) {
        (Some(id), _) => format!("/sessions/{}", PrefixedId::from_uuid(IdPrefix::Session, id)),
        (None, Some(id)) => format!("/webhooks/{}", PrefixedId::from_uuid(IdPrefix::Webhook, id)),
        (None, None) => "/".to_owned(),
    };
    let mut link = site.clone();
    link.set_path(&page);
    link.set_query(None);
    link.set_fragment(None);
    text.push_str(&format!("\n{link}"));
    Ok(Text {
        title: template.title.replace("{subject}", &plain(&about.subject)),
        text,
    })
}

/// Everything needed for one message.
pub struct Prepared {
    pub target: Target,
    pub text: Text,
    pub locale: Locale,
    /// See [`channels::record_result`].
    pub version: OffsetDateTime,
}

/// Read what to send and where. `None` when it is no longer wanted: the channel was turned off or
/// unsubscribed, or the alert is gone.
pub async fn prepare(
    tx: &mut TenantTx,
    kms: Option<&dyn KeyManagementProvider>,
    site: &Url,
    job: &AlertJob,
) -> Result<Option<Prepared>, Error> {
    let tenant_id = tx.tenant_id();
    let channel = match channels::get(tx, job.channel_id).await {
        Err(e) if e.code() == ErrorCode::NotFound => return Ok(None),
        other => other?,
    };
    let about: Option<About> = match job.notification_id {
        None => None,
        Some(id) => {
            let about: Option<About> = sqlx::query_as(
                "SELECT event_type, session_id, webhook_id, subject, reason FROM notifications
                 WHERE tenant_id = $1 AND id = $2",
            )
            .bind(tenant_id)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(db_err)?;
            let wanted =
                about.filter(|a| channel.enabled && channel.events.contains(&a.event_type));
            if wanted.is_none() {
                return Ok(None);
            }
            wanted
        }
    };
    let (locale, at): (String, String) = sqlx::query_as(
        "SELECT coalesce(u.locale, t.default_locale),
                to_char(coalesce(n.created_at, now())
                            AT TIME ZONE coalesce(u.timezone, t.default_timezone),
                        'YYYY-MM-DD HH24:MI')
                    || ' (' || coalesce(u.timezone, t.default_timezone) || ')'
         FROM notification_channels c
         JOIN tenants t ON t.id = c.tenant_id
         LEFT JOIN users u ON u.id = c.created_by
         LEFT JOIN notifications n ON n.tenant_id = c.tenant_id AND n.id = $3
         WHERE c.tenant_id = $1 AND c.id = $2",
    )
    .bind(tenant_id)
    .bind(job.channel_id)
    .bind(job.notification_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    let locale = locale.parse().unwrap_or_default();
    Ok(Some(Prepared {
        target: channels::load_target(tx, kms, job.channel_id).await?,
        text: compose(about.as_ref(), locale, &at, site)?,
        locale,
        version: channel.updated_at,
    }))
}

/// Why a delivery failed. The code is part of the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub code: &'static str,
    pub permanent: bool,
    pub retry_after: Option<Duration>,
}

impl From<TelegramError> for Failure {
    fn from(e: TelegramError) -> Self {
        Self {
            code: e.as_str(),
            permanent: e.is_permanent(),
            retry_after: match e {
                TelegramError::RateLimited { retry_after } => retry_after,
                _ => None,
            },
        }
    }
}

impl From<MailError> for Failure {
    fn from(e: MailError) -> Self {
        let permanent = e.is_permanent();
        Self {
            code: if permanent {
                "MAIL_REFUSED"
            } else {
                "MAIL_UNAVAILABLE"
            },
            permanent,
            retry_after: None,
        }
    }
}

pub async fn send_telegram(
    telegram: &Telegram,
    token: &SecretString,
    chat_id: &str,
    text: &Text,
) -> Result<(), Failure> {
    let text = format!("[RustWa] {}\n\n{}", text.title, text.text);
    telegram
        .send(token, chat_id, &text)
        .await
        .map_err(Failure::from)
}

/// Carries out [`AlertJob`]s. Cheap to clone.
#[derive(Clone)]
pub struct Deliverer {
    pub pool: PgPool,
    pub kms: Option<Arc<dyn KeyManagementProvider>>,
    pub mailer: Option<Mailer>,
    pub telegram: Telegram,
    /// Address of the dashboard, for links.
    pub site: Url,
}

impl Deliverer {
    /// One worker for each kind of channel. `grace` is the time for running jobs on shutdown.
    pub fn workers(&self, grace: Duration) -> Vec<Worker> {
        [EMAIL_QUEUE, TELEGRAM_QUEUE]
            .map(|queue| {
                let this = self.clone();
                let registry =
                    HandlerRegistry::new().register(ALERT_JOB, move |ctx: JobContext| {
                        let this = this.clone();
                        async move { this.handle(&ctx.payload()?).await }
                    });
                let mut config = WorkerConfig::new(vec![queue.to_owned()], CONCURRENCY);
                config.backoff = BACKOFF;
                config.shutdown_grace = grace;
                config.poll_interval = POLL_INTERVAL;
                // Each listener would hold a connection of the pool for good.
                config.use_notify = false;
                Worker::new(JobQueue::new(self.pool.clone()), registry, config)
            })
            .into()
    }

    /// Make one attempt. Errors hold a code, never the destination or the text.
    pub async fn handle(&self, job: &AlertJob) -> Result<(), JobError> {
        let retry = |e: Error| JobError::retry(e.to_string());
        let mut tx = platform_tx(&self.pool, PlatformAccess::Alerts)
            .await
            .map_err(retry)?;
        let ctx = TenantContext::for_notification_channel(&mut tx, job.channel_id)
            .await
            .map_err(retry)?;
        drop(tx);
        let Some(ctx) = ctx else { return Ok(()) };
        let mut tx = tenant_tx(&self.pool, &ctx).await.map_err(retry)?;
        let prepared = prepare(&mut tx, self.kms.as_deref(), &self.site, job)
            .await
            .map_err(retry)?;
        tx.commit().await.map_err(retry)?;
        let Some(prepared) = prepared else {
            return Ok(());
        };
        let result = self.send(&prepared).await;
        let code = result.err().map(|f| f.code);
        let recorded = async {
            let mut tx = tenant_tx(&self.pool, &ctx).await?;
            channels::record_result(&mut tx, job.channel_id, prepared.version, code).await?;
            tx.commit().await
        };
        // Not worth sending the message a second time.
        if let Err(e) = recorded.await {
            warn!(error = %e, channel_id = %job.channel_id, "cannot store the result of an alert");
        }
        result.map_err(|f| match f {
            Failure {
                code,
                permanent: true,
                ..
            } => JobError::permanent(code),
            Failure {
                code,
                retry_after: Some(delay),
                ..
            } => JobError::RetryAfter {
                // What was refused together does not come back together.
                delay: delay.mul_f64(1.0 + rand::random::<f64>()) + Duration::from_secs(1),
                message: code.to_owned(),
            },
            Failure { code, .. } => JobError::retry(code),
        })
    }

    async fn send(&self, prepared: &Prepared) -> Result<(), Failure> {
        match &prepared.target {
            Target::Email { address } => {
                // This can be another process than the one that accepted the channel.
                let mailer = self.mailer.as_ref().ok_or(Failure {
                    code: "MAIL_NOT_CONFIGURED",
                    permanent: false,
                    retry_after: None,
                })?;
                let email = Email {
                    to: address.clone(),
                    locale: prepared.locale,
                    message: Message::Alert {
                        title: prepared.text.title.clone(),
                        text: prepared.text.text.clone(),
                    },
                };
                mailer.send(&email).await.map_err(Failure::from)
            }
            Target::Telegram { bot_token, chat_id } => {
                send_telegram(&self.telegram, bot_token, chat_id, &prepared.text).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AlertType;

    fn about(event_type: &str, subject: &str) -> About {
        About {
            event_type: event_type.into(),
            session_id: Some(Uuid::nil()),
            webhook_id: None,
            subject: subject.into(),
            reason: Some("PROVIDER_UNAVAILABLE".into()),
        }
    }

    #[test]
    fn every_alert_is_translated() {
        let site = Url::parse("https://wa.example.com").unwrap();
        for alert in AlertType::ALL {
            let about = about(alert.as_str(), "Shop");
            let [en, id] = [Locale::En, Locale::Id]
                .map(|l| compose(Some(&about), l, "2026-12-25 10:00 (UTC)", &site).unwrap());
            assert_ne!(en.title, id.title);
            for text in [en, id] {
                assert!(text.title.contains("\"Shop\""), "{text:?}");
                assert!(text.text.contains("2026-12-25 10:00 (UTC)"));
                assert!(text.text.contains("https://wa.example.com/sessions/ses_0"));
            }
        }
        let test = compose(None, Locale::Id, "x", &site).unwrap();
        assert_eq!(test.title, "Notifikasi uji");
    }

    #[test]
    fn names_stay_names() {
        let site = Url::parse("https://wa.example.com").unwrap();
        let name = format!("{{subject}}\r\n\u{202e}<b>*x*{}", "y".repeat(300));
        let text = compose(
            Some(&about("session.recovered", &name)),
            Locale::En,
            "x",
            &site,
        )
        .unwrap();
        assert!(text.title.starts_with("\"{subject}<b>*x*yyy"), "{text:?}");
        assert!(text.title.ends_with("yyy...\" is connected again"));
        assert!(text.title.chars().count() < 160);
    }
}
