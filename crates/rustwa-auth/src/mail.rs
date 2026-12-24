//! Email about accounts: queued together with the change it reports, sent by the job worker.
//!
//! Job payloads hold only IDs. Links are created by the worker right before sending, so a raw
//! token never reaches the database. A retry creates a new token and the older link dies.

use rustwa_core::token::{DEFAULT_TOKEN_BYTES, generate_token, hash_token};
use rustwa_core::{Error, ErrorCode, SecretString};
use rustwa_i18n::Locale;
use rustwa_jobs::queue::enqueue_in;
use rustwa_jobs::{NewJob, Priority};
use rustwa_notifications::{Activity, Email, Message, Notice};
use rustwa_tenancy::{PlatformAccess, db_err, invitations, platform_tx};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

use crate::AuthService;

/// Kind of the jobs that carry a [`MailJob`].
pub const MAIL_JOB: &str = "mail.send";
const QUEUE: &str = "default";

pub(crate) const INVITE_PATH: &str = "/invite";
pub(crate) const RESET_PATH: &str = "/reset-password";

/// What to send. Resolved to a recipient and a text by [`AuthService::prepare_mail`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MailJob {
    Invitation {
        id: Uuid,
    },
    PasswordReset {
        id: Uuid,
    },
    Security {
        user_id: Uuid,
        notice: String,
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
        session_id: Option<Uuid>,
    },
}

/// Error for features that need a mail server.
pub(crate) fn mail_unavailable() -> Error {
    Error::new(ErrorCode::CapabilityNotSupported)
        .with_details(json!({ "reason": "mail_not_configured" }))
}

pub(crate) fn new_link_token() -> (SecretString, [u8; 32]) {
    let token = generate_token("rwlink_", DEFAULT_TOKEN_BYTES);
    let hash = hash_token(&token);
    (token.into(), hash)
}

impl AuthService {
    /// Address of the dashboard, for links, and whether email can be sent.
    #[must_use]
    pub fn with_site(mut self, url: Url, mail: bool) -> Self {
        self.site = Some(url);
        self.mail = mail;
        self
    }

    pub fn mail_available(&self) -> bool {
        self.mail
    }

    fn page(&self, path: &str) -> Result<Url, Error> {
        let mut url = self
            .site
            .clone()
            .ok_or_else(|| Error::internal("the site address is not set"))?;
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    /// Link with a token. The token is in the fragment, which browsers do not send, so it does
    /// not end up in access logs or referrers.
    pub(crate) fn link(&self, path: &str, token: &SecretString) -> Result<SecretString, Error> {
        let mut url = self.page(path)?;
        url.set_fragment(Some(&format!("token={}", token.expose())));
        Ok(String::from(url).into())
    }

    /// Queue an email in the caller's transaction.
    pub(crate) async fn queue_mail(
        &self,
        conn: &mut PgConnection,
        tenant_id: Option<Uuid>,
        mail: &MailJob,
    ) -> Result<(), Error> {
        let priority = match mail {
            MailJob::PasswordReset { .. } => Priority::Critical,
            _ => Priority::High,
        };
        let mut job = NewJob::new(QUEUE, MAIL_JOB, mail)?.priority(priority);
        if let Some(id) = tenant_id {
            job = job.tenant(id);
        }
        enqueue_in(conn, &job).await?;
        Ok(())
    }

    /// Tell the person about a security event. Does nothing without a mail server.
    pub(crate) async fn notify(
        &self,
        conn: &mut PgConnection,
        user_id: Uuid,
        notice: Notice,
        session_id: Option<Uuid>,
    ) -> Result<(), Error> {
        if !self.mail {
            return Ok(());
        }
        let mail = MailJob::Security {
            user_id,
            notice: notice.as_str().to_owned(),
            at: OffsetDateTime::now_utc(),
            session_id,
        };
        self.queue_mail(conn, None, &mail).await
    }

    /// Recipient and text of a queued email, or `None` when it is no longer wanted. Called by the
    /// worker once per delivery attempt.
    pub async fn prepare_mail(&self, job: &MailJob) -> Result<Option<Email>, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::MailDelivery).await?;
        let email = match job {
            MailJob::Invitation { id } => {
                let (token, hash) = new_link_token();
                match invitations::attach_token(&mut tx, *id, &hash).await? {
                    Some(i) => Some(Email {
                        to: i.email,
                        locale: i.locale.parse().unwrap_or_default(),
                        message: Message::Invitation {
                            tenant: i.tenant,
                            inviter: i.inviter,
                            link: self.link(INVITE_PATH, &token)?,
                        },
                    }),
                    None => None,
                }
            }
            MailJob::PasswordReset { id } => {
                let (token, hash) = new_link_token();
                let to: Option<(String, String)> = sqlx::query_as(
                    "UPDATE password_resets r SET token_hash = $2 FROM users u
                     WHERE r.id = $1 AND u.id = r.user_id AND u.status = 'active'
                       AND r.expires_at > now()
                     RETURNING u.email, u.locale",
                )
                .bind(id)
                .bind(hash.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
                match to {
                    Some((to, locale)) => Some(Email {
                        to,
                        locale: locale.parse().unwrap_or_default(),
                        message: Message::PasswordReset {
                            link: self.link(RESET_PATH, &token)?,
                        },
                    }),
                    None => None,
                }
            }
            MailJob::Security {
                user_id,
                notice,
                at,
                session_id,
            } => {
                let notice = Notice::parse(notice)
                    .ok_or_else(|| Error::internal("unknown security notice"))?;
                #[derive(sqlx::FromRow)]
                struct Row {
                    email: String,
                    locale: String,
                    at: String,
                    device: Option<String>,
                    ip: Option<String>,
                }
                let row: Option<Row> = sqlx::query_as(
                    "SELECT u.email, u.locale, s.device, host(s.ip) AS ip,
                            to_char($2 AT TIME ZONE u.timezone, 'YYYY-MM-DD HH24:MI')
                                || ' (' || u.timezone || ')' AS at
                     FROM users u
                     LEFT JOIN user_sessions s ON s.id = $3 AND s.user_id = u.id
                     WHERE u.id = $1 AND u.status = 'active'",
                )
                .bind(user_id)
                .bind(at)
                .bind(session_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
                match row {
                    Some(r) => Some(Email {
                        to: r.email,
                        locale: r.locale.parse::<Locale>().unwrap_or_default(),
                        message: Message::Security {
                            notice,
                            activity: Activity {
                                at: r.at,
                                device: r.device,
                                ip: r.ip,
                            },
                            link: self.page("/forgot-password")?.into(),
                        },
                    }),
                    None => None,
                }
            }
        };
        tx.commit().await?;
        Ok(email)
    }
}
