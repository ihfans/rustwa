//! Job handler that delivers queued email.

use anyhow::{Context, Result};
use rustwa_auth::AuthService;
use rustwa_auth::mail::MailJob;
use rustwa_config::Config;
use rustwa_jobs::{JobContext, JobError};
use rustwa_notifications::{Mailer, SmtpSettings};
use tracing::{info, warn};

/// Mail client from the configuration, `None` when no mail server is set.
pub fn mailer(config: &Config) -> Result<Option<Mailer>> {
    let Some(url) = config.smtp_url.clone().filter(|_| config.mail_enabled()) else {
        return Ok(None);
    };
    let settings = SmtpSettings {
        url,
        password: config.smtp_password()?,
        from: config.mail_from.clone().unwrap_or_default(),
    };
    Mailer::new(&settings)
        .map(Some)
        .context("cannot use the mail server settings")
}

/// Send one queued email. Errors name neither the recipient nor the contents.
pub async fn deliver(
    ctx: JobContext,
    auth: AuthService,
    mailer: Option<Mailer>,
) -> Result<(), JobError> {
    let job: MailJob = ctx.payload()?;
    // Before the link is created: this can be another process than the one that queued the mail.
    let mailer = mailer.ok_or_else(|| JobError::retry("this worker has no RUSTWA_SMTP_URL"))?;
    let email = auth
        .prepare_mail(&job)
        .await
        .map_err(|e| JobError::retry(e.to_string()))?;
    let Some(email) = email else {
        info!(job_id = %ctx.job.id, "email no longer needed");
        return Ok(());
    };
    mailer.send(&email).await.map_err(|e| {
        warn!(job_id = %ctx.job.id, error = %e, "email not delivered");
        if e.is_permanent() {
            JobError::permanent(e.to_string())
        } else {
            JobError::retry(e.to_string())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mail_settings_come_from_the_configuration() {
        assert!(mailer(&Config::default()).unwrap().is_none());
        let mut config = Config {
            smtp_url: Some("smtp://127.0.0.1:2525?tls=none".into()),
            mail_from: Some("RustWa <wa@example.com>".into()),
            ..Config::default()
        };
        assert!(mailer(&config).unwrap().is_some());
        config.mail_from = Some("not an address".into());
        assert!(mailer(&config).is_err());
    }
}
