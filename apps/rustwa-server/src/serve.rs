//! Perintah `serve`, `migrate`, dan `setup-token`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustwa_alerts::delivery::Deliverer;
use rustwa_alerts::monitor::{Monitor, MonitorConfig};
use rustwa_alerts::telegram::Telegram;
use rustwa_api::AppState;
use rustwa_auth::AuthService;
use rustwa_auth::mail::MAIL_JOB;
use rustwa_config::Config;
use rustwa_core::ErrorCode;
use rustwa_jobs::{HandlerRegistry, JobContext, JobQueue, Worker, WorkerConfig};
use rustwa_notifications::Mailer;
use rustwa_provider::sandbox::SandboxProvider;
use rustwa_provider::{ProviderRegistry, StaticSwitch};
use rustwa_session::{Supervisor, SupervisorConfig};
use rustwa_storage::setup::{self, EnsureOutcome};
use rustwa_storage::{DatabaseRole, PgPool, PoolSettings};
use rustwa_webhooks::{AddressPolicy, Dispatcher, DispatcherConfig, Sender};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::keys::{self, MasterKeys};
use crate::{audit_cmd, build_info, mail, media};

/// Interval pengecekan token setup kedaluwarsa (diterbitkan ulang bila perlu).
const SETUP_TOKEN_REFRESH: Duration = Duration::from_secs(60);

async fn connect(config: &Config) -> Result<PgPool> {
    let url = config.require_database_url()?;
    let settings = PoolSettings {
        max_connections: config.db_max_connections,
        acquire_timeout: config.db_acquire_timeout(),
    };
    // Coba ulang saat start (mis. container PostgreSQL belum siap).
    let mut delay = Duration::from_millis(500);
    let mut attempt = 1;
    loop {
        match rustwa_storage::connect(url.expose(), &settings).await {
            Ok(pool) => return Ok(pool),
            Err(e) if attempt < 8 => {
                warn!(attempt, error = %e, retry_in_ms = delay.as_millis() as u64, "database not reachable yet");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(10));
                attempt += 1;
            }
            Err(e) => return Err(e).context("cannot connect to database"),
        }
    }
}

/// `rustwa-server migrate`.
pub async fn migrate_only(config: &Config) -> Result<()> {
    let pool = connect(config).await?;
    rustwa_storage::migrate(&pool)
        .await
        .context("database migration failed")?;
    info!(
        latest = rustwa_storage::latest_embedded_migration(),
        "database migrations applied"
    );
    pool.close().await;
    Ok(())
}

/// `rustwa-server setup-token`: terbitkan token baru dan cetak ke stdout.
pub async fn setup_token(config: &Config) -> Result<()> {
    let pool = connect(config).await?;
    if !rustwa_storage::migrations_up_to_date(&pool)
        .await
        .unwrap_or(false)
    {
        bail!("database migrations are not up to date; run `rustwa-server migrate` first");
    }
    let (token, expires_at) = setup::regenerate_token(&pool)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("cannot issue setup token")?;
    pool.close().await;
    println!("{token}");
    eprintln!(
        "One-time setup token issued (expires {expires_at}). Open the dashboard /setup page and paste it."
    );
    Ok(())
}

fn log_setup_outcome(outcome: &EnsureOutcome) {
    match outcome {
        EnsureOutcome::Completed => {}
        EnsureOutcome::Issued { token, expires_at } => {
            // Sengaja dicetak: satu-satunya cara admin mendapatkan token pertama.
            warn!(
                setup_token = %token,
                expires_at = %expires_at,
                "INSTANCE NOT SET UP: use this one-time setup token on the /setup page (valid 1 hour)"
            );
        }
        EnsureOutcome::AlreadyIssued { expires_at } => warn!(
            expires_at = %expires_at,
            "instance not set up; a setup token was already issued. Run `rustwa-server setup-token` to issue a new one"
        ),
        EnsureOutcome::SessionActive { expires_at } => info!(
            expires_at = %expires_at,
            "setup token verified; waiting for first admin to be created"
        ),
    }
}

/// Tunggu SIGINT/SIGTERM lalu batalkan `token`. Sinyal kedua memaksa keluar.
fn spawn_signal_handler(token: CancellationToken) {
    tokio::spawn(async move {
        wait_for_signal().await;
        info!("shutdown signal received; shutting down gracefully (send again to force)");
        token.cancel();
        wait_for_signal().await;
        warn!("second shutdown signal received; forcing exit");
        std::process::exit(130);
    });
}

async fn wait_for_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Registry handler job bawaan.
fn job_registry(auth: AuthService, mailer: Option<Mailer>) -> HandlerRegistry {
    HandlerRegistry::new()
        .register("system.noop", |_ctx: JobContext| async { Ok(()) })
        .register(MAIL_JOB, move |ctx: JobContext| {
            mail::deliver(ctx, auth.clone(), mailer.clone())
        })
}

/// Providers of this instance.
fn provider_registry(config: &Config) -> ProviderRegistry {
    let mut registry = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
    if config.sandbox_enabled() {
        registry.register(Arc::new(SandboxProvider::default()));
    }
    registry
}

/// Tenants are kept apart by row-level security, which PostgreSQL skips for superusers and
/// `BYPASSRLS` roles. Refuse such a role in production, warn in development.
fn check_database_role(role: &DatabaseRole, production: bool) -> Result<()> {
    if role.is_restricted() {
        return Ok(());
    }
    let attribute = if role.superuser {
        "is a superuser"
    } else {
        "has BYPASSRLS"
    };
    let problem = format!(
        "database role \"{}\" {attribute}, so row-level security between tenants is not in effect",
        role.name
    );
    if production {
        bail!(
            "{problem}; set DATABASE_URL to a role without SUPERUSER and BYPASSRLS, such as rustwa_app"
        );
    }
    warn!("{problem}; this is refused in production");
    Ok(())
}

fn operator_auth(config: &Config, pool: PgPool) -> AuthService {
    AuthService::new(pool).with_site(config.site_url(), config.mail_enabled())
}

/// `rustwa-server user password-link`.
pub async fn password_link(config: &Config, email: &str) -> Result<()> {
    let auth = operator_auth(config, connect(config).await?);
    match auth.operator_password_link(email).await {
        Ok(link) => {
            println!("{}", link.expose());
            eprintln!("Works once, for 1 hour. Second factors stay required at sign-in.");
            Ok(())
        }
        Err(e) if e.code() == ErrorCode::NotFound => {
            bail!("no active account has this email address")
        }
        Err(e) => Err(e.into()),
    }
}

/// `rustwa-server user reset-mfa`.
pub async fn reset_mfa(config: &Config, email: &str) -> Result<()> {
    let pool = connect(config).await?;
    let auth = operator_auth(config, pool);
    match auth.operator_reset_mfa(email).await {
        Ok(()) => {
            println!("second factors removed and all sessions ended; the password is unchanged");
            Ok(())
        }
        Err(e) if e.code() == ErrorCode::NotFound => bail!("no account has this email address"),
        Err(e) => Err(e.into()),
    }
}

/// `rustwa-server serve`.
pub async fn run(config: Config) -> Result<()> {
    let build = build_info();
    info!(
        version = build.version,
        commit = build.commit.unwrap_or("unknown"),
        mode = config.mode.as_str(),
        env = ?config.env,
        "starting rustwa - {}",
        rustwa_core::ATTRIBUTION
    );
    for w in config.warnings() {
        warn!("{w}");
    }
    for w in config.validate_secret_files()? {
        warn!("{w}");
    }

    // Before anything starts: wrong mail settings should not surface with the first email.
    let mailer = mail::mailer(&config)?;
    if mailer.is_none() {
        info!("RUSTWA_SMTP_URL is not set; no email is sent and invitations give a link to share");
    }

    let metrics = if config.metrics_enabled {
        let handle = rustwa_observability::init_metrics()?;
        metrics::gauge!(rustwa_observability::names::BUILD_INFO,
            "version" => build.version, "commit" => build.commit.unwrap_or("unknown"))
        .set(1.0);
        Some(handle)
    } else {
        None
    };

    let pool = connect(&config).await?;
    let role = DatabaseRole::current(&pool)
        .await
        .context("cannot read the attributes of the database role")?;
    check_database_role(&role, config.is_production())?;
    let mut schema_ready = true;
    if config.auto_migrate {
        rustwa_storage::migrate(&pool)
            .await
            .context("database migration failed")?;
        info!("database migrations up to date");
    } else if !rustwa_storage::migrations_up_to_date(&pool)
        .await
        .unwrap_or(false)
    {
        schema_ready = false;
        warn!(
            "database migrations are pending (RUSTWA_AUTO_MIGRATE=false); run `rustwa-server migrate`"
        );
    }

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    let config = Arc::new(config);
    let mut master_keys = MasterKeys::load(&config)?;
    if master_keys.is_none() {
        warn!(
            "RUSTWA_MASTER_KEY_FILE is not set; authenticator apps cannot be enrolled and sessions cannot be connected"
        );
    }
    if schema_ready {
        keys::check_readable(&pool, master_keys.as_ref(), config.allow_unreadable_keys).await?;
    }
    let kms = master_keys.as_ref().map(|k| k.kms.clone());
    let providers = Arc::new(provider_registry(&config));
    let link_key = master_keys.as_mut().and_then(|k| k.media_link_key.take());
    let media = media::service(&config, pool.clone(), link_key)?;
    let state = AppState::new(
        pool.clone(),
        config.clone(),
        metrics.clone(),
        build,
        kms.clone(),
        providers.clone(),
    )
    .with_media(media.clone());
    if config.mode.runs_api() && !state.auth().passkeys_available() {
        warn!(
            "passkeys are unavailable at {}; /admin needs one. Set RUSTWA_PUBLIC_URL to an https:// address with a host name",
            config.site_url()
        );
    }
    let mut tasks: JoinSet<Result<&'static str>> = JoinSet::new();

    if let Some(handle) = metrics {
        let stop = shutdown.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = interval.tick() => handle.run_upkeep(),
                }
            }
        });
    }

    if config.mode.runs_api() {
        log_setup_outcome(&setup::ensure_token(&pool).await?);
        let refresh_pool = pool.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(SETUP_TOKEN_REFRESH);
            interval.tick().await;
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    _ = interval.tick() => match setup::ensure_token(&refresh_pool).await {
                        Ok(EnsureOutcome::Completed) => break,
                        Ok(o @ EnsureOutcome::Issued { .. }) => log_setup_outcome(&o),
                        Ok(_) => {}
                        Err(e) => warn!(error = %e, "setup token refresh failed"),
                    },
                }
            }
        });
    }

    // HTTP: router lengkap di mode api/all; router operasional (health/metrics) di mode worker.
    let runs_api = config.mode.runs_api();
    if runs_api && !rustwa_api::dashboard::is_embedded() {
        warn!(
            "web dashboard is not embedded in this build (web/dist missing); serving fallback page"
        );
    }
    let everything = if runs_api {
        rustwa_api::router(state.clone())
    } else {
        rustwa_api::ops_router(state.clone())
    };
    // With an admin listener, the public one leaves out /admin/v1 and /metrics.
    let servers = match config.admin_bind_addr() {
        None => vec![("http", config.bind_addr(), everything)],
        Some(admin) => {
            let public = if runs_api {
                rustwa_api::public_router(state.clone())
            } else {
                rustwa_api::public_ops_router(state.clone())
            };
            vec![
                ("http", config.bind_addr(), public),
                ("admin http", admin, everything),
            ]
        }
    };
    for (name, addr, app) in servers {
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot bind {addr}"))?;
        info!(%addr, listener = name, "HTTP server listening");
        let stop = shutdown.clone();
        let grace = config.shutdown_grace();
        tasks.spawn(async move {
            let graceful = stop.clone().cancelled_owned();
            let server = rustwa_api::serve(listener, app, graceful);
            tokio::pin!(server);
            tokio::select! {
                () = &mut server => {}
                () = async { stop.cancelled().await; tokio::time::sleep(grace).await } => {
                    warn!("HTTP connections did not close within grace period; dropping them");
                }
            }
            Ok(name)
        });
    }

    if config.mode.runs_worker() {
        let mut wc = WorkerConfig::new(config.worker_queues(), config.worker_concurrency);
        wc.shutdown_grace = config.shutdown_grace();
        let worker = Worker::new(
            JobQueue::new(pool.clone()),
            job_registry(state.auth().clone(), mailer.clone()),
            wc,
        );
        let stop = shutdown.clone();
        tasks.spawn(async move {
            worker.run(stop).await.context("job worker error")?;
            Ok("worker")
        });
        let policy = AddressPolicy {
            allow_http: config.webhook_http_allowed(),
            allowed_networks: config.webhook_allowed_networks(),
        };
        // Also without a master key: retention waits for events to be dispatched.
        let dispatcher = Dispatcher::new(
            pool.clone(),
            kms.clone(),
            Sender::new(policy).context("cannot set up webhooks")?,
            DispatcherConfig::default(),
        );
        let stop = shutdown.clone();
        tasks.spawn(async move {
            dispatcher.run(stop).await;
            Ok("webhook dispatcher")
        });
        let deliverer = Deliverer {
            pool: pool.clone(),
            kms: kms.clone(),
            mailer,
            telegram: Telegram::new(config.telegram_api_url.as_deref())
                .context("cannot set up Telegram")?,
            site: config.site_url(),
        };
        for worker in deliverer.workers(config.shutdown_grace()) {
            let stop = shutdown.clone();
            tasks.spawn(async move {
                worker.run(stop).await.context("alert worker error")?;
                Ok("alert worker")
            });
        }
        let mut session_config = SupervisorConfig::new(config.worker_max_sessions);
        let monitor = Monitor::new(pool.clone(), MonitorConfig::new(session_config.lease));
        tokio::spawn(monitor.run(shutdown.clone()));
        if let Some(kms) = kms {
            session_config.shutdown_grace = config.shutdown_grace();
            let supervisor =
                Supervisor::new(pool.clone(), kms, providers, media.clone(), session_config);
            let stop = shutdown.clone();
            tasks.spawn(async move {
                supervisor.run(stop).await;
                Ok("session supervisor")
            });
        }
        tokio::spawn(media.housekeeping(shutdown.clone()));
        tokio::spawn(rustwa_events::retention::run(
            pool.clone(),
            config.events_retention(),
            shutdown.clone(),
        ));
        if let Some((keys, interval)) = master_keys.zip(config.audit_checkpoint_interval()) {
            tokio::spawn(audit_cmd::run_schedule(
                pool.clone(),
                keys.checkpoint_keys,
                interval,
                shutdown.clone(),
            ));
        } else {
            warn!("scheduled audit checkpoints are off (no master key, or interval 0)");
        }
    }

    let mut result = Ok(());
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(name)) => info!(component = name, "component stopped"),
            Ok(Err(e)) => {
                error!(error = format!("{e:#}"), "component failed; shutting down");
                shutdown.cancel();
                if result.is_ok() {
                    result = Err(e);
                }
            }
            Err(e) => {
                error!(error = %e, "component panicked; shutting down");
                shutdown.cancel();
                if result.is_ok() {
                    result = Err(anyhow::anyhow!("component panicked: {e}"));
                }
            }
        }
        // Komponen berhenti tanpa diminta → hentikan yang lain juga.
        shutdown.cancel();
    }

    pool.close().await;
    info!("rustwa stopped");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwa_config::Environment;
    use rustwa_storage::test_support::{TestDb, test_database_url};

    #[test]
    fn roles_that_bypass_row_security_are_refused_in_production() {
        let role = |superuser, bypass_rls| DatabaseRole {
            name: "app".into(),
            superuser,
            bypass_rls,
        };
        for (superuser, bypass_rls, expected) in [
            (true, false, "is a superuser"),
            (true, true, "is a superuser"),
            (false, true, "has BYPASSRLS"),
        ] {
            let role = role(superuser, bypass_rls);
            let message = check_database_role(&role, true).unwrap_err().to_string();
            assert!(message.contains(expected), "{message}");
            assert!(message.contains("DATABASE_URL"), "{message}");
            check_database_role(&role, false).unwrap();
        }
        check_database_role(&role(false, false), true).unwrap();
    }

    #[tokio::test]
    async fn role_attributes_are_read_from_the_database() {
        let db = TestDb::new().await;
        let app = db.app_pool().await;
        let role = DatabaseRole::current(&app).await.unwrap();
        assert_eq!(role.name, rustwa_storage::test_support::APP_ROLE);
        check_database_role(&role, true).unwrap();
        app.close().await;

        // The test database user creates roles, and is a superuser both locally and in CI.
        let role = DatabaseRole::current(db.pool()).await.unwrap();
        assert!(check_database_role(&role, true).is_err());
        db.cleanup().await;
    }

    #[tokio::test]
    async fn serve_refuses_to_start_with_a_superuser_in_production() {
        let config = Config {
            env: Environment::Production,
            database_url: Some(test_database_url().into()),
            auto_migrate: false,
            metrics_enabled: false,
            port: 0,
            ..Config::default()
        };
        let started = tokio::time::timeout(Duration::from_secs(20), run(config)).await;
        let error = started
            .expect("the server started")
            .unwrap_err()
            .to_string();
        assert!(error.contains("row-level security"), "{error}");
    }
}
