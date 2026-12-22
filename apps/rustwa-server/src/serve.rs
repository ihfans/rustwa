//! Perintah `serve`, `migrate`, dan `setup-token`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustwa_api::AppState;
use rustwa_config::Config;
use rustwa_jobs::{HandlerRegistry, JobContext, JobQueue, Worker, WorkerConfig};
use rustwa_storage::setup::{self, EnsureOutcome};
use rustwa_storage::{PgPool, PoolSettings};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::build_info;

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
fn job_registry() -> HandlerRegistry {
    HandlerRegistry::new().register("system.noop", |_ctx: JobContext| async { Ok(()) })
}

/// `rustwa-server serve`.
pub async fn run(config: Config) -> Result<()> {
    let build = build_info();
    info!(
        version = build.version,
        commit = build.commit.unwrap_or("unknown"),
        mode = config.mode.as_str(),
        env = ?config.env,
        "starting rustwa — {}",
        rustwa_core::ATTRIBUTION
    );
    for w in config.warnings() {
        warn!("{w}");
    }
    for w in config.validate_secret_files()? {
        warn!("{w}");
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
    if config.auto_migrate {
        rustwa_storage::migrate(&pool)
            .await
            .context("database migration failed")?;
        info!("database migrations up to date");
    } else if !rustwa_storage::migrations_up_to_date(&pool)
        .await
        .unwrap_or(false)
    {
        warn!(
            "database migrations are pending (RUSTWA_AUTO_MIGRATE=false); run `rustwa-server migrate`"
        );
    }

    let shutdown = CancellationToken::new();
    spawn_signal_handler(shutdown.clone());

    let config = Arc::new(config);
    let state = AppState::new(pool.clone(), config.clone(), metrics.clone(), build);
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
    let app = if config.mode.runs_api() {
        if !rustwa_api::dashboard::is_embedded() {
            warn!(
                "web dashboard is not embedded in this build (web/dist missing); serving fallback page"
            );
        }
        rustwa_api::router(state.clone())
    } else {
        rustwa_api::ops_router(state.clone())
    };
    let addr = config.bind_addr();
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind {addr}"))?;
    info!(%addr, "HTTP server listening");
    {
        let stop = shutdown.clone();
        let grace = config.shutdown_grace();
        tasks.spawn(async move {
            let graceful = stop.clone().cancelled_owned();
            let server = rustwa_api::serve(listener, app, graceful);
            tokio::pin!(server);
            tokio::select! {
                res = &mut server => res.context("HTTP server error")?,
                () = async { stop.cancelled().await; tokio::time::sleep(grace).await } => {
                    warn!("HTTP connections did not close within grace period; dropping them");
                }
            }
            Ok("http")
        });
    }

    if config.mode.runs_worker() {
        let mut wc = WorkerConfig::new(config.worker_queues(), config.worker_concurrency);
        wc.shutdown_grace = config.shutdown_grace();
        let worker = Worker::new(JobQueue::new(pool.clone()), job_registry(), wc);
        let stop = shutdown.clone();
        tasks.spawn(async move {
            worker.run(stop).await.context("job worker error")?;
            Ok("worker")
        });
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
