//! Binary utama RustWa (by:sumberdev).

mod audit_cmd;
mod backup;
mod cli;
mod healthcheck;
mod keys;
mod mail;
mod media;
mod serve;

use std::process::ExitCode;

use clap::Parser;
use rustwa_config::{Config, ConfigError, Overrides};
use rustwa_observability::LogOutput;

use crate::cli::{Cli, Command};

/// Informasi build. `RUSTWA_GIT_SHA` / `RUSTWA_BUILD_DATE` dapat diisi saat `cargo build`.
pub fn build_info() -> rustwa_api::BuildInfo {
    rustwa_api::BuildInfo {
        version: env!("CARGO_PKG_VERSION"),
        commit: option_env!("RUSTWA_GIT_SHA").filter(|s| !s.is_empty()),
        build_date: option_env!("RUSTWA_BUILD_DATE").filter(|s| !s.is_empty()),
    }
}

fn main() -> ExitCode {
    // `.env` opsional (tidak menimpa variabel lingkungan yang sudah ada).
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();

    if matches!(cli.command, Command::Version) {
        let b = build_info();
        println!(
            "{} {}{} - {}",
            rustwa_core::PRODUCT_NAME,
            b.version,
            b.commit.map(|c| format!(" ({c})")).unwrap_or_default(),
            rustwa_core::ATTRIBUTION
        );
        return ExitCode::SUCCESS;
    }

    let overrides = cli.overrides();
    let config = match Config::load(cli.config.clone(), &overrides) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("rustwa")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Healthcheck harus ringan dan tanpa log.
    if let Command::Healthcheck { timeout_secs } = cli.command {
        return runtime.block_on(healthcheck::run(&config, timeout_secs));
    }

    let output = match config.effective_log_format() {
        rustwa_config::LogFormat::Json => LogOutput::Json,
        rustwa_config::LogFormat::Pretty => LogOutput::Pretty,
    };
    if let Err(e) = rustwa_observability::init_tracing(&config.log_level, output) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }

    let result = runtime.block_on(async move {
        match cli.command {
            Command::Serve { .. } => serve::run(config).await,
            Command::Migrate => serve::migrate_only(&config).await,
            Command::SetupToken => serve::setup_token(&config).await,
            Command::CheckConfig => check_config(&config),
            Command::Backup {
                output,
                key_file,
                pg_dump,
            } => backup::backup(&config, &output, key_file.as_deref(), &pg_dump).await,
            Command::BackupDecrypt {
                input,
                output,
                key_file,
            } => backup::decrypt_file(&config, &input, &output, key_file.as_deref()).await,
            Command::Audit(command) => audit_cmd::run(&config, command).await,
            Command::Keys(command) => keys::run(&config, command).await,
            Command::User(cli::UserCommand::ResetMfa { email }) => {
                serve::reset_mfa(&config, &email).await
            }
            Command::User(cli::UserCommand::PasswordLink { email }) => {
                serve::password_link(&config, &email).await
            }
            Command::Version | Command::Healthcheck { .. } => Ok(()),
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "fatal error");
            if e.downcast_ref::<ConfigError>().is_some() {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn check_config(config: &Config) -> anyhow::Result<()> {
    for w in config.warnings() {
        eprintln!("warning: {w}");
    }
    for w in config.validate_secret_files()? {
        eprintln!("warning: {w}");
    }
    // Secret tersamarkan oleh `SecretString`.
    println!("{}", serde_json::to_string_pretty(config)?);
    eprintln!("configuration OK");
    Ok(())
}

impl Cli {
    fn overrides(&self) -> Overrides {
        match &self.command {
            Command::Serve {
                mode,
                host,
                port,
                insecure_allow_http,
            } => Overrides {
                mode: mode.map(Into::into),
                host: host.clone(),
                port: *port,
                insecure_allow_http: insecure_allow_http.then_some(true),
            },
            _ => Overrides::default(),
        }
    }
}
