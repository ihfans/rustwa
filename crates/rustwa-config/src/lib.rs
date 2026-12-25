//! Konfigurasi RustWa.
//!
//! Sumber (urutan prioritas naik): default bawaan → file TOML (`--config` / `RUSTWA_CONFIG_FILE`)
//! → variabel lingkungan `RUSTWA_*` (+ `DATABASE_URL`) → override dari flag CLI.
//! Semua nilai divalidasi saat startup ([`Config::validate`]); konfigurasi tidak valid membuat
//! proses gagal start dengan daftar masalah yang jelas.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use ipnet::IpNet;
use rustwa_core::SecretString;
use rustwa_i18n::Locale;
use serde::{Deserialize, Serialize};

/// Prefiks variabel lingkungan.
pub const ENV_PREFIX: &str = "RUSTWA_";

/// Lingkungan eksekusi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Development,
    Test,
    Staging,
    Production,
}

/// Mode proses: API saja, worker saja, atau keduanya.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    All,
    Api,
    Worker,
}

impl Mode {
    pub fn runs_api(self) -> bool {
        matches!(self, Mode::All | Mode::Api)
    }
    pub fn runs_worker(self) -> bool {
        matches!(self, Mode::All | Mode::Worker)
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::All => "all",
            Mode::Api => "api",
            Mode::Worker => "worker",
        }
    }
}

/// Backend penyimpanan media.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageBackend {
    #[default]
    Local,
    S3,
}

/// Format log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

/// Konfigurasi lengkap. Nama field = nama env tanpa prefiks, huruf kecil
/// (mis. `RUSTWA_WORKER_CONCURRENCY` → `worker_concurrency`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub env: Environment,
    pub host: String,
    pub port: u16,
    pub mode: Mode,
    pub public_url: Option<String>,
    /// Izinkan `RUSTWA_PUBLIC_URL` non-HTTPS di production (flag `--insecure-allow-http`).
    pub insecure_allow_http: bool,
    /// Address of a second listener. When set, only that one serves `/admin/v1` and `/metrics`.
    pub admin_bind: Option<String>,
    /// Address people open to reach the admin listener. Unset = same as `public_url`.
    pub admin_url: Option<String>,

    pub database_url: Option<SecretString>,
    /// File berisi password DB; disisipkan ke `DATABASE_URL` yang tidak memuat password.
    pub database_password_file: Option<PathBuf>,
    pub db_max_connections: u32,
    pub db_acquire_timeout_secs: u64,
    pub auto_migrate: bool,

    pub log_level: String,
    pub log_format: Option<LogFormat>,
    pub metrics_enabled: bool,
    /// Sajikan dokumentasi OpenAPI (`/docs`, `/openapi.json`).
    pub docs_enabled: bool,

    pub worker_concurrency: usize,
    /// Daftar antrian yang diproses worker, dipisah koma.
    pub worker_queues: String,
    /// WhatsApp sessions one worker process keeps connected at most.
    pub worker_max_sessions: usize,
    /// Offer the simulated provider. Unset = everywhere but in production.
    pub provider_sandbox_enabled: Option<bool>,
    /// Accept webhook endpoints without TLS. Unset = everywhere but in production.
    pub webhook_allow_http: Option<bool>,
    /// Networks (CIDR or address, comma-separated) webhooks may reach although they are not
    /// public. Every tenant can then send requests into them. Empty = none.
    pub webhook_allowed_private_networks: String,

    /// Direktori data lokal (satu-satunya lokasi tulis selain /tmp di container read-only).
    pub data_dir: PathBuf,
    pub storage_backend: StorageBackend,
    pub storage_bucket: Option<String>,
    /// Address of an S3 compatible service. Unset = Amazon S3 in `storage_region`.
    pub storage_endpoint: Option<String>,
    pub storage_region: String,
    pub storage_access_key_id: Option<String>,
    pub storage_secret_access_key_file: Option<PathBuf>,
    /// Largest media file, uploaded or received.
    pub media_max_bytes: usize,
    /// ClamAV daemon that checks media files, `tcp://host:port`. Unset = no check.
    pub malware_scan_url: Option<String>,
    /// File master key (KEK): 32 byte acak dalam base64. Wajib di production.
    pub master_key_file: Option<PathBuf>,
    /// Second master key while the master key is being changed: only opens what it protects,
    /// never protects anything new. See `docs/security/key-management.md`.
    pub secondary_master_key_file: Option<PathBuf>,
    /// Start even if stored encryption keys cannot be opened with the loaded master keys.
    pub allow_unreadable_keys: bool,
    /// How often the worker signs the end of the audit log. 0 = never.
    pub audit_checkpoint_interval_secs: u64,

    /// Mail server, `smtps://` or `smtp://` (STARTTLS). Unset = no email.
    pub smtp_url: Option<SecretString>,
    /// File with the password of the mail login.
    pub smtp_password_file: Option<PathBuf>,
    /// Sender of all email, for example `RustWa <wa@example.com>`.
    pub mail_from: Option<String>,
    /// Stands in for the Telegram Bot API in tests. Cannot be set from outside.
    #[serde(skip)]
    pub telegram_api_url: Option<String>,

    pub default_locale: String,
    pub default_timezone: String,
    pub default_country: Option<String>,

    /// Origin CORS yang diizinkan, dipisah koma. Kosong = hanya same-origin.
    pub cors_allowed_origins: String,
    /// Reverse proxies (CIDR or address, comma-separated) whose `X-Forwarded-For` is trusted.
    /// Empty = the header is always ignored.
    pub trusted_proxies: String,
    /// Limit how many requests callers may send. The limits below are per API process, 0 = none.
    pub rate_limit_enabled: bool,
    /// Requests per client address, counted before authentication.
    pub rate_limit_ip_per_minute: u32,
    /// Sign-in and other writes without a signed-in caller, per client address.
    pub rate_limit_public_auth_per_minute: u32,
    /// Writes per person or API key, except sending messages.
    pub rate_limit_write_per_minute: u32,
    pub rate_limit_user_per_minute: u32,
    pub rate_limit_api_key_per_minute: u32,
    /// Requests per tenant. Its API keys together get 80% of it.
    pub rate_limit_tenant_per_minute: u32,
    /// Authenticated requests of all tenants.
    pub rate_limit_instance_per_minute: u32,
    /// Messages queued per WhatsApp session. All but transactional ones get 80% of it.
    pub rate_limit_session_messages_per_minute: u32,
    /// Event streams open at the same time, per API process.
    pub events_max_streams: usize,
    pub events_max_streams_per_tenant: usize,
    /// Per person or API key.
    pub events_max_streams_per_caller: usize,
    /// How often an open event stream checks that its caller still has access.
    pub events_auth_check_secs: u64,
    /// How long events can be replayed. The worker removes older ones.
    pub events_retention_days: u32,
    pub request_timeout_secs: u64,
    pub max_body_bytes: usize,
    pub shutdown_grace_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            env: Environment::Development,
            host: "127.0.0.1".into(),
            port: 8080,
            mode: Mode::All,
            public_url: None,
            insecure_allow_http: false,
            admin_bind: None,
            admin_url: None,
            database_url: None,
            database_password_file: None,
            db_max_connections: 10,
            db_acquire_timeout_secs: 5,
            auto_migrate: true,
            log_level: "info".into(),
            log_format: None,
            metrics_enabled: true,
            docs_enabled: true,
            worker_concurrency: 8,
            worker_queues: "default".into(),
            worker_max_sessions: 500,
            provider_sandbox_enabled: None,
            webhook_allow_http: None,
            webhook_allowed_private_networks: String::new(),
            data_dir: PathBuf::from("./data"),
            storage_backend: StorageBackend::Local,
            storage_bucket: None,
            storage_endpoint: None,
            storage_region: "us-east-1".into(),
            storage_access_key_id: None,
            storage_secret_access_key_file: None,
            media_max_bytes: 16 * 1024 * 1024,
            malware_scan_url: None,
            master_key_file: None,
            secondary_master_key_file: None,
            allow_unreadable_keys: false,
            audit_checkpoint_interval_secs: 3600,
            smtp_url: None,
            smtp_password_file: None,
            mail_from: None,
            telegram_api_url: None,
            default_locale: "en".into(),
            default_timezone: "UTC".into(),
            default_country: None,
            cors_allowed_origins: String::new(),
            trusted_proxies: String::new(),
            rate_limit_enabled: true,
            rate_limit_ip_per_minute: 6000,
            rate_limit_public_auth_per_minute: 300,
            rate_limit_write_per_minute: 300,
            rate_limit_user_per_minute: 600,
            rate_limit_api_key_per_minute: 1200,
            rate_limit_tenant_per_minute: 3000,
            rate_limit_instance_per_minute: 60_000,
            rate_limit_session_messages_per_minute: 1200,
            events_max_streams: 1000,
            events_max_streams_per_tenant: 50,
            events_max_streams_per_caller: 10,
            events_auth_check_secs: 30,
            events_retention_days: 7,
            request_timeout_secs: 30,
            max_body_bytes: 1024 * 1024,
            shutdown_grace_secs: 30,
        }
    }
}

/// Override dari CLI (hanya field yang `Some` yang diterapkan).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Overrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub insecure_allow_http: Option<bool>,
}

/// Bucket for media files.
#[derive(Debug, Clone)]
pub struct S3Settings {
    pub endpoint: url::Url,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
}

/// Contents of a secret file without the line end.
fn read_secret(path: &Path, name: &str) -> Result<SecretString, ConfigError> {
    let invalid = |m: String| ConfigError::Invalid(vec![m]);
    let mut raw = std::fs::read_to_string(path)
        .map_err(|e| invalid(format!("cannot read {name} {}: {e}", path.display())))?;
    raw.truncate(raw.trim_end_matches(['\r', '\n']).len());
    if raw.is_empty() {
        return Err(invalid(format!("{name} is empty")));
    }
    Ok(raw.into())
}

/// Error konfigurasi.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config file not found: {0}")]
    FileNotFound(PathBuf),
    #[error("failed to read configuration: {0}")]
    Load(#[from] Box<figment::Error>),
    #[error("invalid configuration:\n  - {}", .0.join("\n  - "))]
    Invalid(Vec<String>),
}

impl Config {
    /// Muat dari file (opsional) + env proses + override CLI, lalu validasi.
    pub fn load(config_file: Option<PathBuf>, overrides: &Overrides) -> Result<Self, ConfigError> {
        let config_file = config_file.or_else(|| {
            std::env::var_os("RUSTWA_CONFIG_FILE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let mut figment = Figment::new();
        if let Some(path) = config_file {
            if !path.is_file() {
                return Err(ConfigError::FileNotFound(path));
            }
            figment = figment.merge(Toml::file_exact(path));
        }
        figment = figment
            .merge(
                Env::raw()
                    .only(&["DATABASE_URL"])
                    .map(|_| "database_url".into()),
            )
            .merge(Env::prefixed(ENV_PREFIX).ignore(&["CONFIG_FILE"]))
            .merge(Serialized::defaults(overrides));
        Self::from_figment(&figment)
    }

    /// Ekstrak + validasi dari `Figment` (dipakai juga oleh test).
    pub fn from_figment(figment: &Figment) -> Result<Self, ConfigError> {
        let config: Config = figment.extract().map_err(Box::new)?;
        config.validate()?;
        Ok(config)
    }

    /// Validasi semantik. Mengumpulkan semua masalah sekaligus.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems = Vec::new();

        if self.host.parse::<IpAddr>().is_err() {
            problems.push(format!(
                "RUSTWA_HOST must be an IP address (got {:?})",
                self.host
            ));
        }
        if self.port == 0 {
            problems.push("RUSTWA_PORT must be between 1 and 65535".into());
        }

        match self.public_url.as_deref().map(url::Url::parse) {
            None if self.env == Environment::Production => {
                problems.push("RUSTWA_PUBLIC_URL is required in production".into());
            }
            None => {}
            Some(Err(e)) => problems.push(format!("RUSTWA_PUBLIC_URL is not a valid URL: {e}")),
            Some(Ok(url)) => match url.scheme() {
                "https" => {}
                "http" if self.env != Environment::Production || self.insecure_allow_http => {}
                "http" => problems.push(
                    "RUSTWA_PUBLIC_URL must use https:// in production \
                     (use --insecure-allow-http only if TLS is terminated elsewhere and you accept the risk)"
                        .into(),
                ),
                other => problems.push(format!(
                    "RUSTWA_PUBLIC_URL scheme must be http or https (got {other})"
                )),
            },
        }

        self.validate_admin_listener(&mut problems);

        if let Some(db) = &self.database_url {
            let url = db.expose();
            if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
                problems.push("DATABASE_URL must start with postgres:// or postgresql://".into());
            }
        }
        self.validate_media(&mut problems);
        if self.data_dir.as_os_str().is_empty() {
            problems.push("RUSTWA_DATA_DIR must not be empty".into());
        }
        if let Some(url) = self.smtp_url.as_ref().filter(|u| !u.is_empty()) {
            let url = url.expose();
            if !(url.starts_with("smtp://") || url.starts_with("smtps://")) {
                problems.push("RUSTWA_SMTP_URL must start with smtp:// or smtps://".into());
            }
            if self.mail_from.as_deref().is_none_or(str::is_empty) {
                problems.push("RUSTWA_MAIL_FROM is required with RUSTWA_SMTP_URL".into());
            }
        }
        if self.is_production() && self.master_key_file.is_none() {
            problems.push("RUSTWA_MASTER_KEY_FILE is required in production".into());
        }
        if self.secondary_master_key_file().is_some() && self.master_key_file.is_none() {
            problems.push(
                "RUSTWA_SECONDARY_MASTER_KEY_FILE needs RUSTWA_MASTER_KEY_FILE as well".into(),
            );
        }
        if !matches!(self.audit_checkpoint_interval_secs, 0 | 60..=604_800) {
            problems.push(
                "RUSTWA_AUDIT_CHECKPOINT_INTERVAL_SECS must be 0 (off) or between 60 and 604800"
                    .into(),
            );
        }
        if !(1..=1000).contains(&self.db_max_connections) {
            problems.push("RUSTWA_DB_MAX_CONNECTIONS must be between 1 and 1000".into());
        }
        if !(1..=300).contains(&self.db_acquire_timeout_secs) {
            problems.push("RUSTWA_DB_ACQUIRE_TIMEOUT_SECS must be between 1 and 300".into());
        }
        if self.log_level.trim().is_empty() {
            problems.push("RUSTWA_LOG_LEVEL must not be empty".into());
        }
        if !(1..=1024).contains(&self.worker_concurrency) {
            problems.push("RUSTWA_WORKER_CONCURRENCY must be between 1 and 1024".into());
        }
        if !(1..=100_000).contains(&self.worker_max_sessions) {
            problems.push("RUSTWA_WORKER_MAX_SESSIONS must be between 1 and 100000".into());
        }
        let queues = self.worker_queues();
        if queues.is_empty() {
            problems.push("RUSTWA_WORKER_QUEUES must list at least one queue".into());
        }
        if queues.iter().any(|q| !is_valid_queue_name(q)) {
            problems.push("RUSTWA_WORKER_QUEUES entries must match [a-z0-9_.-]{1,64}".into());
        }
        if self.default_locale.parse::<Locale>().is_err() {
            problems.push(format!(
                "RUSTWA_DEFAULT_LOCALE must be one of: en, id (got {:?})",
                self.default_locale
            ));
        }
        for origin in self.cors_origins() {
            if origin == "*" {
                problems.push(
                    "RUSTWA_CORS_ALLOWED_ORIGINS must list explicit origins, '*' is not allowed"
                        .into(),
                );
                continue;
            }
            match url::Url::parse(&origin) {
                Ok(u)
                    if matches!(u.scheme(), "http" | "https")
                        && u.path() == "/"
                        && u.query().is_none() => {}
                _ => problems.push(format!(
                    "RUSTWA_CORS_ALLOWED_ORIGINS entry {origin:?} must be an origin like https://app.example.com"
                )),
            }
        }
        for entry in split_list(&self.trusted_proxies) {
            match parse_network(entry) {
                Some(net) if net.prefix_len() == 0 => problems.push(format!(
                    "RUSTWA_TRUSTED_PROXIES entry {entry:?} would trust every address"
                )),
                Some(_) => {}
                None => problems.push(format!(
                    "RUSTWA_TRUSTED_PROXIES entry {entry:?} must be an IP address or CIDR range"
                )),
            }
        }
        for entry in split_list(&self.webhook_allowed_private_networks) {
            match parse_network(entry) {
                Some(net) if net.prefix_len() == 0 => problems.push(format!(
                    "RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS entry {entry:?} would allow every address"
                )),
                Some(_) => {}
                None => problems.push(format!(
                    "RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS entry {entry:?} must be an IP address or CIDR range"
                )),
            }
        }
        if !(1..=100_000).contains(&self.events_max_streams) {
            problems.push("RUSTWA_EVENTS_MAX_STREAMS must be between 1 and 100000".into());
        }
        if !(1..=100_000).contains(&self.events_max_streams_per_tenant) {
            problems
                .push("RUSTWA_EVENTS_MAX_STREAMS_PER_TENANT must be between 1 and 100000".into());
        }
        if !(1..=100_000).contains(&self.events_max_streams_per_caller) {
            problems
                .push("RUSTWA_EVENTS_MAX_STREAMS_PER_CALLER must be between 1 and 100000".into());
        }
        if !(1..=300).contains(&self.events_auth_check_secs) {
            problems.push("RUSTWA_EVENTS_AUTH_CHECK_SECS must be between 1 and 300".into());
        }
        if !(1..=365).contains(&self.events_retention_days) {
            problems.push("RUSTWA_EVENTS_RETENTION_DAYS must be between 1 and 365".into());
        }
        if !(1..=3600).contains(&self.request_timeout_secs) {
            problems.push("RUSTWA_REQUEST_TIMEOUT_SECS must be between 1 and 3600".into());
        }
        if !(1024..=100 * 1024 * 1024).contains(&self.max_body_bytes) {
            problems.push("RUSTWA_MAX_BODY_BYTES must be between 1024 and 104857600".into());
        }
        if !(1..=600).contains(&self.shutdown_grace_secs) {
            problems.push("RUSTWA_SHUTDOWN_GRACE_SECS must be between 1 and 600".into());
        }

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }

    fn validate_media(&self, problems: &mut Vec<String>) {
        if !(64 * 1024..=100 * 1024 * 1024).contains(&self.media_max_bytes) {
            problems.push("RUSTWA_MEDIA_MAX_BYTES must be between 65536 and 104857600".into());
        }
        if non_empty(&self.malware_scan_url).is_some() && self.malware_scan_address().is_none() {
            problems.push("RUSTWA_MALWARE_SCAN_URL must look like tcp://clamav:3310".into());
        }
        if self.storage_backend != StorageBackend::S3 {
            return;
        }
        let is_plain = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
        };
        match non_empty(&self.storage_bucket) {
            None => problems
                .push("RUSTWA_STORAGE_BUCKET is required when RUSTWA_STORAGE_BACKEND=s3".into()),
            // It becomes part of the path.
            Some(bucket) if !is_plain(bucket) || bucket.starts_with('.') => problems.push(
                "RUSTWA_STORAGE_BUCKET may contain lowercase letters, digits, dots and hyphens"
                    .into(),
            ),
            Some(_) => {}
        }
        if !is_plain(&self.storage_region) {
            problems.push("RUSTWA_STORAGE_REGION is not a region like us-east-1".into());
        }
        if self.storage_endpoint_url().is_none() {
            problems.push(
                "RUSTWA_STORAGE_ENDPOINT must be an origin like https://s3.example.com".into(),
            );
        }
        if non_empty(&self.storage_access_key_id).is_none()
            || self.storage_secret_access_key_file.is_none()
        {
            problems.push(
                "RUSTWA_STORAGE_ACCESS_KEY_ID and RUSTWA_STORAGE_SECRET_ACCESS_KEY_FILE are \
                 required when RUSTWA_STORAGE_BACKEND=s3"
                    .into(),
            );
        }
    }

    fn storage_endpoint_url(&self) -> Option<url::Url> {
        let default = format!("https://s3.{}.amazonaws.com", self.storage_region);
        let raw = non_empty(&self.storage_endpoint).unwrap_or(&default);
        url::Url::parse(raw).ok().filter(|u| {
            matches!(u.scheme(), "http" | "https")
                && u.has_host()
                && u.path() == "/"
                && u.query().is_none()
                && u.username().is_empty()
                && u.password().is_none()
        })
    }

    /// Settings of the bucket for media files.
    pub fn s3_settings(&self) -> Result<S3Settings, ConfigError> {
        let missing = |name: &str| ConfigError::Invalid(vec![format!("{name} is not usable")]);
        let path = self
            .storage_secret_access_key_file
            .as_ref()
            .ok_or_else(|| missing("RUSTWA_STORAGE_SECRET_ACCESS_KEY_FILE"))?;
        Ok(S3Settings {
            endpoint: self
                .storage_endpoint_url()
                .ok_or_else(|| missing("RUSTWA_STORAGE_ENDPOINT"))?,
            bucket: non_empty(&self.storage_bucket)
                .ok_or_else(|| missing("RUSTWA_STORAGE_BUCKET"))?
                .to_owned(),
            region: self.storage_region.clone(),
            access_key_id: non_empty(&self.storage_access_key_id)
                .ok_or_else(|| missing("RUSTWA_STORAGE_ACCESS_KEY_ID"))?
                .to_owned(),
            secret_access_key: read_secret(path, "RUSTWA_STORAGE_SECRET_ACCESS_KEY_FILE")?,
        })
    }

    /// Host and port of the malware scanner.
    pub fn malware_scan_address(&self) -> Option<String> {
        let url = url::Url::parse(non_empty(&self.malware_scan_url)?).ok()?;
        if url.scheme() != "tcp" || !matches!(url.path(), "" | "/") {
            return None;
        }
        Some(format!("{}:{}", url.host_str()?, url.port()?))
    }

    fn validate_admin_listener(&self, problems: &mut Vec<String>) {
        let admin_url = non_empty(&self.admin_url);
        let Some(bind) = non_empty(&self.admin_bind) else {
            if admin_url.is_some() {
                problems.push("RUSTWA_ADMIN_URL needs RUSTWA_ADMIN_BIND".into());
            }
            return;
        };
        match bind.parse::<SocketAddr>() {
            Ok(admin) if admin.port() != 0 => {
                let public = self.bind_addr();
                let same_ip = admin.ip() == public.ip()
                    || admin.ip().is_unspecified()
                    || public.ip().is_unspecified();
                if admin.port() == public.port() && same_ip {
                    problems.push(format!(
                        "RUSTWA_ADMIN_BIND {admin} overlaps the public listener {public}"
                    ));
                }
            }
            _ => problems.push(format!(
                "RUSTWA_ADMIN_BIND must be an address and port like 127.0.0.1:8081 (got {bind:?})"
            )),
        }

        // The admin panel opens only after signing in with a passkey. Browsers offer one only on
        // its own host name or a subdomain of it, over HTTPS or on localhost.
        let site = self.site_url();
        if self.mode.runs_api() && !supports_passkeys(&site) {
            problems.push(
                "RUSTWA_ADMIN_BIND needs a RUSTWA_PUBLIC_URL where passkeys work: https:// with a \
                 host name, or http://localhost"
                    .into(),
            );
        }
        let Some(raw) = admin_url else { return };
        let url = match url::Url::parse(raw) {
            Ok(u)
                if matches!(u.scheme(), "http" | "https")
                    && u.path() == "/"
                    && u.query().is_none()
                    && u.fragment().is_none()
                    && u.username().is_empty()
                    && u.password().is_none() =>
            {
                u
            }
            _ => {
                problems.push(
                    "RUSTWA_ADMIN_URL must be an origin like https://admin.wa.example.com".into(),
                );
                return;
            }
        };
        let (host, site_host) = (
            url.host_str().unwrap_or_default(),
            site.host_str().unwrap_or_default(),
        );
        if host != site_host && !host.ends_with(&format!(".{site_host}")) {
            problems.push(format!(
                "RUSTWA_ADMIN_URL must use the host of RUSTWA_PUBLIC_URL or a subdomain of it, \
                 because passkeys are bound to {site_host}"
            ));
        }
        // Session cookies carry `Secure` when the public URL is HTTPS.
        if url.scheme() != "https" && site.scheme() == "https" {
            problems.push("RUSTWA_ADMIN_URL must use https:// when RUSTWA_PUBLIC_URL does".into());
        } else if !supports_passkeys(&url) {
            problems.push("RUSTWA_ADMIN_URL must use https://, or http://localhost".into());
        }
    }

    /// Peringatan non-fatal yang sebaiknya dicatat saat startup.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.insecure_allow_http
            && self
                .public_url
                .as_deref()
                .is_some_and(|u| u.starts_with("http://"))
        {
            out.push(
                "running with --insecure-allow-http: public URL is not HTTPS; credentials may be exposed in transit"
                    .into(),
            );
        }
        if self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified())
        {
            out.push(format!(
                "listening on all interfaces ({}); make sure a firewall/reverse proxy protects this port",
                self.host
            ));
        }
        if let Some(admin) = self.admin_bind_addr() {
            if admin.ip().is_unspecified() {
                out.push(format!(
                    "the admin listener accepts connections on all interfaces ({admin}); restrict it to a private network"
                ));
            }
            if self.is_production() && self.mode.runs_api() && self.admin_url().is_none() {
                out.push(
                    "RUSTWA_ADMIN_URL is not set: signing in on the admin listener works only at the address in RUSTWA_PUBLIC_URL"
                        .into(),
                );
            }
        }
        if self.is_production() && self.mode.runs_api() && !self.rate_limit_enabled {
            out.push("RUSTWA_RATE_LIMIT_ENABLED=false: API requests are not rate limited".into());
        }
        if self.is_production()
            && self.storage_backend == StorageBackend::S3
            && self
                .storage_endpoint
                .as_deref()
                .is_some_and(|u| u.starts_with("http://"))
        {
            out.push("RUSTWA_STORAGE_ENDPOINT is not HTTPS: media files travel unencrypted".into());
        }
        if self.env != Environment::Production && self.public_url.is_none() {
            out.push("RUSTWA_PUBLIC_URL is not set (fine for local development)".into());
        }
        out
    }

    /// URL database efektif (wajib untuk perintah yang memakai DB). Bila
    /// `RUSTWA_DATABASE_PASSWORD_FILE` diatur, password dibaca dari file dan disisipkan
    /// ke URL (URL tidak boleh sudah memuat password).
    pub fn require_database_url(&self) -> Result<SecretString, ConfigError> {
        let invalid = |m: String| ConfigError::Invalid(vec![m]);
        let base = self
            .database_url
            .as_ref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("DATABASE_URL is required".into()))?;
        let Some(path) = &self.database_password_file else {
            return Ok(base.clone());
        };
        let password = std::fs::read_to_string(path).map_err(|e| {
            invalid(format!(
                "cannot read RUSTWA_DATABASE_PASSWORD_FILE {}: {e}",
                path.display()
            ))
        })?;
        let password = password.trim_end_matches(['\r', '\n']);
        if password.is_empty() {
            return Err(invalid("RUSTWA_DATABASE_PASSWORD_FILE is empty".into()));
        }
        let mut url = url::Url::parse(base.expose())
            .map_err(|_| invalid("DATABASE_URL is not a valid URL".into()))?;
        if url.password().is_some() {
            return Err(invalid(
                "DATABASE_URL already contains a password; remove it or unset RUSTWA_DATABASE_PASSWORD_FILE"
                    .into(),
            ));
        }
        if url.username().is_empty() {
            return Err(invalid(
                "DATABASE_URL must contain a username when RUSTWA_DATABASE_PASSWORD_FILE is used"
                    .into(),
            ));
        }
        url.set_password(Some(password))
            .map_err(|()| invalid("cannot set password on DATABASE_URL".into()))?;
        Ok(SecretString::new(String::from(url)))
    }

    /// Whether a mail server is configured.
    pub fn mail_enabled(&self) -> bool {
        self.smtp_url.as_ref().is_some_and(|u| !u.is_empty())
    }

    /// Password from `RUSTWA_SMTP_PASSWORD_FILE`.
    pub fn smtp_password(&self) -> Result<Option<SecretString>, ConfigError> {
        let Some(path) = &self.smtp_password_file else {
            return Ok(None);
        };
        read_secret(path, "RUSTWA_SMTP_PASSWORD_FILE").map(Some)
    }

    /// Validasi file secret (dibaca dari disk) - dipanggil saat startup `serve`.
    /// Mengembalikan peringatan non-fatal (mis. izin file terlalu longgar).
    pub fn validate_secret_files(&self) -> Result<Vec<String>, ConfigError> {
        let mut warnings = Vec::new();
        if let Some(path) = &self.master_key_file {
            warnings
                .extend(check_master_key_file(path).map_err(|m| ConfigError::Invalid(vec![m]))?);
        }
        if let Some(path) = self.secondary_master_key_file() {
            warnings.extend(
                check_key_file(path, "RUSTWA_SECONDARY_MASTER_KEY_FILE")
                    .map_err(|m| ConfigError::Invalid(vec![m]))?,
            );
        }
        if let Some(path) = &self.database_password_file {
            warnings.extend(
                check_permissions(path, "RUSTWA_DATABASE_PASSWORD_FILE")
                    .map_err(|m| ConfigError::Invalid(vec![m]))?,
            );
        }
        if let Some(path) = &self.smtp_password_file {
            warnings.extend(
                check_permissions(path, "RUSTWA_SMTP_PASSWORD_FILE")
                    .map_err(|m| ConfigError::Invalid(vec![m]))?,
            );
        }
        if let Some(path) = &self.storage_secret_access_key_file {
            warnings.extend(
                check_permissions(path, "RUSTWA_STORAGE_SECRET_ACCESS_KEY_FILE")
                    .map_err(|m| ConfigError::Invalid(vec![m]))?,
            );
        }
        Ok(warnings)
    }

    /// The secondary master key file; an empty value, as Compose passes it, means "not set".
    pub fn secondary_master_key_file(&self) -> Option<&Path> {
        self.secondary_master_key_file
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
    }

    /// All configured master key files, the current one first. Use every one of them to check
    /// audit checkpoints.
    pub fn master_key_files(&self) -> Vec<&Path> {
        self.master_key_file
            .as_deref()
            .into_iter()
            .chain(self.secondary_master_key_file())
            .collect()
    }

    /// `None` = no scheduled audit checkpoints.
    pub fn audit_checkpoint_interval(&self) -> Option<Duration> {
        (self.audit_checkpoint_interval_secs > 0)
            .then(|| Duration::from_secs(self.audit_checkpoint_interval_secs))
    }

    pub fn sandbox_enabled(&self) -> bool {
        self.provider_sandbox_enabled
            .unwrap_or(!self.is_production())
    }

    pub fn webhook_http_allowed(&self) -> bool {
        self.webhook_allow_http.unwrap_or(!self.is_production())
    }

    /// Networks that webhooks may reach although they are not public.
    pub fn webhook_allowed_networks(&self) -> Vec<IpNet> {
        split_list(&self.webhook_allowed_private_networks)
            .filter_map(parse_network)
            .collect()
    }

    pub fn is_production(&self) -> bool {
        self.env == Environment::Production
    }

    /// Alamat bind. Hanya valid setelah [`Config::validate`] lolos.
    pub fn bind_addr(&self) -> SocketAddr {
        let ip = self
            .host
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        SocketAddr::new(ip, self.port)
    }

    /// Address of the separate admin listener, if there is one.
    pub fn admin_bind_addr(&self) -> Option<SocketAddr> {
        non_empty(&self.admin_bind)?.parse().ok()
    }

    /// Address people open to reach the admin listener, when it differs from [`Self::site_url`].
    pub fn admin_url(&self) -> Option<url::Url> {
        url::Url::parse(non_empty(&self.admin_url)?).ok()
    }

    /// Format log efektif: JSON di production, pretty di lainnya (kecuali diatur eksplisit).
    pub fn effective_log_format(&self) -> LogFormat {
        self.log_format.unwrap_or(if self.is_production() {
            LogFormat::Json
        } else {
            LogFormat::Pretty
        })
    }

    pub fn default_locale(&self) -> Locale {
        self.default_locale.parse().unwrap_or_default()
    }

    /// Apakah URL publik memakai HTTPS (untuk HSTS & cookie `Secure`).
    pub fn public_url_is_https(&self) -> bool {
        self.public_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://"))
    }

    /// Address of the dashboard as people type it. Without `RUSTWA_PUBLIC_URL` (development only)
    /// that is this machine.
    pub fn site_url(&self) -> url::Url {
        self.public_url
            .as_deref()
            .and_then(|u| url::Url::parse(u).ok())
            .unwrap_or_else(|| {
                let mut url = url::Url::parse("http://localhost").expect("constant URL is valid");
                // Fails only for URLs without a host.
                let _ = url.set_port(Some(self.port));
                url
            })
    }

    pub fn cors_origins(&self) -> Vec<String> {
        split_list(&self.cors_allowed_origins)
            .map(|s| s.trim_end_matches('/').to_owned())
            .collect()
    }

    /// Networks of trusted reverse proxies.
    pub fn trusted_proxies(&self) -> Vec<IpNet> {
        split_list(&self.trusted_proxies)
            .filter_map(parse_network)
            .collect()
    }

    pub fn worker_queues(&self) -> Vec<String> {
        split_list(&self.worker_queues).map(str::to_owned).collect()
    }

    pub fn events_auth_check(&self) -> Duration {
        Duration::from_secs(self.events_auth_check_secs)
    }

    pub fn events_retention(&self) -> Duration {
        Duration::from_secs(u64::from(self.events_retention_days) * 24 * 3600)
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    pub fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }

    pub fn db_acquire_timeout(&self) -> Duration {
        Duration::from_secs(self.db_acquire_timeout_secs)
    }
}

/// Validasi file master key: base64 (standar) yang ter-decode menjadi tepat 32 byte.
pub fn check_master_key_file(path: &Path) -> Result<Vec<String>, String> {
    check_key_file(path, "RUSTWA_MASTER_KEY_FILE")
}

fn check_key_file(path: &Path, name: &str) -> Result<Vec<String>, String> {
    use base64::Engine as _;
    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {name} {}: {e}", path.display()))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(content.trim())
        .map_err(|_| {
            format!("{name} must contain base64 (generate with: openssl rand -base64 32)")
        })?;
    if decoded.len() != 32 {
        return Err(format!(
            "{name} must decode to exactly 32 bytes (got {})",
            decoded.len()
        ));
    }
    check_permissions(path, name)
}

/// Cek izin file secret (Unix). World-writable = error; dapat dibaca grup/lainnya = peringatan
/// (Docker Compose non-swarm butuh 0644 agar UID container bisa membaca bind mount).
#[cfg(unix)]
fn check_permissions(path: &std::path::Path, name: &str) -> Result<Vec<String>, String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat {name} {}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o002 != 0 {
        return Err(format!(
            "{name} {} must not be world-writable",
            path.display()
        ));
    }
    if mode & 0o077 != 0 {
        return Ok(vec![format!(
            "{name} {} is readable by group/others (mode {:o}); prefer 0400/0600",
            path.display(),
            mode & 0o777
        )]);
    }
    Ok(Vec::new())
}

#[cfg(not(unix))]
fn check_permissions(_path: &std::path::Path, _name: &str) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

/// Parse `10.0.0.0/8` or a single address.
pub fn parse_network(s: &str) -> Option<IpNet> {
    s.parse::<IpNet>()
        .ok()
        .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))
}

/// An empty variable, as Compose passes it, means "not set".
fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// Whether browsers offer passkeys at this address.
fn supports_passkeys(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(host)) => {
            url.scheme() == "https" || host == "localhost" || host.ends_with(".localhost")
        }
        _ => false,
    }
}

fn split_list(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Nama antrian valid: `[a-z0-9_.-]{1,64}`.
pub fn is_valid_queue_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

#[cfg(test)]
// `figment::Jail` memakai `figment::Error` (besar) sebagai tipe error closure.
#[allow(clippy::result_large_err)]
mod tests {
    use super::*;
    use figment::Jail;

    fn load_in_jail() -> Result<Config, ConfigError> {
        Config::load(None, &Overrides::default())
    }

    fn problems(err: ConfigError) -> Vec<String> {
        match err {
            ConfigError::Invalid(p) => p,
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn defaults_are_secure_and_valid() {
        let c = Config::default();
        c.validate().unwrap();
        assert_eq!(c.host, "127.0.0.1");
        assert_eq!(c.port, 8080);
        assert_eq!(c.mode, Mode::All);
        assert_eq!(c.bind_addr().to_string(), "127.0.0.1:8080");
        assert_eq!(c.effective_log_format(), LogFormat::Pretty);
    }

    #[test]
    fn loads_from_env() {
        Jail::expect_with(|jail| {
            jail.set_env("RUSTWA_PORT", "9090");
            jail.set_env("RUSTWA_MODE", "worker");
            jail.set_env("RUSTWA_METRICS_ENABLED", "false");
            jail.set_env("RUSTWA_WORKER_CONCURRENCY", "3");
            jail.set_env("DATABASE_URL", "postgres://u:hunter2@localhost/db");
            let c = load_in_jail().unwrap();
            assert_eq!(c.port, 9090);
            assert_eq!(c.mode, Mode::Worker);
            assert!(!c.metrics_enabled);
            assert_eq!(c.worker_concurrency, 3);
            assert_eq!(
                c.require_database_url().unwrap().expose(),
                "postgres://u:hunter2@localhost/db"
            );
            // Debug tidak membocorkan password.
            assert!(!format!("{c:?}").contains("hunter2"));
            Ok(())
        });
    }

    #[test]
    fn file_then_env_then_overrides() {
        Jail::expect_with(|jail| {
            jail.create_file(
                "rustwa.toml",
                "port = 7000\nhost = \"0.0.0.0\"\nlog_level = \"debug\"",
            )?;
            jail.set_env("RUSTWA_PORT", "7001");
            let overrides = Overrides {
                mode: Some(Mode::Api),
                ..Default::default()
            };
            let c = Config::load(Some("rustwa.toml".into()), &overrides).unwrap();
            assert_eq!(c.port, 7001);
            assert_eq!(c.host, "0.0.0.0");
            assert_eq!(c.log_level, "debug");
            assert_eq!(c.mode, Mode::Api);
            assert!(c.warnings().iter().any(|w| w.contains("all interfaces")));
            Ok(())
        });
    }

    #[test]
    fn webhooks_reach_only_public_https_endpoints_unless_told_otherwise() {
        let mut c = Config::default();
        assert!(c.webhook_http_allowed() && c.webhook_allowed_networks().is_empty());
        c.env = Environment::Production;
        assert!(!c.webhook_http_allowed());
        c.webhook_allow_http = Some(true);
        assert!(c.webhook_http_allowed());

        c.env = Environment::Development;
        c.webhook_allowed_private_networks = "10.1.0.0/16, 192.168.1.5".into();
        c.validate().unwrap();
        assert_eq!(c.webhook_allowed_networks().len(), 2);
        for bad in ["0.0.0.0/0", "::/0", "internal"] {
            c.webhook_allowed_private_networks = bad.into();
            let p = problems(c.validate().unwrap_err());
            assert!(
                p[0].contains("RUSTWA_WEBHOOK_ALLOWED_PRIVATE_NETWORKS"),
                "{p:?}"
            );
        }
    }

    #[test]
    fn missing_config_file_is_error() {
        Jail::expect_with(|_| {
            let err = Config::load(Some("missing.toml".into()), &Overrides::default()).unwrap_err();
            assert!(matches!(err, ConfigError::FileNotFound(_)));
            Ok(())
        });
    }

    #[test]
    fn production_requires_https_public_url() {
        Jail::expect_with(|jail| {
            jail.set_env("RUSTWA_ENV", "production");
            let p = problems(load_in_jail().unwrap_err());
            assert!(
                p.iter()
                    .any(|m| m.contains("RUSTWA_PUBLIC_URL is required in production"))
            );
            assert!(
                p.iter()
                    .any(|m| m.contains("RUSTWA_MASTER_KEY_FILE is required"))
            );
            jail.set_env("RUSTWA_MASTER_KEY_FILE", "/run/secrets/master_key");

            jail.set_env("RUSTWA_PUBLIC_URL", "http://wa.example.com");
            let p = problems(load_in_jail().unwrap_err());
            assert!(p.iter().any(|m| m.contains("must use https://")));

            // Flag eksplisit mengizinkan, dengan peringatan.
            let overrides = Overrides {
                insecure_allow_http: Some(true),
                ..Default::default()
            };
            let c = Config::load(None, &overrides).unwrap();
            assert!(c.warnings().iter().any(|w| w.contains("insecure")));
            assert_eq!(c.effective_log_format(), LogFormat::Json);

            jail.set_env("RUSTWA_PUBLIC_URL", "https://wa.example.com");
            let c = load_in_jail().unwrap();
            assert!(c.public_url_is_https());
            Ok(())
        });
    }

    #[test]
    fn collects_multiple_problems() {
        Jail::expect_with(|jail| {
            jail.set_env("RUSTWA_HOST", "not-an-ip");
            jail.set_env("RUSTWA_WORKER_CONCURRENCY", "0");
            jail.set_env("RUSTWA_DEFAULT_LOCALE", "fr");
            jail.set_env(
                "RUSTWA_CORS_ALLOWED_ORIGINS",
                "*, https://ok.example.com, ftp://x/y",
            );
            jail.set_env("DATABASE_URL", "mysql://x");
            let p = problems(load_in_jail().unwrap_err());
            assert!(p.iter().any(|m| m.contains("RUSTWA_HOST")));
            assert!(p.iter().any(|m| m.contains("RUSTWA_WORKER_CONCURRENCY")));
            assert!(p.iter().any(|m| m.contains("RUSTWA_DEFAULT_LOCALE")));
            assert!(p.iter().any(|m| m.contains("'*'")));
            assert!(p.iter().any(|m| m.contains("ftp://x/y")));
            assert!(p.iter().any(|m| m.contains("DATABASE_URL")));
            Ok(())
        });
    }

    #[test]
    fn rate_limits() {
        Jail::expect_with(|jail| {
            let c = load_in_jail().unwrap();
            assert!(c.rate_limit_enabled);
            jail.set_env("RUSTWA_RATE_LIMIT_ENABLED", "false");
            jail.set_env("RUSTWA_RATE_LIMIT_SESSION_MESSAGES_PER_MINUTE", "0");
            let mut c = load_in_jail().unwrap();
            assert!(!c.rate_limit_enabled);
            assert_eq!(c.rate_limit_session_messages_per_minute, 0);
            c.env = Environment::Production;
            assert!(c.warnings().iter().any(|w| w.contains("RATE_LIMIT")));
            jail.set_env("RUSTWA_RATE_LIMIT_IP_PER_MINUTE", "-1");
            assert!(matches!(load_in_jail().unwrap_err(), ConfigError::Load(_)));
            Ok(())
        });
    }

    #[test]
    fn invalid_type_is_load_error() {
        Jail::expect_with(|jail| {
            jail.set_env("RUSTWA_PORT", "eighty");
            assert!(matches!(load_in_jail().unwrap_err(), ConfigError::Load(_)));
            Ok(())
        });
    }

    #[test]
    fn mail_settings() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("smtp");
        let mut c = Config::default();
        assert!(!c.mail_enabled());
        // An empty variable, as Compose passes it, means "not set".
        c.smtp_url = Some("".into());
        c.validate().unwrap();
        assert!(!c.mail_enabled());
        c.smtp_url = Some("http://mail".into());
        assert_eq!(problems(c.validate().unwrap_err()).len(), 2);
        c.smtp_url = Some("smtps://u@mail.example.com".into());
        c.mail_from = Some("wa@example.com".into());
        c.smtp_password_file = Some(file.clone());
        c.validate().unwrap();
        assert!(c.mail_enabled());
        assert!(c.smtp_password().is_err());
        std::fs::write(&file, "s3 cret\n").unwrap();
        assert_eq!(c.smtp_password().unwrap().unwrap().expose(), "s3 cret");
    }

    #[test]
    fn list_helpers() {
        let c = Config {
            cors_allowed_origins: " https://a.example.com/ ,https://b.example.com,, ".into(),
            worker_queues: "default, messages".into(),
            ..Config::default()
        };
        assert_eq!(
            c.cors_origins(),
            vec!["https://a.example.com", "https://b.example.com"]
        );
        assert_eq!(c.worker_queues(), vec!["default", "messages"]);
        assert!(is_valid_queue_name("messages.otp"));
        assert!(!is_valid_queue_name("Bad Queue"));
    }

    #[test]
    fn database_password_file_is_injected() {
        let dir = tempfile::tempdir().unwrap();
        let pw = dir.path().join("pw");
        std::fs::write(&pw, "p@ss word/x\n").unwrap();
        let mut c = Config {
            database_url: Some("postgres://rustwa_app@db:5432/rustwa".into()),
            database_password_file: Some(pw.clone()),
            ..Config::default()
        };
        let url = c.require_database_url().unwrap();
        assert_eq!(
            url.expose(),
            "postgres://rustwa_app:p%40ss%20word%2Fx@db:5432/rustwa" // gitleaks:allow (test fixture)
        );

        c.database_url = Some("postgres://u:already@db/rustwa".into()); // gitleaks:allow (test fixture)
        assert!(c.require_database_url().is_err());
        c.database_url = Some("postgres://db/rustwa".into());
        assert!(c.require_database_url().is_err());
        c.database_password_file = Some(dir.path().join("missing"));
        assert!(c.require_database_url().is_err());
        c.database_password_file = None;
        assert_eq!(
            c.require_database_url().unwrap().expose(),
            "postgres://db/rustwa"
        );
        c.database_url = None;
        assert!(c.require_database_url().is_err());
    }

    #[test]
    fn master_key_file_validation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("master_key");
        // 32 byte nol dalam base64.
        std::fs::write(&key, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_master_key_file(&key).unwrap().is_empty());

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(check_master_key_file(&key).unwrap().len(), 1);

        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(check_master_key_file(&key).is_err());

        std::fs::write(&key, "c2hvcnQ=").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            check_master_key_file(&key)
                .unwrap_err()
                .contains("32 bytes")
        );
        std::fs::write(&key, "not base64 !!!").unwrap();
        assert!(check_master_key_file(&key).is_err());
        assert!(check_master_key_file(&dir.path().join("nope")).is_err());

        let c = Config {
            master_key_file: Some(dir.path().join("nope")),
            ..Config::default()
        };
        assert!(c.validate_secret_files().is_err());
    }

    #[test]
    fn secondary_master_key_and_checkpoint_interval() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Config {
            secondary_master_key_file: Some(PathBuf::new()),
            ..Config::default()
        };
        c.validate().unwrap();
        assert!(c.master_key_files().is_empty());
        c.secondary_master_key_file = Some(dir.path().join("old"));
        assert!(c.validate().is_err(), "secondary without a master key");
        c.master_key_file = Some(dir.path().join("new"));
        c.validate().unwrap();
        assert_eq!(
            c.master_key_files(),
            [dir.path().join("new"), dir.path().join("old")]
        );
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        std::fs::write(dir.path().join("new"), key).unwrap();
        let error = c.validate_secret_files().unwrap_err().to_string();
        assert!(
            error.contains("RUSTWA_SECONDARY_MASTER_KEY_FILE"),
            "{error}"
        );
        std::fs::write(dir.path().join("old"), key).unwrap();
        c.validate_secret_files().unwrap();

        for (secs, ok) in [(0, true), (59, false), (60, true), (604_801, false)] {
            c.audit_checkpoint_interval_secs = secs;
            assert_eq!(c.validate().is_ok(), ok, "{secs}");
            assert_eq!(c.audit_checkpoint_interval().is_none(), secs == 0);
        }
    }

    #[test]
    fn media_settings_are_checked() {
        let ok = |change: fn(&mut Config)| {
            let mut c = Config {
                storage_backend: StorageBackend::S3,
                storage_bucket: Some("media".into()),
                storage_access_key_id: Some("id".into()),
                storage_secret_access_key_file: Some("/run/secrets/s3".into()),
                ..Config::default()
            };
            change(&mut c);
            c.validate().is_ok()
        };
        assert!(ok(|_| ()));
        assert!(ok(|c| c.storage_endpoint = Some("http://minio:9000".into())));
        assert!(!ok(
            |c| c.storage_endpoint = Some("https://s3.example.com/x".into())
        ));
        assert!(!ok(
            |c| c.storage_endpoint = Some("https://a:b@s3.example.com".into())
        ));
        assert!(!ok(|c| c.storage_bucket = Some("../etc".into())));
        assert!(!ok(|c| c.media_max_bytes = 1));
        assert!(!ok(|c| c.malware_scan_url = Some("http://clamav".into())));
        assert!(ok(|c| c.malware_scan_url = Some("tcp://clamav:3310".into())));
        assert!(ok(|c| c.malware_scan_url = Some(String::new())));
    }

    #[test]
    fn storage_backend_s3_requires_bucket() {
        Jail::expect_with(|jail| {
            jail.set_env("RUSTWA_STORAGE_BACKEND", "s3");
            let p = problems(load_in_jail().unwrap_err());
            assert!(p.iter().any(|m| m.contains("RUSTWA_STORAGE_BUCKET")));
            jail.set_env("RUSTWA_STORAGE_BUCKET", "media");
            let p = problems(load_in_jail().unwrap_err());
            assert!(p.iter().any(|m| m.contains("RUSTWA_STORAGE_ACCESS_KEY_ID")));
            jail.set_env("RUSTWA_STORAGE_ACCESS_KEY_ID", "rustwa");
            jail.set_env("RUSTWA_STORAGE_SECRET_ACCESS_KEY_FILE", "/run/secrets/s3");
            jail.set_env("RUSTWA_DATA_DIR", "/var/lib/rustwa");
            let c = load_in_jail().unwrap();
            assert_eq!(c.storage_backend, StorageBackend::S3);
            assert_eq!(c.data_dir, PathBuf::from("/var/lib/rustwa"));
            Ok(())
        });
    }

    #[test]
    fn serialized_config_redacts_secrets() {
        let c = Config {
            database_url: Some("postgres://u:topsecret@h/db".into()),
            ..Config::default()
        };
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("topsecret"));
    }

    fn admin_config(public: &str, bind: &str, admin: &str) -> Config {
        Config {
            public_url: Some(public.into()),
            admin_bind: Some(bind.into()),
            admin_url: Some(admin.into()),
            ..Config::default()
        }
    }

    #[test]
    fn admin_listener_accepts_addresses_where_passkeys_work() {
        let site = "https://wa.example.com";
        for (public, admin) in [
            (site, ""),
            (site, "https://wa.example.com:8443"),
            (site, "https://admin.wa.example.com/"),
            ("http://localhost:8080", "http://localhost:8081"),
        ] {
            let c = admin_config(public, "127.0.0.1:8081", admin);
            c.validate().unwrap();
            assert_eq!(c.admin_bind_addr().unwrap().port(), 8081);
            assert_eq!(c.admin_url().is_some(), !admin.is_empty());
        }
        // Empty variables mean "no admin listener".
        let c = admin_config(site, "", "");
        c.validate().unwrap();
        assert!(c.admin_bind_addr().is_none() && c.admin_url().is_none());
    }

    #[test]
    fn admin_listener_rejects_what_cannot_work() {
        let site = "https://wa.example.com";
        let bind = "127.0.0.1:8081";
        for (public, bind, admin, expected) in [
            (
                site,
                "",
                "https://wa.example.com",
                "needs RUSTWA_ADMIN_BIND",
            ),
            (site, "8081", "", "address and port"),
            (site, "localhost:8081", "", "address and port"),
            (site, "127.0.0.1:0", "", "address and port"),
            (site, "127.0.0.1:8080", "", "overlaps"),
            (site, "0.0.0.0:8080", "", "overlaps"),
            (site, bind, "https://admin.example.com", "subdomain"),
            (site, bind, "https://evilwa.example.com", "subdomain"),
            (site, bind, "http://localhost:8081", "subdomain"),
            (site, bind, "http://admin.wa.example.com", "https://"),
            (site, bind, "https://wa.example.com/admin", "origin"),
            (site, bind, "https://u@wa.example.com", "origin"),
            (site, bind, "ftp://wa.example.com", "origin"),
            ("http://192.168.1.5:8080", bind, "", "passkeys work"),
            ("https://192.168.1.5", bind, "", "passkeys work"),
            ("http://wa.example.com", bind, "", "passkeys work"),
        ] {
            let p = problems(admin_config(public, bind, admin).validate().unwrap_err());
            assert!(
                p.iter().any(|m| m.contains(expected)),
                "{public} {bind} {admin}: {p:?}"
            );
        }
        // A worker shows no dashboard; there the listener carries only metrics.
        let mut worker = admin_config("https://192.168.1.5", bind, "");
        worker.mode = Mode::Worker;
        worker.validate().unwrap();
    }

    #[test]
    fn admin_listener_warnings() {
        let mut c = admin_config("https://wa.example.com", "0.0.0.0:8081", "");
        c.env = Environment::Production;
        let w = c.warnings().join("\n");
        assert!(
            w.contains("private network") && w.contains("RUSTWA_ADMIN_URL"),
            "{w}"
        );
        c.admin_bind = Some("127.0.0.1:8081".into());
        c.admin_url = Some("https://admin.wa.example.com".into());
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn trusted_proxies_are_validated() {
        let config = |list: &str| Config {
            trusted_proxies: list.into(),
            ..Config::default()
        };
        let ok = config("10.0.0.0/8, 127.0.0.1,::1");
        ok.validate().unwrap();
        assert_eq!(ok.trusted_proxies().len(), 3);
        assert!(config("").trusted_proxies().is_empty());
        for bad in ["proxy.local", "10.0.0.0/33", "0.0.0.0/0", "::/0"] {
            assert!(config(bad).validate().is_err(), "{bad}");
        }
    }
}
