//! Observability: logging terstruktur (`tracing`) dan metrics Prometheus.

use std::io::IsTerminal;
use std::sync::OnceLock;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::FmtSpan;

/// Format output log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogOutput {
    /// JSON terstruktur (produksi).
    Json,
    /// Mudah dibaca manusia (development).
    Pretty,
}

/// Error inisialisasi observability.
#[derive(Debug, thiserror::Error)]
pub enum ObservabilityError {
    #[error("invalid log level/filter {filter:?}: {source}")]
    InvalidFilter {
        filter: String,
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },
    #[error("failed to install tracing subscriber: {0}")]
    Subscriber(String),
    #[error("failed to install metrics recorder: {0}")]
    Metrics(String),
}

/// Membangun filter log. `level` boleh berupa level sederhana (`info`) atau direktif lengkap
/// `EnvFilter` (`info,rustwa_jobs=debug`). Log `sqlx` per-query diturunkan ke `warn`
/// agar SQL tidak membanjiri log.
pub fn build_filter(level: &str) -> Result<EnvFilter, ObservabilityError> {
    let directives = if level.contains("sqlx") {
        level.to_owned()
    } else {
        format!("{level},sqlx=warn")
    };
    EnvFilter::builder()
        .parse(&directives)
        .map_err(|source| ObservabilityError::InvalidFilter {
            filter: level.to_owned(),
            source,
        })
}

/// Pasang subscriber tracing global. Hanya boleh dipanggil sekali per proses.
pub fn init_tracing(level: &str, output: LogOutput) -> Result<(), ObservabilityError> {
    let filter = build_filter(level)?;
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_ansi(std::io::stdout().is_terminal())
        .with_span_events(FmtSpan::NONE);
    let result = match output {
        LogOutput::Json => builder
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .with_span_list(false)
            .try_init(),
        LogOutput::Pretty => builder.compact().try_init(),
    };
    result.map_err(|e| ObservabilityError::Subscriber(e.to_string()))
}

/// Bucket histogram latensi (detik).
const LATENCY_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

static METRICS_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

/// Pasang recorder Prometheus global (idempoten: panggilan berikutnya mengembalikan handle yang sama).
/// Pemanggil wajib menjalankan [`PrometheusHandle::run_upkeep`] secara berkala.
pub fn init_metrics() -> Result<PrometheusHandle, ObservabilityError> {
    if let Some(h) = METRICS_HANDLE.get() {
        return Ok(h.clone());
    }
    let handle = PrometheusBuilder::new()
        .set_buckets_for_metric(Matcher::Suffix("_seconds".into()), LATENCY_BUCKETS)
        .map_err(|e| ObservabilityError::Metrics(e.to_string()))?
        .install_recorder()
        .map_err(|e| ObservabilityError::Metrics(e.to_string()))?;
    describe_metrics();
    Ok(METRICS_HANDLE.get_or_init(|| handle).clone())
}

/// Recorder lokal (tidak dipasang global) - untuk test.
pub fn test_metrics_handle() -> PrometheusHandle {
    PrometheusBuilder::new().build_recorder().handle()
}

/// Nama metrik yang dipakai lintas crate.
pub mod names {
    pub const HTTP_REQUESTS_TOTAL: &str = "rustwa_http_requests_total";
    pub const HTTP_REQUEST_DURATION_SECONDS: &str = "rustwa_http_request_duration_seconds";
    pub const HTTP_REQUESTS_IN_FLIGHT: &str = "rustwa_http_requests_in_flight";
    pub const JOBS_ENQUEUED_TOTAL: &str = "rustwa_jobs_enqueued_total";
    pub const JOBS_COMPLETED_TOTAL: &str = "rustwa_jobs_completed_total";
    pub const JOBS_FAILED_TOTAL: &str = "rustwa_jobs_failed_total";
    pub const JOBS_DEAD_TOTAL: &str = "rustwa_jobs_dead_total";
    pub const JOB_DURATION_SECONDS: &str = "rustwa_job_duration_seconds";
    pub const JOBS_QUEUE_DEPTH: &str = "rustwa_jobs_queue_depth";
    pub const SESSIONS_HELD: &str = "rustwa_sessions_held";
    pub const SESSION_ATTEMPTS_ENDED_TOTAL: &str = "rustwa_session_attempts_ended_total";
    pub const MESSAGE_SENDS_TOTAL: &str = "rustwa_message_sends_total";
    pub const MESSAGES_RECEIVED_TOTAL: &str = "rustwa_messages_received_total";
    pub const WEBHOOK_ATTEMPTS_TOTAL: &str = "rustwa_webhook_attempts_total";
    pub const WEBHOOK_ATTEMPT_DURATION_SECONDS: &str = "rustwa_webhook_attempt_duration_seconds";
    pub const WORKER_BUSY: &str = "rustwa_worker_busy";
    pub const DB_POOL_CONNECTIONS: &str = "rustwa_db_pool_connections";
    pub const DB_POOL_IDLE: &str = "rustwa_db_pool_idle";
    pub const BUILD_INFO: &str = "rustwa_build_info";
}

fn describe_metrics() {
    use metrics::{Unit, describe_counter, describe_gauge, describe_histogram};
    describe_counter!(names::HTTP_REQUESTS_TOTAL, "HTTP requests handled");
    describe_histogram!(
        names::HTTP_REQUEST_DURATION_SECONDS,
        Unit::Seconds,
        "HTTP request latency"
    );
    describe_gauge!(names::HTTP_REQUESTS_IN_FLIGHT, "HTTP requests in flight");
    describe_counter!(names::JOBS_ENQUEUED_TOTAL, "Jobs enqueued");
    describe_counter!(names::JOBS_COMPLETED_TOTAL, "Jobs completed successfully");
    describe_counter!(names::JOBS_FAILED_TOTAL, "Job attempts that failed");
    describe_counter!(
        names::JOBS_DEAD_TOTAL,
        "Jobs moved to the dead-letter state"
    );
    describe_histogram!(names::JOB_DURATION_SECONDS, Unit::Seconds, "Job run time");
    describe_gauge!(
        names::JOBS_QUEUE_DEPTH,
        "Pending jobs per queue and priority"
    );
    describe_gauge!(
        names::SESSIONS_HELD,
        "WhatsApp sessions this worker holds the lease of"
    );
    describe_counter!(
        names::SESSION_ATTEMPTS_ENDED_TOTAL,
        "Ended session connections by cause"
    );
    describe_counter!(
        names::MESSAGE_SENDS_TOTAL,
        "Attempts to send a message by outcome"
    );
    describe_counter!(names::MESSAGES_RECEIVED_TOTAL, "Messages received");
    describe_counter!(
        names::WEBHOOK_ATTEMPTS_TOTAL,
        "Attempts to deliver to a webhook by result"
    );
    describe_histogram!(
        names::WEBHOOK_ATTEMPT_DURATION_SECONDS,
        Unit::Seconds,
        "Time a webhook took to answer"
    );
    describe_gauge!(names::WORKER_BUSY, "Jobs currently running in this worker");
    describe_gauge!(names::DB_POOL_CONNECTIONS, "Open database connections");
    describe_gauge!(names::DB_POOL_IDLE, "Idle database connections");
    describe_gauge!(names::BUILD_INFO, "Build information");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_parsing() {
        assert!(build_filter("info").is_ok());
        assert!(build_filter("info,rustwa_jobs=debug").is_ok());
        assert!(build_filter("info,sqlx=debug").is_ok());
        assert!(build_filter("not a [valid filter").is_err());
    }

    #[test]
    fn test_handle_renders() {
        let h = test_metrics_handle();
        assert!(h.render().is_empty() || h.render().starts_with('#'));
    }
}
