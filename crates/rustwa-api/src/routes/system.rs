//! Endpoint sistem: health (liveness), ready (readiness + dependensi), version, metrics.

use std::time::{Duration, Instant};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{Method, header};
use rustwa_core::{ATTRIBUTION, Error, ErrorCode, PRODUCT_NAME};
use serde::Serialize;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes};
use crate::error::ErrorEnvelope;
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/health", Access::Open, health)
        .route(Method::GET, "/v1/ready", Access::Open, ready)
        .route(Method::GET, "/v1/version", Access::Open, version)
}

pub fn metrics_routes(state: &AppState) -> ApiRoutes {
    let routes = ApiRoutes::new(state.clone());
    if state.metrics().is_some() {
        routes.route(Method::GET, "/metrics", Access::Open, metrics)
    } else {
        routes
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthData {
    /// Selalu `ok` bila proses hidup.
    #[schema(example = "ok")]
    pub status: &'static str,
    pub version: &'static str,
    pub uptime_seconds: u64,
}

/// Liveness: proses berjalan. Tidak menyentuh dependensi.
#[utoipa::path(
    get, path = "/v1/health", tag = "system",
    responses((status = 200, description = "Process is alive", body = ApiResponse<HealthData>))
)]
pub async fn health(State(state): State<AppState>) -> ApiResponse<HealthData> {
    ApiResponse::ok(HealthData {
        status: "ok",
        version: state.build().version,
        uptime_seconds: state.uptime_secs(),
    })
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
pub struct ReadyChecks {
    #[schema(example = "ok")]
    pub database: &'static str,
    #[schema(example = "ok")]
    pub migrations: &'static str,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReadyData {
    #[schema(example = "ready")]
    pub status: &'static str,
    pub checks: ReadyChecks,
}

/// Readiness: database terjangkau dan migrasi mutakhir.
#[utoipa::path(
    get, path = "/v1/ready", tag = "system",
    responses(
        (status = 200, description = "Ready to serve traffic", body = ApiResponse<ReadyData>),
        (status = 503, description = "A dependency is unavailable (SERVICE_UNAVAILABLE)", body = ErrorEnvelope)
    )
)]
pub async fn ready(State(state): State<AppState>) -> Result<ApiResponse<ReadyData>, ApiError> {
    /// Anybody may ask, without a rate limit, and each check needs a database connection.
    const REUSE: Duration = Duration::from_secs(1);
    let mut last = state.readiness().lock().await;
    let checks = match *last {
        Some((at, checks)) if at.elapsed() < REUSE => checks,
        _ => {
            let checks = check(&state).await;
            *last = Some((Instant::now(), checks));
            checks
        }
    };
    drop(last);
    if checks.database == "ok" && checks.migrations == "ok" {
        Ok(ApiResponse::ok(ReadyData {
            status: "ready",
            checks,
        }))
    } else {
        Err(Error::new(ErrorCode::ServiceUnavailable)
            .with_details(serde_json::json!({ "checks": checks }))
            .into())
    }
}

async fn check(state: &AppState) -> ReadyChecks {
    const TIMEOUT: Duration = Duration::from_secs(2);
    let database = match tokio::time::timeout(TIMEOUT, rustwa_storage::ping(state.pool())).await {
        Ok(Ok(())) => "ok",
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness: database ping failed");
            "unavailable"
        }
        Err(_) => "timeout",
    };
    let migrations = if database == "ok" {
        match tokio::time::timeout(TIMEOUT, rustwa_storage::migrations_up_to_date(state.pool()))
            .await
        {
            Ok(Ok(true)) => "ok",
            Ok(Ok(false)) => "pending",
            Ok(Err(_)) => "unknown",
            Err(_) => "timeout",
        }
    } else {
        "unknown"
    };
    ReadyChecks {
        database,
        migrations,
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VersionData {
    #[schema(example = "rustwa")]
    pub name: &'static str,
    #[schema(example = "0.1.0")]
    pub version: &'static str,
    /// Commit git build (bila tersedia).
    pub commit: Option<&'static str>,
    /// Tanggal build (bila tersedia).
    pub build_date: Option<&'static str>,
    #[schema(example = "v1")]
    pub api_version: &'static str,
    /// Atribusi wajib.
    #[schema(example = "by:sumberdev (https://sumberdev.com)")]
    pub attribution: &'static str,
}

/// Versi build + atribusi.
#[utoipa::path(
    get, path = "/v1/version", tag = "system",
    responses((status = 200, description = "Build information", body = ApiResponse<VersionData>))
)]
pub async fn version(State(state): State<AppState>) -> ApiResponse<VersionData> {
    let build = state.build();
    ApiResponse::ok(VersionData {
        name: PRODUCT_NAME,
        version: build.version,
        commit: build.commit,
        build_date: build.build_date,
        api_version: "v1",
        attribution: ATTRIBUTION,
    })
}

/// Metrics Prometheus (format teks).
pub async fn metrics(State(state): State<AppState>) -> Response {
    let Some(handle) = state.metrics() else {
        return ApiError::new(ErrorCode::NotFound).into_response();
    };
    let pool = state.pool();
    metrics::gauge!(rustwa_observability::names::DB_POOL_CONNECTIONS).set(f64::from(pool.size()));
    metrics::gauge!(rustwa_observability::names::DB_POOL_IDLE).set(pool.num_idle() as f64);
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        handle.render(),
    )
        .into_response()
}
