//! Middleware HTTP.

pub mod cors;
pub mod setup_guard;

use std::time::Instant;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{self, HeaderName, HeaderValue};
use rustwa_core::{ErrorCode, IdPrefix, PrefixedId};
use rustwa_i18n::Locale;
use rustwa_observability::names;
use tracing::{Instrument, debug, info, info_span, warn};

use crate::context::{self, RequestContext};
use crate::extract::{ClientIp, peer_ip};
use crate::{ApiError, AppState};

/// Header ID request.
pub static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Request ID, locale, span tracing, log akses, metrics, batas body (Content-Length),
/// dan timeout request.
pub async fn request_context(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = PrefixedId::new(IdPrefix::Request).to_string();
    let locale = req
        .headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .and_then(Locale::negotiate)
        .unwrap_or_else(|| state.config().default_locale());
    let ctx = RequestContext {
        request_id: request_id.clone(),
        locale,
    };
    req.extensions_mut().insert(ctx.clone());
    let ip = ClientIp::resolve(
        peer_ip(req.extensions()),
        req.headers(),
        state.trusted_proxies(),
    );
    req.extensions_mut().insert(ip);

    let method = req.method().clone();
    // Hanya template route (bukan path mentah) agar token di URL tidak masuk log/metrics.
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "fallback".to_owned(), |m| m.as_str().to_owned());
    let span =
        info_span!("http_request", request_id = %request_id, method = %method, route = %route);

    let timeout = state.config().request_timeout();
    // The upload handler counts the bytes itself, in case the header is missing or wrong.
    let max_body = if route == crate::routes::media::UPLOAD_PATH {
        state.config().media_max_bytes
    } else {
        state.config().max_body_bytes
    };
    let too_large = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_body as u64);

    let started = Instant::now();
    metrics::gauge!(names::HTTP_REQUESTS_IN_FLIGHT).increment(1.0);
    let mut response = context::scope(
        ctx,
        async move {
            if too_large {
                return ApiError::new(ErrorCode::PayloadTooLarge).into_response();
            }
            match tokio::time::timeout(timeout, next.run(req)).await {
                Ok(response) => response,
                Err(_) => ApiError::new(ErrorCode::RequestTimeout).into_response(),
            }
        }
        .instrument(span.clone()),
    )
    .await;
    metrics::gauge!(names::HTTP_REQUESTS_IN_FLIGHT).decrement(1.0);

    if let Ok(v) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(X_REQUEST_ID.clone(), v);
    }

    let status = response.status().as_u16();
    let elapsed = started.elapsed();
    let latency_ms = elapsed.as_secs_f64() * 1000.0;
    span.in_scope(|| {
        let quiet = matches!(route.as_str(), "/v1/health" | "/v1/ready" | "/metrics");
        if status >= 500 {
            warn!(status, latency_ms, "request completed");
        } else if quiet {
            debug!(status, latency_ms, "request completed");
        } else {
            info!(status, latency_ms, "request completed");
        }
    });

    if state.metrics().is_some() {
        let labels = [
            ("method", method.as_str().to_owned()),
            ("route", route),
            ("status", status.to_string()),
        ];
        metrics::counter!(names::HTTP_REQUESTS_TOTAL, &labels).increment(1);
        metrics::histogram!(names::HTTP_REQUEST_DURATION_SECONDS, &labels[..2])
            .record(elapsed.as_secs_f64());
    }
    response
}

/// CSP default untuk respons API (non-HTML).
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// Header keamanan browser. Handler boleh menetapkan CSP/Cache-Control
/// sendiri (mis. dashboard, docs); middleware ini hanya mengisi yang belum ada.
pub async fn security_headers(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let hsts = state.config().public_url_is_https();
    let headers = response.headers_mut();
    let defaults: [(HeaderName, &'static str); 8] = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
        (header::CONTENT_SECURITY_POLICY, API_CSP),
        (header::CACHE_CONTROL, "no-store"),
    ];
    for (name, value) in defaults {
        if !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    if hsts {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains"),
        );
    }
    response
}
