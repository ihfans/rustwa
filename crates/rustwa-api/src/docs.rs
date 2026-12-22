//! OpenAPI (utoipa) + Scalar UI di `/docs`; spesifikasi JSON di `/openapi.json`.

use axum::Router;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use http::header;
use utoipa::OpenApi;
use utoipa_scalar::Scalar;

use crate::AppState;
use crate::error::{ErrorBody, ErrorEnvelope};
use crate::routes::{setup, system};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "RUSTWA API",
        description = "WhatsApp gateway API. Responses use `{success, data, meta}`; errors use `{success: false, error: {code, message, details, request_id}}`. by:sumberdev (https://sumberdev.com)",
    ),
    paths(
        system::health,
        system::ready,
        system::version,
        setup::status,
        setup::verify,
    ),
    components(schemas(ErrorEnvelope, ErrorBody)),
    tags(
        (name = "system", description = "Health, readiness and version"),
        (name = "setup", description = "First-run instance setup"),
    )
)]
pub struct ApiDoc;

/// CSP khusus halaman docs (Scalar dimuat dari CDN jsDelivr).
const DOCS_CSP: &str = "default-src 'none'; script-src https://cdn.jsdelivr.net; \
    style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.scalar.com; \
    font-src 'self' data: https://cdn.jsdelivr.net https://fonts.scalar.com; \
    img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; \
    form-action 'none'";

pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.info.version = env!("CARGO_PKG_VERSION").to_owned();
    doc
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/docs", get(scalar))
        .route("/openapi.json", get(spec))
}

async fn spec() -> Response {
    axum::Json(openapi()).into_response()
}

async fn scalar() -> Response {
    let html = Scalar::new(openapi()).to_html();
    (
        [
            (header::CONTENT_SECURITY_POLICY, DOCS_CSP),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Html(html),
    )
        .into_response()
}
