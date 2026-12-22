//! Lapisan HTTP RustWa: router Axum, middleware, format respons standar, OpenAPI, dashboard
//! tertanam.

pub mod context;
pub mod dashboard;
pub mod docs;
pub mod error;
pub mod extract;
pub mod middleware;
pub mod response;
pub mod routes;
pub mod state;

use std::future::Future;
use std::net::SocketAddr;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::get;
use tower::ServiceBuilder;
use tower_http::compression::CompressionLayer;

pub use error::ApiError;
pub use response::ApiResponse;
pub use state::{AppState, BuildInfo};

/// Router lengkap (mode `api`/`all`): API `/v1`, OpenAPI `/docs`, `/metrics`, dashboard.
pub fn router(state: AppState) -> Router {
    let mut app = Router::new()
        .merge(routes::system::routes())
        .merge(routes::setup::routes())
        .merge(middleware::setup_guard::guarded(
            routes::protected_routes(),
            state.clone(),
        ));
    if state.config().docs_enabled {
        app = app.merge(docs::routes());
    }
    if state.metrics().is_some() {
        app = app.route("/metrics", get(routes::system::metrics));
    }
    finish(app.fallback(dashboard::fallback), state)
}

/// Router operasional minimal (mode `worker`): health, ready, version, metrics.
pub fn ops_router(state: AppState) -> Router {
    let mut app = routes::system::routes();
    if state.metrics().is_some() {
        app = app.route("/metrics", get(routes::system::metrics));
    }
    finish(app.fallback(routes::not_found), state)
}

fn finish(app: Router<AppState>, state: AppState) -> Router {
    let max_body = state.config().max_body_bytes;
    let cors = middleware::cors::layer(state.config());
    app.method_not_allowed_fallback(routes::method_not_allowed)
        .layer(DefaultBodyLimit::max(max_body))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::request_context,
        ))
        .layer(
            ServiceBuilder::new()
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    middleware::security_headers,
                ))
                .option_layer(cors)
                .layer(CompressionLayer::new()),
        )
        .with_state(state)
}

/// Jalankan server HTTP sampai `shutdown` selesai (graceful: koneksi berjalan dituntaskan).
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}
