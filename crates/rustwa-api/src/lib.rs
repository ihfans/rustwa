//! Lapisan HTTP RustWa: router Axum, middleware, format respons standar, OpenAPI, dashboard
//! tertanam.

pub mod access;
pub mod context;
pub mod cookies;
pub mod dashboard;
pub mod docs;
pub mod error;
pub mod extract;
pub mod middleware;
pub mod rate_limit;
pub mod response;
pub mod routes;
mod server;
pub mod state;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use tower::ServiceBuilder;
use tower_http::compression::CompressionLayer;

use access::ApiRoutes;
pub use error::ApiError;
pub use response::ApiResponse;
pub use server::serve;
pub use state::{AppState, BuildInfo};

/// Router lengkap (mode `api`/`all`): API `/v1` dan `/admin/v1`, OpenAPI `/docs`, `/metrics`,
/// dashboard.
pub fn router(state: AppState) -> Router {
    dashboard_router(routes::all(&state), state)
}

/// [`router`] without `/admin/v1` and `/metrics`, for the public listener of an instance that
/// serves those on a separate one.
pub fn public_router(state: AppState) -> Router {
    dashboard_router(routes::public(&state), state)
}

fn dashboard_router(mut routes: ApiRoutes, state: AppState) -> Router {
    if state.config().docs_enabled {
        routes = routes.merge(docs::routes(&state));
    }
    finish(routes.into_router().fallback(dashboard::fallback), state)
}

/// Router operasional minimal (mode `worker`): health, ready, version, metrics.
pub fn ops_router(state: AppState) -> Router {
    let routes = routes::system::routes(&state).merge(routes::system::metrics_routes(&state));
    finish(routes.into_router().fallback(routes::not_found), state)
}

/// [`ops_router`] without `/metrics`.
pub fn public_ops_router(state: AppState) -> Router {
    let routes = routes::system::routes(&state);
    finish(routes.into_router().fallback(routes::not_found), state)
}

fn finish(app: Router<AppState>, state: AppState) -> Router {
    let max_body = state.config().max_body_bytes;
    let cors = middleware::cors::layer(state.config());
    app.layer(DefaultBodyLimit::max(max_body))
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
