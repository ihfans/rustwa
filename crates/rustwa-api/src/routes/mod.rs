//! Handler HTTP.

pub mod setup;
pub mod system;

use axum::Router;
use rustwa_core::ErrorCode;

use crate::{ApiError, AppState};

/// Route yang memerlukan setup selesai (dibungkus guard `SETUP_REQUIRED`). Fase 2 dst.
/// menambahkan route tenant/auth di sini.
pub fn protected_routes() -> Router<AppState> {
    Router::new()
}

/// 404 berformat standar.
pub async fn not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound)
}

/// 405 berformat standar.
pub async fn method_not_allowed() -> ApiError {
    ApiError::new(ErrorCode::MethodNotAllowed)
}
