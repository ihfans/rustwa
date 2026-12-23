//! Kunci instance sampai setup selesai: endpoint yang dibungkus guard ini
//! mengembalikan `SETUP_REQUIRED` selama setup belum selesai.

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use rustwa_core::ErrorCode;
use rustwa_storage::setup::{self, SetupStatus};

use crate::{ApiError, AppState};

/// Bungkus `router` dengan guard setup.
pub fn guarded(router: Router<AppState>, state: AppState) -> Router<AppState> {
    router.layer(axum::middleware::from_fn_with_state(state, require_setup))
}

async fn require_setup(State(state): State<AppState>, req: Request, next: Next) -> Response {
    match ensure_setup(&state).await {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    }
}

/// `SETUP_REQUIRED` until setup is completed.
pub async fn ensure_setup(state: &AppState) -> Result<(), ApiError> {
    if !state.setup_completed_cached() {
        if setup::status(state.pool()).await? != SetupStatus::Completed {
            return Err(ErrorCode::SetupRequired.into());
        }
        state.mark_setup_completed();
    }
    Ok(())
}
