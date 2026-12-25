//! Handler HTTP.

pub mod admin;
pub mod api_keys;
pub mod audit;
pub mod auth;
pub mod conversations;
pub mod events;
pub mod invitations;
pub mod media;
pub mod messages;
pub mod mfa;
pub mod notifications;
pub mod security;
pub mod sessions;
pub mod setup;
pub mod system;
pub mod users;
pub mod webhooks;

use rustwa_core::ErrorCode;

use crate::access::ApiRoutes;
use crate::{ApiError, AppState};

/// Every API route with its access rule.
pub fn all(state: &AppState) -> ApiRoutes {
    public(state)
        .merge(system::metrics_routes(state))
        .merge(admin::routes(state))
}

/// What stays on the public listener when the instance has a separate admin listener.
pub fn public(state: &AppState) -> ApiRoutes {
    system::routes(state)
        .merge(setup::routes(state))
        .merge(auth::routes(state))
        .merge(mfa::routes(state))
        .merge(security::routes(state))
        .merge(users::routes(state))
        .merge(invitations::routes(state))
        .merge(api_keys::routes(state))
        .merge(sessions::routes(state))
        .merge(messages::routes(state))
        .merge(media::routes(state))
        .merge(conversations::routes(state))
        .merge(events::routes(state))
        .merge(webhooks::routes(state))
        .merge(notifications::routes(state))
        .merge(audit::routes(state))
}

/// 404 berformat standar.
pub async fn not_found() -> ApiError {
    ApiError::new(ErrorCode::NotFound)
}
