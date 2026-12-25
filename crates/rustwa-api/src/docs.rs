//! OpenAPI (utoipa) + Scalar UI di `/docs`; spesifikasi JSON di `/openapi.json`.

use axum::response::{Html, IntoResponse, Response};
use http::{Method, header};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_scalar::Scalar;

use crate::AppState;
use crate::access::{Access, ApiRoutes};
use crate::error::{ErrorBody, ErrorEnvelope};
use crate::routes::{
    admin, api_keys, audit, auth, conversations, events, invitations, media, messages, mfa,
    notifications, security, sessions, setup, system, users, webhooks,
};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "RustWa API",
        description = "WhatsApp gateway API. Responses use `{success, data, meta}`; errors use `{success: false, error: {code, message, details, request_id}}`. by:sumberdev (https://sumberdev.com)",
    ),
    paths(
        system::health,
        system::ready,
        system::version,
        setup::status,
        setup::verify,
        setup::create_admin,
        auth::login,
        auth::login_passkey_options,
        auth::login_mfa,
        auth::refresh,
        auth::logout,
        auth::me,
        auth::step_up_options,
        auth::step_up,
        auth::change_password,
        auth::forgot_password,
        auth::reset_password,
        auth::switch_tenant,
        auth::list_sessions,
        auth::revoke_session,
        auth::revoke_all_sessions,
        mfa::status,
        mfa::list_passkeys,
        mfa::passkey_options,
        mfa::add_passkey,
        mfa::remove_passkey,
        mfa::start_totp,
        mfa::confirm_totp,
        mfa::disable_totp,
        mfa::recovery_codes,
        security::get,
        security::update,
        users::list,
        users::update,
        users::remove,
        invitations::create,
        invitations::list,
        invitations::resend,
        invitations::revoke,
        invitations::lookup,
        invitations::register,
        invitations::accept,
        api_keys::list,
        api_keys::create,
        api_keys::rotate,
        api_keys::revoke,
        sessions::list_providers,
        sessions::list,
        sessions::create,
        sessions::get,
        sessions::update,
        sessions::remove,
        sessions::connect,
        sessions::disconnect,
        sessions::restart,
        sessions::status,
        sessions::qr,
        sessions::pairing_code,
        messages::send,
        messages::send_bulk,
        messages::list,
        messages::get,
        messages::retry,
        media::upload,
        media::get,
        media::remove,
        media::content,
        media::link,
        media::follow_link,
        conversations::list,
        conversations::get,
        conversations::messages,
        events::tenant,
        events::session,
        webhooks::list,
        webhooks::create,
        webhooks::event_types,
        webhooks::get,
        webhooks::update,
        webhooks::remove,
        webhooks::rotate_secret,
        webhooks::test,
        webhooks::list_deliveries,
        webhooks::retry_delivery,
        notifications::list_channels,
        notifications::create_channel,
        notifications::update_channel,
        notifications::remove_channel,
        notifications::test_channel,
        notifications::list,
        notifications::mark_read,
        audit::list,
        admin::tenants::list,
        admin::tenants::get,
        admin::tenants::suspend,
        admin::tenants::reactivate,
        admin::quotas::get,
        admin::quotas::update,
        admin::users::list,
        admin::audit::list,
        admin::audit::verify,
    ),
    modifiers(&SecuritySchemes),
    components(schemas(ErrorEnvelope, ErrorBody, rustwa_events::Envelope)),
    tags(
        (name = "system", description = "Health, readiness and version"),
        (name = "setup", description = "First-run instance setup"),
        (name = "auth", description = "Dashboard login sessions. Unsafe requests need the `X-CSRF-Token` header"),
        (name = "security", description = "Security policy of the active tenant"),
        (name = "users", description = "Members of the active tenant"),
        (name = "api-keys", description = "API keys of the active tenant"),
        (name = "sessions", description = "WhatsApp sessions, one linked number each"),
        (name = "messages", description = "Sending messages and following them"),
        (name = "media", description = "Files to send, and files that were received"),
        (name = "conversations", description = "Chats with a person or a group"),
        (name = "events", description = "Live events over SSE"),
        (name = "webhooks", description = "Signed delivery of events to your own server. `X-RustWa-Signature` is `v1=` and the hex HMAC-SHA256 of `{X-RustWa-Timestamp}.{X-RustWa-Event-Id}.{body}` under the secret, twice and separated by a comma while a secret is being rotated. Delivery is at least once and in no particular order"),
        (name = "notifications", description = "Alerts about sessions and webhooks: an inbox, and channels to email and Telegram"),
        (name = "audit", description = "Audit log of the active tenant"),
        (name = "admin", description = "Platform administration"),
    )
)]
pub struct ApiDoc;

struct SecuritySchemes;

impl Modify for SecuritySchemes {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(crate::cookies::ACCESS))),
        );
        components.add_security_scheme(
            "refresh",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(crate::cookies::REFRESH))),
        );
        components.add_security_scheme(
            "api_key",
            SecurityScheme::Http(HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build()),
        );
    }
}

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

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/docs", Access::Open, scalar)
        .route(Method::GET, "/openapi.json", Access::Open, spec)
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
