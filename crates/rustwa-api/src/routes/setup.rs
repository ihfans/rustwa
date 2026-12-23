//! Setup awal instance: status dan verifikasi token setup sekali pakai.

use axum::extract::State;
use http::{Method, StatusCode};
use rustwa_auth::FirstAdmin;
use rustwa_core::{Error, SecretString};
use rustwa_storage::setup::{self, SetupStatus};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes};
use crate::cookies::{self, SetCookies};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, invalid_field};
use crate::routes::auth::{Me, me_response};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/setup/status", Access::Open, status)
        .route(Method::POST, "/v1/setup/verify", Access::Open, verify)
        .route(Method::POST, "/v1/setup/admin", Access::Open, create_admin)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupStatusData {
    /// `pending` | `token_verified` | `completed`
    #[schema(value_type = String, example = "pending")]
    pub status: SetupStatus,
    pub setup_required: bool,
}

/// Status setup instance.
#[utoipa::path(
    get, path = "/v1/setup/status", tag = "setup",
    responses((status = 200, description = "Setup status", body = ApiResponse<SetupStatusData>))
)]
pub async fn status(
    State(state): State<AppState>,
) -> Result<ApiResponse<SetupStatusData>, ApiError> {
    let status = setup::status(state.pool()).await?;
    if status == SetupStatus::Completed {
        state.mark_setup_completed();
    }
    Ok(ApiResponse::ok(SetupStatusData {
        status,
        setup_required: status != SetupStatus::Completed,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetupVerifyRequest {
    /// Token setup sekali pakai dari log server (`rwsetup_...`).
    pub token: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SetupVerifyData {
    #[schema(value_type = String, example = "token_verified")]
    pub status: SetupStatus,
    /// Token sesi setup singkat untuk langkah pembuatan admin pertama.
    pub setup_session_token: String,
    #[serde(with = "time::serde::rfc3339")]
    pub setup_session_expires_at: OffsetDateTime,
}

const MAX_TOKEN_LEN: usize = 256;

/// Verifikasi token setup sekali pakai (perbandingan constant-time).
#[utoipa::path(
    post, path = "/v1/setup/verify", tag = "setup",
    request_body = SetupVerifyRequest,
    responses(
        (status = 200, description = "Token accepted", body = ApiResponse<SetupVerifyData>),
        (status = 401, description = "SETUP_TOKEN_INVALID / SETUP_TOKEN_EXPIRED", body = ErrorEnvelope),
        (status = 409, description = "SETUP_ALREADY_COMPLETED", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<SetupVerifyRequest>,
) -> Result<ApiResponse<SetupVerifyData>, ApiError> {
    let token = body.token.trim();
    if token.is_empty() {
        return Err(Error::validation(serde_json::json!({ "token": "required" })).into());
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::validation(serde_json::json!({ "token": "too_long" })).into());
    }
    let session = state.auth().verify_setup_token(token, &meta).await?;
    tracing::info!("setup token verified; setup session issued");
    Ok(ApiResponse::ok(SetupVerifyData {
        status: SetupStatus::TokenVerified,
        setup_session_token: session.token,
        setup_session_expires_at: session.expires_at,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SetupAdminRequest {
    /// Token returned by `/v1/setup/verify`.
    #[schema(value_type = String)]
    pub setup_session_token: SecretString,
    pub email: String,
    pub name: String,
    /// 12 to 128 characters, not a commonly used password.
    #[schema(value_type = String)]
    pub password: SecretString,
    pub tenant_name: String,
    /// `en` or `id`. Defaults to the instance locale.
    pub locale: Option<String>,
    /// IANA time zone. Defaults to the instance time zone.
    pub timezone: Option<String>,
}

/// Create the first administrator and tenant, finish setup, and sign in.
#[utoipa::path(
    post, path = "/v1/setup/admin", tag = "setup",
    request_body = SetupAdminRequest,
    responses(
        (status = 201, description = "Setup completed; session cookies are set", body = ApiResponse<Me>),
        (status = 401, description = "SETUP_TOKEN_INVALID / SETUP_TOKEN_EXPIRED", body = ErrorEnvelope),
        (status = 409, description = "SETUP_ALREADY_COMPLETED", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR / WEAK_PASSWORD", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn create_admin(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<SetupAdminRequest>,
) -> Result<(SetCookies, ApiResponse<Me>), ApiError> {
    let config = state.config();
    let locale = match body.locale.as_deref() {
        Some(l) => l.parse().map_err(|_| invalid_field("locale"))?,
        None => config.default_locale(),
    };
    let country = config
        .default_country
        .as_deref()
        .map(str::to_ascii_uppercase)
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
    let input = FirstAdmin {
        setup_session_token: body.setup_session_token,
        email: body.email,
        name: body.name,
        password: body.password,
        tenant_name: body.tenant_name,
        locale,
        timezone: body
            .timezone
            .unwrap_or_else(|| config.default_timezone.clone()),
        country,
    };
    let (tokens, session) = state.auth().complete_setup(&input, &meta).await?;
    state.mark_setup_completed();
    tracing::info!("instance setup completed");
    let me = me_response(&state, &session).await?;
    Ok((
        cookies::issue(&tokens, config.public_url_is_https()),
        ApiResponse::ok(me).with_status(StatusCode::CREATED),
    ))
}
