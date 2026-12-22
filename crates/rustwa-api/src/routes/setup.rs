//! Setup awal instance: status dan verifikasi token setup sekali pakai.

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Extension, Router};
use http::HeaderMap;
use rustwa_core::Error;
use rustwa_storage::setup::{self, RequestMeta, SetupStatus};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::context::RequestContext;
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, ClientIp};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/setup/status", get(status))
        .route("/v1/setup/verify", post(verify))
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
    /// Token sesi setup singkat untuk langkah pembuatan admin pertama (Fase 2).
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
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn verify(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    ApiJson(body): ApiJson<SetupVerifyRequest>,
) -> Result<ApiResponse<SetupVerifyData>, ApiError> {
    let token = body.token.trim();
    if token.is_empty() {
        return Err(Error::validation(serde_json::json!({ "token": "required" })).into());
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::validation(serde_json::json!({ "token": "too_long" })).into());
    }
    let user_agent = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let meta = RequestMeta {
        ip,
        user_agent,
        request_id: Some(&ctx.request_id),
    };
    let session = setup::verify_token(state.pool(), token, &meta).await?;
    tracing::info!("setup token verified; setup session issued");
    Ok(ApiResponse::ok(SetupVerifyData {
        status: SetupStatus::TokenVerified,
        setup_session_token: session.token,
        setup_session_expires_at: session.expires_at,
    }))
}
