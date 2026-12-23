//! Second factors of the signed-in person.

use axum::extract::{Path, State};
use http::{Method, StatusCode};
use rustwa_auth::mfa::{
    CreationChallengeResponse, MfaMethod, PasskeyRow, PublicKeyCredential,
    RegisterPublicKeyCredential, SecondFactor,
};
use rustwa_core::{Error, IdPrefix};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::auth::Empty;
use crate::access::{Access, ApiRoutes, CurrentSession, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, parse_id};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let confirmed = Access::Session.with_step_up();
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/auth/mfa", Access::Session, status)
        .route(
            Method::GET,
            "/v1/auth/passkeys",
            Access::Session,
            list_passkeys,
        )
        .route(
            Method::POST,
            "/v1/auth/passkeys/options",
            confirmed,
            passkey_options,
        )
        .route(Method::POST, "/v1/auth/passkeys", confirmed, add_passkey)
        .route(
            Method::DELETE,
            "/v1/auth/passkeys/{id}",
            confirmed,
            remove_passkey,
        )
        .route(Method::POST, "/v1/auth/totp", confirmed, start_totp)
        .route(
            Method::POST,
            "/v1/auth/totp/confirm",
            confirmed,
            confirm_totp,
        )
        .route(Method::DELETE, "/v1/auth/totp", confirmed, disable_totp)
        .route(
            Method::POST,
            "/v1/auth/recovery-codes",
            confirmed,
            recovery_codes,
        )
}

/// Exactly one second factor, as submitted with a sign-in or a confirmation.
#[derive(Deserialize, ToSchema)]
pub struct FactorInput {
    /// Six digits from the authenticator app.
    pub code: Option<String>,
    pub recovery_code: Option<String>,
    /// `PublicKeyCredential.toJSON()` of the passkey assertion.
    #[schema(value_type = Option<Object>)]
    pub passkey: Option<Box<PublicKeyCredential>>,
}

impl FactorInput {
    /// `None` when no factor was submitted; an error when there is more than one.
    pub fn factor(self) -> Result<Option<SecondFactor>, ApiError> {
        Ok(match (self.code, self.recovery_code, self.passkey) {
            (None, None, None) => None,
            (Some(code), None, None) => Some(SecondFactor::Totp(code)),
            (None, Some(code), None) => Some(SecondFactor::RecoveryCode(code)),
            (None, None, Some(p)) => Some(SecondFactor::Passkey(p)),
            _ => {
                return Err(Error::validation(json!({ "reason": "one_factor_only" })).into());
            }
        })
    }
}

pub fn method_names(methods: &[MfaMethod]) -> Vec<String> {
    methods.iter().map(|m| m.as_str().to_owned()).collect()
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyInfo {
    #[schema(example = "psk_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    #[schema(example = "Chrome on macOS")]
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_used_at: Option<OffsetDateTime>,
}

impl From<PasskeyRow> for PasskeyInfo {
    fn from(p: PasskeyRow) -> Self {
        Self {
            id: display_id(IdPrefix::Passkey, p.id),
            name: p.name,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MfaStatus {
    pub passkeys: Vec<PasskeyInfo>,
    pub totp_enabled: bool,
    pub recovery_codes_left: i64,
    /// `passkey` | `totp` | `recovery_code`: what a sign-in or confirmation accepts.
    pub methods: Vec<String>,
    /// The instance can register passkeys: it runs on HTTPS with a host name, or on localhost.
    pub passkey_available: bool,
    /// The account may use an authenticator app. Platform staff need a passkey instead.
    pub totp_available: bool,
}

/// Second factors of the account.
#[utoipa::path(
    get, path = "/v1/auth/mfa", tag = "auth", security(("session" = [])),
    responses((status = 200, description = "Second factors", body = ApiResponse<MfaStatus>))
)]
pub async fn status(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<MfaStatus>, ApiError> {
    let s = state.auth().mfa_status(session.user_id).await?;
    Ok(ApiResponse::ok(MfaStatus {
        totp_enabled: s.factors.totp,
        recovery_codes_left: s.factors.recovery_codes_left,
        methods: method_names(&s.factors.methods()),
        passkeys: s.passkeys.into_iter().map(PasskeyInfo::from).collect(),
        passkey_available: s.passkey_available,
        totp_available: s.totp_available,
    }))
}

/// Passkeys of the account, oldest first. There are at most 20, so there is no paging.
#[utoipa::path(
    get, path = "/v1/auth/passkeys", tag = "auth", security(("session" = [])),
    responses((status = 200, description = "Passkeys", body = ApiResponse<Vec<PasskeyInfo>>))
)]
pub async fn list_passkeys(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<Vec<PasskeyInfo>>, ApiError> {
    let s = state.auth().mfa_status(session.user_id).await?;
    Ok(ApiResponse::ok(
        s.passkeys.into_iter().map(PasskeyInfo::from).collect(),
    ))
}

/// Begin registering a passkey. Pass `publicKey` to
/// `PublicKeyCredential.parseCreationOptionsFromJSON` and `navigator.credentials.create`.
#[utoipa::path(
    post, path = "/v1/auth/passkeys/options", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Options, valid for 10 minutes", body = ApiResponse<Object>),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 422, description = "CAPABILITY_NOT_SUPPORTED: needs HTTPS and a host name", body = ErrorEnvelope)
    )
)]
pub async fn passkey_options(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<CreationChallengeResponse>, ApiError> {
    Ok(ApiResponse::ok(state.auth().start_passkey(&session).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct AddPasskeyRequest {
    /// Up to 60 characters. Defaults to browser and system.
    pub name: Option<String>,
    /// `PublicKeyCredential.toJSON()` of the created passkey.
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AddedPasskey {
    pub passkey: PasskeyInfo,
    /// Shown once, and only for the first second factor of the account.
    pub recovery_codes: Option<Vec<String>>,
}

/// Finish registering a passkey. All other sessions end.
#[utoipa::path(
    post, path = "/v1/auth/passkeys", tag = "auth", security(("session" = [])),
    request_body = AddPasskeyRequest,
    responses(
        (status = 201, description = "Added", body = ApiResponse<AddedPasskey>),
        (status = 401, description = "MFA_INVALID / MFA_EXPIRED", body = ErrorEnvelope),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `passkey_exists` or `too_many_passkeys`", body = ErrorEnvelope)
    )
)]
pub async fn add_passkey(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<AddPasskeyRequest>,
) -> Result<ApiResponse<AddedPasskey>, ApiError> {
    let (passkey, recovery_codes) = state
        .auth()
        .finish_passkey(&session, &body.credential, body.name.as_deref(), &meta)
        .await?;
    Ok(ApiResponse::ok(AddedPasskey {
        passkey: passkey.into(),
        recovery_codes,
    })
    .with_status(StatusCode::CREATED))
}

/// Remove a passkey. All other sessions end. Platform staff keep at least one.
#[utoipa::path(
    delete, path = "/v1/auth/passkeys/{id}", tag = "auth", security(("session" = [])),
    params(("id" = String, Path, description = "Passkey ID (`psk_...`)")),
    responses(
        (status = 200, description = "Removed", body = ApiResponse<Empty>),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `last_passkey`", body = ErrorEnvelope)
    )
)]
pub async fn remove_passkey(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::Passkey, &id)?;
    state.auth().remove_passkey(&session, id, &meta).await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Serialize, ToSchema)]
pub struct TotpSetup {
    /// Base32 secret for typing in by hand.
    pub secret: String,
    /// Link for the QR code.
    pub otpauth_url: String,
}

/// Begin setting up an authenticator app. It counts only after the first code is confirmed.
#[utoipa::path(
    post, path = "/v1/auth/totp", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Secret, shown once", body = ApiResponse<TotpSetup>),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `totp_enabled`", body = ErrorEnvelope),
        (status = 422, description = "CAPABILITY_NOT_SUPPORTED: platform staff, or no master key", body = ErrorEnvelope)
    )
)]
pub async fn start_totp(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<TotpSetup>, ApiError> {
    let setup = state.auth().start_totp(&session).await?;
    Ok(ApiResponse::ok(TotpSetup {
        secret: setup.secret.to_string(),
        otpauth_url: setup.url.to_string(),
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct ConfirmTotpRequest {
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Shown once. `null` when the account already had recovery codes.
    pub recovery_codes: Option<Vec<String>>,
}

/// Turn the authenticator app on with a first code. All other sessions end.
#[utoipa::path(
    post, path = "/v1/auth/totp/confirm", tag = "auth", security(("session" = [])),
    request_body = ConfirmTotpRequest,
    responses(
        (status = 200, description = "Enabled", body = ApiResponse<RecoveryCodes>),
        (status = 401, description = "MFA_INVALID / MFA_EXPIRED", body = ErrorEnvelope),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn confirm_totp(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<ConfirmTotpRequest>,
) -> Result<ApiResponse<RecoveryCodes>, ApiError> {
    let recovery_codes = state
        .auth()
        .confirm_totp(&session, &body.code, &meta)
        .await?;
    Ok(ApiResponse::ok(RecoveryCodes { recovery_codes }))
}

/// Turn the authenticator app off. All other sessions end.
#[utoipa::path(
    delete, path = "/v1/auth/totp", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Disabled", body = ApiResponse<Empty>),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND: not enabled", body = ErrorEnvelope)
    )
)]
pub async fn disable_totp(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
) -> Result<ApiResponse<Empty>, ApiError> {
    state.auth().disable_totp(&session, &meta).await?;
    Ok(ApiResponse::ok(Empty {}))
}

/// Replace the recovery codes. The previous ones stop working.
#[utoipa::path(
    post, path = "/v1/auth/recovery-codes", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "New codes, shown once", body = ApiResponse<RecoveryCodes>),
        (status = 403, description = "STEP_UP_REQUIRED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `no_second_factor`", body = ErrorEnvelope)
    )
)]
pub async fn recovery_codes(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
) -> Result<ApiResponse<RecoveryCodes>, ApiError> {
    let codes = state
        .auth()
        .regenerate_recovery_codes(&session, &meta)
        .await?;
    Ok(ApiResponse::ok(RecoveryCodes {
        recovery_codes: Some(codes),
    }))
}
