//! Login sessions of the dashboard.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, Method};
use rustwa_auth::mfa::RequestChallengeResponse;
use rustwa_auth::sessions::{AuthSession, SessionRow};
use rustwa_auth::{LoginOutcome, StepUp};
use rustwa_core::{Error, ErrorCode, IdPrefix, SecretString};
use rustwa_tenancy::{Permission, TenantRole, tenants, user_tx};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, CurrentSession, display_id, presence};
use crate::cookies::{self, SetCookies};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, paged, parse_id};
use crate::routes::mfa::{FactorInput, method_names};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    use Access::{Public, RefreshCookie, Session};
    ApiRoutes::new(state.clone())
        .route(Method::POST, "/v1/auth/login", Public, login)
        .route(
            Method::POST,
            "/v1/auth/login/options",
            Public,
            login_passkey_options,
        )
        .route(Method::POST, "/v1/auth/login/mfa", Public, login_mfa)
        .route(Method::POST, "/v1/auth/refresh", RefreshCookie, refresh)
        .route(Method::POST, "/v1/auth/logout", Session, logout)
        .route(Method::GET, "/v1/auth/me", Session, me)
        .route(
            Method::POST,
            "/v1/auth/step-up/options",
            Session,
            step_up_options,
        )
        .route(Method::POST, "/v1/auth/step-up", Session, step_up)
        .route(Method::POST, "/v1/auth/password", Session, change_password)
        .route(
            Method::POST,
            "/v1/auth/password/forgot",
            Public,
            forgot_password,
        )
        .route(
            Method::POST,
            "/v1/auth/password/reset",
            Public,
            reset_password,
        )
        .route(Method::POST, "/v1/auth/tenant", Session, switch_tenant)
        .route(Method::GET, "/v1/auth/sessions", Session, list_sessions)
        .route(
            Method::POST,
            "/v1/auth/sessions/revoke-all",
            Session,
            revoke_all_sessions,
        )
        .route(
            Method::DELETE,
            "/v1/auth/sessions/{id}",
            Session,
            revoke_session,
        )
}

/// Empty object, `{}`.
#[derive(Debug, Serialize, ToSchema)]
pub struct Empty {}

#[derive(Debug, Serialize, ToSchema)]
pub struct MeUser {
    #[schema(example = "usr_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub email: String,
    pub name: String,
    pub locale: String,
    pub timezone: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MeTenant {
    #[schema(example = "ten_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
    pub slug: String,
    /// `active` | `suspended`
    pub status: String,
    pub role: String,
    /// The tenant accepts only sessions with a second factor.
    pub require_2fa: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MeTenantOption {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub role: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MeSession {
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub step_up_expires_at: Option<OffsetDateTime>,
    /// `passkey` | `totp` | `recovery_code`, or `null` after a sign-in with the password only.
    /// Platform administration needs `passkey`.
    pub mfa_method: Option<String>,
}

/// The signed-in person, the active tenant, and what they may do.
#[derive(Debug, Serialize, ToSchema)]
pub struct Me {
    pub user: MeUser,
    pub tenant: Option<MeTenant>,
    pub tenants: Vec<MeTenantOption>,
    pub platform_roles: Vec<String>,
    /// Permissions of the role in the active tenant plus those of the platform roles.
    pub permissions: Vec<String>,
    pub session: MeSession,
}

pub(crate) async fn me_response(state: &AppState, s: &AuthSession) -> Result<Me, ApiError> {
    let mut tx = user_tx(state.pool(), s.user_id).await?;
    let tenants = tenants::memberships_of(&mut tx).await?;
    tx.commit().await?;

    let mut permissions = s
        .tenant
        .as_ref()
        .and_then(|t| t.role)
        .map(TenantRole::permissions)
        .unwrap_or_default();
    if let Some(p) = &s.platform {
        permissions.extend(p.permissions());
    }
    Ok(Me {
        user: MeUser {
            id: display_id(IdPrefix::User, s.user_id),
            email: s.email.clone(),
            name: s.name.clone(),
            locale: s.locale.clone(),
            timezone: s.timezone.clone(),
        },
        tenant: s.tenant.as_ref().map(|t| MeTenant {
            id: display_id(IdPrefix::Tenant, t.context().tenant_id()),
            name: t.name.clone(),
            slug: t.slug.clone(),
            status: t.status.as_str().to_owned(),
            role: t.role.map_or("", TenantRole::as_str).to_owned(),
            require_2fa: t.require_2fa,
        }),
        tenants: tenants
            .into_iter()
            .map(|t| MeTenantOption {
                id: display_id(IdPrefix::Tenant, t.id),
                name: t.name,
                slug: t.slug,
                role: t.role,
            })
            .collect(),
        platform_roles: s
            .platform
            .iter()
            .flat_map(|p| p.roles())
            .map(|r| r.as_str().to_owned())
            .collect(),
        permissions: permissions.iter().map(Permission::to_string).collect(),
        session: MeSession {
            id: display_id(IdPrefix::LoginSession, s.id),
            expires_at: s.expires_at,
            step_up_expires_at: s.step_up_expires_at,
            mfa_method: s.mfa_method.map(|m| m.as_str().to_owned()),
        },
    })
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    #[schema(value_type = String)]
    pub password: SecretString,
}

/// Sign-in that still needs the second factor. No cookies are set yet.
#[derive(Serialize, ToSchema)]
pub struct MfaPending {
    /// Always `true`.
    pub mfa_required: bool,
    /// Send this to `/v1/auth/login/mfa`.
    pub mfa_token: String,
    /// `passkey` | `totp` | `recovery_code`
    pub methods: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum LoginData {
    SignedIn(Box<Me>),
    MfaRequired(MfaPending),
}

/// Sign in with email and password. Accounts with a second factor get `mfa_required` and finish
/// with `/v1/auth/login/mfa`.
#[utoipa::path(
    post, path = "/v1/auth/login", tag = "auth",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Signed in and session cookies are set, or `mfa_required`", body = ApiResponse<LoginData>),
        (status = 401, description = "INVALID_CREDENTIALS", body = ErrorEnvelope),
        (status = 403, description = "SETUP_REQUIRED", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After", body = ErrorEnvelope)
    )
)]
pub async fn login(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<LoginRequest>,
) -> Result<Response, ApiError> {
    let outcome = state
        .auth()
        .login(&body.email, &body.password, &meta)
        .await?;
    Ok(match outcome {
        LoginOutcome::SignedIn(signed_in) => {
            let (tokens, session) = *signed_in;
            let me = me_response(&state, &session).await?;
            (
                cookies::issue(&tokens, state.config().public_url_is_https()),
                ApiResponse::ok(LoginData::SignedIn(Box::new(me))),
            )
                .into_response()
        }
        LoginOutcome::MfaRequired(challenge) => {
            ApiResponse::ok(LoginData::MfaRequired(MfaPending {
                mfa_required: true,
                mfa_token: challenge.token,
                methods: method_names(&challenge.methods),
                expires_at: challenge.expires_at,
            }))
            .into_response()
        }
    })
}

#[derive(Deserialize, ToSchema)]
pub struct LoginOptionsRequest {
    #[schema(value_type = String)]
    pub mfa_token: SecretString,
}

/// Passkey prompt for a sign-in that waits for the second factor. Pass `publicKey` to
/// `PublicKeyCredential.parseRequestOptionsFromJSON` and `navigator.credentials.get`.
#[utoipa::path(
    post, path = "/v1/auth/login/options", tag = "auth",
    request_body = LoginOptionsRequest,
    responses(
        (status = 200, description = "Options", body = ApiResponse<Object>),
        (status = 401, description = "MFA_EXPIRED: sign in again", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: the account has no passkey", body = ErrorEnvelope)
    )
)]
pub async fn login_passkey_options(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<LoginOptionsRequest>,
) -> Result<ApiResponse<RequestChallengeResponse>, ApiError> {
    let options = state
        .auth()
        .login_passkey_options(body.mfa_token.expose())
        .await?;
    Ok(ApiResponse::ok(options))
}

#[derive(Deserialize, ToSchema)]
pub struct LoginMfaRequest {
    #[schema(value_type = String)]
    pub mfa_token: SecretString,
    #[serde(flatten)]
    pub factor: FactorInput,
}

/// Finish the sign-in with exactly one second factor.
#[utoipa::path(
    post, path = "/v1/auth/login/mfa", tag = "auth",
    request_body = LoginMfaRequest,
    responses(
        (status = 200, description = "Signed in; session cookies are set", body = ApiResponse<Me>),
        (status = 401, description = "MFA_INVALID, or MFA_EXPIRED: sign in again", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After", body = ErrorEnvelope)
    )
)]
pub async fn login_mfa(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<LoginMfaRequest>,
) -> Result<(SetCookies, ApiResponse<Me>), ApiError> {
    let factor = body
        .factor
        .factor()?
        .ok_or_else(|| Error::validation(serde_json::json!({ "code": "required" })))?;
    let (tokens, session) = state
        .auth()
        .login_mfa(body.mfa_token.expose(), &factor, &meta)
        .await?;
    let me = me_response(&state, &session).await?;
    Ok((
        cookies::issue(&tokens, state.config().public_url_is_https()),
        ApiResponse::ok(me),
    ))
}

/// Exchange the refresh cookie for new session cookies.
///
/// Each refresh token works once. The previous token is accepted one more time within 10 seconds
/// in case the response was lost; any other reuse revokes the session.
#[utoipa::path(
    post, path = "/v1/auth/refresh", tag = "auth", security(("refresh" = [])),
    params(("X-CSRF-Token" = String, Header, description = "Value of the rw_csrf cookie")),
    responses(
        (status = 200, description = "New session cookies are set", body = ApiResponse<Me>),
        (status = 401, description = "UNAUTHORIZED / SESSION_EXPIRED; cookies are cleared", body = ErrorEnvelope),
        (status = 403, description = "CSRF_INVALID", body = ErrorEnvelope)
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    Meta(meta): Meta,
    headers: HeaderMap,
) -> Response {
    let secure = state.config().public_url_is_https();
    let result = async {
        let token = cookies::get(&headers, cookies::REFRESH).ok_or(ErrorCode::Unauthorized)?;
        let csrf = cookies::csrf_pair(&headers).ok_or(ErrorCode::CsrfInvalid)?;
        let (tokens, session) = state
            .auth()
            .refresh(token, csrf, &meta, presence(&headers))
            .await?;
        Ok::<_, ApiError>((tokens, me_response(&state, &session).await?))
    }
    .await;
    match result {
        Ok((tokens, me)) => (cookies::issue(&tokens, secure), ApiResponse::ok(me)).into_response(),
        // Without a usable session the remaining cookies only cause pointless retries.
        Err(e)
            if matches!(
                e.code(),
                ErrorCode::SessionExpired | ErrorCode::Unauthorized
            ) =>
        {
            (cookies::clear(secure), e).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// Sign out.
#[utoipa::path(
    post, path = "/v1/auth/logout", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Signed out", body = ApiResponse<Empty>),
        (status = 401, description = "UNAUTHORIZED / SESSION_EXPIRED", body = ErrorEnvelope),
        (status = 403, description = "CSRF_INVALID", body = ErrorEnvelope)
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
) -> Result<(SetCookies, ApiResponse<Empty>), ApiError> {
    match state
        .auth()
        .revoke_session(session.user_id, session.id, true, &meta)
        .await
    {
        // Already ended by a parallel request: the goal is reached.
        Err(e) if e.code() != ErrorCode::NotFound => return Err(e.into()),
        _ => {}
    }
    Ok((
        cookies::clear(state.config().public_url_is_https()),
        ApiResponse::ok(Empty {}),
    ))
}

/// Current person, tenant, and permissions.
#[utoipa::path(
    get, path = "/v1/auth/me", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Current session", body = ApiResponse<Me>),
        (status = 401, description = "UNAUTHORIZED / SESSION_EXPIRED", body = ErrorEnvelope),
        (status = 403, description = "SETUP_REQUIRED", body = ErrorEnvelope)
    )
)]
pub async fn me(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<Me>, ApiError> {
    Ok(ApiResponse::ok(me_response(&state, &session).await?))
}

#[derive(Deserialize, ToSchema)]
pub struct StepUpRequest {
    /// Not needed with a passkey.
    #[schema(value_type = Option<String>)]
    pub password: Option<SecretString>,
    #[serde(flatten)]
    pub factor: FactorInput,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StepUpData {
    #[serde(with = "time::serde::rfc3339")]
    pub step_up_expires_at: OffsetDateTime,
}

/// Passkey prompt for `/v1/auth/step-up`.
#[utoipa::path(
    post, path = "/v1/auth/step-up/options", tag = "auth", security(("session" = [])),
    responses(
        (status = 200, description = "Options", body = ApiResponse<Object>),
        (status = 409, description = "CONFLICT: the account has no passkey", body = ErrorEnvelope)
    )
)]
pub async fn step_up_options(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
) -> Result<ApiResponse<RequestChallengeResponse>, ApiError> {
    Ok(ApiResponse::ok(
        state.auth().step_up_options(&session).await?,
    ))
}

/// Confirm your identity to unlock sensitive actions for 10 minutes: with a passkey alone, or
/// with the password plus a code when the account has a second factor.
#[utoipa::path(
    post, path = "/v1/auth/step-up", tag = "auth", security(("session" = [])),
    request_body = StepUpRequest,
    responses(
        (status = 200, description = "Confirmed", body = ApiResponse<StepUpData>),
        (status = 401, description = "INVALID_CREDENTIALS / MFA_INVALID / MFA_EXPIRED", body = ErrorEnvelope),
        (status = 403, description = "MFA_REQUIRED: `details.methods` lists the accepted factors", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn step_up(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<StepUpRequest>,
) -> Result<ApiResponse<StepUpData>, ApiError> {
    let input = StepUp {
        password: body.password,
        factor: body.factor.factor()?,
    };
    let step_up_expires_at = state.auth().step_up(&session, &input, &meta).await?;
    Ok(ApiResponse::ok(StepUpData { step_up_expires_at }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasswordRequest {
    #[schema(value_type = String)]
    pub current_password: SecretString,
    #[schema(value_type = String)]
    pub new_password: SecretString,
}

/// Change the password. All other sessions end.
#[utoipa::path(
    post, path = "/v1/auth/password", tag = "auth", security(("session" = [])),
    request_body = PasswordRequest,
    responses(
        (status = 200, description = "Changed", body = ApiResponse<Empty>),
        (status = 401, description = "INVALID_CREDENTIALS", body = ErrorEnvelope),
        (status = 422, description = "WEAK_PASSWORD", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn change_password(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<PasswordRequest>,
) -> Result<ApiResponse<Empty>, ApiError> {
    state
        .auth()
        .change_password(&session, &body.current_password, &body.new_password, &meta)
        .await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

/// Email a link for setting a new password. The answer is the same whether or not an account has
/// this address.
#[utoipa::path(
    post, path = "/v1/auth/password/forgot", tag = "auth",
    request_body = ForgotPasswordRequest,
    responses(
        (status = 200, description = "A link is on its way if the account exists", body = ApiResponse<Empty>),
        (status = 422, description = "CAPABILITY_NOT_SUPPORTED: this instance has no mail server", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED, see Retry-After", body = ErrorEnvelope)
    )
)]
pub async fn forgot_password(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<ForgotPasswordRequest>,
) -> Result<ApiResponse<Empty>, ApiError> {
    state
        .auth()
        .request_password_reset(&body.email, &meta)
        .await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ResetPasswordRequest {
    /// `token` from the fragment of the link.
    #[schema(value_type = String)]
    pub token: SecretString,
    #[schema(value_type = String)]
    pub new_password: SecretString,
}

/// Set a new password with a reset link. All sessions end. This does not sign in, and second
/// factors stay required.
#[utoipa::path(
    post, path = "/v1/auth/password/reset", tag = "auth",
    request_body = ResetPasswordRequest,
    responses(
        (status = 200, description = "Changed; sign in with the new password", body = ApiResponse<Empty>),
        (status = 410, description = "LINK_INVALID: used, expired, or replaced", body = ErrorEnvelope),
        (status = 422, description = "WEAK_PASSWORD", body = ErrorEnvelope)
    )
)]
pub async fn reset_password(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<ResetPasswordRequest>,
) -> Result<ApiResponse<Empty>, ApiError> {
    state
        .auth()
        .reset_password(body.token.expose(), &body.new_password, &meta)
        .await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SwitchTenantRequest {
    /// A tenant from `tenants` in `/v1/auth/me`. Membership is checked.
    pub tenant_id: String,
}

/// Switch the active tenant of this session.
#[utoipa::path(
    post, path = "/v1/auth/tenant", tag = "auth", security(("session" = [])),
    request_body = SwitchTenantRequest,
    responses(
        (status = 200, description = "Switched", body = ApiResponse<Me>),
        (status = 404, description = "NOT_FOUND: no such tenant, or not a member", body = ErrorEnvelope)
    )
)]
pub async fn switch_tenant(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    ApiJson(body): ApiJson<SwitchTenantRequest>,
) -> Result<ApiResponse<Me>, ApiError> {
    let tenant_id = parse_id(IdPrefix::Tenant, &body.tenant_id)?;
    let session = state.auth().switch_tenant(&session, tenant_id).await?;
    Ok(ApiResponse::ok(me_response(&state, &session).await?))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginSession {
    #[schema(example = "lgn_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    /// The session making this request.
    pub current: bool,
    #[schema(example = "Chrome on macOS")]
    pub device: String,
    pub ip: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// Own active login sessions, newest first.
#[utoipa::path(
    get, path = "/v1/auth/sessions", tag = "auth", security(("session" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses((status = 200, description = "Sessions", body = ApiResponse<Vec<LoginSession>>))
)]
pub async fn list_sessions(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    paging: Paging,
) -> Result<ApiResponse<Vec<LoginSession>>, ApiError> {
    let page = state
        .auth()
        .list_sessions(session.user_id, paging.cursor, paging.limit)
        .await?;
    Ok(paged(page, |s: SessionRow| LoginSession {
        id: display_id(IdPrefix::LoginSession, s.id),
        current: s.id == session.id,
        device: s.device,
        ip: s.ip,
        created_at: s.created_at,
        last_seen_at: s.last_seen_at,
        expires_at: s.expires_at,
    }))
}

/// End one of the own sessions.
#[utoipa::path(
    delete, path = "/v1/auth/sessions/{id}", tag = "auth", security(("session" = [])),
    params(("id" = String, Path, description = "Login session ID (`lgn_...`)")),
    responses(
        (status = 200, description = "Ended", body = ApiResponse<Empty>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn revoke_session(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::LoginSession, &id)?;
    state
        .auth()
        .revoke_session(session.user_id, id, false, &meta)
        .await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokedData {
    pub revoked: u64,
}

/// End all own sessions except the current one.
#[utoipa::path(
    post, path = "/v1/auth/sessions/revoke-all", tag = "auth", security(("session" = [])),
    responses((status = 200, description = "Ended", body = ApiResponse<RevokedData>))
)]
pub async fn revoke_all_sessions(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
) -> Result<ApiResponse<RevokedData>, ApiError> {
    let revoked = state
        .auth()
        .revoke_other_sessions(session.user_id, session.id, &meta)
        .await?;
    Ok(ApiResponse::ok(RevokedData { revoked }))
}
