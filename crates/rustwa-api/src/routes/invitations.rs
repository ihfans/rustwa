//! Invitations: sending them as a member, and following the link as the invited person.

use axum::extract::{Path, State};
use http::{Method, StatusCode};
use rustwa_auth::invitations::{IssuedInvitation, Registration};
use rustwa_core::{IdPrefix, SecretString};
use rustwa_i18n::Locale;
use rustwa_tenancy::{Permission, TenantRole, invitations, tenant_tx};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::access::{Access, ApiRoutes, CurrentSession, TenantAuth, display_id};
use crate::cookies::{self, SetCookies};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::routes::auth::{Empty, Me, me_response};
use crate::{ApiError, ApiResponse, AppState};

pub fn routes(state: &AppState) -> ApiRoutes {
    let rule = Access::SessionTenant(Permission::UserManage);
    ApiRoutes::new(state.clone())
        .route(
            Method::POST,
            "/v1/users/invite",
            rule.with_step_up(),
            create,
        )
        .route(Method::GET, "/v1/users/invitations", rule, list)
        .route(
            Method::POST,
            "/v1/users/invitations/{id}/resend",
            rule.with_step_up(),
            resend,
        )
        .route(Method::DELETE, "/v1/users/invitations/{id}", rule, revoke)
        .route(
            Method::POST,
            "/v1/auth/invitations/lookup",
            Access::Public,
            lookup,
        )
        .route(
            Method::POST,
            "/v1/auth/invitations/register",
            Access::Public,
            register,
        )
        .route(
            Method::POST,
            "/v1/auth/invitations/accept",
            Access::Session,
            accept,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Invitation {
    #[schema(example = "inv_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub email: String,
    pub role: String,
    /// Name of the sender. `null` when that person left the tenant; the link is invalid then, and
    /// sending it again makes it valid.
    pub invited_by: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl From<invitations::Invitation> for Invitation {
    fn from(i: invitations::Invitation) -> Self {
        Self {
            id: display_id(IdPrefix::Invitation, i.id),
            email: i.email,
            role: i.role,
            invited_by: i.invited_by,
            created_at: i.created_at,
            expires_at: i.expires_at,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct SentInvitation {
    pub invitation: Invitation,
    /// Only on instances without a mail server: hand this link to the invited person yourself. It
    /// is shown once. `null` when an email was queued.
    pub accept_url: Option<String>,
}

impl From<IssuedInvitation> for SentInvitation {
    fn from(i: IssuedInvitation) -> Self {
        Self {
            invitation: i.invitation.into(),
            accept_url: i.link.map(|l| l.expose().to_owned()),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct InviteRequest {
    pub email: String,
    /// `owner` | `admin` | `developer` | `marketer` | `agent` | `approver` | `viewer`
    pub role: String,
    /// Language of the email, `en` or `id`. Default: the language of the sender.
    pub locale: Option<String>,
}

/// Invite somebody by email. The link works once and for 7 days. Only an owner may invite owners.
#[utoipa::path(
    post, path = "/v1/users/invite", tag = "users", security(("session" = [])),
    request_body = InviteRequest,
    responses(
        (status = 201, description = "Invited", body = ApiResponse<SentInvitation>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `already_member` or `already_invited`", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED / RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<InviteRequest>,
) -> Result<(StatusCode, ApiResponse<SentInvitation>), ApiError> {
    let role: TenantRole = body.role.parse().map_err(|()| invalid_field("role"))?;
    let locale: Locale = match &body.locale {
        Some(l) => l.parse().map_err(|_| invalid_field("locale"))?,
        None => session.locale.parse().unwrap_or_default(),
    };
    let issued = state
        .auth()
        .invite(&auth.ctx, session.user_id, &body.email, role, locale, &meta)
        .await?;
    Ok((StatusCode::CREATED, ApiResponse::ok(issued.into())))
}

/// Open invitations, newest first. Expired ones stay listed until they are revoked or sent again.
#[utoipa::path(
    get, path = "/v1/users/invitations", tag = "users", security(("session" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Invitations", body = ApiResponse<Vec<Invitation>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<Invitation>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = invitations::list(&mut tx, paging.cursor, paging.limit).await?;
    tx.commit().await?;
    Ok(paged(page, Invitation::from))
}

/// Send an invitation again with a new link, valid for 7 days. The previous link stops working.
#[utoipa::path(
    post, path = "/v1/users/invitations/{id}/resend", tag = "users", security(("session" = [])),
    params(("id" = String, Path, description = "Invitation ID (`inv_...`)")),
    responses(
        (status = 200, description = "Sent again", body = ApiResponse<SentInvitation>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 429, description = "RATE_LIMITED", body = ErrorEnvelope)
    )
)]
pub async fn resend(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<SentInvitation>, ApiError> {
    let id = parse_id(IdPrefix::Invitation, &id)?;
    let issued = state
        .auth()
        .resend_invitation(&auth.ctx, session.user_id, id, &meta)
        .await?;
    Ok(ApiResponse::ok(issued.into()))
}

/// Withdraw an invitation.
#[utoipa::path(
    delete, path = "/v1/users/invitations/{id}", tag = "users", security(("session" = [])),
    params(("id" = String, Path, description = "Invitation ID (`inv_...`)")),
    responses(
        (status = 200, description = "Withdrawn", body = ApiResponse<Empty>),
        (status = 403, description = "FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    auth: TenantAuth,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::Invitation, &id)?;
    state
        .auth()
        .revoke_invitation(&auth.ctx, session.user_id, id, &meta)
        .await?;
    Ok(ApiResponse::ok(Empty {}))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct InvitationTokenRequest {
    /// `token` from the fragment of the link.
    #[schema(value_type = String)]
    pub token: SecretString,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct InvitationInfo {
    pub tenant_name: String,
    pub invited_by: String,
    pub email: String,
    pub role: String,
    /// `true`: sign in and use `/v1/auth/invitations/accept`. `false`: use
    /// `/v1/auth/invitations/register`.
    pub account_exists: bool,
}

/// What an invitation link leads to.
#[utoipa::path(
    post, path = "/v1/auth/invitations/lookup", tag = "auth",
    request_body = InvitationTokenRequest,
    responses(
        (status = 200, description = "Invitation", body = ApiResponse<InvitationInfo>),
        (status = 403, description = "TENANT_SUSPENDED", body = ErrorEnvelope),
        (status = 410, description = "LINK_INVALID: used, expired, withdrawn, or replaced", body = ErrorEnvelope)
    )
)]
pub async fn lookup(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<InvitationTokenRequest>,
) -> Result<ApiResponse<InvitationInfo>, ApiError> {
    let info = state.auth().invitation_info(body.token.expose()).await?;
    Ok(ApiResponse::ok(InvitationInfo {
        tenant_name: info.tenant,
        invited_by: info.inviter,
        email: info.email,
        role: info.role.as_str().to_owned(),
        account_exists: info.account_exists,
    }))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    #[schema(value_type = String)]
    pub token: SecretString,
    pub name: String,
    #[schema(value_type = String)]
    pub password: SecretString,
    /// `en` or `id`
    pub locale: Option<String>,
    /// IANA time zone, default `UTC`.
    pub timezone: Option<String>,
}

/// Accept an invitation by creating an account for the invited address, and sign in.
#[utoipa::path(
    post, path = "/v1/auth/invitations/register", tag = "auth",
    request_body = RegisterRequest,
    responses(
        (status = 200, description = "Joined; session cookies are set", body = ApiResponse<Me>),
        (status = 403, description = "TENANT_SUSPENDED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `account_exists`", body = ErrorEnvelope),
        (status = 410, description = "LINK_INVALID", body = ErrorEnvelope),
        (status = 422, description = "WEAK_PASSWORD / VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED", body = ErrorEnvelope)
    )
)]
pub async fn register(
    State(state): State<AppState>,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<RegisterRequest>,
) -> Result<(SetCookies, ApiResponse<Me>), ApiError> {
    let locale = match &body.locale {
        Some(l) => l.parse().map_err(|_| invalid_field("locale"))?,
        None => state.config().default_locale(),
    };
    let input = Registration {
        token: body.token,
        name: body.name,
        password: body.password,
        locale,
        timezone: body.timezone.unwrap_or_else(|| "UTC".to_owned()),
    };
    let (tokens, session) = state.auth().register_invited(&input, &meta).await?;
    let me = me_response(&state, &session).await?;
    Ok((
        cookies::issue(&tokens, state.config().public_url_is_https()),
        ApiResponse::ok(me),
    ))
}

/// Accept an invitation with the signed-in account. Its tenant becomes the active one.
#[utoipa::path(
    post, path = "/v1/auth/invitations/accept", tag = "auth", security(("session" = [])),
    request_body = InvitationTokenRequest,
    responses(
        (status = 200, description = "Joined", body = ApiResponse<Me>),
        (status = 403, description = "FORBIDDEN: `details.reason` is `other_account` when the invitation is for another address / TENANT_SUSPENDED", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `already_member`", body = ErrorEnvelope),
        (status = 410, description = "LINK_INVALID", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED", body = ErrorEnvelope)
    )
)]
pub async fn accept(
    State(state): State<AppState>,
    CurrentSession(session): CurrentSession,
    Meta(meta): Meta,
    ApiJson(body): ApiJson<InvitationTokenRequest>,
) -> Result<ApiResponse<Me>, ApiError> {
    let session = state
        .auth()
        .accept_invitation(&session, body.token.expose(), &meta)
        .await?;
    Ok(ApiResponse::ok(me_response(&state, &session).await?))
}
