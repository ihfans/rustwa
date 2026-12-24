//! WhatsApp sessions of the active tenant.
//!
//! Commands are recorded and carried out by a worker, so they answer 202 and the status follows.

use std::time::Duration;

use axum::extract::{Path, State};
use http::{Method, StatusCode};
use rustwa_auth::with_meta;
use rustwa_core::{Error, ErrorCode, IdPrefix};
use rustwa_crypto::KeyManagementProvider;
use rustwa_provider::{Capability, CapabilitySet, PairingKind, PhoneNumber, ProviderType};
use rustwa_session::accounts;
use rustwa_session::sessions::{self, NewSession, Pairing};
use rustwa_storage::audit;
use rustwa_tenancy::quota::{self, Quota};
use rustwa_tenancy::{Permission, tenant_tx};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::access::{Access, ApiRoutes, TenantAuth, display_id};
use crate::error::ErrorEnvelope;
use crate::extract::{ApiJson, Meta, Paging, invalid_field, paged, parse_id};
use crate::routes::auth::Empty;
use crate::{ApiError, ApiResponse, AppState};

/// How long a request for a pairing code waits for the worker to report it.
const PAIRING_CODE_WAIT: Duration = Duration::from_secs(8);
const PAIRING_CODE_POLL: Duration = Duration::from_millis(250);

pub fn routes(state: &AppState) -> ApiRoutes {
    let read = Access::Tenant(Permission::SessionRead);
    let create_rule = Access::Tenant(Permission::SessionCreate);
    let connect_rule = Access::Tenant(Permission::SessionConnect);
    let delete_rule = Access::Tenant(Permission::SessionDelete).with_step_up();
    ApiRoutes::new(state.clone())
        .route(Method::GET, "/v1/providers", read, list_providers)
        .route(Method::GET, "/v1/sessions", read, list)
        .route(Method::POST, "/v1/sessions", create_rule, create)
        .route(Method::GET, "/v1/sessions/{id}", read, get)
        .route(Method::PATCH, "/v1/sessions/{id}", create_rule, update)
        .route(Method::DELETE, "/v1/sessions/{id}", delete_rule, remove)
        .route(
            Method::POST,
            "/v1/sessions/{id}/connect",
            connect_rule,
            connect,
        )
        .route(
            Method::POST,
            "/v1/sessions/{id}/disconnect",
            connect_rule,
            disconnect,
        )
        .route(
            Method::POST,
            "/v1/sessions/{id}/restart",
            connect_rule,
            restart,
        )
        .route(Method::GET, "/v1/sessions/{id}/status", read, status)
        .route(Method::GET, "/v1/sessions/{id}/qr", connect_rule, qr)
        .route(
            Method::POST,
            "/v1/sessions/{id}/pairing-code",
            connect_rule,
            pairing_code,
        )
}

#[derive(Debug, Serialize, ToSchema)]
pub struct Session {
    #[schema(example = "ses_01JFZ8Y3W1N4V9Q2K7T5M6R0AB")]
    pub id: String,
    pub name: String,
    /// `cloud_official` | `web_unofficial` | `sandbox`
    pub provider_type: String,
    /// Nothing is really sent or received.
    pub simulated: bool,
    /// E.164, known after pairing.
    pub phone_number: Option<String>,
    #[serde(flatten)]
    pub state: SessionState,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionState {
    /// `CREATED`, `INITIALIZING`, `WAITING_FOR_PAIRING`, `CONNECTING`, `CONNECTED`,
    /// `DISCONNECTED`, `RECONNECTING`, `AUTHENTICATION_REQUIRED`, `DEGRADED`, `FAILED`,
    /// `BANNED_OR_LOGGED_OUT`, `STOPPING`, `STOPPED`
    pub status: String,
    /// What was asked for: `running` | `stopped`. The status follows.
    pub desired_state: String,
    /// Whether it can connect without pairing again.
    pub paired: bool,
    /// Why the last connection ended.
    pub last_error: Option<SessionError>,
    /// Attempts in a row without a stable connection.
    pub retry_count: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub next_retry_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_connected_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_disconnected_at: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionError {
    #[schema(example = "PROVIDER_UNAVAILABLE")]
    pub code: String,
    #[schema(example = "connection_lost")]
    pub reason: Option<String>,
}

impl SessionState {
    fn of(s: &sessions::Session) -> Self {
        Self {
            status: s.status.as_str().to_owned(),
            desired_state: if s.wanted { "running" } else { "stopped" }.to_owned(),
            paired: s.has_reference,
            last_error: s.last_error.as_ref().map(|e| SessionError {
                code: e.code.clone(),
                reason: e.reason.clone(),
            }),
            retry_count: s.retry_count,
            next_retry_at: s.next_retry_at,
            last_connected_at: s.last_connected_at,
            last_disconnected_at: s.last_disconnected_at,
        }
    }
}

impl From<sessions::Session> for Session {
    fn from(s: sessions::Session) -> Self {
        Self {
            id: display_id(IdPrefix::Session, s.id),
            provider_type: s.provider_type.as_str().to_owned(),
            simulated: s.provider_type.is_simulated(),
            state: SessionState::of(&s),
            phone_number: s.phone_number.map(|p| p.as_str().to_owned()),
            name: s.name,
            created_at: s.created_at,
            updated_at: s.updated_at,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionStatusReport {
    #[serde(flatten)]
    pub state: SessionState,
    /// What the provider can do, e.g. `send_text`. Empty when it is not installed here.
    pub capabilities: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct PairingState {
    pub status: String,
    /// `null` until the worker has it, and once the pairing is over.
    pub pairing: Option<PairingInfo>,
}

/// Data that links a phone. Show it only to the person who is connecting.
#[derive(Serialize, ToSchema)]
pub struct PairingInfo {
    /// `qr`: contents of a QR code. `code`: to be typed on the phone.
    pub kind: String,
    pub payload: String,
    /// Fetch again after this time.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl PairingState {
    fn new(session: &sessions::Session, pairing: Option<Pairing>) -> Result<Self, Error> {
        let pairing = pairing
            .map(|p| {
                Ok::<_, Error>(PairingInfo {
                    kind: match p.kind {
                        PairingKind::Qr => "qr".to_owned(),
                        PairingKind::Code => "code".to_owned(),
                    },
                    payload: std::str::from_utf8(p.payload.expose())
                        .map_err(|_| Error::internal("pairing data is not UTF-8"))?
                        .to_owned(),
                    expires_at: p.expires_at,
                })
            })
            .transpose()?;
        Ok(Self {
            status: session.status.as_str().to_owned(),
            pairing,
        })
    }
}

/// Session secrets are encrypted, so nothing can be connected without the master key.
fn kms(state: &AppState) -> Result<&dyn KeyManagementProvider, ApiError> {
    state.kms().ok_or_else(|| {
        Error::new(ErrorCode::CapabilityNotSupported)
            .with_details(json!({ "reason": "master_key_missing" }))
            .into()
    })
}

/// `PROVIDER_DISABLED` when this instance does not have the provider.
pub(super) fn capabilities(
    state: &AppState,
    provider: ProviderType,
) -> Result<CapabilitySet, ApiError> {
    Ok(state
        .providers()
        .capabilities(provider)
        .map_err(Error::from)?)
}

async fn record(
    tx: &mut rustwa_tenancy::TenantTx,
    auth: &TenantAuth,
    meta: &Meta,
    action: &str,
    id: Uuid,
    details: &[(&str, serde_json::Value)],
) -> Result<(), ApiError> {
    let mut entry = auth
        .audit(meta, action)
        .resource("session", Some(&display_id(IdPrefix::Session, id)));
    for (key, value) in details {
        entry = with_meta(entry, key, value.clone());
    }
    audit::insert(&mut **tx, &entry).await?;
    Ok(())
}

/// A provider that sessions can be created with.
#[derive(Debug, Serialize, ToSchema)]
pub struct ProviderInfo {
    /// `cloud_official` | `web_unofficial` | `sandbox`
    pub provider_type: String,
    /// Nothing is really sent or received.
    pub simulated: bool,
    /// What its sessions can do, e.g. `send_text`.
    #[schema(value_type = Vec<String>)]
    pub capabilities: CapabilitySet,
}

/// Providers installed on this instance. One of them can still be switched off for a while, which
/// shows when a session is created or connected.
#[utoipa::path(
    get, path = "/v1/providers", tag = "sessions", security(("session" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Providers", body = ApiResponse<Vec<ProviderInfo>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list_providers(
    State(state): State<AppState>,
) -> Result<ApiResponse<Vec<ProviderInfo>>, ApiError> {
    let providers = state.providers().types().map(|provider| {
        Ok(ProviderInfo {
            provider_type: provider.as_str().to_owned(),
            simulated: provider.is_simulated(),
            capabilities: capabilities(&state, provider)?,
        })
    });
    Ok(ApiResponse::ok(providers.collect::<Result<_, ApiError>>()?))
}

/// Sessions, newest first.
#[utoipa::path(
    get, path = "/v1/sessions", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(
        ("limit" = Option<i64>, Query, description = "1 to 100, default 50"),
        ("cursor" = Option<String>, Query, description = "`next_cursor` of the previous page")
    ),
    responses(
        (status = 200, description = "Sessions", body = ApiResponse<Vec<Session>>),
        (status = 403, description = "FORBIDDEN / TENANT_SUSPENDED", body = ErrorEnvelope)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    auth: TenantAuth,
    paging: Paging,
) -> Result<ApiResponse<Vec<Session>>, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let page = sessions::list(&mut tx, paging.limit, paging.cursor).await?;
    tx.commit().await?;
    Ok(paged(page, Session::from))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    pub name: String,
    /// A provider of this instance, e.g. `sandbox`.
    pub provider_type: String,
}

/// Create a session. Connect it afterwards.
#[utoipa::path(
    post, path = "/v1/sessions", tag = "sessions", security(("session" = []), ("api_key" = [])),
    request_body = CreateSessionRequest,
    responses(
        (status = 201, description = "Created", body = ApiResponse<Session>),
        (status = 403, description = "PROVIDER_DISABLED: not available on this instance", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope),
        (status = 429, description = "QUOTA_EXCEEDED", body = ErrorEnvelope)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    ApiJson(body): ApiJson<CreateSessionRequest>,
) -> Result<ApiResponse<Session>, ApiError> {
    let provider: ProviderType = body
        .provider_type
        .parse()
        .map_err(|()| invalid_field("provider_type"))?;
    capabilities(&state, provider)?;
    let kms = kms(&state)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    quota::enforce(&mut tx, &auth.ctx, Quota::MaxSessions).await?;
    let account = accounts::shared(&mut tx, kms, provider).await?;
    let new = NewSession {
        provider_account_id: account.id,
        name: &body.name,
        phone_number: None,
    };
    let session = sessions::create(&mut tx, &new).await?;
    let details = [("provider_type", json!(provider))];
    record(
        &mut tx,
        &auth,
        &meta,
        "session.created",
        session.id,
        &details,
    )
    .await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()).with_status(StatusCode::CREATED))
}

/// One session.
#[utoipa::path(
    get, path = "/v1/sessions/{id}", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 200, description = "Session", body = ApiResponse<Session>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn get(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<Session>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::get(&mut tx, id).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()))
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSessionRequest {
    pub name: String,
}

/// Rename a session.
#[utoipa::path(
    patch, path = "/v1/sessions/{id}", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    request_body = UpdateSessionRequest,
    responses(
        (status = 200, description = "Session", body = ApiResponse<Session>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR", body = ErrorEnvelope)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<UpdateSessionRequest>,
) -> Result<ApiResponse<Session>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::rename(&mut tx, id, &body.name).await?;
    record(&mut tx, &auth, &meta, "session.updated", id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()))
}

/// Delete a stopped session and its keys. This does not unlink the phone: disconnect with
/// `logout` first. People need a recent confirmation of their identity.
#[utoipa::path(
    delete, path = "/v1/sessions/{id}", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 200, description = "Deleted", body = ApiResponse<Empty>),
        (status = 403, description = "STEP_UP_REQUIRED / FORBIDDEN", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `session_in_use`; disconnect it first", body = ErrorEnvelope)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Empty>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    sessions::delete(&mut tx, id).await?;
    record(&mut tx, &auth, &meta, "session.deleted", id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(Empty {}))
}

/// Connect a session. A session that was never paired then offers a QR code. Does nothing when
/// it is already meant to be connected.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/connect", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 202, description = "Accepted; follow the status", body = ApiResponse<Session>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn connect(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Session>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (session, changed) = sessions::request_connect(&mut tx, id).await?;
    capabilities(&state, session.provider_type)?;
    kms(&state)?;
    if changed {
        record(&mut tx, &auth, &meta, "session.connect_requested", id, &[]).await?;
    }
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()).with_status(StatusCode::ACCEPTED))
}

#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DisconnectRequest {
    /// Also unlink the phone. The session has to be paired again afterwards.
    #[serde(default)]
    pub logout: bool,
}

/// Disconnect a session and keep it that way. With `logout` the phone is unlinked too, which
/// needs an open connection.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/disconnect", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    request_body = DisconnectRequest,
    responses(
        (status = 202, description = "Accepted; follow the status", body = ApiResponse<Session>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "SESSION_NOT_CONNECTED: cannot unlink the phone now", body = ErrorEnvelope)
    )
)]
pub async fn disconnect(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<DisconnectRequest>,
) -> Result<ApiResponse<Session>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let (session, changed) = sessions::request_disconnect(&mut tx, id, body.logout).await?;
    if changed {
        let details = [("logout", json!(body.logout))];
        let action = "session.disconnect_requested";
        record(&mut tx, &auth, &meta, action, id, &details).await?;
    }
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()).with_status(StatusCode::ACCEPTED))
}

/// Close the connection, if any, and connect again.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/restart", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 202, description = "Accepted; follow the status", body = ApiResponse<Session>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn restart(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
) -> Result<ApiResponse<Session>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::request_restart(&mut tx, id).await?;
    capabilities(&state, session.provider_type)?;
    kms(&state)?;
    record(&mut tx, &auth, &meta, "session.restart_requested", id, &[]).await?;
    tx.commit().await?;
    Ok(ApiResponse::ok(session.into()).with_status(StatusCode::ACCEPTED))
}

/// Connection status and what the provider can do.
#[utoipa::path(
    get, path = "/v1/sessions/{id}/status", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 200, description = "Status", body = ApiResponse<SessionStatusReport>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn status(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<SessionStatusReport>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::get(&mut tx, id).await?;
    tx.commit().await?;
    let offered = state
        .providers()
        .capabilities(session.provider_type)
        .unwrap_or(CapabilitySet::EMPTY);
    Ok(ApiResponse::ok(SessionStatusReport {
        state: SessionState::of(&session),
        capabilities: Capability::ALL
            .iter()
            .filter(|c| offered.contains(**c))
            .map(|c| c.as_str().to_owned())
            .collect(),
    }))
}

/// Current pairing data. Poll it while the status is `INITIALIZING` or `WAITING_FOR_PAIRING`;
/// it changes about every 20 seconds.
#[utoipa::path(
    get, path = "/v1/sessions/{id}/qr", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    responses(
        (status = 200, description = "Pairing data, if any", body = ApiResponse<PairingState>),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope)
    )
)]
pub async fn qr(
    State(state): State<AppState>,
    auth: TenantAuth,
    Path(id): Path<String>,
) -> Result<ApiResponse<PairingState>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    Ok(ApiResponse::ok(pairing(&state, &auth, id).await?))
}

async fn pairing(state: &AppState, auth: &TenantAuth, id: Uuid) -> Result<PairingState, ApiError> {
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::get(&mut tx, id).await?;
    let pairing = match state.kms() {
        Some(kms) => sessions::load_pairing(&mut tx, kms, id).await?,
        None => None,
    };
    tx.commit().await?;
    Ok(PairingState::new(&session, pairing)?)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PairingCodeRequest {
    /// Number of the phone to link, in E.164 format.
    #[schema(example = "+6281234567890")]
    pub phone_number: String,
}

/// Pair by typing a code on the phone instead of scanning a QR code. Starts a new pairing. When
/// `pairing` is `null` the code was not ready in time; fetch it from `/qr`.
#[utoipa::path(
    post, path = "/v1/sessions/{id}/pairing-code", tag = "sessions", security(("session" = []), ("api_key" = [])),
    params(("id" = String, Path, description = "Session ID (`ses_...`)")),
    request_body = PairingCodeRequest,
    responses(
        (status = 202, description = "Pairing started", body = ApiResponse<PairingState>),
        (status = 403, description = "PROVIDER_DISABLED", body = ErrorEnvelope),
        (status = 404, description = "NOT_FOUND", body = ErrorEnvelope),
        (status = 409, description = "CONFLICT: `details.reason` is `already_paired`", body = ErrorEnvelope),
        (status = 422, description = "VALIDATION_ERROR / CAPABILITY_NOT_SUPPORTED", body = ErrorEnvelope)
    )
)]
pub async fn pairing_code(
    State(state): State<AppState>,
    auth: TenantAuth,
    meta: Meta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PairingCodeRequest>,
) -> Result<ApiResponse<PairingState>, ApiError> {
    let id = parse_id(IdPrefix::Session, &id)?;
    let phone: PhoneNumber = body
        .phone_number
        .parse()
        .map_err(|_| invalid_field("phone_number"))?;
    let mut tx = tenant_tx(state.pool(), &auth.ctx).await?;
    let session = sessions::request_pairing_code(&mut tx, id, &phone).await?;
    let needed = CapabilitySet::of(&[Capability::PairingCode]);
    let missing = needed.minus(capabilities(&state, session.provider_type)?);
    if !missing.is_empty() {
        let err = rustwa_provider::ProviderError::missing_capabilities(missing);
        return Err(Error::from(err).into());
    }
    kms(&state)?;
    let action = "session.pairing_code_requested";
    record(&mut tx, &auth, &meta, action, id, &[]).await?;
    tx.commit().await?;

    let deadline = tokio::time::Instant::now() + PAIRING_CODE_WAIT;
    loop {
        let current = pairing(&state, &auth, id).await?;
        if current.pairing.is_some() || tokio::time::Instant::now() >= deadline {
            return Ok(ApiResponse::ok(current).with_status(StatusCode::ACCEPTED));
        }
        tokio::time::sleep(PAIRING_CODE_POLL).await;
    }
}
