//! Route registration with a mandatory access rule, and the guard that enforces it.
//!
//! Routes are added through [`ApiRoutes`] only; there is no way to add one without a
//! [`RouteAccess`]. As a second line of defence, [`deny_undeclared`] answers requests to any
//! route missing from the registry with an error.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::{FromRequestParts, MatchedPath, Request, State};
use axum::handler::Handler;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use rustwa_auth::mfa::MfaMethod;
use rustwa_auth::sessions::{AuthSession, Presence};
use rustwa_core::{Error, ErrorCode, IdPrefix, PrefixedId};
use rustwa_storage::audit::{ActorType, NewAuditEntry};
use rustwa_tenancy::{ApiKeyAccess, Permission, PlatformActor, TenantContext, TenantRole};
use serde_json::json;
use uuid::Uuid;

use crate::cookies;
use crate::extract::{ClientIp, Meta};
use crate::middleware::setup_guard;
use crate::rate_limit::{Class, Denied};
use crate::{ApiError, AppState};

/// Who may call a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Anyone, even before the instance is set up.
    Open,
    /// Anyone, once the instance is set up.
    Public,
    /// Holder of a refresh cookie. The handler validates it together with the CSRF token.
    RefreshCookie,
    /// Any signed-in person, regardless of tenant state.
    Session,
    /// Signed-in person with this permission in the active tenant. API keys are refused.
    SessionTenant(Permission),
    /// Person or API key with this permission in its tenant.
    Tenant(Permission),
    /// Signed-in person whose platform role grants this permission, verified by a passkey.
    Platform(Permission),
}

impl Access {
    /// Additionally require a recent confirmation of the person's identity. An API key has nobody
    /// to ask: where keys are accepted at all, the permission granted to the key decides.
    pub const fn with_step_up(self) -> RouteAccess {
        RouteAccess {
            access: self,
            step_up: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteAccess {
    pub access: Access,
    pub step_up: bool,
}

impl From<Access> for RouteAccess {
    fn from(access: Access) -> Self {
        Self {
            access,
            step_up: false,
        }
    }
}

/// Registry entry of one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecl {
    pub method: Method,
    pub path: &'static str,
    pub rule: RouteAccess,
}

/// Router builder that forces a declared access rule per route.
pub struct ApiRoutes {
    state: AppState,
    router: Router<AppState>,
    declared: Vec<RouteDecl>,
}

impl ApiRoutes {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            router: Router::new(),
            declared: Vec::new(),
        }
    }

    /// Register a handler.
    ///
    /// # Panics
    /// At startup, when the method is not a standard one, the route is registered twice, or a
    /// permission is used at the wrong level.
    #[must_use]
    pub fn route<H, T>(
        mut self,
        method: Method,
        path: &'static str,
        rule: impl Into<RouteAccess>,
        handler: H,
    ) -> Self
    where
        H: Handler<T, AppState>,
        T: 'static,
    {
        let rule = rule.into();
        match rule.access {
            Access::Platform(p) => assert!(p.is_platform(), "{path}: {p} is a tenant permission"),
            Access::Tenant(p) | Access::SessionTenant(p) => {
                assert!(!p.is_platform(), "{path}: {p} is a platform permission");
            }
            _ => {}
        }
        let filter = MethodFilter::try_from(method.clone()).expect("standard HTTP method");
        let class = Class::of(&method, path, rule);
        let guarded = on(filter, handler)
            .route_layer(from_fn_with_state((self.state.clone(), rule, class), guard));
        self.router = self.router.route(path, guarded);
        self.declared.push(RouteDecl { method, path, rule });
        self
    }

    #[must_use]
    pub fn merge(mut self, other: ApiRoutes) -> Self {
        self.router = self.router.merge(other.router);
        self.declared.extend(other.declared);
        self
    }

    pub fn declared(&self) -> &[RouteDecl] {
        &self.declared
    }

    /// Finish the router. Every matched request is checked against the registry first.
    pub fn into_router(self) -> Router<AppState> {
        let registry: Arc<[RouteDecl]> = self.declared.into();
        self.router
            .route_layer(from_fn_with_state(registry, deny_undeclared))
    }
}

/// Refuse matched routes that are not in the registry.
pub async fn deny_undeclared(
    State(registry): State<Arc<[RouteDecl]>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    // axum serves HEAD through the GET handler.
    let method = if req.method() == Method::HEAD {
        &Method::GET
    } else {
        req.method()
    };
    let methods: Vec<&str> = registry
        .iter()
        .filter(|d| d.path == path)
        .map(|d| d.method.as_str())
        .collect();
    if methods.is_empty() {
        tracing::error!(route = %path, "route has no declared access rule; request refused");
        return ApiError::new(ErrorCode::InternalError).into_response();
    }
    if !methods.contains(&method.as_str()) {
        let mut response = ApiError::new(ErrorCode::MethodNotAllowed).into_response();
        if let Ok(v) = HeaderValue::from_str(&methods.join(", ")) {
            response.headers_mut().insert(header::ALLOW, v);
        }
        return response;
    }
    next.run(req).await
}

/// Authenticated caller, attached to the request by the guard.
#[derive(Debug, Clone)]
pub enum Principal {
    Session(Arc<AuthSession>),
    ApiKey(Arc<ApiKeyAccess>),
}

async fn guard(
    State((state, rule, class)): State<(AppState, RouteAccess, Class)>,
    req: Request,
    next: Next,
) -> Response {
    let limits = state.rate_limits();
    let ip = ClientIp::of(req.extensions()).0;
    // Before credentials are looked up in the database.
    if let Err(denied) = limits.check_address(class, ip) {
        return too_many_requests(denied);
    }
    let (mut parts, body) = req.into_parts();
    let principal = match authorize(&state, rule, &parts).await {
        Ok(principal) => principal,
        Err(e) => return e.into_response(),
    };
    let mut level = None;
    if let Some(p) = principal {
        // Only requests that are allowed count, so nobody else can use up these limits.
        match limits.check_caller(class, rule.access, &p) {
            Ok(l) => level = l,
            Err(denied) => return too_many_requests(denied),
        }
        parts.extensions.insert(p);
    }
    let mut response = next.run(Request::from_parts(parts, body)).await;
    // A 429 of the handler is about another limit than the one described here.
    if let Some(level) = level
        && response.status() != StatusCode::TOO_MANY_REQUESTS
    {
        level.write_headers(response.headers_mut());
    }
    response
}

fn too_many_requests(denied: Denied) -> Response {
    let mut response = ApiError::from(denied).into_response();
    denied.level().write_headers(response.headers_mut());
    response
}

async fn authorize(
    state: &AppState,
    rule: RouteAccess,
    parts: &Parts,
) -> Result<Option<Principal>, ApiError> {
    if rule.access == Access::Open {
        return Ok(None);
    }
    setup_guard::ensure_setup(state).await?;
    if matches!(rule.access, Access::Public | Access::RefreshCookie) {
        return Ok(None);
    }

    let ip = ClientIp::of(&parts.extensions).0;
    let principal = authenticate(state, parts).await?;
    match (&principal, rule.access) {
        (Principal::ApiKey(key), Access::Tenant(permission)) => {
            if !key.tenant.is_active() {
                return Err(ErrorCode::TenantSuspended.into());
            }
            if !key.allows_ip(ip) {
                return Err(forbidden("ip_not_allowed"));
            }
            if !key.permissions.contains(&permission) {
                return Err(ErrorCode::Forbidden.into());
            }
        }
        (Principal::ApiKey(_), _) => return Err(forbidden("api_key_not_allowed")),
        (Principal::Session(_), Access::Session) => {}
        (
            Principal::Session(session),
            Access::Tenant(permission) | Access::SessionTenant(permission),
        ) => {
            // Only the role in the active tenant counts here, never a platform role.
            let tenant = session.tenant.as_ref().ok_or(ErrorCode::Forbidden)?;
            if !tenant.is_active() {
                return Err(ErrorCode::TenantSuspended.into());
            }
            if !tenant.allows_ip(ip) {
                return Err(forbidden("ip_not_allowed"));
            }
            if tenant.require_2fa && session.mfa_method.is_none() {
                return Err(ErrorCode::MfaEnrollmentRequired.into());
            }
            if !tenant
                .role
                .is_some_and(|r| r.permissions().contains(&permission))
            {
                return Err(ErrorCode::Forbidden.into());
            }
        }
        (Principal::Session(session), Access::Platform(permission)) => {
            if !session
                .platform
                .as_ref()
                .is_some_and(|p| p.permissions().contains(&permission))
            {
                return Err(ErrorCode::Forbidden.into());
            }
            // Phishing-resistant sign-in is mandatory for operators of the instance.
            if session.mfa_method != Some(MfaMethod::Passkey) {
                return Err(ErrorCode::PasskeyRequired.into());
            }
        }
        // Returned above.
        (Principal::Session(_), Access::Open | Access::Public | Access::RefreshCookie) => {}
    }
    if rule.step_up {
        let confirmed = match &principal {
            Principal::Session(s) => s.has_step_up(),
            Principal::ApiKey(_) => matches!(rule.access, Access::Tenant(_)),
        };
        if !confirmed {
            return Err(ErrorCode::StepUpRequired.into());
        }
    }
    Ok(Some(principal))
}

/// Check a request again that is still being answered, such as a stream. Does not count towards
/// rate limits.
pub(crate) async fn reauthorize(
    state: &AppState,
    access: Access,
    parts: &mut Parts,
) -> Result<TenantAuth, ApiError> {
    parts
        .headers
        .insert(BACKGROUND, HeaderValue::from_static("1"));
    if let Some(principal) = authorize(state, access.into(), parts).await? {
        parts.extensions.insert(principal);
    }
    TenantAuth::from_request_parts(parts, state).await
}

fn forbidden(reason: &str) -> ApiError {
    Error::new(ErrorCode::Forbidden)
        .with_details(json!({ "reason": reason }))
        .into()
}

/// Sent by the dashboard with requests nobody asked for, such as polling while the person is away.
/// It can only shorten a session, never extend it.
pub(crate) const BACKGROUND: HeaderName = HeaderName::from_static("x-rustwa-background");

pub(crate) fn presence(headers: &HeaderMap) -> Presence {
    // Browsers cannot add a header to an event stream, and connect again on their own.
    let stream = headers
        .get(header::ACCEPT)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"));
    if stream || headers.contains_key(BACKGROUND) {
        Presence::Background
    } else {
        Presence::Active
    }
}

/// Identify the caller. An `Authorization` header always wins over cookies.
async fn authenticate(state: &AppState, parts: &Parts) -> Result<Principal, ApiError> {
    if let Some(value) = parts.headers.get(header::AUTHORIZATION) {
        let key = value
            .to_str()
            .ok()
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .ok_or(ErrorCode::Unauthorized)?;
        let access = state.auth().resolve_api_key(key).await?;
        return Ok(Principal::ApiKey(Arc::new(
            access.ok_or(ErrorCode::Unauthorized)?,
        )));
    }

    let headers = &parts.headers;
    let Some(token) = cookies::get(headers, cookies::ACCESS) else {
        // The browser drops the access cookie when it expires; the CSRF cookie lives as long as
        // the refresh cookie and shows that there is a session worth refreshing.
        return Err(if cookies::get(headers, cookies::CSRF).is_some() {
            ErrorCode::SessionExpired.into()
        } else {
            ErrorCode::Unauthorized.into()
        });
    };
    let session = state
        .auth()
        .resolve_access(token, presence(headers))
        .await?
        .ok_or(ErrorCode::SessionExpired)?;
    if !parts.method.is_safe() {
        let token = cookies::csrf_pair(headers).ok_or(ErrorCode::CsrfInvalid)?;
        if !session.csrf_matches(token) {
            return Err(ErrorCode::CsrfInvalid.into());
        }
    }
    Ok(Principal::Session(Arc::new(session)))
}

fn principal(parts: &Parts) -> Result<&Principal, ApiError> {
    // Missing only if the handler is registered with an access rule that does not authenticate.
    parts.extensions.get::<Principal>().ok_or_else(|| {
        ApiError(Error::internal(
            "handler needs an authenticated access rule",
        ))
    })
}

/// The signed-in person.
#[derive(Debug, Clone)]
pub struct CurrentSession(pub Arc<AuthSession>);

impl FromRequestParts<AppState> for CurrentSession {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        match principal(parts)? {
            Principal::Session(s) => Ok(Self(s.clone())),
            Principal::ApiKey(_) => Err(ErrorCode::Forbidden.into()),
        }
    }
}

/// The caller inside its tenant. Available on `Tenant` and `SessionTenant` routes.
#[derive(Debug, Clone)]
pub struct TenantAuth {
    pub ctx: TenantContext,
    /// `None` for API keys.
    pub role: Option<TenantRole>,
    pub permissions: BTreeSet<Permission>,
    actor: (ActorType, String),
    caller: Uuid,
}

impl FromRequestParts<AppState> for TenantAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        match principal(parts)? {
            Principal::Session(s) => {
                let tenant = s.tenant.as_ref().ok_or(ErrorCode::Forbidden)?;
                Ok(Self {
                    ctx: tenant.context().clone(),
                    role: tenant.role,
                    permissions: tenant.role.map(TenantRole::permissions).unwrap_or_default(),
                    actor: (ActorType::User, display_id(IdPrefix::User, s.user_id)),
                    caller: s.user_id,
                })
            }
            Principal::ApiKey(k) => Ok(Self {
                ctx: k.tenant.context().clone(),
                role: None,
                permissions: k.permissions.clone(),
                actor: (ActorType::ApiKey, display_id(IdPrefix::ApiKey, k.key_id)),
                caller: k.key_id,
            }),
        }
    }
}

impl TenantAuth {
    /// The person or API key, for limits.
    pub fn caller(&self) -> Uuid {
        self.caller
    }

    /// Audit entry of this caller in its tenant.
    pub fn audit(&self, meta: &Meta, action: &str) -> NewAuditEntry {
        let mut entry = meta
            .0
            .audit(self.actor.0, Some(self.actor.1.clone()), action);
        entry.tenant_id = Some(self.ctx.tenant_id());
        entry
    }
}

/// The signed-in platform operator. Available on `Platform` routes.
#[derive(Debug, Clone)]
pub struct PlatformAuth(pub PlatformActor);

impl FromRequestParts<AppState> for PlatformAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, ApiError> {
        match principal(parts)? {
            Principal::Session(s) => Ok(Self(s.platform.clone().ok_or(ErrorCode::Forbidden)?)),
            Principal::ApiKey(_) => Err(ErrorCode::Forbidden.into()),
        }
    }
}

/// ID as shown in the API.
pub fn display_id(prefix: IdPrefix, id: Uuid) -> String {
    PrefixedId::from_uuid(prefix, id).to_string()
}
