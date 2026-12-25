//! Every route declares who may call it, and the declaration is what happens.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use common::Fixture;
use http::{Method, Request, StatusCode};
use rustwa_api::access::{Access, RouteDecl, deny_undeclared};
use rustwa_api::routes;
use rustwa_core::{IdPrefix, new_uuid};
use rustwa_tenancy::{PlatformRole, TenantRole};
use serde_json::json;
use tower::ServiceExt;

/// Who may use each route that needs a role, written by hand and independent of the code. A new
/// route must be added here, otherwise the matrix test fails.
fn expected() -> BTreeMap<&'static str, &'static [&'static str]> {
    const USERS: &[&str] = &["owner", "admin"];
    const KEYS: &[&str] = &["owner", "admin", "developer"];
    const SESSION_READ: &[&str] = &["owner", "admin", "developer", "marketer", "agent", "viewer"];
    const MESSAGES: &[&str] = &["owner", "admin", "developer", "agent"];
    const READ: &[&str] = &[
        "platform_owner",
        "platform_admin",
        "platform_support",
        "platform_billing",
        "platform_viewer",
    ];
    const MANAGE: &[&str] = &["platform_owner", "platform_admin"];
    const SUPPORT: &[&str] = &["platform_owner", "platform_admin", "platform_support"];
    BTreeMap::from([
        ("GET /v1/users", USERS),
        ("PATCH /v1/users/{id}", USERS),
        ("DELETE /v1/users/{id}", USERS),
        ("POST /v1/users/invite", USERS),
        ("GET /v1/users/invitations", USERS),
        ("POST /v1/users/invitations/{id}/resend", USERS),
        ("DELETE /v1/users/invitations/{id}", USERS),
        ("GET /v1/api-keys", KEYS),
        ("POST /v1/api-keys", KEYS),
        ("POST /v1/api-keys/{id}/rotate", KEYS),
        ("DELETE /v1/api-keys/{id}", KEYS),
        ("GET /v1/providers", SESSION_READ),
        ("GET /v1/sessions", SESSION_READ),
        ("POST /v1/sessions", KEYS),
        ("GET /v1/sessions/{id}", SESSION_READ),
        ("PATCH /v1/sessions/{id}", KEYS),
        ("DELETE /v1/sessions/{id}", KEYS),
        ("POST /v1/sessions/{id}/connect", KEYS),
        ("POST /v1/sessions/{id}/disconnect", KEYS),
        ("POST /v1/sessions/{id}/restart", KEYS),
        ("GET /v1/sessions/{id}/status", SESSION_READ),
        ("GET /v1/sessions/{id}/qr", KEYS),
        ("POST /v1/sessions/{id}/pairing-code", KEYS),
        ("POST /v1/sessions/{id}/messages", MESSAGES),
        ("POST /v1/sessions/{id}/messages/bulk", MESSAGES),
        ("GET /v1/messages", MESSAGES),
        ("GET /v1/messages/{id}", MESSAGES),
        ("POST /v1/messages/{id}/retry", MESSAGES),
        ("POST /v1/media", MESSAGES),
        ("GET /v1/media/{id}", MESSAGES),
        ("DELETE /v1/media/{id}", MESSAGES),
        ("GET /v1/media/{id}/content", MESSAGES),
        ("POST /v1/media/{id}/link", MESSAGES),
        ("GET /v1/conversations", MESSAGES),
        ("GET /v1/conversations/{id}", MESSAGES),
        ("GET /v1/conversations/{id}/messages", MESSAGES),
        ("GET /v1/events", SESSION_READ),
        ("GET /v1/sessions/{id}/events", SESSION_READ),
        ("GET /v1/webhooks", KEYS),
        ("POST /v1/webhooks", KEYS),
        ("GET /v1/webhooks/event-types", KEYS),
        ("GET /v1/webhooks/{id}", KEYS),
        ("PATCH /v1/webhooks/{id}", KEYS),
        ("DELETE /v1/webhooks/{id}", KEYS),
        ("POST /v1/webhooks/{id}/rotate-secret", KEYS),
        ("POST /v1/webhooks/{id}/test", KEYS),
        ("GET /v1/webhooks/{id}/deliveries", KEYS),
        (
            "POST /v1/webhooks/{id}/deliveries/{delivery_id}/retry",
            KEYS,
        ),
        ("GET /v1/notification-channels", KEYS),
        ("POST /v1/notification-channels", KEYS),
        ("PATCH /v1/notification-channels/{id}", KEYS),
        ("DELETE /v1/notification-channels/{id}", KEYS),
        ("POST /v1/notification-channels/{id}/test", KEYS),
        ("GET /v1/notifications", SESSION_READ),
        ("POST /v1/notifications/read", SESSION_READ),
        ("GET /v1/audit-logs", USERS),
        ("GET /v1/security/settings", USERS),
        ("PATCH /v1/security/settings", USERS),
        ("GET /admin/v1/tenants", READ),
        ("GET /admin/v1/tenants/{id}", READ),
        ("POST /admin/v1/tenants/{id}/suspend", MANAGE),
        ("POST /admin/v1/tenants/{id}/reactivate", MANAGE),
        ("GET /admin/v1/tenants/{id}/quotas", READ),
        ("PATCH /admin/v1/tenants/{id}/quotas", MANAGE),
        ("GET /admin/v1/users", SUPPORT),
        ("GET /admin/v1/audit-logs", MANAGE),
        ("POST /admin/v1/audit-logs/verify", MANAGE),
    ])
}

/// Routes that deliberately need no session.
const WITHOUT_SESSION: &[&str] = &[
    "GET /v1/health",
    "GET /v1/ready",
    "GET /v1/version",
    "GET /v1/setup/status",
    "POST /v1/setup/verify",
    "POST /v1/setup/admin",
    "POST /v1/auth/login",
    "POST /v1/auth/login/options",
    "POST /v1/auth/login/mfa",
    "POST /v1/auth/refresh",
    "POST /v1/auth/password/forgot",
    "POST /v1/auth/password/reset",
    "POST /v1/auth/invitations/lookup",
    "POST /v1/auth/invitations/register",
    "GET /v1/media-links/{token}",
];

fn name(d: &RouteDecl) -> String {
    format!("{} {}", d.method, d.path)
}

/// Routes that accept an API key with the right permission.
fn key_routes(route: &str) -> bool {
    [
        "GET /v1/audit-logs",
        "GET /v1/events",
        "GET /v1/providers",
        "GET /v1/notifications",
    ]
    .contains(&route)
        || [
            " /v1/sessions",
            " /v1/messages",
            " /v1/media",
            " /v1/conversations",
            " /v1/webhooks",
            " /v1/notification-channels",
        ]
        .iter()
        .any(|path| route.contains(path))
}

/// Path with an ID that exists nowhere.
fn concrete(d: &RouteDecl) -> String {
    let prefix = if d.path.contains("/passkeys/") {
        IdPrefix::Passkey
    } else if d.path.contains("/invitations/") {
        IdPrefix::Invitation
    } else if d.path.contains("/users/") {
        IdPrefix::User
    } else if d.path.contains("/api-keys/") {
        IdPrefix::ApiKey
    } else if d.path.contains("/tenants/") {
        IdPrefix::Tenant
    } else if d.path.starts_with("/v1/sessions/") {
        IdPrefix::Session
    } else if d.path.starts_with("/v1/messages/") {
        IdPrefix::Message
    } else if d.path.starts_with("/v1/media/") {
        IdPrefix::Media
    } else if d.path.starts_with("/v1/conversations/") {
        IdPrefix::Conversation
    } else if d.path.starts_with("/v1/webhooks/") {
        IdPrefix::Webhook
    } else if d.path.starts_with("/v1/notification-channels/") {
        IdPrefix::NotificationChannel
    } else {
        IdPrefix::LoginSession
    };
    if d.path == "/v1/events" {
        // Refused after the access check. A stream would not end.
        return "/v1/events?last_event_id=none".to_owned();
    }
    let delivery = common::ref_id(IdPrefix::WebhookDelivery, new_uuid());
    d.path
        .replace("{id}", &common::ref_id(prefix, new_uuid()))
        .replace("{delivery_id}", &delivery)
}

#[tokio::test]
async fn role_by_endpoint_matrix() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let mut clients = Vec::new();
    for role in TenantRole::ALL {
        let email = format!("{role}@example.com");
        f.member(t, &email, role.as_str()).await;
        clients.push((role.as_str(), f.login_step_up(&email).await));
    }
    for role in PlatformRole::ALL {
        let email = format!("{role}@example.com");
        let user = f.user(&email).await;
        f.platform(user, role.as_str()).await;
        clients.push((role.as_str(), f.login_step_up(&email).await));
    }
    // An API key with everything a key can hold.
    let everything: Vec<&str> = rustwa_tenancy::Permission::ALL
        .iter()
        .filter(|p| p.grantable_to_api_key())
        .map(|p| p.as_str())
        .collect();
    let secret = clients[0]
        .1
        .post(
            "/v1/api-keys",
            json!({"name": "all", "permissions": everything}),
        )
        .await
        .ok()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let api_key = f.client().bearer(&secret);

    let expected = expected();
    let mut checked = BTreeSet::new();
    for d in routes::all(&f.state).declared() {
        let route = name(d);
        let uri = concrete(d);
        // An empty body: allowed callers get past the guard and fail validation instead.
        let body = (d.method != Method::GET).then(|| json!({}));
        match d.rule.access {
            Access::Open | Access::Public | Access::RefreshCookie => {
                assert!(WITHOUT_SESSION.contains(&route.as_str()), "{route} is open");
                continue;
            }
            _ => {}
        }
        f.client()
            .send(d.method.clone(), &uri, body.clone())
            .await
            .err(401, "UNAUTHORIZED");
        let key_reply = api_key
            .clone()
            .send(d.method.clone(), &uri, body.clone())
            .await;
        if key_routes(&route) {
            assert_ne!(key_reply.code(), "FORBIDDEN", "{route}: {}", key_reply.body);
            assert_ne!(key_reply.code(), "STEP_UP_REQUIRED", "{route}");
            assert!(key_reply.status.as_u16() < 500 && key_reply.status.as_u16() != 401);
        } else {
            key_reply.err(403, "FORBIDDEN");
        }
        if d.rule.access == Access::Session {
            continue;
        }
        let allowed = expected
            .get(route.as_str())
            .unwrap_or_else(|| panic!("add {route} to the expected matrix"));
        for (role, client) in &mut clients {
            let reply = client.send(d.method.clone(), &uri, body.clone()).await;
            let denied = reply.code() == "FORBIDDEN";
            assert_eq!(
                denied,
                !allowed.contains(role),
                "{role} on {route}: {} {}",
                reply.status,
                reply.body
            );
            assert!(reply.status.as_u16() < 500 && reply.status.as_u16() != 401);
        }
        checked.insert(route);
    }
    assert_eq!(checked.len(), expected.len(), "stale rows in the matrix");
    f.cleanup().await;
}

#[tokio::test]
async fn sensitive_routes_need_step_up() {
    let f = Fixture::ready().await;
    let steps: BTreeSet<String> = routes::all(&f.state)
        .declared()
        .iter()
        .filter(|d| d.rule.step_up)
        .map(name)
        .collect();
    let expected = [
        "DELETE /v1/auth/passkeys/{id}",
        "DELETE /v1/auth/totp",
        "DELETE /v1/notification-channels/{id}",
        "DELETE /v1/sessions/{id}",
        "DELETE /v1/webhooks/{id}",
        "PATCH /admin/v1/tenants/{id}/quotas",
        "PATCH /v1/security/settings",
        "POST /admin/v1/tenants/{id}/reactivate",
        "POST /admin/v1/tenants/{id}/suspend",
        "POST /v1/api-keys",
        "POST /v1/api-keys/{id}/rotate",
        "POST /v1/auth/passkeys",
        "POST /v1/auth/passkeys/options",
        "POST /v1/auth/recovery-codes",
        "POST /v1/auth/totp",
        "POST /v1/auth/totp/confirm",
        "POST /v1/notification-channels",
        "POST /v1/users/invitations/{id}/resend",
        "POST /v1/users/invite",
        "POST /v1/webhooks",
        "POST /v1/webhooks/{id}/rotate-secret",
    ];
    assert_eq!(steps, expected.map(str::to_owned).into());
    f.cleanup().await;
}

/// The registry and the OpenAPI document list exactly the same operations.
#[tokio::test]
async fn openapi_matches_the_registry() {
    let f = Fixture::ready().await;
    let declared: BTreeSet<String> = routes::all(&f.state).declared().iter().map(name).collect();
    let spec = serde_json::to_value(rustwa_api::docs::openapi()).unwrap();
    let mut documented = BTreeSet::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        for method in item.as_object().unwrap().keys() {
            if ["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                documented.insert(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    assert_eq!(declared, documented);
    f.cleanup().await;
}

/// A route that bypasses the registry is refused at runtime.
#[tokio::test]
async fn undeclared_routes_are_refused() {
    let registry: Arc<[RouteDecl]> = Arc::new([RouteDecl {
        method: Method::GET,
        path: "/declared",
        rule: Access::Open.into(),
    }]);
    let app: Router = Router::new()
        .route(
            "/declared",
            get(|| async { "ok" }).post(|| async { "sneaky" }),
        )
        .route("/undeclared", get(|| async { "leak" }))
        .route_layer(from_fn_with_state(registry, deny_undeclared));
    let status = async |method: &str, uri: &str| {
        let req = Request::builder().method(method).uri(uri);
        let req = req.body(Body::empty()).unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    };
    assert_eq!(status("GET", "/declared").await, StatusCode::OK);
    assert_eq!(status("HEAD", "/declared").await, StatusCode::OK);
    assert_eq!(
        status("POST", "/declared").await,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        status("GET", "/undeclared").await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            out.push((path.display().to_string(), text));
        }
    }
}

/// Fails for any route added around `ApiRoutes`, and for handlers that use operator access.
#[test]
fn source_has_no_way_around_the_access_rules() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    assert!(files.len() > 10);
    for (path, text) in &files {
        if !path.ends_with("access.rs") {
            for bypass in [
                "axum::routing",
                "routing::",
                "Router::new()",
                ".route_service(",
                ".nest",
            ] {
                assert!(
                    !text.contains(bypass),
                    "{path} uses {bypass}; use ApiRoutes"
                );
            }
        }
    }
    for (path, text) in &files {
        for host_only in [
            "operator_reset_mfa",
            "operator_password_link",
            "PlatformAccess::OperatorCommand",
        ] {
            assert!(
                !text.contains(host_only),
                "{path}: {host_only} is for host commands only"
            );
        }
    }
    sources(&root.join("../rustwa-auth/src"), &mut files);
    for (path, text) in &files {
        assert!(
            !text.contains("PlatformAccess::Maintenance"),
            "{path}: maintenance access is for host commands only"
        );
        assert!(
            !text.contains("app.platform"),
            "{path}: use rustwa_tenancy::platform_tx"
        );
    }
}

#[test]
fn openapi_describes_who_created_an_api_key() {
    let doc = serde_json::to_value(rustwa_api::docs::openapi()).unwrap();
    let schemas = &doc["components"]["schemas"];
    let created_by = schemas["ApiKey"]["properties"]["created_by"].to_string();
    assert!(created_by.contains("null") && created_by.contains("ApiKeyCreator"));
    let removed = doc["paths"]["/v1/users/{id}"]["delete"]["responses"]["200"].to_string();
    assert!(
        removed.contains("active_api_keys") || removed.contains("RemovedMember"),
        "{removed}"
    );
    assert_eq!(
        schemas["RemovedMember"]["properties"]["active_api_keys"]["type"],
        "integer"
    );
}
