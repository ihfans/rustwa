//! Test integrasi HTTP (router lengkap + database test per schema).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::routing::get;
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use rustwa_api::{AppState, BuildInfo, middleware::setup_guard};
use rustwa_config::Config;
use rustwa_core::ErrorCode;
use rustwa_i18n::Locale;
use rustwa_provider::{ProviderRegistry, StaticSwitch};
use rustwa_storage::setup::{self, EnsureOutcome};
use rustwa_storage::test_support::TestDb;
use serde_json::Value;
use tower::ServiceExt;

fn state(db: &TestDb, config: Config) -> AppState {
    AppState::new(
        db.pool().clone(),
        Arc::new(config),
        Some(rustwa_observability::test_metrics_handle()),
        BuildInfo {
            version: "0.1.0-test",
            commit: Some("abc123"),
            build_date: None,
        },
        None,
        Arc::new(ProviderRegistry::new(Arc::new(StaticSwitch::default()))),
    )
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, http::HeaderMap, Vec<u8>) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, body)
}

async fn get_json(app: &Router, uri: &str) -> (StatusCode, http::HeaderMap, Value) {
    let (s, h, b) = send(app, Request::get(uri).body(Body::empty()).unwrap()).await;
    (s, h, serde_json::from_slice(&b).unwrap())
}

fn post_json(uri: &str, body: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn assert_error(body: &[u8], code: &str) -> Value {
    let v: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(v["success"], false, "{v}");
    assert_eq!(v["error"]["code"], code, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .is_some_and(|m| !m.is_empty())
    );
    assert!(
        v["error"]["request_id"]
            .as_str()
            .unwrap()
            .starts_with("req_")
    );
    assert!(v["error"]["details"].is_object());
    v
}

#[tokio::test]
async fn system_endpoints() {
    let db = TestDb::new().await;
    let app = rustwa_api::router(state(&db, Config::default()));

    let (status, headers, body) = get_json(&app, "/v1/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["success"], true);
    assert_eq!(body["data"]["status"], "ok");
    assert!(body["meta"].is_object());
    assert!(
        headers["x-request-id"]
            .to_str()
            .unwrap()
            .starts_with("req_")
    );
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    // HSTS hanya bila public URL https.
    assert!(!headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

    let (status, _, body) = get_json(&app, "/v1/version").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["version"], "0.1.0-test");
    assert_eq!(body["data"]["commit"], "abc123");
    assert_eq!(
        body["data"]["attribution"],
        "by:sumberdev (https://sumberdev.com)"
    );

    let (status, _, body) = get_json(&app, "/v1/ready").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["checks"]["database"], "ok");
    assert_eq!(body["data"]["checks"]["migrations"], "ok");

    let (status, headers, body) =
        send(&app, Request::get("/metrics").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    let _ = body;

    db.cleanup().await;
}

#[tokio::test]
async fn ready_reports_unavailable_when_db_down() {
    let db = TestDb::new().await;
    let st = state(&db, Config::default());
    let app = rustwa_api::router(st.clone());
    st.pool().close().await;
    let (status, headers, body) =
        send(&app, Request::get("/v1/ready").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(headers.contains_key(header::RETRY_AFTER));
    let v = assert_error(&body, "SERVICE_UNAVAILABLE");
    assert_eq!(v["error"]["details"]["checks"]["database"], "unavailable");
    // Liveness tetap sehat.
    let (status, _, _) = get_json(&app, "/v1/health").await;
    assert_eq!(status, StatusCode::OK);
    db.cleanup().await;
}

#[tokio::test]
async fn errors_are_standard_and_localized() {
    let db = TestDb::new().await;
    let app = rustwa_api::router(state(&db, Config::default()));

    let (status, headers, body) = send(
        &app,
        Request::get("/v1/does-not-exist")
            .header(header::ACCEPT_LANGUAGE, "id-ID,id;q=0.9,en;q=0.8")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let v = assert_error(&body, "NOT_FOUND");
    assert_eq!(
        v["error"]["message"],
        "Sumber daya yang diminta tidak ditemukan."
    );
    assert_eq!(
        v["error"]["request_id"].as_str().unwrap(),
        headers["x-request-id"].to_str().unwrap()
    );

    let (status, _, body) = send(&app, Request::get("/v1/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let v = assert_error(&body, "NOT_FOUND");
    assert_eq!(
        v["error"]["message"],
        "The requested resource was not found."
    );

    let (status, _, body) = send(&app, post_json("/v1/health", "{}")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_error(&body, "METHOD_NOT_ALLOWED");

    db.cleanup().await;
}

#[tokio::test]
async fn default_locale_is_used_without_accept_language() {
    let db = TestDb::new().await;
    let config = Config {
        default_locale: "id".into(),
        ..Config::default()
    };
    let app = rustwa_api::router(state(&db, config));
    let (_, _, body) = send(&app, Request::get("/v1/x").body(Body::empty()).unwrap()).await;
    let v = assert_error(&body, "NOT_FOUND");
    assert_eq!(
        v["error"]["message"],
        "Sumber daya yang diminta tidak ditemukan."
    );
    db.cleanup().await;
}

#[tokio::test]
async fn setup_verify_flow() {
    let db = TestDb::new().await;
    let app = rustwa_api::router(state(&db, Config::default()));

    let (status, _, body) = get_json(&app, "/v1/setup/status").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["status"], "pending");
    assert_eq!(body["data"]["setup_required"], true);

    let EnsureOutcome::Issued { token, .. } = setup::ensure_token(db.pool()).await.unwrap() else {
        panic!("token not issued");
    };

    // Content-Type salah.
    let (status, _, body) = send(
        &app,
        Request::post("/v1/setup/verify")
            .body(Body::from(format!("{{\"token\":\"{token}\"}}")))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_error(&body, "UNSUPPORTED_MEDIA_TYPE");

    let (status, _, body) = send(&app, post_json("/v1/setup/verify", "{not json")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_error(&body, "INVALID_JSON");

    let (status, _, body) = send(&app, post_json("/v1/setup/verify", "{}")).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_error(&body, "VALIDATION_ERROR");

    let (status, _, body) = send(&app, post_json("/v1/setup/verify", r#"{"token":"  "}"#)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let v = assert_error(&body, "VALIDATION_ERROR");
    assert_eq!(v["error"]["details"]["token"], "required");

    let (status, _, body) = send(
        &app,
        post_json("/v1/setup/verify", r#"{"token":"rwsetup_wrong"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error(&body, "SETUP_TOKEN_INVALID");

    let (status, _, body) = send(
        &app,
        post_json("/v1/setup/verify", &format!("{{\"token\":\"{token}\"}}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["data"]["status"], "token_verified");
    assert!(
        v["data"]["setup_session_token"]
            .as_str()
            .unwrap()
            .starts_with("rwsetupsess_")
    );
    // Token tidak pernah muncul di respons.
    assert!(!String::from_utf8_lossy(&body).contains(&token));

    // Sekali pakai.
    let (status, _, body) = send(
        &app,
        post_json("/v1/setup/verify", &format!("{{\"token\":\"{token}\"}}")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_error(&body, "SETUP_TOKEN_INVALID");

    db.cleanup().await;
}

#[tokio::test]
async fn body_limit_is_enforced() {
    let db = TestDb::new().await;
    let config = Config {
        max_body_bytes: 1024,
        ..Config::default()
    };
    let app = rustwa_api::router(state(&db, config));
    let big = format!("{{\"token\":\"{}\"}}", "a".repeat(4096));
    let (status, _, body) = send(&app, post_json("/v1/setup/verify", &big)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_error(&body, "PAYLOAD_TOO_LARGE");
    db.cleanup().await;
}

#[tokio::test]
async fn setup_guard_locks_until_completed() {
    let db = TestDb::new().await;
    let st = state(&db, Config::default());
    let protected = setup_guard::guarded(
        Router::new().route("/v1/protected", get(|| async { "ok" })),
        st.clone(),
    );
    let app = protected
        .layer(axum::middleware::from_fn_with_state(
            st.clone(),
            rustwa_api::middleware::request_context,
        ))
        .with_state(st.clone());

    let (status, _, body) = send(
        &app,
        Request::get("/v1/protected").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_error(&body, "SETUP_REQUIRED");

    let mut tx = db.pool().begin().await.unwrap();
    setup::complete(&mut tx).await.unwrap();
    tx.commit().await.unwrap();

    let (status, _, body) = send(
        &app,
        Request::get("/v1/protected").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"ok");
    assert!(st.setup_completed_cached());
    db.cleanup().await;
}

#[tokio::test]
async fn dashboard_and_docs() {
    let db = TestDb::new().await;
    let config = Config {
        public_url: Some("https://wa.example.com".into()),
        ..Config::default()
    };
    let app = rustwa_api::router(state(&db, config));

    for path in ["/", "/login", "/setup", "/admin/tenants"] {
        let (status, headers, body) =
            send(&app, Request::get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(
            headers[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert!(headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
        let html = String::from_utf8(body).unwrap();
        if !rustwa_api::dashboard::is_embedded() {
            assert!(html.contains("by:sumberdev"));
        }
    }

    let (status, _, body) = send(
        &app,
        Request::get("/assets/missing-file.js")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_error(&body, "NOT_FOUND");

    let (status, _, _) = send(
        &app,
        Request::get("/../../etc/passwd")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_ne!(status, StatusCode::OK);

    let (status, _, spec) = get_json(&app, "/openapi.json").await;
    assert_eq!(status, StatusCode::OK);
    for path in [
        "/v1/health",
        "/v1/ready",
        "/v1/version",
        "/v1/setup/status",
        "/v1/setup/verify",
    ] {
        assert!(spec["paths"][path].is_object(), "missing {path} in OpenAPI");
    }

    let (status, headers, body) =
        send(&app, Request::get("/docs").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("cdn.jsdelivr.net")
    );
    assert!(String::from_utf8(body).unwrap().contains("RustWa API"));
    db.cleanup().await;
}

#[tokio::test]
async fn cors_only_for_configured_origins() {
    let db = TestDb::new().await;
    let config = Config {
        cors_allowed_origins: "https://app.example.com".into(),
        ..Config::default()
    };
    let app = rustwa_api::router(state(&db, config));
    let preflight = |origin: &str| {
        Request::builder()
            .method("OPTIONS")
            .uri("/v1/health")
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap()
    };
    let (_, headers, _) = send(&app, preflight("https://app.example.com")).await;
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://app.example.com"
    );
    let (_, headers, _) = send(&app, preflight("https://evil.example.com")).await;
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    db.cleanup().await;
}

#[tokio::test]
async fn ops_router_has_only_system_routes() {
    let db = TestDb::new().await;
    let app = rustwa_api::ops_router(state(&db, Config::default()));
    let (status, _, _) = get_json(&app, "/v1/health").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = send(&app, Request::get("/").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_error(&body, "NOT_FOUND");
    db.cleanup().await;
}

/// With an admin listener, the public one does not know `/admin/v1` and `/metrics` at all.
#[tokio::test]
async fn public_routers_leave_out_admin_and_metrics() {
    let db = TestDb::new().await;
    let mut tx = db.pool().begin().await.unwrap();
    rustwa_storage::setup::complete(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let s = state(&db, Config::default());
    let status = async |app: &Router, method: &str, uri: &str| {
        let req = Request::builder().method(method).uri(uri);
        send(app, req.body(Body::empty()).unwrap()).await.0.as_u16()
    };
    let public = rustwa_api::public_router(s.clone());
    let full = rustwa_api::router(s.clone());
    let routes = rustwa_api::routes::all(&s);
    let admin_only = |path: &str| path.starts_with("/admin/") || path == "/metrics";
    let declared = routes.declared().iter().filter(|d| admin_only(d.path));
    let mut seen = 0;
    for d in declared {
        let expected = if d.path == "/metrics" { 200 } else { 401 };
        assert_eq!(status(&full, d.method.as_str(), d.path).await, expected);
        assert_eq!(status(&public, d.method.as_str(), d.path).await, 404);
        seen += 1;
    }
    assert_eq!(seen, 10);
    for uri in [
        "/metrics",
        "/metrics/",
        "/admin/v1",
        "/admin/v1/",
        "/admin/v1/x",
    ] {
        assert_eq!(status(&public, "GET", uri).await, 404, "{uri}");
    }
    for app in [&public, &full] {
        assert_eq!(status(app, "GET", "/v1/health").await, 200);
        assert_eq!(status(app, "GET", "/login").await, 200);
        assert_eq!(status(app, "GET", "/v1/auth/me").await, 401);
    }

    let worker = rustwa_api::public_ops_router(s.clone());
    assert_eq!(status(&worker, "GET", "/v1/ready").await, 200);
    assert_eq!(status(&worker, "GET", "/metrics").await, 404);
    let worker = rustwa_api::ops_router(s);
    assert_eq!(status(&worker, "GET", "/metrics").await, 200);
    db.cleanup().await;
}

#[test]
fn every_error_code_is_translated() {
    for code in ErrorCode::ALL {
        for locale in Locale::ALL {
            assert!(
                rustwa_i18n::error_message(code.as_str(), *locale).is_some(),
                "missing {locale} message for {code}"
            );
        }
    }
}
