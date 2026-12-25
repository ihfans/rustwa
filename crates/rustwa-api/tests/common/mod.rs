//! Fixture for identity tests: the full router on a database role that is subject to row-level
//! security, plus a small cookie-keeping client.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use base64::Engine as _;
use http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use rustwa_api::{AppState, BuildInfo};
use rustwa_auth::PasswordHasher;
use rustwa_config::Config;
use rustwa_core::{IdPrefix, PrefixedId, new_uuid};
use rustwa_crypto::{FileKms, KeyManagementProvider, MasterKey};
use rustwa_media::{MediaService, Store};
use rustwa_provider::sandbox::{PairingScript, SandboxConfig, SandboxProvider};
use rustwa_provider::{ProviderRegistry, StaticSwitch};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery staple";

/// Key encryption with a fixed test key.
pub fn kms() -> Arc<dyn KeyManagementProvider> {
    Arc::new(FileKms::new(&master_key()))
}

fn master_key() -> MasterKey {
    let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
    MasterKey::from_base64(encoded.as_bytes()).unwrap()
}

pub struct Fixture {
    pub db: TestDb,
    pub state: AppState,
    pub app: Router,
    pub providers: Arc<ProviderRegistry>,
    /// The simulated phone waits for the test.
    pub sandbox: Arc<SandboxProvider>,
    pub media: Arc<MediaService>,
    /// Where the media files are.
    pub files: tempfile::TempDir,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Value,
}

impl Reply {
    #[track_caller]
    pub fn ok(self) -> Value {
        assert!(self.status.is_success(), "{} {}", self.status, self.body);
        assert_eq!(self.body["success"], true);
        self.body["data"].clone()
    }

    pub fn code(&self) -> &str {
        self.body["error"]["code"].as_str().unwrap_or("OK")
    }

    #[track_caller]
    pub fn err(self, status: u16, code: &str) -> Value {
        assert_eq!(self.code(), code, "{} {}", self.status, self.body);
        assert_eq!(self.status.as_u16(), status);
        self.body["error"]["details"].clone()
    }
}

impl Fixture {
    /// Instance before setup.
    pub async fn fresh() -> Self {
        Self::with_config(Config::default()).await
    }

    /// Instance with setup completed and no users.
    pub async fn ready() -> Self {
        let f = Self::fresh().await;
        f.finish_setup().await;
        f
    }

    pub async fn with_config(config: Config) -> Self {
        let db = TestDb::new().await;
        let sandbox = Arc::new(SandboxProvider::new(SandboxConfig {
            pairing: PairingScript::Manual,
            connect_delay: std::time::Duration::from_millis(10),
            ..SandboxConfig::default()
        }));
        let mut providers = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
        providers.register(sandbox.clone());
        let providers = Arc::new(providers);
        let pool = db.app_pool().await;
        let files = tempfile::tempdir().unwrap();
        let store = Store::Local(files.path().to_owned());
        let media = MediaService::new(pool.clone(), store, None, config.media_max_bytes)
            .with_link_key(master_key().media_link_key());
        let media = Arc::new(media);
        let state = AppState::new(
            pool,
            Arc::new(config),
            None,
            BuildInfo::default(),
            Some(kms()),
            providers.clone(),
        )
        .with_media(media.clone());
        let app = rustwa_api::router(state.clone());
        Self {
            db,
            state,
            app,
            providers,
            sandbox,
            media,
            files,
        }
    }

    pub async fn finish_setup(&self) {
        let mut tx = self.db.pool().begin().await.unwrap();
        rustwa_storage::setup::complete(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// Privileged pool for arranging and inspecting data.
    pub fn sql(&self) -> &PgPool {
        self.db.pool()
    }

    pub async fn exec(&self, sql: &'static str, id: Uuid) {
        sqlx::query(sql).bind(id).execute(self.sql()).await.unwrap();
    }

    pub async fn tenant(&self, slug: &str) -> Uuid {
        let id = new_uuid();
        sqlx::query(
            "INSERT INTO tenants (id, plan_id, name, slug)
             VALUES ($1, (SELECT id FROM plans WHERE is_default), $2, $2)",
        )
        .bind(id)
        .bind(slug)
        .execute(self.sql())
        .await
        .unwrap();
        sqlx::query("INSERT INTO security_settings (tenant_id) VALUES ($1)")
            .bind(id)
            .execute(self.sql())
            .await
            .unwrap();
        id
    }

    pub async fn user(&self, email: &str) -> Uuid {
        static HASH: OnceCell<String> = OnceCell::const_new();
        let hash = HASH
            .get_or_init(|| async { PasswordHasher::new().hash(&PASSWORD.into()).await.unwrap() })
            .await;
        let id = new_uuid();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, 'Test', $3)",
        )
        .bind(id)
        .bind(email)
        .bind(hash)
        .execute(self.sql())
        .await
        .unwrap();
        id
    }

    pub async fn join(&self, tenant: Uuid, user: Uuid, role: &str) {
        sqlx::query(
            "INSERT INTO tenant_memberships (id, tenant_id, user_id, role) VALUES ($1, $2, $3, $4)",
        )
        .bind(new_uuid())
        .bind(tenant)
        .bind(user)
        .bind(role)
        .execute(self.sql())
        .await
        .unwrap();
    }

    pub async fn member(&self, tenant: Uuid, email: &str, role: &str) -> Uuid {
        let user = self.user(email).await;
        self.join(tenant, user, role).await;
        user
    }

    pub async fn platform(&self, user: Uuid, role: &str) {
        sqlx::query("INSERT INTO platform_memberships (id, user_id, role) VALUES ($1, $2, $3)")
            .bind(new_uuid())
            .bind(user)
            .bind(role)
            .execute(self.sql())
            .await
            .unwrap();
    }

    pub fn client(&self) -> Client {
        Client {
            app: self.app.clone(),
            cookies: BTreeMap::new(),
            ip: "203.0.113.10".to_owned(),
            headers: Vec::new(),
        }
    }

    /// Sign in with the password. For platform staff the session is marked as verified by a
    /// passkey; `mfa.rs` covers the real ceremony.
    pub async fn login(&self, email: &str) -> Client {
        let c = self.login_password_only(email).await;
        sqlx::query(
            "UPDATE user_sessions SET mfa_method = 'passkey'
             WHERE user_id IN (SELECT m.user_id FROM platform_memberships m
                               JOIN users u ON u.id = m.user_id WHERE u.email = $1)",
        )
        .bind(email)
        .execute(self.sql())
        .await
        .unwrap();
        c
    }

    pub async fn login_password_only(&self, email: &str) -> Client {
        let mut c = self.client();
        c.post(
            "/v1/auth/login",
            json!({"email": email, "password": PASSWORD}),
        )
        .await
        .ok();
        c
    }

    /// Signed in with a confirmed password.
    pub async fn login_step_up(&self, email: &str) -> Client {
        let mut c = self.login(email).await;
        c.post("/v1/auth/step-up", json!({"password": PASSWORD}))
            .await
            .ok();
        c
    }

    pub async fn audit_count(&self, action: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = $1")
            .bind(action)
            .fetch_one(self.sql())
            .await
            .unwrap()
    }

    /// Send a request while `change` is executed but not yet committed, so that the request is
    /// authenticated against the old state, then commit and return the reply.
    pub async fn overtaken_by(
        &self,
        change: &str,
        mut client: Client,
        method: Method,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        let mut tx = self.sql().begin().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(change.to_owned()))
            .execute(&mut *tx)
            .await
            .unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let uri = uri.to_owned();
        let request = tokio::spawn(async move { client.send(method, &uri, body).await });
        // Until the request waits for the change. One that ignores it just finishes.
        for _ in 0..1000 {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                                WHERE wait_event_type = 'Lock' AND $1 = ANY (pg_blocking_pids(pid)))",
            )
            .bind(pid)
            .fetch_one(self.sql())
            .await
            .unwrap();
            if blocked || request.is_finished() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tx.commit().await.unwrap();
        request.await.unwrap()
    }

    pub async fn cleanup(self) {
        self.state.pool().close().await;
        self.db.cleanup().await;
    }
}

/// Minimal browser: keeps cookies and echoes the CSRF cookie in the header.
#[derive(Clone)]
pub struct Client {
    app: Router,
    pub cookies: BTreeMap<String, String>,
    pub ip: String,
    /// Extra headers. An `x-csrf-token` here replaces the automatic one; empty = omit it.
    pub headers: Vec<(&'static str, String)>,
}

impl Client {
    pub fn with_header(&self, name: &'static str, value: impl Into<String>) -> Self {
        let mut c = self.clone();
        c.headers.push((name, value.into()));
        c
    }

    /// Talk to another instance, keeping the cookies.
    pub fn use_app(&mut self, app: Router) {
        self.app = app;
    }

    pub fn bearer(&self, key: &str) -> Self {
        self.with_header("authorization", format!("Bearer {key}"))
    }

    pub async fn send(&mut self, method: Method, uri: &str, body: Option<Value>) -> Reply {
        let body = body.map(|b| ("application/json", b.to_string().into_bytes()));
        let (status, headers, bytes) = self.send_raw(method, uri, body).await;
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    /// Request with any body, given with its type.
    pub async fn send_raw(
        &mut self,
        method: Method,
        uri: &str,
        body: Option<(&str, Vec<u8>)>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut req = Request::builder().method(method.clone()).uri(uri);
        if !self.cookies.is_empty() {
            let line: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            req = req.header(header::COOKIE, line.join("; "));
        }
        let explicit = self.headers.iter().any(|(n, _)| *n == "x-csrf-token");
        if !method.is_safe()
            && !explicit
            && let Some(csrf) = self.cookies.get("rw_csrf")
        {
            req = req.header("x-csrf-token", csrf);
        }
        for (n, v) in self.headers.iter().filter(|(_, v)| !v.is_empty()) {
            req = req.header(*n, v);
        }
        let body = match body {
            Some((mime_type, b)) => {
                req = req.header(header::CONTENT_TYPE, mime_type);
                Body::from(b)
            }
            None => Body::empty(),
        };
        let mut req = req.body(body).unwrap();
        let peer: SocketAddr = SocketAddr::new(self.ip.parse().unwrap(), 40000);
        req.extensions_mut().insert(ConnectInfo(peer));
        let res = self.app.clone().oneshot(req).await.unwrap();
        let (parts, body) = res.into_parts();
        for v in parts.headers.get_all(header::SET_COOKIE) {
            let v = v.to_str().unwrap();
            let (name, value) = v.split(';').next().unwrap().split_once('=').unwrap();
            if v.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, parts.headers, bytes.to_vec())
    }

    pub async fn get(&mut self, uri: &str) -> Reply {
        self.send(Method::GET, uri, None).await
    }
    pub async fn post(&mut self, uri: &str, body: Value) -> Reply {
        self.send(Method::POST, uri, Some(body)).await
    }
    pub async fn patch(&mut self, uri: &str, body: Value) -> Reply {
        self.send(Method::PATCH, uri, Some(body)).await
    }
    pub async fn delete(&mut self, uri: &str) -> Reply {
        self.send(Method::DELETE, uri, None).await
    }
}

pub fn ref_id(prefix: IdPrefix, id: Uuid) -> String {
    PrefixedId::from_uuid(prefix, id).to_string()
}
pub fn usr(id: Uuid) -> String {
    ref_id(IdPrefix::User, id)
}
pub fn ten(id: Uuid) -> String {
    ref_id(IdPrefix::Tenant, id)
}
