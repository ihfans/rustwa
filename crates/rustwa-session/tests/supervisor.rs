//! The session supervisor against PostgreSQL and the sandbox, under the application role.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustwa_core::{ErrorCode, new_uuid};
use rustwa_crypto::{FileKms, KeyManagementProvider, MasterKey};
use rustwa_jobs::BackoffPolicy;
use rustwa_provider::sandbox::{PAIRING_CODE, PairingScript, SandboxConfig, SandboxProvider};
use rustwa_provider::{
    BoxFuture, CapabilitySet, ConnectRequest, Connected, PairingKind, Provider, ProviderError,
    ProviderErrorCode, ProviderRegistry, ProviderType, StaticSwitch,
};
use rustwa_session::sessions::{self, NewSession, Session, SessionStatus as S};
use rustwa_session::{Supervisor, SupervisorConfig, accounts};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{PlatformAccess, TenantAccess, TenantContext, platform_tx, tenant_tx};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct World {
    db: TestDb,
    app: PgPool,
    kms: Arc<FileKms>,
    ctx: TenantContext,
    sandbox: Arc<SandboxProvider>,
    switch: Arc<StaticSwitch>,
}

struct Running {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Running {
    async fn stop(self) {
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

fn config(worker: &str) -> SupervisorConfig {
    let mut config = SupervisorConfig::new(10);
    config.worker_id = worker.into();
    config.lease = Duration::from_millis(1500);
    config.poll_interval = Duration::from_millis(50);
    config.retry.backoff = BackoffPolicy {
        base: Duration::from_millis(50),
        max: Duration::from_millis(200),
        jitter: false,
    };
    config.retry.max_attempts = 3;
    config.switched_off_retry = Duration::from_millis(100);
    config
}

impl World {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let app = db.app_pool().await;
        let (tenant, user) = (new_uuid(), new_uuid());
        for sql in [
            "INSERT INTO tenants (id, plan_id, name, slug)
             SELECT $1, id, 'a', 'a' FROM plans WHERE is_default AND $2::uuid IS NOT NULL",
            "INSERT INTO users (id, email, name, password_hash)
             SELECT $2, 'a@example.com', 'a', '$argon2id$x' WHERE $1::uuid IS NOT NULL",
            "INSERT INTO tenant_memberships (id, tenant_id, user_id, role)
             VALUES (gen_random_uuid(), $1, $2, 'owner')",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .bind(user)
                .execute(db.pool())
                .await
                .unwrap();
        }
        let mut tx = platform_tx(&app, PlatformAccess::SessionResolution)
            .await
            .unwrap();
        let ctx = TenantAccess::for_member(&mut tx, user, tenant)
            .await
            .unwrap()
            .unwrap()
            .context()
            .clone();
        drop(tx);
        let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
        Self {
            kms: Arc::new(FileKms::new(
                &MasterKey::from_base64(encoded.as_bytes()).unwrap(),
            )),
            sandbox: Arc::new(SandboxProvider::new(SandboxConfig {
                pairing: PairingScript::Manual,
                connect_delay: Duration::from_millis(10),
                ..SandboxConfig::default()
            })),
            switch: Arc::default(),
            db,
            app,
            ctx,
        }
    }

    fn start_with(&self, config: SupervisorConfig, provider: Arc<dyn Provider>) -> Running {
        let mut registry = ProviderRegistry::new(self.switch.clone());
        registry.register(provider);
        let kms: Arc<dyn KeyManagementProvider> = self.kms.clone();
        let supervisor = Supervisor::new(self.app.clone(), kms, Arc::new(registry), config);
        let stop = CancellationToken::new();
        Running {
            task: tokio::spawn(supervisor.run(stop.clone())),
            stop,
        }
    }

    fn start(&self, worker: &str) -> Running {
        self.start_with(config(worker), self.sandbox.clone())
    }

    async fn session(&self) -> Uuid {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let account = accounts::shared(&mut tx, &*self.kms, ProviderType::Sandbox)
            .await
            .unwrap();
        let new = NewSession {
            provider_account_id: account.id,
            name: "Shop",
            phone_number: None,
        };
        let id = sessions::create(&mut tx, &new).await.unwrap().id;
        tx.commit().await.unwrap();
        id
    }

    async fn connect(&self, id: Uuid) -> bool {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let (_, changed) = sessions::request_connect(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        changed
    }

    async fn restart(&self, id: Uuid) {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::request_restart(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn disconnect(&self, id: Uuid, logout: bool) -> Session {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let (session, _) = sessions::request_disconnect(&mut tx, id, logout)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        session
    }

    async fn get(&self, id: Uuid) -> Session {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::get(&mut tx, id).await.unwrap()
    }

    async fn pairing(&self, id: Uuid) -> Option<sessions::Pairing> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::load_pairing(&mut tx, &*self.kms, id)
            .await
            .unwrap()
    }

    #[track_caller]
    fn until<'a>(
        &'a self,
        id: Uuid,
        what: &'a str,
        done: impl Fn(&Session) -> bool + 'a,
    ) -> impl Future<Output = Session> + 'a {
        let caller = std::panic::Location::caller();
        async move {
            let mut last = None;
            for _ in 0..1000 {
                let session = self.get(id).await;
                if done(&session) {
                    return session;
                }
                last = Some(session);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("{caller}: never {what}: {last:?}");
        }
    }

    async fn until_status(&self, id: Uuid, status: S) -> Session {
        self.until(id, status.as_str(), |s| s.status == status)
            .await
    }

    /// Connected and paired.
    async fn paired(&self) -> Uuid {
        let id = self.session().await;
        self.connect(id).await;
        self.until_status(id, S::WaitingForPairing).await;
        self.sandbox.control(id).unwrap().complete_pairing();
        self.until_status(id, S::Connected).await;
        id
    }

    async fn events(&self, id: Uuid) -> Vec<String> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        rustwa_events::list_for_session(&mut tx, id, 0, 1000)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.event_type)
            .collect()
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::query(sql).execute(self.db.pool()).await.unwrap();
    }

    async fn lease(&self, id: Uuid) -> (Option<String>, i64) {
        sqlx::query_as("SELECT lease_owner, lease_epoch FROM sessions WHERE id = $1")
            .bind(id)
            .fetch_one(self.db.pool())
            .await
            .unwrap()
    }

    async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

#[tokio::test]
async fn pairs_connects_resumes_and_logs_out() {
    let w = World::new().await;
    let running = w.start("w1");
    let id = w.session().await;
    assert!(w.connect(id).await);
    assert!(!w.connect(id).await, "connecting twice changes nothing");
    w.until_status(id, S::WaitingForPairing).await;

    let pairing = loop {
        if let Some(p) = w.pairing(id).await {
            break p;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(pairing.kind, PairingKind::Qr);
    assert!(pairing.payload.expose().starts_with(b"RUSTWA-SANDBOX"));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT encrypted_pairing FROM sessions")
        .fetch_one(w.db.pool())
        .await
        .unwrap();
    assert!(!stored.windows(6).any(|part| part == b"RUSTWA"));

    w.sandbox.control(id).unwrap().complete_pairing();
    let session = w.until_status(id, S::Connected).await;
    assert_eq!(session.phone_number.unwrap().as_str(), "+999000000000");
    assert!(session.has_reference && session.last_error.is_none());
    assert!(w.pairing(id).await.is_none());

    // Survives a restart of the worker without pairing again.
    running.stop().await;
    let session = w.get(id).await;
    assert_eq!(session.status, S::Disconnected);
    assert!(session.wanted && session.last_error.is_none());
    assert_eq!(w.lease(id).await.0, None);
    let running = w.start("w2");
    w.until_status(id, S::Connected).await;

    w.disconnect(id, false).await;
    let session = w.until_status(id, S::Stopped).await;
    assert!(session.has_reference && !session.wanted);
    assert!(w.sandbox.control(id).is_none());

    w.connect(id).await;
    w.until_status(id, S::Connected).await;
    assert_eq!(w.disconnect(id, true).await.status, S::Stopping);
    let session = w.until_status(id, S::Stopped).await;
    assert!(!session.has_reference && session.last_error.is_none());

    let events = w.events(id).await;
    for expected in [
        "session.created",
        "session.qr.updated",
        "session.connected",
        "session.reconnecting",
        "session.disconnected",
    ] {
        assert!(events.iter().any(|e| e == expected), "{expected}");
    }
    let audited: Vec<String> = sqlx::query_scalar("SELECT action FROM audit_logs ORDER BY id")
        .fetch_all(w.db.pool())
        .await
        .unwrap();
    assert_eq!(audited, ["session.paired", "session.logged_out"]);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn pairing_code_replaces_the_qr_code() {
    let w = World::new().await;
    let running = w.start("w1");
    let id = w.session().await;
    w.connect(id).await;
    w.until_status(id, S::WaitingForPairing).await;
    let phone = "+6281234567890".parse().unwrap();
    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    sessions::request_pairing_code(&mut tx, id, &phone)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let pairing = loop {
        if let Some(p) = w.pairing(id).await {
            break p;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(pairing.kind, PairingKind::Code);
    assert_eq!(pairing.payload.expose(), PAIRING_CODE.as_bytes());
    w.sandbox.control(id).unwrap().complete_pairing();
    let session = w.until_status(id, S::Connected).await;
    assert_eq!(session.phone_number, Some(phone.clone()));
    let left: Option<String> = sqlx::query_scalar("SELECT pairing_phone FROM sessions")
        .fetch_one(w.db.pool())
        .await
        .unwrap();
    assert_eq!(left, None);

    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let again = sessions::request_pairing_code(&mut tx, id, &phone).await;
    assert_eq!(again.unwrap_err().code(), ErrorCode::Conflict);
    drop(tx);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn a_lost_connection_comes_back_and_a_logout_does_not() {
    let w = World::new().await;
    let running = w.start("w1");
    let id = w.paired().await;
    let (_, epoch) = w.lease(id).await;
    w.sandbox.control(id).unwrap().lose_connection();
    w.until(id, "failed once", |s| s.retry_count == 1).await;
    w.until_status(id, S::Connected).await;
    assert!(w.lease(id).await.1 > epoch);

    let since = w.get(id).await.last_connected_at;
    w.restart(id).await;
    let session = w
        .until(id, "restarted", |s| {
            s.status == S::Connected && s.last_connected_at > since && s.retry_count == 0
        })
        .await;
    assert!(session.has_reference);

    w.sandbox.control(id).unwrap().log_out();
    let session = w.until_status(id, S::BannedOrLoggedOut).await;
    assert!(!session.wanted && !session.has_reference);
    assert_eq!(session.last_error.unwrap().code, "SESSION_LOGGED_OUT");
    assert_eq!(w.lease(id).await.0, None);
    running.stop().await;
    w.cleanup().await;
}

/// Refuses, or panics, on every connect.
struct Broken {
    panics: bool,
}

impl Provider for Broken {
    fn provider_type(&self) -> ProviderType {
        ProviderType::Sandbox
    }
    fn capabilities(&self) -> CapabilitySet {
        CapabilitySet::all()
    }
    fn connect(&self, _: ConnectRequest) -> BoxFuture<'_, Result<Connected, ProviderError>> {
        Box::pin(async {
            assert!(!self.panics, "a bug in the provider");
            Err(ProviderErrorCode::Unavailable.into())
        })
    }
}

#[tokio::test]
async fn gives_up_after_the_last_attempt_even_when_the_provider_panics() {
    for (panics, code) in [(false, "PROVIDER_UNAVAILABLE"), (true, "INTERNAL_ERROR")] {
        let w = World::new().await;
        let running = w.start_with(config("w1"), Arc::new(Broken { panics }));
        let id = w.session().await;
        w.connect(id).await;
        let session = w.until_status(id, S::Failed).await;
        assert_eq!(session.retry_count, 3);
        assert!(!session.wanted && session.next_retry_at.is_none());
        assert_eq!(session.last_error.unwrap().code, code);
        running.stop().await;
        w.cleanup().await;
    }
}

#[tokio::test]
async fn a_crashed_worker_is_replaced_and_cannot_write_any_more() {
    let w = World::new().await;
    let running = w.start("w1");
    let id = w.paired().await;
    // As a crash would: no goodbye.
    running.task.abort();
    let _ = running.task.await;
    let before = w.lease(id).await;
    assert_eq!(before.0.as_deref(), Some("w1"));

    let running = w.start("w2");
    let since = w.get(id).await.last_connected_at;
    w.until(id, "taken over", |s| {
        s.status == S::Connected && s.last_connected_at > since
    })
    .await;
    assert!(
        w.events(id)
            .await
            .iter()
            .any(|e| e == "session.reconnecting")
    );
    let after = w.lease(id).await;
    assert_eq!(after.0.as_deref(), Some("w2"));
    assert_eq!(after.1, before.1 + 1);

    // Somebody else takes the lease: the worker closes its connection and leaves the row alone.
    w.sql(
        "UPDATE sessions SET lease_owner = 'w3', lease_epoch = lease_epoch + 1,
                             lease_expires_at = now() + interval '1 hour'",
    )
    .await;
    for _ in 0..500 {
        if w.sandbox.control(id).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(w.sandbox.control(id).is_none(), "connection still open");
    let session = w.get(id).await;
    assert_eq!(session.status, S::Connected);
    assert_eq!(w.lease(id).await.0.as_deref(), Some("w3"));
    running.stop().await;
    assert_eq!(w.lease(id).await.0.as_deref(), Some("w3"));
    w.cleanup().await;
}

#[tokio::test]
async fn a_stop_that_a_worker_never_finished_is_tidied_up() {
    let w = World::new().await;
    let id = w.session().await;
    w.sql(
        "UPDATE sessions SET desired_state = 'stopped', status = 'STOPPING', lease_owner = 'gone',
                             lease_expires_at = now() - interval '1 second'",
    )
    .await;
    let running = w.start("w1");
    w.until_status(id, S::Stopped).await;
    assert_eq!(w.lease(id).await.0, None);
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn two_workers_share_the_sessions() {
    let w = World::new().await;
    let mut ids = Vec::new();
    for _ in 0..8 {
        let id = w.session().await;
        w.connect(id).await;
        ids.push(id);
    }
    let mut small = config("w1");
    small.max_sessions = 4;
    let mut other = config("w2");
    other.max_sessions = 4;
    let a = w.start_with(small, w.sandbox.clone());
    let b = w.start_with(other, w.sandbox.clone());
    for id in &ids {
        w.until_status(*id, S::WaitingForPairing).await;
    }
    let held: Vec<(String, i64)> = sqlx::query_as(
        "SELECT lease_owner, count(*) FROM sessions GROUP BY lease_owner ORDER BY lease_owner",
    )
    .fetch_all(w.db.pool())
    .await
    .unwrap();
    assert_eq!(held, [("w1".into(), 4), ("w2".into(), 4)]);
    let epochs: i64 = sqlx::query_scalar("SELECT max(lease_epoch) FROM sessions")
        .fetch_one(w.db.pool())
        .await
        .unwrap();
    assert_eq!(epochs, 1, "no session was opened twice");
    a.stop().await;
    b.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn switches_and_suspension_close_connections_until_they_are_lifted() {
    let w = World::new().await;
    let running = w.start("w1");
    let id = w.paired().await;

    w.switch.set(ProviderType::Sandbox, false);
    let session = w.until_status(id, S::Disconnected).await;
    assert_eq!(session.last_error.unwrap().code, "PROVIDER_DISABLED");
    assert!(w.sandbox.control(id).is_none());
    // Longer than three retries: being switched off is not a failure.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(w.get(id).await.retry_count, 0);
    w.switch.set(ProviderType::Sandbox, true);
    let session = w.until_status(id, S::Connected).await;
    assert!(session.last_error.is_none());

    w.sql("UPDATE tenants SET status = 'suspended'").await;
    let session = w
        .until(id, "suspended", |s| {
            s.last_error
                .as_ref()
                .is_some_and(|e| e.code == "TENANT_SUSPENDED")
        })
        .await;
    assert_eq!(session.status, S::Disconnected);
    w.sql("UPDATE tenants SET status = 'active'").await;
    w.until_status(id, S::Connected).await;
    running.stop().await;
    w.cleanup().await;
}

#[tokio::test]
async fn commands_without_a_worker() {
    let w = World::new().await;
    let id = w.session().await;
    w.connect(id).await;
    assert_eq!(w.get(id).await.status, S::Initializing);
    let session = w.disconnect(id, true).await;
    assert_eq!(session.status, S::Stopped, "nothing to unlink");

    let mut tx = tenant_tx(&w.app, &w.ctx).await.unwrap();
    let secret = rustwa_core::SecretBytes::new(*b"x");
    sessions::replace_reference(&mut tx, &*w.kms, id, Some(&secret))
        .await
        .unwrap();
    let logout = sessions::request_disconnect(&mut tx, id, true).await;
    assert_eq!(logout.unwrap_err().code(), ErrorCode::SessionNotConnected);
    drop(tx);
    w.cleanup().await;
}
