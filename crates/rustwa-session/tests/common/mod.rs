//! A tenant, the sandbox, and session supervisors under the application role.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustwa_core::new_uuid;
use rustwa_crypto::{FileKms, KeyManagementProvider, MasterKey};
use rustwa_jobs::BackoffPolicy;
use rustwa_media::{MediaService, Store};
use rustwa_provider::sandbox::{PairingScript, SandboxConfig, SandboxProvider};
use rustwa_provider::{Provider, ProviderRegistry, ProviderType, StaticSwitch};
use rustwa_session::sessions::{self, NewSession, Session, SessionStatus as S};
use rustwa_session::{Supervisor, SupervisorConfig, accounts};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{PlatformAccess, TenantAccess, TenantContext, platform_tx, tenant_tx};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct World {
    pub db: TestDb,
    pub app: PgPool,
    pub kms: Arc<FileKms>,
    pub ctx: TenantContext,
    pub sandbox: Arc<SandboxProvider>,
    pub switch: Arc<StaticSwitch>,
    pub media: Arc<MediaService>,
    _files: tempfile::TempDir,
}

pub struct Running {
    pub stop: CancellationToken,
    pub task: JoinHandle<()>,
}

impl Running {
    pub async fn stop(self) {
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

pub fn config(worker: &str) -> SupervisorConfig {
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
    config.send_retry = rustwa_messaging::RetryPolicy {
        backoff: config.retry.backoff,
        max_retries: 2,
    };
    config.switched_off_retry = Duration::from_millis(100);
    config
}

impl World {
    pub async fn new() -> Self {
        Self::with_slow_answer(Duration::from_millis(600)).await
    }

    /// `slow` is how long the sandbox takes to answer for the number `SLOW`.
    pub async fn with_slow_answer(slow: Duration) -> Self {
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
        let files = tempfile::tempdir().unwrap();
        let store = Store::Local(files.path().to_owned());
        let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
        Self {
            kms: Arc::new(FileKms::new(
                &MasterKey::from_base64(encoded.as_bytes()).unwrap(),
            )),
            sandbox: Arc::new(SandboxProvider::new(SandboxConfig {
                pairing: PairingScript::Manual,
                connect_delay: Duration::from_millis(10),
                latency: Duration::from_millis(20),
                slow_latency: slow,
                answer_timeout: Duration::from_millis(100),
                receipt_interval: Duration::from_millis(5),
                ..SandboxConfig::default()
            })),
            switch: Arc::default(),
            media: Arc::new(MediaService::new(app.clone(), store, None, 1024 * 1024)),
            _files: files,
            db,
            app,
            ctx,
        }
    }

    pub fn start_with(&self, config: SupervisorConfig, provider: Arc<dyn Provider>) -> Running {
        let mut registry = ProviderRegistry::new(self.switch.clone());
        registry.register(provider);
        let kms: Arc<dyn KeyManagementProvider> = self.kms.clone();
        let supervisor = Supervisor::new(
            self.app.clone(),
            kms,
            Arc::new(registry),
            self.media.clone(),
            config,
        );
        let stop = CancellationToken::new();
        Running {
            task: tokio::spawn(supervisor.run(stop.clone())),
            stop,
        }
    }

    pub fn start(&self, worker: &str) -> Running {
        self.start_with(config(worker), self.sandbox.clone())
    }

    pub async fn session(&self) -> Uuid {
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

    pub async fn connect(&self, id: Uuid) -> bool {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let (_, changed) = sessions::request_connect(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        changed
    }

    pub async fn restart(&self, id: Uuid) {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::request_restart(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
    }

    pub async fn disconnect(&self, id: Uuid, logout: bool) -> Session {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        let (session, _) = sessions::request_disconnect(&mut tx, id, logout)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        session
    }

    pub async fn get(&self, id: Uuid) -> Session {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::get(&mut tx, id).await.unwrap()
    }

    pub async fn pairing(&self, id: Uuid) -> Option<sessions::Pairing> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        sessions::load_pairing(&mut tx, &*self.kms, id)
            .await
            .unwrap()
    }

    #[track_caller]
    pub fn until<'a>(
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

    pub async fn until_status(&self, id: Uuid, status: S) -> Session {
        self.until(id, status.as_str(), |s| s.status == status)
            .await
    }

    /// Connected and paired.
    pub async fn paired(&self) -> Uuid {
        let id = self.session().await;
        self.connect(id).await;
        self.until_status(id, S::WaitingForPairing).await;
        self.sandbox.control(id).unwrap().complete_pairing();
        self.until_status(id, S::Connected).await;
        id
    }

    pub async fn events(&self, id: Uuid) -> Vec<String> {
        let mut tx = tenant_tx(&self.app, &self.ctx).await.unwrap();
        rustwa_events::list_for_session(&mut tx, id, 0, 1000)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.event_type)
            .collect()
    }

    pub async fn sql(&self, sql: &'static str) {
        sqlx::query(sql).execute(self.db.pool()).await.unwrap();
    }

    pub async fn lease(&self, id: Uuid) -> (Option<String>, i64) {
        sqlx::query_as("SELECT lease_owner, lease_epoch FROM sessions WHERE id = $1")
            .bind(id)
            .fetch_one(self.db.pool())
            .await
            .unwrap()
    }

    pub async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}
