//! Tenants, a simulated Telegram, and time that passes by moving stored timestamps, all under the
//! application role.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use rustwa_alerts::channels::{self, Channel, NewChannel, Target};
use rustwa_alerts::delivery::{AlertJob, Deliverer, EMAIL_QUEUE, TELEGRAM_QUEUE};
use rustwa_alerts::inbox::{self, Notification};
use rustwa_alerts::monitor::{Monitor, MonitorConfig};
use rustwa_alerts::telegram::Telegram;
use rustwa_core::new_uuid;
use rustwa_crypto::{FileKms, KeyManagementProvider, MasterKey};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{
    PlatformAccess, TenantAccess, TenantContext, TenantTx, platform_tx, tenant_tx,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

/// Not shaped like the token of a real bot.
pub fn token() -> String {
    format!("42:{}", "t0ps3cret-".repeat(3))
}

pub struct World {
    pub db: TestDb,
    pub app: PgPool,
    pub kms: Arc<dyn KeyManagementProvider>,
    pub ctx: TenantContext,
    pub user: Uuid,
}

impl World {
    pub async fn new() -> Self {
        let db = TestDb::new().await;
        let app = db.app_pool().await;
        let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
        let kms = Arc::new(FileKms::new(
            &MasterKey::from_base64(encoded.as_bytes()).unwrap(),
        ));
        let (ctx, user) = tenant(&db, &app, "a").await;
        Self {
            db,
            app,
            kms,
            ctx,
            user,
        }
    }

    pub fn monitor(&self) -> Monitor {
        Monitor::new(
            self.app.clone(),
            MonitorConfig::new(Duration::from_secs(30)),
        )
    }

    pub async fn tx(&self) -> TenantTx {
        tenant_tx(&self.app, &self.ctx).await.unwrap()
    }

    pub async fn channel(&self, target: &Target, events: &[&str]) -> Channel {
        let events: Vec<String> = events.iter().map(|&e| e.to_owned()).collect();
        let new = NewChannel {
            name: "Ops",
            target,
            events: &events,
            created_by: Some(self.user),
        };
        let mut tx = self.tx().await;
        let channel = channels::create(&mut tx, Some(&*self.kms), &new)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        channel
    }

    pub async fn inbox_of(&self, ctx: &TenantContext) -> Vec<Notification> {
        let mut tx = tenant_tx(&self.app, ctx).await.unwrap();
        let page = inbox::list(&mut tx, None, 100, None).await.unwrap();
        page.items
    }

    /// Types of the alerts of the first tenant, oldest first.
    pub async fn alerts(&self) -> Vec<String> {
        let all = self.inbox_of(&self.ctx).await;
        all.into_iter().rev().map(|n| n.event_type).collect()
    }

    /// Queued deliveries as `(queue, job)`.
    pub async fn jobs(&self) -> Vec<(String, AlertJob)> {
        let rows: Vec<(String, serde_json::Value)> =
            sqlx::query_as("SELECT queue, payload FROM jobs WHERE status = 'pending' ORDER BY id")
                .fetch_all(self.db.pool())
                .await
                .unwrap();
        assert!(
            rows.iter()
                .all(|r| [EMAIL_QUEUE, TELEGRAM_QUEUE].contains(&r.0.as_str()))
        );
        rows.into_iter()
            .map(|(queue, job)| (queue, serde_json::from_value(job).unwrap()))
            .collect()
    }

    pub fn deliverer(&self, telegram: &str) -> Deliverer {
        Deliverer {
            pool: self.app.clone(),
            kms: Some(self.kms.clone()),
            mailer: None,
            telegram: Telegram::new(Some(telegram)).unwrap(),
            site: "https://wa.example.com".parse().unwrap(),
        }
    }

    pub async fn sql(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(self.db.pool()).await.unwrap();
    }

    pub async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

pub async fn tenant(db: &TestDb, app: &PgPool, name: &str) -> (TenantContext, Uuid) {
    let (tenant, user) = (new_uuid(), new_uuid());
    for sql in [
        "INSERT INTO tenants (id, plan_id, name, slug)
         SELECT $1, id, $3, $3 FROM plans WHERE is_default AND $2::uuid IS NOT NULL",
        "INSERT INTO users (id, email, name, password_hash)
         SELECT $2, $3 || '@example.com', $3, '$argon2id$x' WHERE $1::uuid IS NOT NULL",
        "INSERT INTO tenant_memberships (id, tenant_id, user_id, role)
         SELECT gen_random_uuid(), $1, $2, 'owner' WHERE $3::text IS NOT NULL",
    ] {
        sqlx::query(sql)
            .bind(tenant)
            .bind(user)
            .bind(name)
            .execute(db.pool())
            .await
            .unwrap();
    }
    let mut tx = platform_tx(app, PlatformAccess::SessionResolution)
        .await
        .unwrap();
    let access = TenantAccess::for_member(&mut tx, user, tenant)
        .await
        .unwrap();
    (access.unwrap().context().clone(), user)
}

/// Answers like the Bot API. Records path and body of every request.
pub struct FakeTelegram {
    pub url: String,
    pub status: AtomicU16,
    pub seen: Mutex<Vec<(String, serde_json::Value)>>,
}

impl FakeTelegram {
    pub async fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Arc::new(Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            status: AtomicU16::new(200),
            seen: Mutex::default(),
        });
        let server = this.clone();
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                tokio::spawn(server.clone().answer(socket));
            }
        });
        this
    }

    async fn answer(self: Arc<Self>, mut socket: tokio::net::TcpStream) {
        let mut raw = Vec::new();
        let (path, body) = loop {
            let mut buf = [0; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&buf[..n]);
            if !raw.starts_with(b"P") {
                // Somebody speaks TLS.
                let _ = socket.write_all(b"HTTP/1.1 400 X\r\n\r\n").await;
                return;
            }
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n")
                && let Ok(body) = serde_json::from_str(body)
            {
                break (head.split(' ').nth(1).unwrap().to_owned(), body);
            }
        };
        self.seen.lock().unwrap().push((path, body));
        let status = self.status.load(Ordering::SeqCst);
        let body = r#"{"ok":false,"description":"for t0ps3cret","parameters":{"retry_after":2}}"#;
        let answer = format!(
            "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nlocation: /elsewhere\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(answer.as_bytes()).await;
    }

    pub fn answer_with(&self, status: u16) {
        self.status.store(status, Ordering::SeqCst);
    }

    pub fn seen(&self) -> Vec<(String, serde_json::Value)> {
        self.seen.lock().unwrap().clone()
    }
}
