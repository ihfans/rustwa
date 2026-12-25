//! Dispatching, signing, retries, and giving up, under the application role and against a local
//! HTTP server. Time passes by moving the stored timestamps into the past.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use rustwa_core::{IdPrefix, PrefixedId, new_uuid};
use rustwa_crypto::{FileKms, KeyManagementProvider, MasterKey};
use rustwa_events::{EventType, insert_for_tenant};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{
    PlatformAccess, TenantAccess, TenantContext, TenantTx, platform_tx, tenant_tx,
};
use rustwa_webhooks::deliveries::{self, Delivery};
use rustwa_webhooks::endpoints::{self, Changes, NewWebhook, Webhook};
use rustwa_webhooks::{AddressPolicy, Dispatcher, DispatcherConfig, Sender, signature};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MINUTES: Duration = Duration::from_secs(300);

/// What an endpoint received.
#[derive(Clone)]
struct Received {
    headers: HashMap<String, String>,
    body: String,
}

impl Received {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    /// Checked the way a receiver would do it.
    fn is_signed_with(&self, secret: &str) -> bool {
        let timestamp = self.headers["x-rustwa-timestamp"].parse().unwrap();
        signature::verify(
            secret,
            &self.headers["x-rustwa-signature"],
            timestamp,
            &self.headers["x-rustwa-event-id"],
            self.body.as_bytes(),
            time::OffsetDateTime::now_utc().unix_timestamp(),
            MINUTES,
        )
    }
}

/// An endpoint with a status and a delay that can be changed.
struct Endpoint {
    url: String,
    status: AtomicUsize,
    delay_ms: AtomicUsize,
    received: Mutex<Vec<Received>>,
    open: AtomicUsize,
    most_open: AtomicUsize,
}

impl Endpoint {
    async fn start() -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let this = Arc::new(Self {
            url: format!("http://{}/hook", listener.local_addr().unwrap()),
            status: AtomicUsize::new(200),
            delay_ms: AtomicUsize::new(0),
            received: Mutex::default(),
            open: AtomicUsize::new(0),
            most_open: AtomicUsize::new(0),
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
        let (headers, body) = loop {
            let mut buf = [0; 8192];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&raw).into_owned();
            let Some((head, body)) = text.split_once("\r\n\r\n") else {
                continue;
            };
            let headers: HashMap<String, String> = head
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(": "))
                .map(|(k, v)| (k.to_lowercase(), v.to_owned()))
                .collect();
            if body.len() >= headers["content-length"].parse().unwrap() {
                break (headers, body.to_owned());
            }
        };
        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_open.fetch_max(open, Ordering::SeqCst);
        self.received
            .lock()
            .unwrap()
            .push(Received { headers, body });
        let delay = self.delay_ms.load(Ordering::SeqCst) as u64;
        tokio::time::sleep(Duration::from_millis(delay)).await;
        self.open.fetch_sub(1, Ordering::SeqCst);
        let status = self.status.load(Ordering::SeqCst);
        let answer = format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n");
        let _ = socket.write_all(answer.as_bytes()).await;
    }

    fn answer_with(&self, status: usize) {
        self.status.store(status, Ordering::SeqCst);
    }

    fn delay(&self, ms: usize) {
        self.delay_ms.store(ms, Ordering::SeqCst);
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.received.lock().unwrap().len()
    }
}

struct World {
    db: TestDb,
    app: PgPool,
    kms: Arc<dyn KeyManagementProvider>,
    ctx: TenantContext,
}

impl World {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let app = db.app_pool().await;
        let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
        let kms = Arc::new(FileKms::new(
            &MasterKey::from_base64(encoded.as_bytes()).unwrap(),
        ));
        let ctx = tenant(&db, &app, "a").await;
        Self { db, app, kms, ctx }
    }

    fn dispatcher_with(&self, config: DispatcherConfig) -> Arc<Dispatcher> {
        let sender = Sender::new(AddressPolicy {
            allow_http: true,
            allowed_networks: vec!["127.0.0.0/8".parse().unwrap()],
        })
        .unwrap();
        let kms = Some(self.kms.clone());
        Arc::new(Dispatcher::new(self.app.clone(), kms, sender, config))
    }

    fn dispatcher(&self) -> Arc<Dispatcher> {
        self.dispatcher_with(DispatcherConfig::default())
    }

    async fn tx(&self) -> TenantTx {
        tenant_tx(&self.app, &self.ctx).await.unwrap()
    }

    async fn webhook_of(&self, ctx: &TenantContext, url: &str, events: &[&str]) -> (Uuid, String) {
        let events: Vec<String> = events.iter().map(|&e| e.to_owned()).collect();
        let mut tx = tenant_tx(&self.app, ctx).await.unwrap();
        let new = NewWebhook {
            url,
            description: None,
            events: &events,
        };
        let (webhook, secret) = endpoints::create(&mut tx, &*self.kms, &new).await.unwrap();
        tx.commit().await.unwrap();
        (webhook.id, secret.expose().to_owned())
    }

    async fn webhook(&self, url: &str, events: &[&str]) -> (Uuid, String) {
        self.webhook_of(&self.ctx, url, events).await
    }

    async fn event_of(&self, ctx: &TenantContext, kind: EventType) -> Uuid {
        let mut tx = tenant_tx(&self.app, ctx).await.unwrap();
        let id = insert_for_tenant(&mut tx, kind, &json!({"n": 1}))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn event(&self, kind: EventType) -> Uuid {
        self.event_of(&self.ctx, kind).await
    }

    async fn load(&self, id: Uuid) -> Webhook {
        endpoints::get(&mut self.tx().await, id).await.unwrap()
    }

    /// Newest first.
    async fn deliveries(&self, webhook: Uuid) -> Vec<Delivery> {
        let mut tx = self.tx().await;
        let page = deliveries::list(&mut tx, webhook, None, 100, None).await;
        page.unwrap().items
    }

    async fn set_enabled(&self, id: Uuid, enabled: bool) {
        let mut tx = self.tx().await;
        let current = endpoints::lock(&mut tx, id).await.unwrap();
        let changes = Changes {
            enabled: Some(enabled),
            ..Changes::default()
        };
        endpoints::update(&mut tx, &current, changes).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(self.db.pool()).await.unwrap();
    }

    /// Every wait is over, and every lease has ended.
    async fn time_passes(&self) {
        self.sql(
            "UPDATE webhook_deliveries SET next_attempt_at = now() - interval '1 second'
             WHERE status = 'PENDING'",
        )
        .await;
    }

    async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

async fn tenant(db: &TestDb, app: &PgPool, name: &str) -> TenantContext {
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
    access.unwrap().context().clone()
}

async fn until(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..500 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out: {what}");
}

#[tokio::test]
async fn events_reach_the_webhooks_that_asked_for_them() {
    let w = World::new().await;
    let other = tenant(&w.db, &w.app, "b").await;
    let (all, some, foreign) = (
        Endpoint::start().await,
        Endpoint::start().await,
        Endpoint::start().await,
    );
    let (all_id, secret) = w.webhook(&all.url, &["*"]).await;
    let (some_id, _) = w.webhook(&some.url, &["session.created"]).await;
    w.webhook_of(&other, &foreign.url, &["*"]).await;

    let created = w.event(EventType::SessionCreated).await;
    w.event(EventType::SessionConnected).await;
    let d = w.dispatcher();
    assert_eq!(d.run_once().await.unwrap(), 3);
    assert_eq!(d.run_once().await.unwrap(), 0);
    assert_eq!((all.count(), some.count(), foreign.count()), (2, 1, 0));

    let got = &some.received()[0];
    let event_id = PrefixedId::from_uuid(IdPrefix::Event, created).to_string();
    let delivery = &w.deliveries(some_id).await[0];
    let delivery_id = PrefixedId::from_uuid(IdPrefix::WebhookDelivery, delivery.id).to_string();
    assert_eq!(got.headers["x-rustwa-event-id"], event_id);
    assert_eq!(got.headers["x-rustwa-event-type"], "session.created");
    assert_eq!(got.headers["x-rustwa-event-version"], "1");
    assert_eq!(got.headers["x-rustwa-delivery-id"], delivery_id);
    let body = got.json();
    assert_eq!(body["id"], event_id.as_str());
    assert_eq!(body["type"], "session.created");
    assert_eq!(body["data"], json!({"n": 1}));
    assert!(body["session_id"].is_null());
    assert!(all.received().iter().all(|r| r.is_signed_with(&secret)));
    assert!(!got.is_signed_with(&secret));

    assert_eq!(delivery.status, "DELIVERED");
    assert_eq!(delivery.attempt_count, 1);
    assert_eq!(delivery.response_code, Some(200));
    assert!(delivery.latency_ms.is_some() && delivery.next_attempt_at.is_none());

    // An event that is dispatched again does not lead to a second delivery.
    w.sql("UPDATE events SET dispatched_at = NULL").await;
    assert_eq!(d.run_once().await.unwrap(), 0);

    // Retention takes the history along.
    w.sql("DELETE FROM events").await;
    assert!(w.deliveries(all_id).await.is_empty());
    w.cleanup().await;
}

#[tokio::test]
async fn message_events_contain_the_message() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    w.webhook(&e.url, &["message.received"]).await;
    let message = new_uuid();
    for sql in [
        "INSERT INTO provider_accounts (id, tenant_id, provider_type)
         SELECT $2, $1, 'sandbox'",
        "INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name)
         SELECT $2, $1, $2, 'sandbox', 's'",
        "INSERT INTO conversations (id, tenant_id, session_id, kind, address, last_message_id,
                                    last_message_at)
         SELECT $2, $1, $2, 'person', '+628123456789', $2, now()",
        "INSERT INTO messages (id, tenant_id, session_id, conversation_id, direction,
                               message_type, payload, status, sender, external_message_id)
         SELECT $2, $1, $2, $2, 'inbound', 'text', '{\"type\": \"text\", \"text\": \"halo\"}',
                'RECEIVED', '+628123456789', 'x'",
    ] {
        let query = sqlx::query(sql).bind(w.ctx.tenant_id()).bind(message);
        query.execute(w.db.pool()).await.unwrap();
    }
    let message_id = PrefixedId::from_uuid(IdPrefix::Message, message).to_string();
    let mut tx = w.tx().await;
    let payload = json!({"message_id": message_id});
    insert_for_tenant(&mut tx, EventType::MessageReceived, &payload)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.dispatcher().run_once().await.unwrap();
    let body = e.received()[0].json();
    assert_eq!(body["data"]["message"]["id"], message_id.as_str());
    assert_eq!(body["data"]["message"]["content"]["text"], "halo");

    // The contents live in one place only.
    let copies: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM webhook_deliveries d WHERE d::text LIKE '%halo%')
              + (SELECT count(*) FROM events e WHERE e::text LIKE '%halo%')",
    )
    .fetch_one(w.db.pool())
    .await
    .unwrap();
    assert_eq!(copies, 0);
    w.cleanup().await;
}

#[tokio::test]
async fn both_secrets_sign_during_a_rotation() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    let (id, old) = w.webhook(&e.url, &["*"]).await;
    let d = w.dispatcher();
    let rotate = async |overlap| {
        let mut tx = w.tx().await;
        let done = endpoints::rotate_secret(&mut tx, &*w.kms, id, overlap).await;
        let (webhook, secret) = done.unwrap();
        tx.commit().await.unwrap();
        assert!(secret.expose().ends_with(&webhook.secret_hint));
        (webhook, secret.expose().to_owned())
    };
    let deliver = async || {
        w.event(EventType::SessionCreated).await;
        assert_eq!(d.run_once().await.unwrap(), 1);
        e.received().pop().unwrap()
    };

    let (webhook, new) = rotate(3600).await;
    assert!(webhook.previous_secret_expires_at.is_some());
    let got = deliver().await;
    assert!(got.is_signed_with(&new) && got.is_signed_with(&old));
    assert_eq!(got.headers["x-rustwa-signature"].matches("v1=").count(), 2);

    w.sql("UPDATE webhooks SET previous_secret_expires_at = now()")
        .await;
    let got = deliver().await;
    assert!(got.is_signed_with(&new) && !got.is_signed_with(&old));
    assert!(w.load(id).await.previous_secret_expires_at.is_none());

    // Without an overlap, for a secret that leaked.
    let (webhook, newest) = rotate(0).await;
    assert!(webhook.previous_secret_expires_at.is_none());
    let got = deliver().await;
    assert!(got.is_signed_with(&newest) && !got.is_signed_with(&new));

    let stored: String = sqlx::query_scalar("SELECT w::text FROM webhooks w")
        .fetch_one(w.db.pool())
        .await
        .unwrap();
    for secret in [&old, &new, &newest] {
        assert!(!stored.contains(&secret["whsec_".len()..]));
        assert!(!stored.contains(&hex::encode(secret)));
    }
    w.cleanup().await;
}

#[tokio::test]
async fn failures_are_retried_on_schedule_and_then_given_up() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    e.answer_with(503);
    let (id, _) = w.webhook(&e.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;
    let d = w.dispatcher();
    for (n, wait) in [10, 30, 120, 600, 1800, 7200, 21600]
        .into_iter()
        .enumerate()
    {
        assert_eq!(d.run_once().await.unwrap(), 1);
        let delivery = &w.deliveries(id).await[0];
        assert_eq!(delivery.status, "PENDING");
        assert_eq!(delivery.attempt_count as usize, n + 1);
        assert_eq!(delivery.error.as_deref(), Some("HTTP_STATUS"));
        assert_eq!(delivery.response_code, Some(503));
        let pause = delivery.next_attempt_at.unwrap() - delivery.updated_at;
        let pause = pause.as_seconds_f64();
        assert!(
            (wait as f64..=wait as f64 * 1.1).contains(&pause),
            "{pause}"
        );
        // Not before its time.
        assert_eq!(d.run_once().await.unwrap(), 0);
        w.time_passes().await;
    }
    assert_eq!(d.run_once().await.unwrap(), 1);
    let failed = w.deliveries(id).await.remove(0);
    assert_eq!(
        (failed.status.as_str(), failed.attempt_count),
        ("FAILED", 8)
    );
    assert!(failed.next_attempt_at.is_none());
    assert_eq!(e.count(), 8);
    // The same event each time.
    let ids: Vec<_> = e
        .received()
        .iter()
        .map(|r| r.headers["x-rustwa-event-id"].clone())
        .collect();
    assert!(ids.iter().all(|i| *i == ids[0]));

    // A person retries it: one attempt, whatever happens.
    let retry = async || {
        let mut tx = w.tx().await;
        let result = deliveries::retry(&mut tx, id, failed.id).await;
        tx.commit().await.unwrap();
        result
    };
    assert_eq!(retry().await.unwrap().status, "PENDING");
    let twice = retry().await.unwrap_err();
    assert_eq!(twice.details().unwrap()["reason"], "delivery_pending");
    d.run_once().await.unwrap();
    assert_eq!(w.deliveries(id).await[0].status, "FAILED");
    e.answer_with(204);
    retry().await.unwrap();
    d.run_once().await.unwrap();
    let delivered = &w.deliveries(id).await[0];
    assert_eq!(
        (delivered.status.as_str(), delivered.attempt_count),
        ("DELIVERED", 10)
    );
    assert_eq!(delivered.error, None);
    assert!(w.load(id).await.failing_since.is_none());
    w.cleanup().await;
}

#[tokio::test]
async fn a_webhook_that_fails_for_a_day_is_disabled() {
    let w = World::new().await;
    let (bad, good) = (Endpoint::start().await, Endpoint::start().await);
    bad.answer_with(500);
    let (id, _) = w.webhook(&bad.url, &["*"]).await;
    let (watcher, _) = w.webhook(&good.url, &["webhook.failed"]).await;
    let d = w.dispatcher();
    let fail = async |times: usize| {
        for _ in 0..times {
            w.time_passes().await;
            w.event(EventType::SessionCreated).await;
            assert!(d.run_once().await.unwrap() > 0);
        }
    };
    let a_day_later = async || {
        w.sql(
            "UPDATE webhooks SET failing_since = failing_since - interval '24 hours'
             WHERE failing_since IS NOT NULL",
        )
        .await;
    };

    // Many failures in a short time, then few failures over a long time.
    fail(5).await;
    assert!(w.load(id).await.enabled && w.load(id).await.failing_since.is_some());
    bad.answer_with(200);
    w.time_passes().await;
    d.run_once().await.unwrap();
    assert!(
        w.load(id).await.failing_since.is_none(),
        "one success is enough"
    );
    bad.answer_with(500);
    fail(1).await;
    a_day_later().await;
    fail(1).await;
    assert!(w.load(id).await.enabled);

    let mut rounds = 0;
    while w.load(id).await.enabled {
        fail(1).await;
        rounds += 1;
        assert!(rounds < 5, "not disabled");
    }
    let off = w.load(id).await;
    assert_eq!(off.disabled_reason.as_deref(), Some("failing"));
    assert!(off.failing_since.is_some());
    // What was waiting is given up and not sent.
    let waiting = w.deliveries(id).await;
    assert!(waiting.iter().all(|d| d.status != "PENDING"));
    assert!(
        waiting
            .iter()
            .any(|d| d.error.as_deref() == Some("WEBHOOK_DISABLED"))
    );

    let count = bad.count();
    w.event(EventType::SessionCreated).await;
    w.time_passes().await;
    d.run_once().await.unwrap();
    assert_eq!(bad.count(), count);
    // Told once, to the one that still works.
    assert_eq!(good.count(), 1);
    let body = good.received()[0].json();
    assert_eq!(body["type"], "webhook.failed");
    let public = PrefixedId::from_uuid(IdPrefix::Webhook, id).to_string();
    assert_eq!(body["data"]["webhook_id"], public.as_str());
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'webhook.disabled'")
            .fetch_one(w.db.pool())
            .await
            .unwrap();
    assert_eq!(audited, 1);
    let told: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT webhook_id, subject FROM notifications WHERE event_type = 'webhook.disabled'",
    )
    .fetch_all(w.db.pool())
    .await
    .unwrap();
    assert_eq!(told, [(id, "127.0.0.1".to_owned())]);

    // Enabled again: earlier failures no longer count, and nothing old is sent.
    w.set_enabled(id, true).await;
    let on = w.load(id).await;
    assert!(on.enabled && on.disabled_reason.is_none() && on.failing_since.is_none());
    w.time_passes().await;
    assert_eq!(d.run_once().await.unwrap(), 0);
    fail(1).await;
    a_day_later().await;
    fail(1).await;
    assert!(w.load(id).await.enabled);
    assert!(w.load(watcher).await.enabled);
    w.cleanup().await;
}

/// Webhooks that all fail tell each other about it, and then it is over.
#[tokio::test]
async fn failure_events_end() {
    let w = World::new().await;
    let bad = Endpoint::start().await;
    bad.answer_with(500);
    for _ in 0..3 {
        w.webhook(&bad.url, &["*"]).await;
    }
    w.event(EventType::SessionCreated).await;
    let d = w.dispatcher();
    let mut rounds = 0;
    loop {
        w.time_passes().await;
        w.sql(
            "UPDATE webhooks SET failing_since = now() - interval '2 days', failure_count = 20
             WHERE enabled",
        )
        .await;
        if d.run_once().await.unwrap() == 0 {
            break;
        }
        rounds += 1;
        assert!(rounds < 10, "does not end");
    }
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'webhook.failed'")
            .fetch_one(w.db.pool())
            .await
            .unwrap();
    assert_eq!(events, 3);
    w.cleanup().await;
}

#[tokio::test]
async fn a_crash_after_the_claim_neither_loses_nor_multiplies() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    e.delay(60_000);
    let (id, _) = w.webhook(&e.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;

    let crashing = w.dispatcher();
    let task = tokio::spawn(async move { crashing.run_once().await });
    until("the request arrives", async || e.count() == 1).await;
    // No transaction is open during the request.
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity a JOIN pg_locks l ON l.pid = a.pid
         JOIN pg_class c ON c.oid = l.relation
         WHERE c.relname = 'webhook_deliveries' AND a.state = 'idle in transaction'
           AND c.relnamespace = current_schema()::regnamespace",
    )
    .fetch_one(w.db.pool())
    .await
    .unwrap();
    assert_eq!(open, 0);
    let running = &w.deliveries(id).await[0];
    assert_eq!(
        (running.status.as_str(), running.attempt_count),
        ("PENDING", 1)
    );
    assert!(running.next_attempt_at.is_none());
    task.abort();
    let _ = task.await;

    e.delay(0);
    let d = w.dispatcher();
    assert_eq!(d.run_once().await.unwrap(), 0, "the lease still holds");
    w.time_passes().await;
    assert_eq!(d.run_once().await.unwrap(), 1);
    let done = &w.deliveries(id).await[0];
    assert_eq!((done.status.as_str(), done.attempt_count), ("DELIVERED", 2));

    // A delivery that brings down its worker every time comes to an end.
    w.sql(
        "UPDATE webhook_deliveries SET status = 'PENDING', attempt_count = 8,
             lease_id = gen_random_uuid(), next_attempt_at = now()",
    )
    .await;
    assert_eq!(d.run_once().await.unwrap(), 0);
    let ended = &w.deliveries(id).await[0];
    assert_eq!(ended.status, "FAILED");
    assert_eq!(ended.error.as_deref(), Some("INTERNAL_ERROR"));
    assert_eq!(e.count(), 2);
    w.cleanup().await;
}

/// The worker was believed dead and somebody else has taken over: its result does not count.
#[tokio::test]
async fn a_late_result_is_ignored() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    e.delay(300);
    let (id, _) = w.webhook(&e.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;
    let slow = w.dispatcher();
    let task = tokio::spawn(async move { slow.run_once().await });
    until("the request arrives", async || e.count() == 1).await;
    w.sql("UPDATE webhook_deliveries SET lease_id = gen_random_uuid(), attempt_count = 2")
        .await;
    task.await.unwrap().unwrap();
    let delivery = &w.deliveries(id).await[0];
    assert_eq!(
        (delivery.status.as_str(), delivery.attempt_count),
        ("PENDING", 2)
    );
    w.cleanup().await;
}

#[tokio::test]
async fn two_dispatchers_share_the_work() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    e.delay(20);
    let (id, _) = w.webhook(&e.url, &["*"]).await;
    for _ in 0..40 {
        w.event(EventType::SessionCreated).await;
    }
    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let config = DispatcherConfig {
            event_batch: 7,
            poll_interval: Duration::from_millis(20),
            ..DispatcherConfig::default()
        };
        let d = Arc::into_inner(w.dispatcher_with(config)).unwrap();
        tasks.spawn(d.run(stop.clone()));
    }
    until("all are delivered", async || {
        let all = w.deliveries(id).await;
        all.len() == 40 && all.iter().all(|d| d.status == "DELIVERED")
    })
    .await;
    stop.cancel();
    tasks.join_all().await;
    assert_eq!(e.count(), 40);
    assert!(w.deliveries(id).await.iter().all(|d| d.attempt_count == 1));
    // The limit per webhook holds over both.
    let most = e.most_open.load(Ordering::SeqCst);
    assert!((2..=4).contains(&most), "{most}");
    w.cleanup().await;
}

#[tokio::test]
async fn a_slow_tenant_does_not_hold_up_the_others() {
    let w = World::new().await;
    let other = tenant(&w.db, &w.app, "b").await;
    let (slow, fast) = (Endpoint::start().await, Endpoint::start().await);
    slow.delay(60_000);
    for _ in 0..4 {
        w.webhook(&slow.url, &["*"]).await;
    }
    w.webhook_of(&other, &fast.url, &["*"]).await;
    for _ in 0..20 {
        w.event(EventType::SessionCreated).await;
    }
    w.event_of(&other, EventType::SessionCreated).await;
    let config = DispatcherConfig {
        max_running: 8,
        max_per_tenant: 6,
        max_per_webhook: 2,
        poll_interval: Duration::from_millis(20),
        ..DispatcherConfig::default()
    };
    let d = Arc::into_inner(w.dispatcher_with(config)).unwrap();
    let task = tokio::spawn(d.run(CancellationToken::new()));
    until("the other tenant is served", async || fast.count() == 1).await;
    until("the slow one uses its share", async || slow.count() == 6).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(slow.count(), 6);
    task.abort();
    let _ = task.await;
    w.cleanup().await;
}

#[tokio::test]
async fn nothing_is_sent_for_disabled_deleted_or_suspended() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    let (disabled, _) = w.webhook(&e.url, &["*"]).await;
    let (deleted, _) = w.webhook(&e.url, &["*"]).await;
    let d = w.dispatcher();
    w.event(EventType::SessionCreated).await;
    d.dispatch_events().await.unwrap();
    assert_eq!(w.deliveries(disabled).await.len(), 1);

    w.sql("UPDATE tenants SET status = 'suspended'").await;
    assert_eq!(d.run_once().await.unwrap(), 0);
    assert_eq!(w.deliveries(disabled).await[0].status, "PENDING");
    w.sql("UPDATE tenants SET status = 'active'").await;

    w.set_enabled(disabled, false).await;
    let off = w.load(disabled).await;
    assert_eq!(off.disabled_reason.as_deref(), Some("user"));
    let mut tx = w.tx().await;
    endpoints::delete(&mut tx, deleted).await.unwrap();
    let test = deliveries::test(&mut tx, disabled).await.unwrap_err();
    assert_eq!(test.details().unwrap()["reason"], "webhook_disabled");
    drop(tx);
    let mut tx = w.tx().await;
    endpoints::delete(&mut tx, deleted).await.unwrap();
    tx.commit().await.unwrap();

    // Left behind by a dispatcher that did not see the change in time.
    w.sql(
        "UPDATE webhook_deliveries SET status = 'PENDING', error = NULL, next_attempt_at = now()",
    )
    .await;
    assert_eq!(d.run_once().await.unwrap(), 0);
    let given_up = &w.deliveries(disabled).await[0];
    assert_eq!(given_up.status, "FAILED");
    assert_eq!(given_up.error.as_deref(), Some("WEBHOOK_DISABLED"));
    assert_eq!(e.count(), 0);
    w.cleanup().await;
}

#[tokio::test]
async fn tests_are_sent_once_and_do_not_count() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    e.answer_with(302);
    let (id, secret) = w.webhook(&e.url, &["session.created"]).await;
    let d = w.dispatcher();
    let test = async || {
        let mut tx = w.tx().await;
        let delivery = deliveries::test(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        delivery
    };
    let first = test().await;
    assert_eq!(first.id, test().await.id, "one at a time");
    assert_eq!(d.run_once().await.unwrap(), 1);
    let got = &e.received()[0];
    assert!(got.is_signed_with(&secret));
    let body = got.json();
    assert_eq!(body["type"], "webhook.test");
    assert_eq!(body["id"], first.public_event_id().as_str());
    let done = &w.deliveries(id).await[0];
    assert_eq!((done.status.as_str(), done.attempt_count), ("FAILED", 1));
    assert_eq!(done.error.as_deref(), Some("REDIRECT"));
    assert_eq!(done.event_type, "webhook.test");
    assert!(w.load(id).await.failing_since.is_none());

    for _ in 0..25 {
        test().await;
        d.run_once().await.unwrap();
    }
    assert_eq!(w.deliveries(id).await.len(), 20);
    w.cleanup().await;
}

/// Without the master key events still have to be dispatched, or retention would never end them.
#[tokio::test]
async fn without_a_key_deliveries_wait() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    let (id, _) = w.webhook(&e.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;
    let config = DispatcherConfig {
        poll_interval: Duration::from_millis(20),
        ..DispatcherConfig::default()
    };
    let sender = Sender::new(AddressPolicy::default()).unwrap();
    let d = Dispatcher::new(w.app.clone(), None, sender, config);
    let stop = CancellationToken::new();
    let task = tokio::spawn(d.run(stop.clone()));
    until("it is dispatched", async || {
        w.deliveries(id).await.len() == 1
    })
    .await;
    stop.cancel();
    task.await.unwrap();
    let waiting = &w.deliveries(id).await[0];
    assert_eq!(
        (waiting.status.as_str(), waiting.attempt_count),
        ("PENDING", 0)
    );
    w.cleanup().await;
}

/// The change comes after the claim, when it can no longer be given up in time.
#[tokio::test]
async fn events_of_an_old_subscription_are_not_sent() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    let (id, _) = w.webhook(&e.url, &["session.created"]).await;
    w.event(EventType::SessionCreated).await;
    let d = w.dispatcher();
    d.dispatch_events().await.unwrap();
    w.sql("UPDATE webhooks SET events = '{session.deleted}'")
        .await;
    assert_eq!(d.run_once().await.unwrap(), 1);
    let delivery = &w.deliveries(id).await[0];
    assert_eq!(delivery.status, "FAILED");
    assert_eq!(delivery.error.as_deref(), Some("NOT_SUBSCRIBED"));
    assert_eq!(e.count(), 0);
    assert_eq!(w.load(id).await.failing_since, None);
    w.cleanup().await;
}

/// Together the slow tenants could fill the process, and their backlog is older.
#[tokio::test]
async fn many_slow_tenants_do_not_hold_up_the_others() {
    let w = World::new().await;
    let (slow, fast) = (Endpoint::start().await, Endpoint::start().await);
    slow.delay(300);
    for name in ["s1", "s2"] {
        let ctx = tenant(&w.db, &w.app, name).await;
        for _ in 0..2 {
            w.webhook_of(&ctx, &slow.url, &["*"]).await;
        }
        for _ in 0..40 {
            w.event_of(&ctx, EventType::SessionCreated).await;
        }
    }
    let config = DispatcherConfig {
        max_running: 8,
        max_per_tenant: 4,
        max_per_webhook: 2,
        poll_interval: Duration::from_millis(20),
        ..DispatcherConfig::default()
    };
    let d = Arc::into_inner(w.dispatcher_with(config)).unwrap();
    let task = tokio::spawn(d.run(CancellationToken::new()));
    until("the slow ones fill the process", async || slow.count() >= 8).await;
    w.webhook(&fast.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;
    until("the other tenant is served", async || fast.count() == 1).await;
    // Of 160 deliveries. In the order of their age all of them would come first.
    assert!(slow.count() < 80, "{}", slow.count());
    task.abort();
    let _ = task.await;
    w.cleanup().await;
}

#[tokio::test]
async fn deleted_webhooks_are_removed_afterwards() {
    let w = World::new().await;
    let e = Endpoint::start().await;
    let (deleted, _) = w.webhook(&e.url, &["*"]).await;
    let (kept, _) = w.webhook(&e.url, &["*"]).await;
    w.event(EventType::SessionCreated).await;
    let d = w.dispatcher();
    d.dispatch_events().await.unwrap();
    let mut tx = w.tx().await;
    endpoints::delete(&mut tx, deleted).await.unwrap();
    let again = endpoints::delete(&mut tx, deleted).await.unwrap_err();
    assert_eq!(again.code(), rustwa_core::ErrorCode::NotFound);
    assert!(endpoints::get(&mut tx, deleted).await.is_err());
    let left = endpoints::list(&mut tx, 10, None).await.unwrap().items;
    assert_eq!(left.iter().map(|w| w.id).collect::<Vec<_>>(), [kept]);
    tx.commit().await.unwrap();
    while d.purge_deleted().await.unwrap() {}
    let rows: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM webhooks), (SELECT count(*) FROM webhook_deliveries)",
    )
    .fetch_one(w.db.pool())
    .await
    .unwrap();
    assert_eq!(rows, (1, 1));
    w.cleanup().await;
}

#[tokio::test]
async fn a_tenant_has_a_hundred_webhooks_at_most() {
    let w = World::new().await;
    let mut tx = w.tx().await;
    let events = ["*".to_owned()];
    let new = NewWebhook {
        url: "https://example.com/",
        description: None,
        events: &events,
    };
    for _ in 0..endpoints::MAX_PER_TENANT {
        endpoints::create(&mut tx, &*w.kms, &new).await.unwrap();
    }
    let refused = endpoints::create(&mut tx, &*w.kms, &new).await.err();
    assert_eq!(
        refused.map(|e| e.code()),
        Some(rustwa_core::ErrorCode::QuotaExceeded)
    );
    drop(tx);
    w.cleanup().await;
}
