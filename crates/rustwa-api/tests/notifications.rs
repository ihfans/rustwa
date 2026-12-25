//! Notification channels and the inbox over the API: who may do what, what is stored, and what
//! never leaves.

mod common;

use common::{Client, Fixture, ref_id};
use rustwa_config::Config;
use rustwa_core::{IdPrefix, new_uuid};
use rustwa_provider::{ProviderRegistry, StaticSwitch};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

const CHANNELS: &str = "/v1/notification-channels";

/// Not shaped like the token of a real bot.
fn token() -> String {
    format!("42:{}", "t0ps3cret-".repeat(3))
}

fn telegram() -> Value {
    json!({
        "name": " Ops ", "type": "telegram", "events": ["session.disconnected"],
        "config": {"bot_token": token(), "chat_id": "-1001234567890"}
    })
}

fn email() -> Value {
    json!({
        "name": "Mail", "type": "email", "events": ["webhook.disabled"],
        "config": {"address": "ops@example.com"}
    })
}

struct World {
    f: Fixture,
    tenant: Uuid,
    owner: Client,
}

impl World {
    async fn new(telegram_api_url: Option<String>) -> Self {
        Self::with_config(Config {
            smtp_url: Some("smtp://127.0.0.1:1?tls=none".to_owned().into()),
            mail_from: Some("wa@example.com".into()),
            telegram_api_url,
            ..Config::default()
        })
        .await
    }

    async fn with_config(config: Config) -> Self {
        let f = Fixture::with_config(config).await;
        f.finish_setup().await;
        let tenant = f.tenant("alpha").await;
        f.member(tenant, "owner@example.com", "owner").await;
        let owner = f.login_step_up("owner@example.com").await;
        Self { f, tenant, owner }
    }

    async fn api_key(&mut self, permissions: &[&str]) -> Client {
        let body = json!({"name": "k", "permissions": permissions});
        let created = self.owner.post("/v1/api-keys", body).await.ok();
        self.f.client().bearer(created["secret"].as_str().unwrap())
    }

    /// Returns the path of the channel.
    async fn channel(&mut self, body: Value) -> String {
        path(&self.owner.post(CHANNELS, body).await.ok())
    }

    async fn alert(&self, tenant: Uuid, event_type: &str) -> String {
        let id = new_uuid();
        sqlx::query(
            "INSERT INTO notifications (id, tenant_id, event_type, session_id, subject)
             VALUES ($1, $2, $3, gen_random_uuid(), 'Shop')",
        )
        .bind(id)
        .bind(tenant)
        .bind(event_type)
        .execute(self.f.sql())
        .await
        .unwrap();
        ref_id(IdPrefix::Notification, id)
    }
}

fn path(channel: &Value) -> String {
    format!("{CHANNELS}/{}", channel["id"].as_str().unwrap())
}

/// Answers every request with this status, and reports the first line of each.
async fn bot_api(status: u16) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            while !raw.ends_with(b"}") {
                let mut buf = [0; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let _ = tx.send(String::from_utf8(raw).unwrap());
            let answer = format!(
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: 2\r\n\r\n{{}}"
            );
            let _ = socket.write_all(answer.as_bytes()).await;
        }
    });
    (url, rx)
}

#[tokio::test]
async fn life_of_a_channel() {
    let mut w = World::new(None).await;
    let created = w.owner.post(CHANNELS, telegram()).await;
    assert_eq!(created.status.as_u16(), 201);
    let created = created.ok();
    assert!(created["id"].as_str().unwrap().starts_with("nch_"));
    assert_eq!(created["name"], "Ops");
    assert_eq!(created["type"], "telegram");
    assert_eq!(created["enabled"], true);
    assert_eq!(created["events"], json!(["session.disconnected"]));
    assert_eq!(created["destination"], "chat ...7890");
    for field in ["last_error", "last_success_at", "last_failure_at"] {
        assert!(created[field].is_null(), "{field}");
    }
    let mail = w.owner.post(CHANNELS, email()).await.ok();
    assert_eq!(mail["destination"], "o***@example.com");

    let list = w.owner.get(CHANNELS).await;
    let text = list.body.to_string();
    assert!(!text.contains("t0ps3cret") && !text.contains("1001234567890"));
    assert_eq!(list.ok(), json!([mail, created]));

    // Only what is named changes.
    let path = path(&created);
    let off = w.owner.patch(&path, json!({"enabled": false})).await.ok();
    assert_eq!(off["enabled"], false);
    assert_eq!(off["destination"], created["destination"]);
    let changes = json!({
        "name": "Night", "events": ["session.recovered", "webhook.disabled"],
        "config": {"bot_token": token(), "chat_id": "@rustwa_ops"}
    });
    let changed = w.owner.patch(&path, changes).await;
    assert!(!changed.body.to_string().contains("t0ps3cret"));
    let changed = changed.ok();
    assert_eq!(changed["name"], "Night");
    assert_ne!(changed["destination"], created["destination"]);
    w.owner.delete(&path).await.ok();
    w.owner.delete(&path).await.err(404, "NOT_FOUND");
    w.owner.patch(&path, json!({})).await.err(404, "NOT_FOUND");

    let log: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, metadata::text FROM audit_logs
         WHERE resource_type = 'notification_channel' ORDER BY chain_seq",
    )
    .fetch_all(w.f.sql())
    .await
    .unwrap();
    let actions: Vec<&str> = log.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(
        actions,
        [
            "notification_channel.created",
            "notification_channel.created",
            "notification_channel.updated",
            "notification_channel.updated",
            "notification_channel.deleted"
        ]
    );
    for (_, metadata) in &log {
        for secret in ["t0ps3cret", "1234567890", "rustwa_ops", "ops@"] {
            assert!(!metadata.contains(secret), "{metadata}");
        }
    }
    w.f.cleanup().await;
}

#[tokio::test]
async fn input_is_validated_and_never_quoted() {
    let mut w = World::new(None).await;
    let with = |mut body: Value, field: &str, value: Value| {
        body[field] = value;
        body
    };
    let bot = |token: &str, chat: &str| json!({"bot_token": token, "chat_id": chat});
    for body in [
        with(telegram(), "name", json!(" ")),
        with(telegram(), "name", json!("x".repeat(121))),
        with(telegram(), "events", json!([])),
        with(telegram(), "events", json!(["*"])),
        with(telegram(), "events", json!(["message.received"])),
        with(telegram(), "type", json!("sms")),
        with(telegram(), "type", json!("email")),
        with(telegram(), "config", json!({"bot_token": token()})),
        with(
            telegram(),
            "config",
            json!({"bot_token": {"x": token()}, "chat_id": "1"}),
        ),
        with(telegram(), "config", bot("42:t0ps3cret/../x", "1")),
        with(telegram(), "config", bot(&token(), "t0ps3cret chat")),
        with(telegram(), "config", json!("t0ps3cret")),
        with(telegram(), "config", json!({"t0ps3cret": 1})),
        with(email(), "config", json!({"address": "no address"})),
        with(
            email(),
            "config",
            json!({"address": "a@example.com\r\nBcc: b@example.com"}),
        ),
        with(
            email(),
            "config",
            json!({"address": "a@example.com", "chat_id": "1"}),
        ),
    ] {
        let reply = w.owner.post(CHANNELS, body.clone()).await;
        assert!(
            !reply.body.to_string().contains("t0ps3cret"),
            "{}",
            reply.body
        );
        assert_eq!(reply.code(), "VALIDATION_ERROR", "{body}");
    }
    let path = w.channel(telegram()).await;
    for body in [
        json!({"events": []}),
        json!({"type": "email"}),
        json!({"config": {"address": "ops@example.com"}}),
    ] {
        w.owner
            .patch(&path, body)
            .await
            .err(422, "VALIDATION_ERROR");
    }
    for _ in 0..19 {
        w.channel(email()).await;
    }
    let reply = w.owner.post(CHANNELS, email()).await;
    assert_eq!(reply.code(), "QUOTA_EXCEEDED");
    w.f.cleanup().await;
}

#[tokio::test]
async fn a_new_destination_needs_a_confirmation() {
    let mut w = World::new(None).await;
    let path = w.channel(telegram()).await;
    let mut fresh = w.f.login("owner@example.com").await;
    fresh
        .post(CHANNELS, email())
        .await
        .err(403, "STEP_UP_REQUIRED");
    fresh.delete(&path).await.err(403, "STEP_UP_REQUIRED");
    let config = json!({"config": {"bot_token": token(), "chat_id": "1"}});
    fresh
        .patch(&path, config.clone())
        .await
        .err(403, "STEP_UP_REQUIRED");
    fresh.patch(&path, json!({"enabled": false})).await.ok();

    // A key with the permission cannot confirm anything, and does not have to.
    let mut key = w.api_key(&["notification.manage"]).await;
    key.patch(&path, config).await.ok();
    key.post(CHANNELS, email()).await.ok();
    key.delete(&path).await.ok();
    key.get("/v1/notifications").await.err(403, "FORBIDDEN");
    w.f.cleanup().await;
}

#[tokio::test]
async fn a_test_message_tells_whether_it_arrived() {
    let (url, mut requests) = bot_api(200).await;
    let mut w = World::new(Some(url)).await;
    let path = w.channel(telegram()).await;
    // Also when it is turned off.
    w.owner.patch(&path, json!({"enabled": false})).await.ok();
    let test = format!("{path}/test");
    let result = w.owner.post(&test, json!({})).await.ok();
    assert_eq!(result, json!({"delivered": true, "error": null}));
    let request = requests.recv().await.unwrap();
    assert!(request.starts_with(&format!("POST /bot{}/sendMessage ", token())));
    let channels = w.owner.get(CHANNELS).await.ok();
    assert!(channels[0]["last_success_at"].is_string());

    // Email goes through the queue, and not as often as somebody clicks.
    let path = w.channel(email()).await;
    let test = format!("{path}/test");
    let result = w.owner.post(&test, json!({})).await.ok();
    assert_eq!(result, json!({"delivered": true, "error": null}));
    w.owner
        .post(&test, json!({}))
        .await
        .err(429, "RATE_LIMITED");
    let jobs: Vec<Value> =
        sqlx::query_scalar("SELECT payload FROM jobs WHERE queue = 'alerts-email'")
            .fetch_all(w.f.sql())
            .await
            .unwrap();
    assert_eq!(jobs.len(), 1);
    assert!(!jobs[0].to_string().contains("example.com"));
    assert_eq!(w.f.audit_count("notification_channel.tested").await, 2);
    w.f.cleanup().await;

    let (url, _requests) = bot_api(401).await;
    let mut w = World::new(Some(url)).await;
    let path = w.channel(telegram()).await;
    let reply = w.owner.post(&format!("{path}/test"), json!({})).await;
    assert!(!reply.body.to_string().contains("t0ps3cret"));
    let expected = json!({"delivered": false, "error": "BOT_TOKEN_INVALID"});
    assert_eq!(reply.ok(), expected);
    let channels = w.owner.get(CHANNELS).await.ok();
    assert_eq!(channels[0]["last_error"], "BOT_TOKEN_INVALID");
    w.f.cleanup().await;
}

#[tokio::test]
async fn without_a_mail_server_or_a_master_key() {
    let mut w = World::with_config(Config::default()).await;
    w.owner
        .post(CHANNELS, email())
        .await
        .err(422, "CAPABILITY_NOT_SUPPORTED");
    w.channel(telegram()).await;

    let state = rustwa_api::AppState::new(
        w.f.state.pool().clone(),
        std::sync::Arc::new(Config::default()),
        None,
        rustwa_api::BuildInfo::default(),
        None,
        std::sync::Arc::new(ProviderRegistry::new(std::sync::Arc::new(
            StaticSwitch::default(),
        ))),
    );
    w.owner.use_app(rustwa_api::router(state));
    w.owner
        .post(CHANNELS, telegram())
        .await
        .err(503, "SERVICE_UNAVAILABLE");
    assert_eq!(
        w.owner.get(CHANNELS).await.ok().as_array().unwrap().len(),
        1
    );
    w.f.cleanup().await;
}

#[tokio::test]
async fn everybody_has_their_own_read_mark() {
    let mut w = World::new(None).await;
    w.f.member(w.tenant, "viewer@example.com", "viewer").await;
    let mut viewer = w.f.login("viewer@example.com").await;
    let first = w.alert(w.tenant, "session.disconnected").await;
    let second = w.alert(w.tenant, "session.recovered").await;

    let page = w.owner.get("/v1/notifications?limit=1").await;
    assert_eq!(page.body["meta"]["unread_count"], 2);
    assert_eq!(page.body["meta"]["has_more"], true);
    let cursor = page.body["meta"]["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let newest = &page.ok()[0];
    assert_eq!(newest["id"], second);
    assert_eq!(
        (&newest["severity"], &newest["read"]),
        (&json!("info"), &json!(false))
    );
    assert!(newest["session_id"].as_str().unwrap().starts_with("ses_"));
    let next = format!("/v1/notifications?limit=1&cursor={cursor}");
    assert_eq!(w.owner.get(&next).await.ok()[0]["id"], first);

    let read = "/v1/notifications/read";
    let left = w.owner.post(read, json!({"up_to": second})).await.ok();
    assert_eq!(left["unread_count"], 0);
    // A mark never goes back.
    let left = w.owner.post(read, json!({"up_to": first})).await.ok();
    assert_eq!(left["unread_count"], 0);
    let left = viewer.post(read, json!({"up_to": first})).await.ok();
    assert_eq!(left["unread_count"], 1);
    let seen = viewer.get("/v1/notifications").await.ok();
    assert_eq!(
        (&seen[0]["read"], &seen[1]["read"]),
        (&json!(false), &json!(true))
    );
    let unknown = ref_id(IdPrefix::Notification, new_uuid());
    w.owner
        .post(read, json!({"up_to": unknown}))
        .await
        .err(404, "NOT_FOUND");
    w.owner
        .post(read, json!({"up_to": "x"}))
        .await
        .err(422, "VALIDATION_ERROR");

    let mut key = w.api_key(&["session.read"]).await;
    let list = key.get("/v1/notifications").await;
    assert!(list.body["meta"]["unread_count"].is_null());
    assert_eq!(list.ok()[0]["read"], false);
    key.post(read, json!({"up_to": first}))
        .await
        .err(403, "FORBIDDEN");
    w.f.cleanup().await;
}

#[tokio::test]
async fn other_tenants_see_nothing() {
    let mut w = World::new(None).await;
    let path = w.channel(telegram()).await;
    let alert = w.alert(w.tenant, "session.disconnected").await;
    let other = w.f.tenant("beta").await;
    w.f.member(other, "eve@example.com", "owner").await;
    let mut eve = w.f.login_step_up("eve@example.com").await;
    assert_eq!(eve.get(CHANNELS).await.ok(), json!([]));
    eve.patch(&path, json!({"enabled": false}))
        .await
        .err(404, "NOT_FOUND");
    eve.post(&format!("{path}/test"), json!({}))
        .await
        .err(404, "NOT_FOUND");
    eve.delete(&path).await.err(404, "NOT_FOUND");
    let list = eve.get("/v1/notifications").await;
    assert_eq!(list.body["meta"]["unread_count"], 0);
    assert_eq!(list.ok(), json!([]));
    eve.post("/v1/notifications/read", json!({"up_to": alert}))
        .await
        .err(404, "NOT_FOUND");
    w.f.cleanup().await;
}
