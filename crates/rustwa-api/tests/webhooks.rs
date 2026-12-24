//! Webhooks over the API: who may do what, what is stored, and what never leaves.

mod common;

use common::{Client, Fixture, ref_id};
use rustwa_config::{Config, Environment};
use rustwa_core::{IdPrefix, new_uuid};
use rustwa_provider::{ProviderRegistry, StaticSwitch};
use serde_json::{Value, json};
use uuid::Uuid;

const URL: &str = "https://hooks.example.com/rustwa?token=t0ps3cret";

struct World {
    f: Fixture,
    tenant: Uuid,
    owner: Client,
}

impl World {
    async fn new() -> Self {
        Self::with_config(Config::default()).await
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

    /// Returns the path of the webhook.
    async fn webhook(&mut self, events: &[&str]) -> String {
        let body = json!({"url": URL, "events": events});
        let created = self.owner.post("/v1/webhooks", body).await.ok();
        path(&created["webhook"])
    }
}

fn path(webhook: &Value) -> String {
    format!("/v1/webhooks/{}", webhook["id"].as_str().unwrap())
}

#[tokio::test]
async fn life_of_a_webhook() {
    let mut w = World::new().await;
    let created = w
        .owner
        .post(
            "/v1/webhooks",
            json!({"url": URL, "description": " CRM ", "events": ["session.created", "message.received"]}),
        )
        .await;
    assert_eq!(created.status.as_u16(), 201);
    let created = created.ok();
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("whsec_") && secret.len() == 70);
    let hook = &created["webhook"];
    assert!(hook["id"].as_str().unwrap().starts_with("whk_"));
    assert_eq!(hook["url"], URL);
    assert_eq!(hook["description"], "CRM");
    assert_eq!(
        hook["events"],
        json!(["message.received", "session.created"])
    );
    assert_eq!(hook["enabled"], true);
    assert!(hook["disabled_reason"].is_null() && hook["failing_since"].is_null());
    assert_eq!(hook["secret_hint"], secret[66..]);
    let path = path(hook);

    let shown = w.owner.get(&path).await.ok();
    assert_eq!(&shown, hook);
    let list = w.owner.get("/v1/webhooks").await;
    assert!(!list.body.to_string().contains(&secret));
    assert_eq!(list.ok()[0], shown);

    // Only what is named changes.
    let off = w.owner.patch(&path, json!({"enabled": false})).await.ok();
    assert_eq!(
        (&off["enabled"], &off["disabled_reason"]),
        (&json!(false), &json!("user"))
    );
    assert_eq!(off["description"], "CRM");
    let on = json!({"enabled": true, "description": null, "events": ["*"]});
    let on = w.owner.patch(&path, on).await.ok();
    assert!(on["disabled_reason"].is_null() && on["description"].is_null());
    assert_eq!(on["events"], json!(["*"]));

    let rotated = w
        .owner
        .post(&format!("{path}/rotate-secret"), json!({}))
        .await
        .ok();
    assert_ne!(rotated["secret"], secret.as_str());
    assert!(rotated["webhook"]["previous_secret_expires_at"].is_string());
    w.owner
        .post(
            &format!("{path}/rotate-secret"),
            json!({"overlap_seconds": 604_801}),
        )
        .await
        .err(422, "VALIDATION_ERROR");

    w.owner.delete(&path).await.ok();
    w.owner.get(&path).await.err(404, "NOT_FOUND");

    // The audit log knows the host, neither the token in the address nor a secret.
    let log: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, metadata::text FROM audit_logs WHERE resource_type = 'webhook'
         ORDER BY chain_seq",
    )
    .fetch_all(w.f.sql())
    .await
    .unwrap();
    let actions: Vec<&str> = log.iter().map(|l| l.0.as_str()).collect();
    assert_eq!(
        actions,
        [
            "webhook.created",
            "webhook.updated",
            "webhook.updated",
            "webhook.secret_rotated",
            "webhook.deleted"
        ]
    );
    assert!(log[0].1.contains("hooks.example.com"));
    for (_, metadata) in &log {
        assert!(
            !metadata.contains("t0ps3cret") && !metadata.contains("whsec_"),
            "{metadata}"
        );
    }
    w.f.cleanup().await;
}

#[tokio::test]
async fn input_is_validated() {
    let mut w = World::with_config(Config {
        webhook_allow_http: Some(false),
        ..Config::default()
    })
    .await;
    for (url, reason) in [
        ("http://example.com/", "https_required"),
        ("nonsense", "invalid"),
        ("https://user:pw@example.com/", "credentials_not_allowed"),
        ("https://127.0.0.1/", "address_not_allowed"),
        ("https://0x7f.1/", "address_not_allowed"),
        ("https://[::ffff:10.0.0.1]/", "address_not_allowed"),
        ("https://169.254.169.254/latest", "address_not_allowed"),
    ] {
        let body = json!({"url": url, "events": ["*"]});
        let details = w
            .owner
            .post("/v1/webhooks", body)
            .await
            .err(422, "VALIDATION_ERROR");
        assert_eq!(details["url"], reason, "{url}");
    }
    for events in [json!([]), json!(["nope"]), json!(["*", "session.created"])] {
        let body = json!({"url": URL, "events": events});
        let details = w
            .owner
            .post("/v1/webhooks", body)
            .await
            .err(422, "VALIDATION_ERROR");
        assert_eq!(details["events"], "invalid");
    }
    let body = json!({"url": URL, "events": ["*"], "tenant_id": "x"});
    w.owner
        .post("/v1/webhooks", body)
        .await
        .err(422, "VALIDATION_ERROR");
    let path = w.webhook(&["*"]).await;
    w.owner
        .patch(&path, json!({"url": "https://10.0.0.1/"}))
        .await
        .err(422, "VALIDATION_ERROR");
    w.owner
        .get(&format!("{path}/deliveries?status=nope"))
        .await
        .err(422, "VALIDATION_ERROR");

    let types = w.owner.get("/v1/webhooks/event-types").await.ok();
    let types = types["event_types"].as_array().unwrap();
    assert!(types.contains(&json!("message.received")) && types.contains(&json!("webhook.failed")));
    assert!(!types.contains(&json!("webhook.test")));
    w.f.cleanup().await;
}

#[tokio::test]
async fn messages_only_go_to_those_who_may_read_them() {
    let mut w = World::new().await;
    let with_messages = w.webhook(&["message.received"]).await;
    let mut limited = w.api_key(&["webhook.manage"]).await;
    for events in [json!(["*"]), json!(["session.created", "message.sent"])] {
        let body = json!({"url": URL, "events": events});
        let details = limited
            .post("/v1/webhooks", body)
            .await
            .err(403, "FORBIDDEN");
        assert_eq!(details["required"], "message.read");
    }
    let body = json!({"url": URL, "events": ["session.created"]});
    let own = path(&limited.post("/v1/webhooks", body).await.ok()["webhook"]);
    limited
        .patch(&own, json!({"events": ["*"]}))
        .await
        .err(403, "FORBIDDEN");
    limited
        .patch(&own, json!({"url": "https://example.org/"}))
        .await
        .ok();
    // Sending the messages of an existing webhook elsewhere is the same thing.
    limited
        .patch(&with_messages, json!({"url": "https://example.org/"}))
        .await
        .err(403, "FORBIDDEN");
    limited
        .patch(&with_messages, json!({"enabled": false}))
        .await
        .ok();
    limited
        .patch(&with_messages, json!({"enabled": true}))
        .await
        .err(403, "FORBIDDEN");
    w.owner
        .patch(&with_messages, json!({"enabled": true}))
        .await
        .ok();

    // One delivery that waits, one that is done.
    let mut ids = Vec::new();
    for (status, next) in [("PENDING", Some(0.0)), ("DELIVERED", None)] {
        let id = new_uuid();
        sqlx::query(
            "WITH e AS (INSERT INTO events (id, tenant_id, event_type, dispatched_at)
                        VALUES ($1, $2, 'message.received', now()) RETURNING id, tenant_id)
             INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, event_id, status,
                                             next_attempt_at)
             SELECT $3, e.tenant_id, w.id, e.id, $4, now() + make_interval(secs => $5)
             FROM e, webhooks w WHERE w.events = '{message.received}'",
        )
        .bind(new_uuid())
        .bind(w.tenant)
        .bind(id)
        .bind(status)
        .bind(next)
        .execute(w.f.sql())
        .await
        .unwrap();
        ids.push(ref_id(IdPrefix::WebhookDelivery, id));
    }
    let retry = format!("{with_messages}/deliveries/{}/retry", ids[1]);
    limited.post(&retry, json!({})).await.err(403, "FORBIDDEN");
    // Ending the subscription in the same request does not make the new address harmless.
    let both = json!({"events": ["session.created"], "url": "https://example.org/"});
    limited
        .patch(&with_messages, both)
        .await
        .err(403, "FORBIDDEN");
    limited
        .patch(&with_messages, json!({"events": ["session.created"]}))
        .await
        .ok();
    let failed = format!("{with_messages}/deliveries?status=FAILED");
    let failed = w.owner.get(&failed).await.ok();
    assert_eq!(failed[0]["id"], ids[0].as_str());
    assert_eq!(failed[0]["error"], "NOT_SUBSCRIBED");
    // Now the address may change, but nothing from before goes there.
    limited
        .patch(&with_messages, json!({"url": "https://example.org/"}))
        .await
        .ok();
    limited.post(&retry, json!({})).await.err(403, "FORBIDDEN");
    let details = w.owner.post(&retry, json!({})).await.err(409, "CONFLICT");
    assert_eq!(details["reason"], "not_subscribed");

    let mut full = w.api_key(&["webhook.manage", "message.read"]).await;
    full.post("/v1/webhooks", json!({"url": URL, "events": ["*"]}))
        .await
        .ok();
    let mut none = w.api_key(&["message.read"]).await;
    none.get("/v1/webhooks").await.err(403, "FORBIDDEN");
    w.f.cleanup().await;
}

#[tokio::test]
async fn people_confirm_who_they_are_before_changing_where_events_go() {
    let mut w = World::new().await;
    let path = w.webhook(&["session.created"]).await;
    let mut c = w.f.login("owner@example.com").await;
    let body = json!({"url": URL, "events": ["*"]});
    c.post("/v1/webhooks", body)
        .await
        .err(403, "STEP_UP_REQUIRED");
    c.patch(&path, json!({"url": URL}))
        .await
        .err(403, "STEP_UP_REQUIRED");
    c.patch(&path, json!({"description": "x"})).await.ok();
    c.post(&format!("{path}/rotate-secret"), json!({}))
        .await
        .err(403, "STEP_UP_REQUIRED");
    c.delete(&path).await.err(403, "STEP_UP_REQUIRED");
    w.f.cleanup().await;
}

#[tokio::test]
async fn tenants_are_kept_apart() {
    let mut w = World::new().await;
    let path = w.webhook(&["*"]).await;
    let test = w.owner.post(&format!("{path}/test"), json!({})).await;
    assert_eq!(test.status.as_u16(), 202);
    let delivery = test.ok()["id"].as_str().unwrap().to_owned();

    let beta = w.f.tenant("beta").await;
    w.f.member(beta, "other@example.com", "owner").await;
    let mut other = w.f.login_step_up("other@example.com").await;
    assert_eq!(other.get("/v1/webhooks").await.ok(), json!([]));
    other.get(&path).await.err(404, "NOT_FOUND");
    other
        .patch(&path, json!({"enabled": false}))
        .await
        .err(404, "NOT_FOUND");
    other.delete(&path).await.err(404, "NOT_FOUND");
    for action in ["rotate-secret", "test"] {
        let uri = format!("{path}/{action}");
        other.post(&uri, json!({})).await.err(404, "NOT_FOUND");
    }
    other
        .get(&format!("{path}/deliveries"))
        .await
        .err(404, "NOT_FOUND");
    let retry = format!("{path}/deliveries/{delivery}/retry");
    other.post(&retry, json!({})).await.err(404, "NOT_FOUND");

    // Also not through a webhook of one's own.
    let body = json!({"url": URL, "events": ["*"]});
    let own = create_path(&mut other, body).await;
    let retry = format!("{own}/deliveries/{delivery}/retry");
    other.post(&retry, json!({})).await.err(404, "NOT_FOUND");
    w.f.cleanup().await;
}

async fn create_path(c: &mut Client, body: Value) -> String {
    path(&c.post("/v1/webhooks", body).await.ok()["webhook"])
}

#[tokio::test]
async fn deliveries_are_listed_and_retried() {
    let mut w = World::new().await;
    let path = w.webhook(&["*"]).await;
    let waiting = w.owner.post(&format!("{path}/test"), json!({})).await.ok();
    assert!(waiting["id"].as_str().unwrap().starts_with("dlv_"));
    assert!(waiting["event_id"].as_str().unwrap().starts_with("evt_"));
    assert_eq!(waiting["event_type"], "webhook.test");
    assert_eq!(waiting["status"], "PENDING");
    let retry = format!(
        "{path}/deliveries/{}/retry",
        waiting["id"].as_str().unwrap()
    );
    let details = w.owner.post(&retry, json!({})).await.err(409, "CONFLICT");
    assert_eq!(details["reason"], "delivery_pending");

    sqlx::query(
        "UPDATE webhook_deliveries SET status = 'FAILED', error = 'TIMEOUT', attempt_count = 1,
             next_attempt_at = NULL",
    )
    .execute(w.f.sql())
    .await
    .unwrap();
    for n in 0..2 {
        sqlx::query(
            "WITH e AS (INSERT INTO events (id, tenant_id, event_type)
                        VALUES ($1, $2, 'session.created') RETURNING id, tenant_id)
             INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, event_id, status)
             SELECT $3, e.tenant_id, w.id, e.id, 'DELIVERED' FROM e, webhooks w",
        )
        .bind(new_uuid())
        .bind(w.tenant)
        .bind(new_uuid())
        .execute(w.f.sql())
        .await
        .unwrap_or_else(|e| panic!("{n}: {e}"));
    }
    let list = format!("{path}/deliveries");
    let failed = w.owner.get(&format!("{list}?status=FAILED")).await.ok();
    assert_eq!(failed.as_array().unwrap().len(), 1);
    assert_eq!(failed[0]["error"], "TIMEOUT");
    let first = w.owner.get(&format!("{list}?limit=2")).await;
    assert_eq!(first.body["meta"]["has_more"], true);
    assert_eq!(first.body["data"][0]["event_type"], "session.created");
    let cursor = first.body["meta"]["next_cursor"].as_str().unwrap();
    let rest = w.owner.get(&format!("{list}?cursor={cursor}")).await.ok();
    assert_eq!(rest, failed);

    let again = w.owner.post(&retry, json!({})).await;
    assert_eq!(again.status.as_u16(), 202);
    assert_eq!(again.ok()["status"], "PENDING");
    let unknown = ref_id(IdPrefix::WebhookDelivery, new_uuid());
    let unknown = format!("{path}/deliveries/{unknown}/retry");
    w.owner
        .post(&unknown, json!({}))
        .await
        .err(404, "NOT_FOUND");
    assert_eq!(w.f.audit_count("webhook.tested").await, 1);
    assert_eq!(w.f.audit_count("webhook.delivery_retried").await, 1);

    w.owner.patch(&path, json!({"enabled": false})).await.ok();
    for uri in [&retry, &format!("{path}/test")] {
        let details = w.owner.post(uri, json!({})).await.err(409, "CONFLICT");
        assert_eq!(details["reason"], "webhook_disabled");
    }
    let given_up = w.owner.get(&format!("{list}?status=FAILED")).await.ok();
    assert_eq!(given_up[0]["error"], "WEBHOOK_DISABLED");
    w.f.cleanup().await;
}

#[tokio::test]
async fn the_quota_limits_endpoints() {
    let mut w = World::new().await;
    w.f.exec(
        "UPDATE tenants SET quota_overrides = '{\"max_webhooks\": 1}' WHERE id = $1",
        w.tenant,
    )
    .await;
    let path = w.webhook(&["*"]).await;
    let body = json!({"url": URL, "events": ["*"]});
    let details = w
        .owner
        .post("/v1/webhooks", body.clone())
        .await
        .err(429, "QUOTA_EXCEEDED");
    assert_eq!(details, json!({"quota": "max_webhooks", "limit": 1}));
    w.owner.delete(&path).await.ok();
    w.owner.post("/v1/webhooks", body).await.ok();
    w.f.cleanup().await;
}

#[tokio::test]
async fn without_a_master_key_there_are_no_webhooks() {
    let mut w = World::new().await;
    let state = rustwa_api::AppState::new(
        w.f.state.pool().clone(),
        std::sync::Arc::new(Config {
            env: Environment::Test,
            ..Config::default()
        }),
        None,
        rustwa_api::BuildInfo::default(),
        None,
        std::sync::Arc::new(ProviderRegistry::new(std::sync::Arc::new(
            StaticSwitch::default(),
        ))),
    );
    let mut key = w.api_key(&["webhook.manage", "message.read"]).await;
    w.f.app = rustwa_api::router(state);
    let bearer = key.headers.clone();
    key = w.f.client();
    key.headers = bearer;
    let details = key
        .post("/v1/webhooks", json!({"url": URL, "events": ["*"]}))
        .await
        .err(422, "CAPABILITY_NOT_SUPPORTED");
    assert_eq!(details["reason"], "master_key_missing");
    key.get("/v1/webhooks").await.ok();
    w.f.cleanup().await;
}
