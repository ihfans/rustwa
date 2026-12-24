//! Rate limits over HTTP. The limiter itself is tested next to its code.

mod common;

use common::{Client, Fixture, Reply};
use http::Method;
use rustwa_config::Config;
use serde_json::{Value, json};

async fn with_config(config: Config) -> Fixture {
    let f = Fixture::with_config(config).await;
    f.finish_setup().await;
    f.state.rate_limits().stop_clock();
    f
}

async fn api_key(f: &Fixture, owner: &mut Client) -> Client {
    let key = owner
        .post(
            "/v1/api-keys",
            json!({"name": "ci", "permissions": ["message.send", "message.read", "session.read"]}),
        )
        .await
        .ok();
    f.client().bearer(key["secret"].as_str().unwrap())
}

/// URI of a session that is meant to be connected.
async fn session(c: &mut Client) -> String {
    let created = c
        .post(
            "/v1/sessions",
            json!({"name": "Shop", "provider_type": "sandbox"}),
        )
        .await
        .ok();
    let uri = format!("/v1/sessions/{}", created["id"].as_str().unwrap());
    c.post(&format!("{uri}/connect"), json!({})).await.ok();
    uri
}

fn text(priority: &str) -> Value {
    json!({
        "to": "+6281234567890",
        "content": {"type": "text", "body": "hi"},
        "priority": priority,
    })
}

fn header(reply: &Reply, name: &str) -> Option<u64> {
    Some(reply.headers.get(name)?.to_str().unwrap().parse().unwrap())
}

#[track_caller]
fn denied(reply: Reply, scope: &str) {
    let retry = header(&reply, "retry-after").unwrap();
    let details = reply.err(429, "RATE_LIMITED");
    assert_eq!(details["scope"], scope);
    assert_eq!(details["retry_after_seconds"], retry);
    assert!((1..=60).contains(&retry), "{retry}");
}

#[tokio::test]
async fn an_address_is_limited_before_authentication() {
    let f = with_config(Config {
        rate_limit_ip_per_minute: 4,
        rate_limit_public_auth_per_minute: 2,
        ..Config::default()
    })
    .await;
    let mut c = f.client().with_header("accept-language", "id");
    for _ in 0..2 {
        c.post("/v1/auth/refresh", json!({})).await;
    }
    denied(c.post("/v1/auth/refresh", json!({})).await, "public_auth");
    for _ in 0..2 {
        c.get("/v1/auth/me").await.err(401, "UNAUTHORIZED");
    }
    let reply = c.get("/v1/auth/me").await;
    assert_eq!(header(&reply, "ratelimit-limit"), Some(4));
    assert_eq!(header(&reply, "ratelimit-remaining"), Some(0));
    assert_eq!(
        reply.body["error"]["message"],
        "Terlalu banyak permintaan. Mohon perlambat."
    );
    denied(reply, "ip");
    // Probes always work, and other addresses are not affected.
    c.get("/v1/health").await.ok();
    c.get("/v1/ready").await.ok();
    c.ip = "203.0.113.11".to_owned();
    c.get("/v1/auth/me").await.err(401, "UNAUTHORIZED");
    f.cleanup().await;
}

#[tokio::test]
async fn keys_and_tenants_do_not_use_up_each_others_limits() {
    // API keys of a tenant get 8 of its 10 requests, one key gets 5.
    let f = with_config(Config {
        rate_limit_api_key_per_minute: 5,
        rate_limit_tenant_per_minute: 10,
        ..Config::default()
    })
    .await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(a, "a@example.com", "owner").await;
    f.member(b, "b@example.com", "owner").await;
    let mut alice = f.login_step_up("a@example.com").await;
    let mut bob = f.login_step_up("b@example.com").await;
    let mut first = api_key(&f, &mut alice).await;
    let mut second = api_key(&f, &mut alice).await;
    let mut theirs = api_key(&f, &mut bob).await;
    let mut wrong = f.client().bearer("rwk_live_wrong");
    // Forget what the preparation used.
    let state = rustwa_api::AppState::new(
        f.state.pool().clone(),
        std::sync::Arc::new(f.state.config().clone()),
        None,
        rustwa_api::BuildInfo::default(),
        Some(common::kms()),
        f.providers.clone(),
    );
    state.rate_limits().stop_clock();
    let app = rustwa_api::router(state);
    for c in [&mut alice, &mut first, &mut second, &mut theirs, &mut wrong] {
        c.use_app(app.clone());
    }

    // Requests that are not allowed cost the tenant nothing.
    for _ in 0..20 {
        let reply = wrong.get("/v1/sessions").await;
        assert_eq!(header(&reply, "ratelimit-limit"), None);
        reply.err(401, "UNAUTHORIZED");
        first.get("/v1/audit-logs").await.err(403, "FORBIDDEN");
    }

    let reply = first.get("/v1/sessions").await;
    assert_eq!(header(&reply, "ratelimit-limit"), Some(5));
    assert_eq!(header(&reply, "ratelimit-remaining"), Some(4));
    assert_eq!(header(&reply, "ratelimit-reset"), Some(12));
    reply.ok();
    for _ in 0..4 {
        first.get("/v1/sessions").await.ok();
    }
    for _ in 0..5 {
        denied(first.get("/v1/sessions").await, "api_key");
    }
    for _ in 0..3 {
        second.get("/v1/sessions").await.ok();
    }
    denied(second.get("/v1/sessions").await, "tenant");
    // The dashboard still has room, and so does the other tenant.
    alice.get("/v1/sessions").await.ok();
    alice.get("/v1/sessions").await.ok();
    denied(alice.get("/v1/sessions").await, "tenant");
    for _ in 0..5 {
        theirs.get("/v1/sessions").await.ok();
    }
    f.cleanup().await;
}

#[tokio::test]
async fn people_writes_and_the_instance_are_limited() {
    let f = with_config(Config {
        rate_limit_user_per_minute: 6,
        rate_limit_write_per_minute: 2,
        rate_limit_instance_per_minute: 9,
        ..Config::default()
    })
    .await;
    let t = f.tenant("alpha").await;
    for email in ["a@example.com", "b@example.com", "op@example.com"] {
        f.member(t, email, "owner").await;
    }
    let op = sqlx::query_scalar("SELECT id FROM users WHERE email = 'op@example.com'")
        .fetch_one(f.sql())
        .await
        .unwrap();
    f.platform(op, "platform_owner").await;
    let mut alice = f.login("a@example.com").await;
    let mut bob = f.login("b@example.com").await;
    let mut operator = f.login("op@example.com").await;
    for _ in 0..2 {
        alice
            .post("/v1/auth/step-up", json!({"password": common::PASSWORD}))
            .await
            .ok();
    }
    let step_up = json!({"password": common::PASSWORD});
    denied(alice.post("/v1/auth/step-up", step_up).await, "write");
    for _ in 0..4 {
        alice.get("/v1/auth/me").await.ok();
    }
    denied(alice.get("/v1/auth/me").await, "user");
    for _ in 0..3 {
        bob.get("/v1/auth/me").await.ok();
    }
    denied(bob.get("/v1/auth/me").await, "instance");
    // The operator can still act.
    operator.get("/admin/v1/tenants").await.ok();
    f.cleanup().await;
}

#[tokio::test]
async fn messages_are_counted_one_by_one() {
    // 8 of the 10 for messages that are not transactional.
    let f = with_config(Config {
        rate_limit_session_messages_per_minute: 10,
        ..Config::default()
    })
    .await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut c = f.login("owner@example.com").await;
    let uri = session(&mut c).await;
    let another = session(&mut c).await;
    let (one, bulk) = (format!("{uri}/messages"), format!("{uri}/messages/bulk"));
    let many = |n: usize| json!({"messages": vec![text("bulk"); n]});

    // Could never pass, so trying again later is not the answer.
    let details = c.post(&bulk, many(9)).await.err(422, "VALIDATION_ERROR");
    assert_eq!(details["messages"], "exceeds_session_limit");
    assert_eq!(details["limit"], 8);

    // A request that fails gives its share back.
    let mut bad = many(8);
    bad["messages"][7]["to"] = json!("0812");
    for _ in 0..3 {
        c.post(&bulk, bad.clone())
            .await
            .err(422, "VALIDATION_ERROR");
    }
    let mut keyed = c.with_header("idempotency-key", "batch-1");
    keyed.post(&bulk, many(6)).await.ok();
    for _ in 0..3 {
        let replay = keyed.post(&bulk, many(6)).await;
        assert_eq!(replay.body["meta"]["idempotent_replay"], true);
        replay.ok();
    }
    // Refused as a whole, and the idempotency key stays unused.
    let mut keyed = c.with_header("idempotency-key", "batch-2");
    let reply = keyed.post(&bulk, many(3)).await;
    assert_eq!(header(&reply, "ratelimit-limit"), None);
    denied(reply, "session");
    keyed.post(&bulk, many(2)).await.ok();
    denied(c.post(&one, text("normal")).await, "session");
    // One-time codes still get through, up to the limit.
    c.post(&one, text("transactional")).await.ok();
    c.post(&one, text("transactional")).await.ok();
    denied(c.post(&one, text("transactional")).await, "session");

    let retry: String = sqlx::query_scalar(
        "UPDATE messages SET status = 'FAILED', next_attempt_at = NULL
         WHERE id = (SELECT id FROM messages LIMIT 1) RETURNING id::text",
    )
    .fetch_one(f.sql())
    .await
    .unwrap();
    let id = common::ref_id(rustwa_core::IdPrefix::Message, retry.parse().unwrap());
    let reply = c
        .send(
            Method::POST,
            &format!("/v1/messages/{id}/retry"),
            Some(json!({})),
        )
        .await;
    denied(reply, "session");

    c.post(&format!("{another}/messages"), text("normal"))
        .await
        .ok();
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(stored, 11);
    f.cleanup().await;
}
