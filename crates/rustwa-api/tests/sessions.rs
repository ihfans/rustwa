//! WhatsApp sessions over HTTP, with a running supervisor and the sandbox.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Client, Fixture, ref_id};
use http::Method;
use rustwa_core::{IdPrefix, PrefixedId, new_uuid};
use rustwa_session::{Supervisor, SupervisorConfig};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

fn supervise(f: &Fixture) -> (CancellationToken, JoinHandle<()>) {
    let supervisor = Supervisor::new(
        f.state.pool().clone(),
        common::kms(),
        Arc::clone(&f.providers),
        Arc::clone(&f.media),
        SupervisorConfig::new(10),
    );
    let stop = CancellationToken::new();
    (stop.clone(), tokio::spawn(supervisor.run(stop)))
}

async fn create(c: &mut Client, name: &str) -> Value {
    c.post(
        "/v1/sessions",
        json!({"name": name, "provider_type": "sandbox"}),
    )
    .await
    .ok()
}

async fn until(c: &mut Client, uri: &str, done: impl Fn(&Value) -> bool) -> Value {
    let mut last = Value::Null;
    for _ in 0..500 {
        last = c.get(uri).await.ok();
        if done(&last) {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{uri} stays {last}");
}

#[tokio::test]
async fn a_session_from_creation_to_deletion() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.member(t, "viewer@example.com", "viewer").await;
    let mut c = f.login("owner@example.com").await;
    let mut viewer = f.login("viewer@example.com").await;
    let (stop, supervisor) = supervise(&f);

    let providers = viewer.get("/v1/providers").await.ok();
    assert_eq!(providers.as_array().unwrap().len(), 1);
    assert_eq!(providers[0]["provider_type"], "sandbox");
    assert_eq!(providers[0]["simulated"], true);
    let can = providers[0]["capabilities"].as_array().unwrap();
    assert!(can.contains(&json!("send_text")));

    let created = create(&mut c, " Shop ").await;
    assert_eq!(created["name"], "Shop");
    assert_eq!(created["status"], "CREATED");
    assert_eq!(created["desired_state"], "stopped");
    assert_eq!(created["simulated"], true);
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with("ses_"));
    let uri = format!("/v1/sessions/{id}");

    let reply = c.post(&format!("{uri}/connect"), json!({})).await;
    assert_eq!(reply.status.as_u16(), 202);
    assert_eq!(reply.ok()["desired_state"], "running");
    let qr = until(&mut c, &format!("{uri}/qr"), |v| !v["pairing"].is_null()).await;
    assert_eq!(qr["status"], "WAITING_FOR_PAIRING");
    assert_eq!(qr["pairing"]["kind"], "qr");
    let payload = qr["pairing"]["payload"].as_str().unwrap();
    assert!(payload.starts_with("RUSTWA-SANDBOX"));
    // Seeing the session is not enough to take it over.
    viewer.get(&format!("{uri}/qr")).await.err(403, "FORBIDDEN");
    assert!(!viewer.get(&uri).await.ok().to_string().contains("RUSTWA"));

    let raw = PrefixedId::parse_with(IdPrefix::Session, &id).unwrap();
    f.sandbox.control(raw).unwrap().complete_pairing();
    let status = format!("{uri}/status");
    let connected = until(&mut c, &status, |v| v["status"] == "CONNECTED").await;
    assert_eq!(connected["paired"], true);
    let capabilities = connected["capabilities"].as_array().unwrap();
    assert!(capabilities.contains(&json!("send_text")));
    let qr = c.get(&format!("{uri}/qr")).await.ok();
    assert_eq!(qr, json!({"status": "CONNECTED", "pairing": null}));
    let d = c
        .post(
            &format!("{uri}/pairing-code"),
            json!({"phone_number": "+6281234567890"}),
        )
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "already_paired");

    let renamed = c.patch(&uri, json!({"name": "Support"})).await.ok();
    assert_eq!(renamed["name"], "Support");
    c.patch(&uri, json!({"name": ""}))
        .await
        .err(422, "VALIDATION_ERROR");

    c.delete(&uri).await.err(403, "STEP_UP_REQUIRED");
    let mut c = f.login_step_up("owner@example.com").await;
    let d = c.delete(&uri).await.err(409, "CONFLICT");
    assert_eq!(d["reason"], "session_in_use");
    c.post(&format!("{uri}/restart"), json!({})).await.ok();
    until(&mut c, &status, |v| {
        v["status"] == "CONNECTED" && v["last_disconnected_at"] != Value::Null
    })
    .await;
    c.post(&format!("{uri}/disconnect"), json!({"logout": true}))
        .await
        .ok();
    let stopped = until(&mut c, &status, |v| v["status"] == "STOPPED").await;
    assert_eq!(stopped["paired"], false);
    c.delete(&uri).await.ok();
    c.get(&uri).await.err(404, "NOT_FOUND");
    assert_eq!(c.get("/v1/sessions").await.ok(), json!([]));

    for action in [
        "session.created",
        "session.connect_requested",
        "session.paired",
        "session.updated",
        "session.restart_requested",
        "session.disconnect_requested",
        "session.logged_out",
        "session.deleted",
    ] {
        assert_eq!(f.audit_count(action).await, 1, "{action}");
    }
    let leaks: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM events WHERE payload::text LIKE '%SANDBOX%')
              + (SELECT count(*) FROM audit_logs WHERE metadata::text LIKE '%SANDBOX%')",
    )
    .fetch_one(f.sql())
    .await
    .unwrap();
    assert_eq!(leaks, 0);

    stop.cancel();
    supervisor.await.unwrap();
    f.cleanup().await;
}

#[tokio::test]
async fn an_api_key_pairs_with_a_code() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let permissions = [
        "session.read",
        "session.create",
        "session.connect",
        "session.delete",
    ];
    let key = owner
        .post(
            "/v1/api-keys",
            json!({"name": "ci", "permissions": permissions}),
        )
        .await
        .ok();
    let mut c = f.client().bearer(key["secret"].as_str().unwrap());
    let (stop, supervisor) = supervise(&f);

    let id = create(&mut c, "Shop").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let uri = format!("/v1/sessions/{id}");
    c.post(
        &format!("{uri}/pairing-code"),
        json!({"phone_number": "0812"}),
    )
    .await
    .err(422, "VALIDATION_ERROR");
    let reply = c
        .post(
            &format!("{uri}/pairing-code"),
            json!({"phone_number": "+6281234567890"}),
        )
        .await
        .ok();
    assert_eq!(reply["pairing"]["kind"], "code");
    assert_eq!(reply["pairing"]["payload"], "SANDBOX0");

    stop.cancel();
    supervisor.await.unwrap();
    c.post(&format!("{uri}/disconnect"), json!({})).await.ok();
    // The permission of the key decides; it cannot confirm an identity.
    c.delete(&uri).await.ok();
    f.cleanup().await;
}

#[tokio::test]
async fn tenants_and_limits() {
    let f = Fixture::ready().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(a, "a@example.com", "owner").await;
    f.member(b, "b@example.com", "owner").await;
    let mut alice = f.login_step_up("a@example.com").await;
    let mut bob = f.login_step_up("b@example.com").await;

    let id = create(&mut alice, "Shop").await["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let uri = format!("/v1/sessions/{id}");
    assert_eq!(bob.get("/v1/sessions").await.ok(), json!([]));
    for (method, path, body) in [
        (Method::GET, uri.clone(), None),
        (Method::PATCH, uri.clone(), Some(json!({"name": "x"}))),
        (Method::DELETE, uri.clone(), None),
        (Method::GET, format!("{uri}/status"), None),
        (Method::GET, format!("{uri}/qr"), None),
        (Method::POST, format!("{uri}/connect"), Some(json!({}))),
        (Method::POST, format!("{uri}/restart"), Some(json!({}))),
        (Method::POST, format!("{uri}/disconnect"), Some(json!({}))),
        (
            Method::POST,
            format!("{uri}/pairing-code"),
            Some(json!({"phone_number": "+6281234567890"})),
        ),
    ] {
        bob.send(method, &path, body).await.err(404, "NOT_FOUND");
    }
    let untouched = alice.get(&uri).await.ok();
    assert_eq!(untouched["status"], "CREATED");
    assert_eq!(untouched["name"], "Shop");

    let missing = ref_id(IdPrefix::Session, new_uuid());
    alice
        .get(&format!("/v1/sessions/{missing}"))
        .await
        .err(404, "NOT_FOUND");
    let wrong = |provider: &str| json!({"name": "x", "provider_type": provider});
    alice
        .post("/v1/sessions", wrong("cloud_official"))
        .await
        .err(403, "PROVIDER_DISABLED");
    alice
        .post("/v1/sessions", wrong("telegram"))
        .await
        .err(422, "VALIDATION_ERROR");

    f.exec(
        "UPDATE tenants SET quota_overrides = '{\"max_sessions\": 2}' WHERE id = $1",
        a,
    )
    .await;
    // Two requests at once for the last free slot.
    let mut twin = alice.clone();
    let body = || json!({"name": "x", "provider_type": "sandbox"});
    let (x, y) = tokio::join!(
        alice.post("/v1/sessions", body()),
        twin.post("/v1/sessions", body())
    );
    let mut codes = [x.code().to_owned(), y.code().to_owned()];
    codes.sort();
    assert_eq!(codes, ["OK", "QUOTA_EXCEEDED"]);
    create(&mut bob, "Other").await;
    f.cleanup().await;
}
