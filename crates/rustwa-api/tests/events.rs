//! Event streams over HTTP. How the log is read is tested in `rustwa-events`.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use common::{Client, Fixture};
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use rustwa_api::{AppState, BuildInfo};
use rustwa_config::Config;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tower::ServiceExt;

const PATIENCE: Duration = Duration::from_secs(20);

#[derive(Debug, Default, PartialEq)]
struct Frame {
    id: Option<String>,
    event: Option<String>,
    data: Value,
}

struct Stream {
    status: StatusCode,
    headers: HeaderMap,
    body: Body,
    buffer: String,
}

impl Stream {
    async fn open(f: &Fixture, client: &Client, uri: &str, last_event_id: Option<&str>) -> Self {
        let mut req = Request::get(uri).header(header::ACCEPT_ENCODING, "gzip, br");
        let cookies: Vec<String> = client
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        req = req.header(header::COOKIE, cookies.join("; "));
        for (name, value) in &client.headers {
            req = req.header(*name, value);
        }
        if let Some(id) = last_event_id {
            req = req.header("last-event-id", id);
        }
        let mut req = req.body(Body::empty()).unwrap();
        let peer = SocketAddr::new(client.ip.parse().unwrap(), 40000);
        req.extensions_mut().insert(ConnectInfo(peer));
        let (parts, body) = f.app.clone().oneshot(req).await.unwrap().into_parts();
        Self {
            status: parts.status,
            headers: parts.headers,
            body,
            buffer: String::new(),
        }
    }

    /// Next frame, or `None` at the end of the stream.
    async fn frame(&mut self) -> Option<Frame> {
        loop {
            if let Some((raw, rest)) = self.buffer.split_once("\n\n") {
                let mut frame = Frame::default();
                for line in raw.lines() {
                    match line.split_once(':').map(|(k, v)| (k, v.trim_start())) {
                        Some(("id", v)) => frame.id = Some(v.to_owned()),
                        Some(("event", v)) => frame.event = Some(v.to_owned()),
                        Some(("data", v)) => frame.data = serde_json::from_str(v).unwrap(),
                        _ => {}
                    }
                }
                self.buffer = rest.to_owned();
                return Some(frame);
            }
            let chunk = timeout(PATIENCE, self.body.frame())
                .await
                .expect("something arrives")?;
            let data = chunk.unwrap().into_data().unwrap();
            self.buffer.push_str(std::str::from_utf8(&data).unwrap());
        }
    }

    /// Next frame that carries an event.
    async fn event(&mut self) -> Frame {
        loop {
            let frame = self.frame().await.expect("the stream goes on");
            if frame.event.is_some() {
                return frame;
            }
        }
    }

    async fn ends(&mut self) {
        while self.frame().await.is_some() {}
    }
}

async fn session(c: &mut Client, name: &str) -> String {
    let created = c
        .post(
            "/v1/sessions",
            json!({"name": name, "provider_type": "sandbox"}),
        )
        .await
        .ok();
    created["id"].as_str().unwrap().to_owned()
}

async fn key(f: &Fixture, owner: &mut Client, permissions: &[&str]) -> (Client, String) {
    let key = owner
        .post(
            "/v1/api-keys",
            json!({"name": "k", "permissions": permissions}),
        )
        .await
        .ok();
    let client = f.client().bearer(key["secret"].as_str().unwrap());
    let id = key["api_key"]["id"].as_str().unwrap().to_owned();
    (client, id)
}

#[tokio::test]
async fn events_arrive_live_and_after_a_reconnect() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let id = session(&mut owner, "Shop").await;
    let uri = format!("/v1/sessions/{id}");
    owner.post(&format!("{uri}/connect"), json!({})).await.ok();
    let other = f.tenant("beta").await;
    f.member(other, "else@example.com", "owner").await;
    let mut foreign = f.login_step_up("else@example.com").await;
    let (reader, _) = key(&f, &mut owner, &["session.read"]).await;

    let mut full = Stream::open(&f, &owner, "/v1/events", None).await;
    let mut limited = Stream::open(&f, &reader, "/v1/events", None).await;
    let mut single = Stream::open(&f, &owner, &format!("{uri}/events"), None).await;
    let mut outside = Stream::open(&f, &foreign, "/v1/events", None).await;
    for s in [&full, &limited, &single, &outside] {
        assert_eq!(s.status, 200);
        assert_eq!(s.headers["content-type"], "text/event-stream");
        assert_eq!(s.headers["cache-control"], "no-store");
        assert_eq!(s.headers["x-accel-buffering"], "no");
        assert!(!s.headers.contains_key("content-encoding"));
    }
    let start = full.frame().await.unwrap();
    assert!(start.id.is_some() && start.event.is_none());

    let sent = owner
        .post(
            &format!("{uri}/messages"),
            json!({"to": "+6281234567890", "content": {"type": "text", "body": "hi\nthere"}}),
        )
        .await
        .ok();
    let second = session(&mut owner, "Second").await;
    let foreign_session = session(&mut foreign, "Elsewhere").await;

    let queued = full.event().await;
    assert_eq!(queued.event.as_deref(), Some("message.queued"));
    let envelope = &queued.data;
    assert!(envelope["id"].as_str().unwrap().starts_with("evt_"));
    assert_eq!(envelope["type"], "message.queued");
    assert_eq!(envelope["version"], 1);
    assert_eq!(envelope["tenant_id"], common::ten(t));
    assert_eq!(envelope["session_id"], id);
    assert_eq!(envelope["data"]["message"], sent);
    let created = full.event().await;
    assert_eq!(created.data["session_id"], second);

    // Without message.read, only the session.
    assert_eq!(limited.event().await.data, created.data);
    assert_eq!(single.event().await.data, queued.data);
    assert_eq!(outside.event().await.data["session_id"], foreign_session);

    // From the first position everything again, the same envelopes. The header goes first.
    let start = start.id.unwrap();
    let mut again = Stream::open(&f, &owner, "/v1/events?last_event_id=old", Some(&start)).await;
    assert_eq!(again.event().await.data, queued.data);
    assert_eq!(again.event().await.data, created.data);
    let by_query = format!("/v1/events?last_event_id={start}");
    let mut again = Stream::open(&f, &owner, &by_query, None).await;
    assert_eq!(again.event().await.data, queued.data);

    // Positions of something else, and broken ones.
    let of_session = format!("{uri}/events?last_event_id={start}");
    for uri in [of_session.as_str(), "/v1/events?last_event_id=1"] {
        let details = owner.get(uri).await.err(422, "VALIDATION_ERROR");
        assert_eq!(details["last_event_id"], "invalid");
    }
    foreign.get(&by_query).await.err(422, "VALIDATION_ERROR");
    foreign
        .get(&format!("{uri}/events"))
        .await
        .err(404, "NOT_FOUND");
    f.cleanup().await;
}

#[tokio::test]
async fn lost_access_ends_the_stream() {
    let f = Fixture::with_config(Config {
        events_auth_check_secs: 1,
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let viewer_id = f.member(t, "viewer@example.com", "viewer").await;
    f.member(t, "agent@example.com", "agent").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let mut leaving = f.login("owner@example.com").await;
    let viewer = f.login("viewer@example.com").await;
    let agent = f.login("agent@example.com").await;
    let (with_key, key_id) = key(&f, &mut owner, &["session.read"]).await;
    let id = session(&mut owner, "Shop").await;

    let mut stays = Stream::open(&f, &owner, "/v1/events", None).await;
    let mut signed_out = Stream::open(&f, &leaving, "/v1/events", None).await;
    let mut removed = Stream::open(&f, &viewer, "/v1/events", None).await;
    let mut expired = Stream::open(&f, &agent, "/v1/events", None).await;
    let mut revoked = Stream::open(&f, &with_key, "/v1/events", None).await;
    let uri = format!("/v1/sessions/{id}");
    let mut deleted = Stream::open(&f, &owner, &format!("{uri}/events"), None).await;
    for s in [&stays, &signed_out, &removed, &expired, &revoked, &deleted] {
        assert_eq!(s.status, 200);
    }

    leaving.post("/v1/auth/logout", json!({})).await.ok();
    owner
        .delete(&format!("/v1/users/{}", common::usr(viewer_id)))
        .await
        .ok();
    owner.delete(&format!("/v1/api-keys/{key_id}")).await.ok();
    sqlx::query(
        "UPDATE user_sessions SET access_expires_at = now() - interval '1 second'
         WHERE user_id = (SELECT id FROM users WHERE email = 'agent@example.com')",
    )
    .execute(f.sql())
    .await
    .unwrap();
    signed_out.ends().await;
    removed.ends().await;
    expired.ends().await;
    revoked.ends().await;

    owner.delete(&uri).await.ok();
    while deleted.event().await.event.as_deref() != Some("session.deleted") {}
    deleted.ends().await;

    // The one with access is still served, until the tenant is suspended.
    while stays.event().await.event.as_deref() != Some("session.deleted") {}
    f.exec("UPDATE tenants SET status = 'suspended' WHERE id = $1", t)
        .await;
    stays.ends().await;
    assert_eq!(f.state.events().open_streams(), 0);
    f.cleanup().await;
}

#[tokio::test]
async fn open_streams_are_limited() {
    let f = Fixture::with_config(Config {
        events_max_streams: 2,
        events_max_streams_per_tenant: 1,
        events_max_streams_per_caller: 1,
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    let mut clients = Vec::new();
    for name in ["a", "b", "c"] {
        let t = f.tenant(name).await;
        let email = format!("{name}@example.com");
        f.member(t, &email, "viewer").await;
        clients.push(f.login(&email).await);
    }
    let first = Stream::open(&f, &clients[0], "/v1/events", None).await;
    let reply = clients[0].get("/v1/events").await;
    assert_eq!(reply.headers["retry-after"], "30");
    let details = reply.err(429, "RATE_LIMITED");
    assert_eq!(details["scope"], "event_streams");
    let _second = Stream::open(&f, &clients[1], "/v1/events", None).await;
    let of_process = clients[2].get("/v1/events").await;
    of_process.err(429, "RATE_LIMITED");
    drop(first);
    let third = Stream::open(&f, &clients[2], "/v1/events", None).await;
    assert_eq!(third.status, 200);
    f.cleanup().await;
}

#[tokio::test]
async fn a_position_older_than_the_retention_is_reported() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login("owner@example.com").await;
    let mut stream = Stream::open(&f, &owner, "/v1/events", None).await;
    let start = stream.frame().await.unwrap().id.unwrap();
    for name in ["One", "Two"] {
        session(&mut owner, name).await;
    }
    sqlx::query(
        "WITH gone AS (DELETE FROM events WHERE seq = (SELECT min(seq) FROM events)
                       RETURNING tenant_id, session_id, seq)
         INSERT INTO event_retention_marks SELECT * FROM gone",
    )
    .execute(f.sql())
    .await
    .unwrap();
    let mut again = Stream::open(&f, &owner, "/v1/events", Some(&start)).await;
    let gap = again.event().await;
    assert_eq!(gap.event.as_deref(), Some("stream.gap"));
    assert_eq!(gap.data, json!({"reason": "retention"}));
    let left = again.event().await;
    assert_eq!(left.event.as_deref(), Some("session.created"));
    f.cleanup().await;
}

/// The real server: neither its timeouts nor compression get in the way, a client that leaves
/// frees its place, and shutdown does not wait for streams.
#[tokio::test]
async fn streams_on_a_connection() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let config = Config {
        request_timeout_secs: 2,
        ..Config::default()
    };
    let state = AppState::new(
        f.state.pool().clone(),
        Arc::new(config),
        None,
        BuildInfo::default(),
        Some(common::kms()),
        f.providers.clone(),
    );
    let app = rustwa_api::router(state.clone());
    let access = &owner.cookies["rw_access"];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(rustwa_api::serve(listener, app, async move {
        drop(stopped.await);
    }));
    let connect = async || {
        let mut c = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /v1/events HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\
             Cookie: rw_access={access}\r\n\r\n"
        );
        c.write_all(request.as_bytes()).await.unwrap();
        c
    };
    let read_until = async |c: &mut TcpStream, text: &str| {
        let mut seen = String::new();
        let mut buffer = [0; 4096];
        while !seen.contains(text) {
            let n = timeout(PATIENCE, c.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed after {seen}");
            seen.push_str(std::str::from_utf8(&buffer[..n]).unwrap());
        }
    };
    let mut leaving = connect().await;
    read_until(&mut leaving, "retry: 3000").await;
    let mut staying = connect().await;
    read_until(&mut staying, "retry: 3000").await;
    assert_eq!(state.events().open_streams(), 2);
    drop(leaving);
    timeout(PATIENCE, async {
        while state.events().open_streams() > 1 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the place of a client that left is free");

    tokio::time::sleep(Duration::from_millis(2300)).await;
    session(&mut owner, "Shop").await;
    read_until(&mut staying, "event: session.created").await;

    stop.send(()).unwrap();
    timeout(Duration::from_secs(3), server)
        .await
        .expect("streams do not hold up the shutdown")
        .unwrap();
    let mut rest = Vec::new();
    staying.read_to_end(&mut rest).await.unwrap();
    assert!(rest.ends_with(b"0\r\n\r\n"), "ended properly");
    f.cleanup().await;
}

#[tokio::test]
async fn losing_the_right_to_read_messages_ends_the_stream() {
    let f = Fixture::with_config(Config {
        events_auth_check_secs: 1,
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    let t = f.tenant("alpha").await;
    f.member(t, "agent@example.com", "agent").await;
    f.member(t, "viewer@example.com", "viewer").await;
    let agent = f.login("agent@example.com").await;
    let viewer = f.login("viewer@example.com").await;
    let mut reads = Stream::open(&f, &agent, "/v1/events", None).await;
    let mut never_did = Stream::open(&f, &viewer, "/v1/events", None).await;
    f.exec(
        "UPDATE tenant_memberships SET role = 'viewer' WHERE tenant_id = $1",
        t,
    )
    .await;
    reads.ends().await;
    let quiet = tokio::time::timeout(Duration::from_millis(1500), never_did.ends()).await;
    assert!(quiet.is_err(), "nothing changed for this one");
    f.cleanup().await;
}

/// An open page must not keep a login alive that nobody uses.
#[tokio::test]
async fn an_open_stream_does_not_count_as_activity() {
    let f = Fixture::with_config(Config {
        events_auth_check_secs: 1,
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.exec(
        "UPDATE security_settings SET idle_timeout_minutes = 5 WHERE tenant_id = $1",
        t,
    )
    .await;
    let owner = f.login("owner@example.com").await;
    let mut stream = Stream::open(&f, &owner, "/v1/events", None).await;
    f.exec(
        "UPDATE user_sessions SET last_seen_at = now() - interval '4 minutes 57 seconds'
         WHERE tenant_id = $1",
        t,
    )
    .await;
    stream.ends().await;
    f.cleanup().await;
}
