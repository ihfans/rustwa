//! Identity API: setup, login, refresh, CSRF, step-up, members, API keys, suspension.
//! Everything runs under a role that is subject to row-level security.

mod common;

use common::{Client, Fixture, PASSWORD, ten, usr};
use http::{Method, StatusCode, header};
use rustwa_config::Config;
use rustwa_core::{IdPrefix, new_uuid};
use rustwa_storage::setup::{self, EnsureOutcome};
use serde_json::{Value, json};

async fn setup_session(f: &Fixture) -> String {
    let EnsureOutcome::Issued { token, .. } = setup::ensure_token(f.sql()).await.unwrap() else {
        panic!("token not issued");
    };
    f.client()
        .post("/v1/setup/verify", json!({ "token": token }))
        .await
        .ok()["setup_session_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn admin_body(token: &str) -> Value {
    json!({
        "setup_session_token": token, "email": "Owner@Example.com", "name": "Owner",
        "password": PASSWORD, "tenant_name": "Toko Sinar", "locale": "id",
        "timezone": "Asia/Jakarta"
    })
}

fn revoked_reason_sql() -> &'static str {
    "SELECT revoked_reason FROM user_sessions WHERE revoked_at IS NOT NULL"
}

#[tokio::test]
async fn setup_creates_the_first_admin_once() {
    let f = Fixture::fresh().await;
    let mut c = f.client();
    c.get("/v1/auth/me").await.err(403, "SETUP_REQUIRED");
    c.post(
        "/v1/auth/login",
        json!({"email": "a@b.co", "password": "x"}),
    )
    .await
    .err(403, "SETUP_REQUIRED");

    c.post("/v1/setup/admin", admin_body("rwsetupsess_wrong"))
        .await
        .err(401, "SETUP_TOKEN_INVALID");
    let token = setup_session(&f).await;
    sqlx::query("UPDATE instance_setup SET setup_session_expires_at = now() - interval '1 second'")
        .execute(f.sql())
        .await
        .unwrap();
    c.post("/v1/setup/admin", admin_body(&token))
        .await
        .err(401, "SETUP_TOKEN_EXPIRED");
    let token = setup_session(&f).await;

    let mut weak = admin_body(&token);
    weak["password"] = json!("qwerty123456");
    let details = c
        .post("/v1/setup/admin", weak)
        .await
        .err(422, "WEAK_PASSWORD");
    assert_eq!(details["reason"], "common");
    let mut bad = admin_body(&token);
    bad["email"] = json!("nope");
    bad["timezone"] = json!("Mars/Base");
    let details = c
        .post("/v1/setup/admin", bad)
        .await
        .err(422, "VALIDATION_ERROR");
    assert_eq!(details, json!({"email": "invalid", "timezone": "invalid"}));

    let reply = c.post("/v1/setup/admin", admin_body(&token)).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let me = reply.ok();
    assert_eq!(me["user"]["email"], "owner@example.com");
    assert_eq!(me["user"]["locale"], "id");
    assert_eq!(me["tenant"]["role"], "owner");
    assert_eq!(me["tenant"]["slug"], "toko-sinar");
    assert_eq!(me["platform_roles"], json!(["platform_owner"]));
    // Signed in right away.
    assert_eq!(c.get("/v1/auth/me").await.ok()["user"], me["user"]);

    c.post("/v1/setup/admin", admin_body(&token))
        .await
        .err(409, "SETUP_ALREADY_COMPLETED");
    f.login("OWNER@example.com").await;
    f.cleanup().await;
}

#[tokio::test]
async fn concurrent_setup_has_one_winner() {
    let f = Fixture::fresh().await;
    let token = setup_session(&f).await;
    let (mut a, mut b) = (f.client(), f.client());
    let mut body_b = admin_body(&token);
    body_b["email"] = json!("other@example.com");
    let (ra, rb) = tokio::join!(
        a.post("/v1/setup/admin", admin_body(&token)),
        b.post("/v1/setup/admin", body_b)
    );
    let mut statuses = [ra.status.as_u16(), rb.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [201, 409], "{} {}", ra.body, rb.body);
    for table in ["users", "tenants", "platform_memberships", "user_sessions"] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(f.sql())
                .await
                .unwrap();
        assert_eq!(n, 1, "{table}");
    }
    f.cleanup().await;
}

#[tokio::test]
async fn setup_verify_is_throttled() {
    let f = Fixture::fresh().await;
    let mut c = f.client();
    for _ in 0..10 {
        c.post("/v1/setup/verify", json!({"token": "rwsetup_guess"}))
            .await
            .err(401, "SETUP_TOKEN_INVALID");
    }
    let reply = c
        .post("/v1/setup/verify", json!({"token": "rwsetup_guess"}))
        .await;
    assert!(reply.headers.contains_key(header::RETRY_AFTER));
    reply.err(429, "RATE_LIMITED");
    c.post("/v1/setup/admin", admin_body("rwsetupsess_guess"))
        .await
        .err(429, "RATE_LIMITED");
    // Another address is not affected.
    c.ip = "198.51.100.7".into();
    c.post("/v1/setup/verify", json!({"token": "rwsetup_guess"}))
        .await
        .err(401, "SETUP_TOKEN_INVALID");
    f.cleanup().await;
}

#[tokio::test]
async fn login_does_not_reveal_accounts() {
    let f = Fixture::ready().await;
    f.user("known@example.com").await;
    let disabled = f.user("disabled@example.com").await;
    f.exec(
        "UPDATE users SET status = 'disabled' WHERE id = $1",
        disabled,
    )
    .await;
    let mut bodies = Vec::new();
    for (email, password) in [
        ("known@example.com", "wrong password here"),
        ("unknown@example.com", PASSWORD),
        ("disabled@example.com", PASSWORD),
        ("not an email", PASSWORD),
    ] {
        let mut c = f.client();
        let reply = c
            .post(
                "/v1/auth/login",
                json!({"email": email, "password": password}),
            )
            .await;
        assert!(!reply.headers.contains_key(header::SET_COOKIE));
        let mut body = reply.body.clone();
        reply.err(401, "INVALID_CREDENTIALS");
        body["error"]["request_id"] = Value::Null;
        bodies.push(body);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
    f.cleanup().await;
}

#[tokio::test]
async fn login_is_throttled_per_account_known_or_not() {
    let f = Fixture::ready().await;
    f.user("known@example.com").await;
    f.user("other@example.com").await;
    let try_login = async |ip: &str, email: &str, password: &str| {
        let mut c = f.client();
        c.ip = ip.into();
        c.post(
            "/v1/auth/login",
            json!({"email": email, "password": password}),
        )
        .await
    };
    for (net, email) in [(1, "known@example.com"), (2, "unknown@example.com")] {
        // Three attackers use up what their networks may try. The last digits of an IPv6 address
        // do not matter.
        for attacker in 1..=3 {
            let ip = |n: u8| format!("2001:db8:{net}:{attacker}::{n}");
            for n in 0..5 {
                try_login(&ip(n), email, "wrong")
                    .await
                    .err(401, "INVALID_CREDENTIALS");
            }
            // Even the right password has to wait.
            let reply = try_login(&ip(9), email, PASSWORD).await;
            let header: u64 = reply.headers[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let details = reply.err(429, "RATE_LIMITED");
            assert_eq!(details["retry_after_seconds"], header);
            assert!((1..=30).contains(&header));
            // The same network can still sign in to another account.
            try_login(&ip(1), "other@example.com", PASSWORD).await.ok();
        }
        // Somebody on a clean network is not locked out by them.
        let reply = try_login("198.51.100.7", email, PASSWORD).await;
        if email.starts_with("known") {
            reply.ok();
        } else {
            reply.err(401, "INVALID_CREDENTIALS");
        }
    }
    f.cleanup().await;
}

#[tokio::test]
async fn login_is_limited_account_wide_known_or_not() {
    let f = Fixture::ready().await;
    f.user("known@example.com").await;
    for email in ["known@example.com", "unknown@example.com"] {
        let mut c = f.client();
        let body = json!({"email": email, "password": "wrong"});
        c.post("/v1/auth/login", body.clone())
            .await
            .err(401, "INVALID_CREDENTIALS");
        // As if many networks had made the other attempts of this hour.
        sqlx::query("UPDATE login_throttles SET failures = 199 WHERE scope = 'login_account'")
            .execute(f.sql())
            .await
            .unwrap();
        c.ip = "198.51.100.1".into();
        c.post("/v1/auth/login", body.clone())
            .await
            .err(401, "INVALID_CREDENTIALS");
        c.ip = "198.51.100.2".into();
        let d = c
            .post("/v1/auth/login", body)
            .await
            .err(429, "RATE_LIMITED");
        assert!((3000..=3600).contains(&d["retry_after_seconds"].as_i64().unwrap()));
    }
    f.cleanup().await;
}

/// A successful login right after a lock ran out must not start the next lock.
#[tokio::test]
async fn successful_login_leaves_no_lock() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut c = f.client();
    for n in 0..20 {
        c.post(
            "/v1/auth/login",
            json!({"email": format!("u{n}@example.com"), "password": "wrong"}),
        )
        .await
        .err(401, "INVALID_CREDENTIALS");
    }
    sqlx::query("UPDATE login_throttles SET locked_until = now() - interval '1 second'")
        .execute(f.sql())
        .await
        .unwrap();
    f.login("a@example.com").await;
    f.login("a@example.com").await;
    f.cleanup().await;
}

const NEW_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$changed";

/// The password is checked before the transaction that uses the result, so a change in between
/// must be noticed there.
#[tokio::test]
async fn password_change_overtakes_checks_of_the_old_password() {
    let f = Fixture::ready().await;
    let user = f.user("a@example.com").await;
    let session = f.login("a@example.com").await;
    let old: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(f.sql())
        .await
        .unwrap();
    let change = format!("UPDATE users SET password_hash = '{NEW_HASH}' WHERE id = '{user}'");
    for (client, path, body) in [
        (
            f.client(),
            "/v1/auth/login",
            json!({"email": "a@example.com", "password": PASSWORD}),
        ),
        (
            session.clone(),
            "/v1/auth/step-up",
            json!({"password": PASSWORD}),
        ),
        (
            session.clone(),
            "/v1/auth/password",
            json!({"current_password": PASSWORD, "new_password": "a perfectly fine phrase"}),
        ),
    ] {
        f.overtaken_by(&change, client, Method::POST, path, Some(body))
            .await
            .err(401, "INVALID_CREDENTIALS");
        let now: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user)
            .fetch_one(f.sql())
            .await
            .unwrap();
        assert_eq!(now, NEW_HASH, "{path}");
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(user)
            .bind(&old)
            .execute(f.sql())
            .await
            .unwrap();
    }
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM user_sessions")
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(sessions, 1);
    assert_eq!(f.audit_count("auth.login_failed").await, 1);

    // The same for an account disabled or a session ended in between.
    let disable = format!("UPDATE users SET status = 'disabled' WHERE id = '{user}'");
    f.overtaken_by(
        &disable,
        f.client(),
        Method::POST,
        "/v1/auth/login",
        Some(json!({"email": "a@example.com", "password": PASSWORD})),
    )
    .await
    .err(401, "INVALID_CREDENTIALS");
    f.exec("UPDATE users SET status = 'active' WHERE id = $1", user)
        .await;
    f.overtaken_by(
        "UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'user_revoked'",
        session,
        Method::POST,
        "/v1/auth/password",
        Some(json!({"current_password": PASSWORD, "new_password": "a perfectly fine phrase"})),
    )
    .await
    .err(401, "SESSION_EXPIRED");
    f.login("a@example.com").await;
    f.cleanup().await;
}

/// A role taken away while a request is in progress no longer counts.
#[tokio::test]
async fn actor_role_is_checked_again_under_the_lock() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let actor = f.member(t, "actor@example.com", "owner").await;
    let target = f.member(t, "target@example.com", "agent").await;
    f.platform(actor, "platform_owner").await;
    let c = f.login_step_up("actor@example.com").await;
    let key = c
        .clone()
        .post(
            "/v1/api-keys",
            json!({"name": "x", "permissions": ["audit.read"]}),
        )
        .await
        .ok()["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let set_role = |role: &str| {
        format!(
            "SELECT pg_advisory_xact_lock(hashtextextended('rustwa:members:{t}', 0));
             UPDATE tenant_memberships SET role = '{role}' WHERE user_id = '{actor}'"
        )
    };
    let member = format!("/v1/users/{}", usr(target));
    let new_key = |p: &str| Some(json!({"name": "y", "permissions": [p]}));
    for (role, method, path, body) in [
        (
            "viewer",
            Method::PATCH,
            member.clone(),
            Some(json!({"role": "viewer"})),
        ),
        ("viewer", Method::DELETE, member.clone(), None),
        // An admin may manage members but not make owners.
        (
            "admin",
            Method::PATCH,
            member.clone(),
            Some(json!({"role": "owner"})),
        ),
        (
            "viewer",
            Method::POST,
            "/v1/api-keys".into(),
            new_key("audit.read"),
        ),
        // A developer may manage keys, but not hand out what they lack.
        (
            "developer",
            Method::POST,
            "/v1/api-keys".into(),
            new_key("audit.read"),
        ),
        (
            "developer",
            Method::POST,
            format!("/v1/api-keys/{key}/rotate"),
            None,
        ),
        (
            "viewer",
            Method::DELETE,
            format!("/v1/api-keys/{key}"),
            None,
        ),
    ] {
        let label = format!("{role} {method} {path}");
        let reply = f
            .overtaken_by(&set_role(role), c.clone(), method, &path, body)
            .await;
        assert_eq!(reply.code(), "FORBIDDEN", "{label}: {}", reply.body);
        f.exec(
            "UPDATE tenant_memberships SET role = 'owner' WHERE user_id = $1",
            actor,
        )
        .await;
    }

    let revoke = format!("DELETE FROM platform_memberships WHERE user_id = '{actor}'");
    let restore = async || f.platform(actor, "platform_owner").await;
    for (path, body) in [
        ("suspend", json!({"reason": "unpaid"})),
        ("reactivate", json!({})),
    ] {
        let uri = format!("/admin/v1/tenants/{}/{path}", ten(t));
        f.overtaken_by(&revoke, c.clone(), Method::POST, &uri, Some(body))
            .await
            .err(403, "FORBIDDEN");
        restore().await;
    }

    // Nothing happened.
    let state: (String, String, i64) = sqlx::query_as(
        "SELECT (SELECT role FROM tenant_memberships WHERE user_id = $1),
                (SELECT status FROM tenants),
                (SELECT count(*) FROM api_keys WHERE revoked_at IS NULL)",
    )
    .bind(target)
    .fetch_one(f.sql())
    .await
    .unwrap();
    assert_eq!(state, ("agent".into(), "active".into(), 1));
    f.cleanup().await;
}

#[tokio::test]
async fn api_keys_show_their_creator_after_they_leave() {
    let f = Fixture::ready().await;
    let (t, other) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(t, "owner@example.com", "owner").await;
    let dev = f.member(t, "dev@example.com", "developer").await;
    f.join(other, dev, "developer").await;
    f.exec("UPDATE users SET name = 'Dewi' WHERE id = $1", dev)
        .await;
    let mut o = f.login_step_up("owner@example.com").await;
    let mut d = f.login("dev@example.com").await;
    d.post("/v1/auth/tenant", json!({"tenant_id": ten(t)}))
        .await
        .ok();
    d.post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .ok();
    let creator = json!({"id": usr(dev), "name": "Dewi"});
    let mut keys = Vec::new();
    for _ in 0..4 {
        let created = d
            .post(
                "/v1/api-keys",
                json!({"name": "ci", "permissions": ["message.send"]}),
            )
            .await
            .ok();
        assert_eq!(created["api_key"]["created_by"], creator);
        keys.push(created);
    }
    let id = |n: usize| keys[n]["api_key"]["id"].as_str().unwrap().to_owned();
    o.delete(&format!("/v1/api-keys/{}", id(0))).await.ok();
    // Rotating makes the owner the creator of the replacement.
    let rotated = o
        .post(&format!("/v1/api-keys/{}/rotate", id(1)), json!({}))
        .await
        .ok();
    assert_eq!(rotated["api_key"]["created_by"]["name"], "Test");
    sqlx::query("UPDATE api_keys SET expires_at = now() WHERE name = 'ci' AND id = $1")
        .bind(rustwa_core::PrefixedId::parse_with(rustwa_core::IdPrefix::ApiKey, &id(2)).unwrap())
        .execute(f.sql())
        .await
        .unwrap();

    // One is revoked, one replaced, one expired.
    let removed = o.delete(&format!("/v1/users/{}", usr(dev))).await.ok();
    assert_eq!(removed, json!({"active_api_keys": 1}));
    f.client()
        .bearer(keys[3]["secret"].as_str().unwrap())
        .get("/v1/audit-logs")
        .await
        .err(403, "FORBIDDEN"); // authenticated, without audit.read
    let list = o.get("/v1/api-keys").await.ok();
    let listed = list
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == id(3))
        .unwrap();
    assert_eq!(listed["created_by"], creator);
    // The person is no longer listed as a member.
    assert_eq!(o.get("/v1/users").await.ok().as_array().unwrap().len(), 1);

    f.exec("DELETE FROM users WHERE id = $1", dev).await;
    let list = o.get("/v1/api-keys").await.ok();
    let nulls = list
        .as_array()
        .unwrap()
        .iter()
        .filter(|k| k.get("created_by") == Some(&Value::Null))
        .count();
    assert_eq!(nulls, 4);
    f.cleanup().await;
}

/// PostgreSQL refuses NUL in text, which must not surface as a server error.
#[tokio::test]
async fn control_characters_are_refused() {
    const BAD: [&str; 3] = ["\u{0}", "\u{7}", "\u{85}"];
    let f = Fixture::fresh().await;
    let token = setup_session(&f).await;
    let mut c = f.client();
    for bad in BAD {
        for field in ["email", "name", "tenant_name", "timezone", "locale"] {
            let mut body = admin_body(&token);
            let value = body[field].as_str().unwrap_or("en").to_owned();
            let (head, tail) = value.split_at(1);
            body[field] = format!("{head}{bad}{tail}").into();
            let d = c
                .post("/v1/setup/admin", body)
                .await
                .err(422, "VALIDATION_ERROR");
            assert_eq!(d[field], "invalid", "{field}: {d}");
        }
        c.post("/v1/setup/verify", json!({"token": format!("a{bad}b")}))
            .await
            .err(401, "SETUP_TOKEN_INVALID");
    }
    f.finish_setup().await;
    f.cleanup().await;

    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let root = f.member(t, "root@example.com", "owner").await;
    f.platform(root, "platform_owner").await;
    let mut r = f.login_step_up("root@example.com").await;
    let member = format!("/v1/users/{}", usr(root));
    let suspend = format!("/admin/v1/tenants/{}/suspend", ten(t));
    for (n, bad) in BAD.into_iter().enumerate() {
        let text = format!("a{bad}b");
        let key = |field: &str, value: Value| {
            let mut body = json!({"name": "x", "permissions": ["audit.read"]});
            body[field] = value;
            body
        };
        for (field, reply) in [
            ("reason", r.post(&suspend, json!({"reason": text})).await),
            ("role", r.patch(&member, json!({"role": text})).await),
            (
                "name",
                r.post("/v1/api-keys", key("name", json!(text))).await,
            ),
            (
                "permissions",
                r.post("/v1/api-keys", key("permissions", json!([text])))
                    .await,
            ),
            (
                "allowed_ips",
                r.post("/v1/api-keys", key("allowed_ips", json!([text])))
                    .await,
            ),
        ] {
            let d = reply.err(422, "VALIDATION_ERROR");
            assert_eq!(d[field], "invalid", "{d}");
        }
        r.post("/v1/auth/tenant", json!({"tenant_id": text}))
            .await
            .err(400, "BAD_REQUEST");
        for path in ["/v1/users?cursor=a%00b", "/admin/v1/tenants?status=a%00b"] {
            r.get(path).await.err(422, "VALIDATION_ERROR");
        }
        r.get("/admin/v1/tenants/ten_%00")
            .await
            .err(400, "BAD_REQUEST");

        // At login such an email is simply unknown, throttled like any other.
        let mut c = f.client();
        c.ip = format!("198.51.100.{n}");
        let login = json!({"email": format!("root{bad}@example.com"), "password": PASSWORD});
        for _ in 0..5 {
            c.post("/v1/auth/login", login.clone())
                .await
                .err(401, "INVALID_CREDENTIALS");
        }
        c.post("/v1/auth/login", login)
            .await
            .err(429, "RATE_LIMITED");
    }
    assert_eq!(f.audit_count("auth.login_failed").await, 15);
    f.cleanup().await;
}

#[tokio::test]
async fn login_is_throttled_per_address() {
    let f = Fixture::ready().await;
    let mut c = f.client();
    for n in 0..20 {
        c.post(
            "/v1/auth/login",
            json!({"email": format!("u{n}@example.com"), "password": "wrong"}),
        )
        .await
        .err(401, "INVALID_CREDENTIALS");
    }
    c.post(
        "/v1/auth/login",
        json!({"email": "new@example.com", "password": "x"}),
    )
    .await
    .err(429, "RATE_LIMITED");
    f.cleanup().await;
}

#[tokio::test]
async fn forwarded_for_is_used_only_behind_a_trusted_proxy() {
    let f = Fixture::with_config(Config {
        trusted_proxies: "10.0.0.0/8".into(),
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    f.user("a@example.com").await;
    let body = json!({"email": "a@example.com", "password": PASSWORD});
    for (peer, expected) in [("10.0.0.5", "192.0.2.77"), ("203.0.113.9", "203.0.113.9")] {
        let mut c = f.client().with_header("x-forwarded-for", "192.0.2.77");
        c.ip = peer.into();
        c.post("/v1/auth/login", body.clone()).await.ok();
        let sessions = c.get("/v1/auth/sessions").await.ok();
        assert_eq!(sessions[0]["ip"], expected);
    }
    f.cleanup().await;
}

#[tokio::test]
async fn missing_access_cookie_tells_expired_from_anonymous() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    f.client().get("/v1/auth/me").await.err(401, "UNAUTHORIZED");

    let mut c = f.login("a@example.com").await;
    let mut dropped = c.clone();
    dropped.cookies.remove("rw_access");
    dropped.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    dropped.post("/v1/auth/refresh", json!({})).await.ok();
    dropped.get("/v1/auth/me").await.ok();

    // Expired on the server side.
    c = f.login("a@example.com").await;
    sqlx::query("UPDATE user_sessions SET access_expires_at = now() - interval '1 second'")
        .execute(f.sql())
        .await
        .unwrap();
    c.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    f.cleanup().await;
}

#[tokio::test]
async fn csrf_is_required_and_bound_to_the_session() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let c = f.login("a@example.com").await;
    let other = f.login("a@example.com").await;
    let path = "/v1/auth/sessions/revoke-all";
    for route in [path, "/v1/auth/logout", "/v1/auth/refresh"] {
        c.with_header("x-csrf-token", "")
            .post(route, json!({}))
            .await
            .err(403, "CSRF_INVALID");
        c.with_header("x-csrf-token", "rwcs_wrong")
            .post(route, json!({}))
            .await
            .err(403, "CSRF_INVALID");
        // A matching header and cookie pair from another session is not enough.
        let mut mixed = c.clone();
        mixed
            .cookies
            .insert("rw_csrf".into(), other.cookies["rw_csrf"].clone());
        mixed.post(route, json!({})).await.err(403, "CSRF_INVALID");
    }
    // Nothing happened to the sessions; safe methods need no token.
    c.with_header("x-csrf-token", "")
        .get("/v1/auth/me")
        .await
        .ok();
    c.clone().post(path, json!({})).await.ok();
    f.cleanup().await;
}

fn with_refresh(c: &Client, token: &str) -> Client {
    let mut c = c.clone();
    c.cookies.insert("rw_refresh".into(), token.to_owned());
    c
}

#[tokio::test]
async fn refresh_rotates_and_old_tokens_revoke_the_session() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut c = f.login("a@example.com").await;
    let first = c.cookies.clone();
    c.post("/v1/auth/refresh", json!({})).await.ok();
    assert_ne!(c.cookies["rw_access"], first["rw_access"]);
    assert_ne!(c.cookies["rw_refresh"], first["rw_refresh"]);
    assert_eq!(c.cookies["rw_csrf"], first["rw_csrf"]);
    c.post("/v1/auth/refresh", json!({})).await.ok();

    // Within the time window, but two rotations old.
    let mut thief = with_refresh(&c, &first["rw_refresh"]);
    let reply = thief.post("/v1/auth/refresh", json!({})).await;
    reply.err(401, "SESSION_EXPIRED");
    assert!(thief.cookies.is_empty(), "cookies are cleared");
    c.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    c.post("/v1/auth/refresh", json!({}))
        .await
        .err(401, "SESSION_EXPIRED");
    let reason: String = sqlx::query_scalar(revoked_reason_sql())
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(reason, "refresh_reuse");
    assert_eq!(f.audit_count("auth.refresh_reuse_detected").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn lost_refresh_response_can_be_retried_once() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let c = f.login("a@example.com").await;
    c.clone().post("/v1/auth/refresh", json!({})).await.ok();
    // The response was lost: the browser still has the first token.
    let mut retry = c.clone();
    retry.post("/v1/auth/refresh", json!({})).await.ok();
    retry.get("/v1/auth/me").await.ok();
    // The retry needs a valid CSRF token as well, and a wrong one changes nothing.
    c.with_header("x-csrf-token", "nope")
        .post("/v1/auth/refresh", json!({}))
        .await
        .err(403, "CSRF_INVALID");
    retry.get("/v1/auth/me").await.ok();
    // A second retry is reuse.
    c.clone()
        .post("/v1/auth/refresh", json!({}))
        .await
        .err(401, "SESSION_EXPIRED");
    retry.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    assert_eq!(f.audit_count("auth.refresh_reuse_detected").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn refresh_retry_after_the_window_revokes_the_session() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let c = f.login("a@example.com").await;
    let mut current = c.clone();
    current.post("/v1/auth/refresh", json!({})).await.ok();
    sqlx::query(
        "UPDATE user_session_rotated_tokens SET rotated_at = rotated_at - interval '11 seconds'",
    )
    .execute(f.sql())
    .await
    .unwrap();
    c.clone()
        .post("/v1/auth/refresh", json!({}))
        .await
        .err(401, "SESSION_EXPIRED");
    current.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    assert_eq!(f.audit_count("auth.refresh_reuse_detected").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn concurrent_refresh_allows_one_retry_not_two() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let c = f.login("a@example.com").await;
    let (mut a, mut b) = (c.clone(), c.clone());
    let (ra, rb) = tokio::join!(
        a.post("/v1/auth/refresh", json!({})),
        b.post("/v1/auth/refresh", json!({}))
    );
    ra.ok();
    rb.ok();
    assert_eq!(f.audit_count("auth.refresh_reuse_detected").await, 0);

    let c = f.login("a@example.com").await;
    let (mut x, mut y, mut z) = (c.clone(), c.clone(), c.clone());
    let (rx, ry, rz) = tokio::join!(
        x.post("/v1/auth/refresh", json!({})),
        y.post("/v1/auth/refresh", json!({})),
        z.post("/v1/auth/refresh", json!({}))
    );
    let ok = [&rx, &ry, &rz]
        .iter()
        .filter(|r| r.status.is_success())
        .count();
    assert_eq!(ok, 2);
    assert_eq!(f.audit_count("auth.refresh_reuse_detected").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn password_confirmation_and_change() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut c = f.login("a@example.com").await;
    let mut other = f.login("a@example.com").await;

    assert!(c.get("/v1/auth/me").await.ok()["session"]["step_up_expires_at"].is_null());
    let until = c
        .post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .ok();
    let me = c.get("/v1/auth/me").await.ok();
    assert!(until["step_up_expires_at"].is_string());
    assert!(me["session"]["step_up_expires_at"].is_string());

    let change =
        |current: &str, new: &str| json!({"current_password": current, "new_password": new});
    c.post(
        "/v1/auth/password",
        change("wrong", "a perfectly fine phrase"),
    )
    .await
    .err(401, "INVALID_CREDENTIALS");
    for (new, reason) in [
        ("short", "too_short"),
        ("password1234", "common"),
        (&"long ".repeat(40), "too_long"),
    ] {
        let d = c
            .post("/v1/auth/password", change(PASSWORD, new))
            .await
            .err(422, "WEAK_PASSWORD");
        assert_eq!(d["reason"], reason);
    }
    c.post(
        "/v1/auth/password",
        change(PASSWORD, "a perfectly fine phrase"),
    )
    .await
    .ok();
    c.get("/v1/auth/me").await.ok();
    other.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    f.client()
        .post(
            "/v1/auth/login",
            json!({"email": "a@example.com", "password": PASSWORD}),
        )
        .await
        .err(401, "INVALID_CREDENTIALS");
    f.cleanup().await;
}

#[tokio::test]
async fn password_confirmation_is_throttled() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut c = f.login("a@example.com").await;
    for n in 0..5 {
        let (path, body) = if n % 2 == 0 {
            ("/v1/auth/step-up", json!({"password": "wrong"}))
        } else {
            (
                "/v1/auth/password",
                json!({"current_password": "wrong", "new_password": "a perfectly fine phrase"}),
            )
        };
        c.post(path, body).await.err(401, "INVALID_CREDENTIALS");
    }
    let reply = c
        .post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await;
    assert!(reply.headers.contains_key(header::RETRY_AFTER));
    reply.err(429, "RATE_LIMITED");
    c.post(
        "/v1/auth/password",
        json!({"current_password": PASSWORD, "new_password": "a perfectly fine phrase"}),
    )
    .await
    .err(429, "RATE_LIMITED");
    // The person can still sign in elsewhere.
    f.login("a@example.com").await;
    f.cleanup().await;
}

#[tokio::test]
async fn login_sessions_can_be_listed_and_ended() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    f.user("b@example.com").await;
    let mut a1 = f.login("a@example.com").await;
    let mut a2 = f.login("a@example.com").await;
    let mut b = f.login("b@example.com").await;

    let list = a1.get("/v1/auth/sessions").await.ok();
    assert_eq!(list.as_array().unwrap().len(), 2);
    let id_of = |list: &Value, current: bool| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|s| s["current"] == current)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let a2_id = id_of(&list, false);
    assert!(a2_id.starts_with("lgn_"));

    // Someone else's session looks like it does not exist.
    b.delete(&format!("/v1/auth/sessions/{a2_id}"))
        .await
        .err(404, "NOT_FOUND");
    a2.get("/v1/auth/me").await.ok();
    a1.delete(&format!("/v1/auth/sessions/{a2_id}")).await.ok();
    a2.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");

    let mut a3 = f.login("a@example.com").await;
    let revoked = a1
        .post("/v1/auth/sessions/revoke-all", json!({}))
        .await
        .ok();
    assert_eq!(revoked["revoked"], 1);
    a3.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");

    let old = a1.clone();
    a1.post("/v1/auth/logout", json!({})).await.ok();
    assert!(a1.cookies.is_empty());
    old.clone()
        .get("/v1/auth/me")
        .await
        .err(401, "SESSION_EXPIRED");
    b.get("/v1/auth/me").await.ok();
    f.cleanup().await;
}

#[tokio::test]
async fn owners_are_protected() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let owner = f.member(t, "owner@example.com", "owner").await;
    let admin = f.member(t, "admin@example.com", "admin").await;
    let agent = f.member(t, "agent@example.com", "agent").await;
    let mut o = f.login("owner@example.com").await;
    let mut a = f.login("admin@example.com").await;
    let path = |id| format!("/v1/users/{}", usr(id));

    // Member.id is the user ID from Me.
    let members = o.get("/v1/users").await.ok();
    assert_eq!(
        members[0]["id"],
        o.get("/v1/auth/me").await.ok()["user"]["id"]
    );

    for role in ["admin", "viewer"] {
        let d = o
            .patch(&path(owner), json!({ "role": role }))
            .await
            .err(409, "CONFLICT");
        assert_eq!(d["reason"], "last_owner");
    }
    let d = o.delete(&path(owner)).await.err(409, "CONFLICT");
    assert_eq!(d["reason"], "last_owner");

    a.patch(&path(owner), json!({"role": "viewer"}))
        .await
        .err(403, "FORBIDDEN");
    a.delete(&path(owner)).await.err(403, "FORBIDDEN");
    a.patch(&path(admin), json!({"role": "owner"}))
        .await
        .err(403, "FORBIDDEN");
    a.patch(&path(agent), json!({"role": "root"}))
        .await
        .err(422, "VALIDATION_ERROR");
    assert_eq!(
        a.patch(&path(agent), json!({"role": "marketer"}))
            .await
            .ok()["role"],
        "marketer"
    );

    // With a second owner the first may step down; a disabled owner does not count.
    o.patch(&path(admin), json!({"role": "owner"})).await.ok();
    f.exec("UPDATE users SET status = 'disabled' WHERE id = $1", admin)
        .await;
    o.delete(&path(owner)).await.err(409, "CONFLICT");
    f.exec("UPDATE users SET status = 'active' WHERE id = $1", admin)
        .await;
    o.delete(&path(owner)).await.ok();
    // Access ends at once, without waiting for the session to expire.
    assert!(o.get("/v1/auth/me").await.ok()["tenant"].is_null());
    o.get("/v1/users").await.err(403, "FORBIDDEN");
    f.cleanup().await;
}

#[tokio::test]
async fn two_owners_cannot_leave_at_the_same_time() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let a = f.member(t, "a@example.com", "owner").await;
    let b = f.member(t, "b@example.com", "owner").await;
    let mut ca = f.login("a@example.com").await;
    let mut cb = f.login("b@example.com").await;
    let (pa, pb) = (
        format!("/v1/users/{}", usr(a)),
        format!("/v1/users/{}", usr(b)),
    );
    let (ra, rb) = tokio::join!(ca.delete(&pa), cb.delete(&pb));
    let ok = [&ra, &rb].iter().filter(|r| r.status.is_success()).count();
    assert_eq!(ok, 1, "{} {}", ra.body, rb.body);
    f.cleanup().await;
}

#[tokio::test]
async fn tenants_are_isolated() {
    let f = Fixture::ready().await;
    let (ta, tb) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(ta, "a@example.com", "owner").await;
    let b_user = f.member(tb, "b@example.com", "owner").await;
    let mut a = f.login_step_up("a@example.com").await;
    let mut b = f.login_step_up("b@example.com").await;
    let key = json!({"name": "k", "permissions": ["message.send"]});
    let b_key = b.post("/v1/api-keys", key.clone()).await.ok()["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    a.patch(
        &format!("/v1/users/{}", usr(b_user)),
        json!({"role": "viewer"}),
    )
    .await
    .err(404, "NOT_FOUND");
    a.delete(&format!("/v1/users/{}", usr(b_user)))
        .await
        .err(404, "NOT_FOUND");
    a.delete(&format!("/v1/api-keys/{b_key}"))
        .await
        .err(404, "NOT_FOUND");
    a.post(&format!("/v1/api-keys/{b_key}/rotate"), json!({}))
        .await
        .err(404, "NOT_FOUND");
    a.post("/v1/auth/tenant", json!({"tenant_id": ten(tb)}))
        .await
        .err(404, "NOT_FOUND");
    a.post("/v1/auth/tenant", json!({"tenant_id": ten(new_uuid())}))
        .await
        .err(404, "NOT_FOUND");

    // A tenant ID in body or query has no effect.
    let mut forged = key;
    forged["tenant_id"] = json!(ten(tb));
    a.post(&format!("/v1/api-keys?tenant_id={}", ten(tb)), forged)
        .await
        .ok();
    assert_eq!(
        a.get("/v1/api-keys").await.ok().as_array().unwrap().len(),
        1
    );
    assert_eq!(
        b.get("/v1/api-keys").await.ok().as_array().unwrap().len(),
        1
    );

    let users = a
        .get(&format!("/v1/users?tenant_id={}", ten(tb)))
        .await
        .ok();
    assert_eq!(users.as_array().unwrap().len(), 1);
    assert_eq!(users[0]["email"], "a@example.com");
    let log = a.get("/v1/audit-logs").await.ok().to_string();
    assert!(log.contains("api_key.created"));
    assert!(
        !log.contains(&usr(b_user)) && !log.contains(&b_key),
        "{log}"
    );
    f.cleanup().await;
}

#[tokio::test]
async fn switching_tenants_changes_role_and_data() {
    let f = Fixture::ready().await;
    let (ta, tb) = (f.tenant("alpha").await, f.tenant("beta").await);
    let u = f.member(ta, "a@example.com", "owner").await;
    f.join(tb, u, "viewer").await;
    f.member(tb, "boss@example.com", "owner").await;
    let mut c = f.login("a@example.com").await;
    let me = c.get("/v1/auth/me").await.ok();
    assert_eq!(me["tenants"].as_array().unwrap().len(), 2);
    // The other membership must not leak into this tenant's list.
    assert_eq!(c.get("/v1/users").await.ok().as_array().unwrap().len(), 1);

    let me = c
        .post("/v1/auth/tenant", json!({"tenant_id": ten(tb)}))
        .await
        .ok();
    assert_eq!(me["tenant"]["id"], ten(tb));
    assert_eq!(me["tenant"]["role"], "viewer");
    c.get("/v1/users").await.err(403, "FORBIDDEN");
    f.cleanup().await;
}

#[tokio::test]
async fn api_key_lifecycle() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.member(t, "dev@example.com", "developer").await;
    let mut o = f.login("owner@example.com").await;
    let body =
        json!({"name": "ci", "permissions": ["audit.read"], "allowed_ips": ["203.0.113.10"]});
    o.post("/v1/api-keys", body.clone())
        .await
        .err(403, "STEP_UP_REQUIRED");
    o.post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .ok();
    let reply = o.post("/v1/api-keys", body.clone()).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let created = reply.ok();
    let secret = created["secret"].as_str().unwrap().to_owned();
    let id = created["api_key"]["id"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("rwk_live_") && secret.len() == 9 + 72);
    assert!(secret.starts_with(created["api_key"]["key_prefix"].as_str().unwrap()));
    assert_eq!(
        created["api_key"]["allowed_ips"],
        json!(["203.0.113.10/32"])
    );
    assert!(
        !o.get("/v1/api-keys")
            .await
            .ok()
            .to_string()
            .contains(&secret)
    );

    // Works without cookies and CSRF, within its limits.
    let anon = f.client();
    anon.bearer(&secret).get("/v1/audit-logs").await.ok();
    let mut elsewhere = anon.bearer(&secret);
    elsewhere.ip = "198.51.100.1".into();
    let d = elsewhere.get("/v1/audit-logs").await.err(403, "FORBIDDEN");
    assert_eq!(d["reason"], "ip_not_allowed");
    for path in [
        "/v1/auth/me",
        "/v1/users",
        "/v1/api-keys",
        "/admin/v1/tenants",
    ] {
        anon.bearer(&secret).get(path).await.err(403, "FORBIDDEN");
    }
    anon.bearer("rwk_live_unknown")
        .get("/v1/audit-logs")
        .await
        .err(401, "UNAUTHORIZED");
    // A bad header is not rescued by a valid cookie.
    o.with_header("authorization", "Basic abc")
        .get("/v1/auth/me")
        .await
        .err(401, "UNAUTHORIZED");

    // Rotation: the old secret stops at once.
    let reply = o
        .post(&format!("/v1/api-keys/{id}/rotate"), json!({}))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let rotated = reply.ok();
    let new_secret = rotated["secret"].as_str().unwrap().to_owned();
    assert_eq!(rotated["api_key"]["permissions"], json!(["audit.read"]));
    anon.bearer(&secret)
        .get("/v1/audit-logs")
        .await
        .err(401, "UNAUTHORIZED");
    anon.bearer(&new_secret).get("/v1/audit-logs").await.ok();
    let d = o
        .post(&format!("/v1/api-keys/{id}/rotate"), json!({}))
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "already_revoked");

    // A developer lacks audit.read: neither creating nor rotating may hand it over.
    let mut dev = f.login_step_up("dev@example.com").await;
    dev.post("/v1/api-keys", body).await.err(403, "FORBIDDEN");
    let new_id = rotated["api_key"]["id"].as_str().unwrap();
    dev.post(&format!("/v1/api-keys/{new_id}/rotate"), json!({}))
        .await
        .err(403, "FORBIDDEN");
    anon.bearer(&new_secret).get("/v1/audit-logs").await.ok();

    for (field, value) in [
        ("permissions", json!(["user.manage"])),
        ("permissions", json!(["platform.tenant.read"])),
        ("permissions", json!([])),
        ("allowed_ips", json!(["not-an-ip"])),
        ("expires_at", json!("2020-01-01T00:00:00Z")),
        ("name", json!(" ")),
    ] {
        let mut bad = json!({"name": "x", "permissions": ["message.send"]});
        bad[field] = value;
        let d = o
            .post("/v1/api-keys", bad)
            .await
            .err(422, "VALIDATION_ERROR");
        assert!(d.get(field).is_some(), "{d}");
    }

    o.delete(&format!("/v1/api-keys/{new_id}")).await.ok();
    anon.bearer(&new_secret)
        .get("/v1/audit-logs")
        .await
        .err(401, "UNAUTHORIZED");
    f.cleanup().await;
}

#[tokio::test]
async fn expired_api_key_is_refused() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut o = f.login_step_up("owner@example.com").await;
    let created = o
        .post(
            "/v1/api-keys",
            json!({"name": "x", "permissions": ["audit.read"], "expires_at": "2999-01-01T00:00:00Z"}),
        )
        .await
        .ok();
    let key = f.client().bearer(created["secret"].as_str().unwrap());
    key.clone().get("/v1/audit-logs").await.ok();
    f.exec(
        "UPDATE api_keys SET expires_at = now() - interval '1 second' WHERE tenant_id = $1",
        t,
    )
    .await;
    key.clone()
        .get("/v1/audit-logs")
        .await
        .err(401, "UNAUTHORIZED");
    f.cleanup().await;
}

#[tokio::test]
async fn api_key_quota_holds_under_concurrency() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.exec(
        "UPDATE tenants SET quota_overrides = '{\"max_api_keys\": 2}' WHERE id = $1",
        t,
    )
    .await;
    let o = f.login_step_up("owner@example.com").await;
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..6 {
        let mut c = o.clone();
        tasks.spawn(async move {
            c.post(
                "/v1/api-keys",
                json!({"name": "k", "permissions": ["message.send"]}),
            )
            .await
        });
    }
    let mut created = 0;
    while let Some(reply) = tasks.join_next().await {
        let reply = reply.unwrap();
        if reply.status.is_success() {
            created += 1;
        } else {
            let d = reply.err(429, "QUOTA_EXCEEDED");
            assert_eq!(d, json!({"quota": "max_api_keys", "limit": 2}));
        }
    }
    assert_eq!(created, 2);
    // Rotation replaces a key and therefore fits.
    let mut o = o;
    let id = o.get("/v1/api-keys").await.ok()[0]["id"].clone();
    o.post(
        &format!("/v1/api-keys/{}/rotate", id.as_str().unwrap()),
        json!({}),
    )
    .await
    .ok();
    f.cleanup().await;
}

#[tokio::test]
async fn suspended_tenant_blocks_data_but_not_the_account() {
    let f = Fixture::ready().await;
    let (ta, tb) = (f.tenant("alpha").await, f.tenant("beta").await);
    let u = f.member(ta, "a@example.com", "owner").await;
    let root = f.user("root@example.com").await;
    f.platform(root, "platform_owner").await;
    let mut a = f.login_step_up("a@example.com").await;
    let key = a
        .post(
            "/v1/api-keys",
            json!({"name": "x", "permissions": ["audit.read"]}),
        )
        .await
        .ok()["secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut r = f.login("root@example.com").await;
    let suspend = format!("/admin/v1/tenants/{}/suspend", ten(ta));
    r.post(&suspend, json!({"reason": "unpaid"}))
        .await
        .err(403, "STEP_UP_REQUIRED");
    r.post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .ok();
    r.post(&suspend, json!({"reason": " "}))
        .await
        .err(422, "VALIDATION_ERROR");
    assert_eq!(
        r.post(&suspend, json!({"reason": "unpaid"})).await.ok()["status"],
        "suspended"
    );
    r.post(&suspend, json!({"reason": "unpaid"}))
        .await
        .err(409, "CONFLICT");
    let list = r.get("/admin/v1/tenants?status=suspended").await.ok();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["member_count"], 1);

    for path in ["/v1/users", "/v1/api-keys", "/v1/audit-logs"] {
        a.get(path).await.err(403, "TENANT_SUSPENDED");
    }
    f.client()
        .bearer(&key)
        .get("/v1/audit-logs")
        .await
        .err(403, "TENANT_SUSPENDED");

    let mut a = f.login("a@example.com").await;
    let me = a.get("/v1/auth/me").await.ok();
    assert_eq!(me["tenant"]["status"], "suspended");
    let sessions = a.get("/v1/auth/sessions").await.ok();
    let other = sessions
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["current"] == false)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    a.delete(&format!("/v1/auth/sessions/{other}")).await.ok();
    a.post("/v1/auth/sessions/revoke-all", json!({})).await.ok();
    f.join(tb, u, "owner").await;
    a.post("/v1/auth/tenant", json!({"tenant_id": ten(tb)}))
        .await
        .ok();
    a.get("/v1/users").await.ok();
    a.post("/v1/auth/tenant", json!({"tenant_id": ten(ta)}))
        .await
        .ok();
    a.post("/v1/auth/logout", json!({})).await.ok();

    r.post(
        &format!("/admin/v1/tenants/{}/reactivate", ten(ta)),
        json!({}),
    )
    .await
    .ok();
    f.client().bearer(&key).get("/v1/audit-logs").await.ok();
    f.cleanup().await;
}

#[tokio::test]
async fn platform_permissions_do_not_open_tenant_data() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let root = f.user("root@example.com").await;
    f.platform(root, "platform_owner").await;
    let viewer = f.member(t, "viewer@example.com", "viewer").await;
    f.platform(viewer, "platform_owner").await;

    // No membership at all, and a membership with a weak role.
    for email in ["root@example.com", "viewer@example.com"] {
        let mut c = f.login_step_up(email).await;
        c.get("/admin/v1/tenants").await.ok();
        for path in ["/v1/users", "/v1/api-keys", "/v1/audit-logs"] {
            c.get(path).await.err(403, "FORBIDDEN");
        }
    }
    // Me shows the union.
    let me = f
        .login("viewer@example.com")
        .await
        .get("/v1/auth/me")
        .await
        .ok();
    let permissions = me["permissions"].as_array().unwrap();
    for p in ["contact.read", "platform.tenant.manage"] {
        assert!(permissions.contains(&json!(p)), "{p}");
    }
    assert!(!permissions.contains(&json!("user.manage")));
    f.cleanup().await;
}

#[tokio::test]
async fn tenant_security_settings_are_enforced() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut c = f.login("owner@example.com").await;
    f.exec(
        "UPDATE security_settings SET ip_allowlist = '{198.51.100.0/24}' WHERE tenant_id = $1",
        t,
    )
    .await;
    let d = c.get("/v1/users").await.err(403, "FORBIDDEN");
    assert_eq!(d["reason"], "ip_not_allowed");
    c.ip = "198.51.100.20".into();
    c.get("/v1/users").await.ok();

    f.exec(
        "UPDATE security_settings SET idle_timeout_minutes = 5 WHERE tenant_id = $1",
        t,
    )
    .await;
    c.get("/v1/users").await.ok();
    // Requests that nobody asked for do not count as activity, not even a refresh.
    let seen = "SELECT now() - last_seen_at < interval '1 minute' FROM user_sessions";
    let mut idle = c.with_header("x-rustwa-background", "1");
    sqlx::query("UPDATE user_sessions SET last_seen_at = now() - interval '3 minutes'")
        .execute(f.sql())
        .await
        .unwrap();
    idle.get("/v1/users").await.ok();
    idle.post("/v1/auth/refresh", json!({})).await.ok();
    let active: bool = sqlx::query_scalar(seen).fetch_one(f.sql()).await.unwrap();
    assert!(!active);
    // The refresh replaced the tokens of `c`.
    f.exec("DELETE FROM user_sessions WHERE tenant_id = $1", t)
        .await;
    let mut c = f.login("owner@example.com").await;
    c.ip = "198.51.100.20".into();
    sqlx::query("UPDATE user_sessions SET last_seen_at = now() - interval '3 minutes'")
        .execute(f.sql())
        .await
        .unwrap();
    c.post("/v1/auth/refresh", json!({})).await.ok();
    let active: bool = sqlx::query_scalar(seen).fetch_one(f.sql()).await.unwrap();
    assert!(active);
    sqlx::query("UPDATE user_sessions SET last_seen_at = now() - interval '6 minutes'")
        .execute(f.sql())
        .await
        .unwrap();
    c.get("/v1/users").await.err(401, "SESSION_EXPIRED");
    c.post("/v1/auth/refresh", json!({}))
        .await
        .err(401, "SESSION_EXPIRED");
    f.cleanup().await;
}

#[tokio::test]
async fn lists_are_paginated() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    for n in 0..4 {
        f.member(t, &format!("m{n}@example.com"), "viewer").await;
    }
    let mut c = f.login("owner@example.com").await;
    let mut seen = Vec::new();
    let mut uri = "/v1/users?limit=2".to_owned();
    loop {
        let reply = c.get(&uri).await;
        let meta = reply.body["meta"].clone();
        for m in reply.ok().as_array().unwrap() {
            seen.push(m["email"].as_str().unwrap().to_owned());
        }
        let Some(next) = meta["next_cursor"].as_str() else {
            assert_eq!(meta["has_more"], false);
            break;
        };
        assert_eq!(meta["has_more"], true);
        uri = format!("/v1/users?limit=2&cursor={next}");
    }
    assert_eq!(seen.len(), 5);
    seen.dedup();
    assert_eq!(seen.len(), 5);
    for q in ["limit=0", "limit=101", "limit=x", "cursor=%27"] {
        c.get(&format!("/v1/users?{q}"))
            .await
            .err(422, "VALIDATION_ERROR");
    }
    f.cleanup().await;
}

#[tokio::test]
async fn ids_of_another_type_are_refused() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let owner = f.member(t, "owner@example.com", "owner").await;
    let mut c = f.login("owner@example.com").await;
    let wrong = common::ref_id(IdPrefix::ApiKey, owner);
    c.send(Method::DELETE, &format!("/v1/users/{wrong}"), None)
        .await
        .err(400, "BAD_REQUEST");
    f.cleanup().await;
}

#[tokio::test]
async fn audit_log_has_the_events_but_no_secrets() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.client()
        .post(
            "/v1/auth/login",
            json!({"email": "owner@example.com", "password": "bad guess"}),
        )
        .await
        .err(401, "INVALID_CREDENTIALS");
    let mut c = f.login_step_up("owner@example.com").await;
    let secret = c
        .post(
            "/v1/api-keys",
            json!({"name": "Budi key", "permissions": ["message.send"]}),
        )
        .await
        .ok()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    for action in [
        "auth.login_failed",
        "auth.login",
        "auth.step_up",
        "api_key.created",
    ] {
        assert_eq!(f.audit_count(action).await, 1, "{action}");
    }
    let dump: Vec<String> = sqlx::query_scalar("SELECT row_to_json(a)::text FROM audit_logs a")
        .fetch_all(f.sql())
        .await
        .unwrap();
    let dump = dump.join("\n");
    for hidden in [
        "owner@example.com",
        "Budi key",
        "bad guess",
        PASSWORD,
        &secret,
        &c.cookies["rw_access"],
        &c.cookies["rw_refresh"],
        &c.cookies["rw_csrf"],
    ] {
        assert!(!dump.contains(hidden), "audit log contains {hidden}");
    }
    f.cleanup().await;
}
