//! Invitations, password reset, and security notices, from the request to the finished email.

mod common;

use common::{Client, Fixture, PASSWORD, ten, usr};
use rustwa_auth::mail::{MAIL_JOB, MailJob};
use rustwa_config::Config;
use rustwa_core::new_uuid;
use rustwa_notifications::Email;
use serde_json::json;
use uuid::Uuid;

const NEW_PASSWORD: &str = "another long passphrase 42";

async fn with_mail() -> Fixture {
    let f = Fixture::with_config(Config {
        smtp_url: Some("smtp://127.0.0.1:1?tls=none".into()),
        mail_from: Some("wa@example.com".into()),
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    f
}

/// Do what the worker does: take all queued mail jobs and render them.
async fn outbox(f: &Fixture) -> Vec<Email> {
    let jobs: Vec<serde_json::Value> = sqlx::query_scalar(
        "WITH taken AS (DELETE FROM jobs WHERE kind = $1 RETURNING id, payload)
         SELECT payload FROM taken ORDER BY id",
    )
    .bind(MAIL_JOB)
    .fetch_all(f.sql())
    .await
    .unwrap();
    let mut mails = Vec::new();
    for job in jobs {
        let text = job.to_string();
        assert!(!text.contains('@') && !text.contains("rwlink_"), "{text}");
        let job: MailJob = serde_json::from_value(job).unwrap();
        mails.extend(f.state.auth().prepare_mail(&job).await.unwrap());
    }
    mails
}

fn token_in(text: &str) -> String {
    let start = text.find("#token=").expect("a link") + "#token=".len();
    text[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

async fn invite(c: &mut Client, email: &str, role: &str) -> String {
    let sent = c
        .post("/v1/users/invite", json!({"email": email, "role": role}))
        .await
        .ok();
    sent["invitation"]["id"].as_str().unwrap().to_owned()
}

fn registration(token: &str) -> serde_json::Value {
    json!({"token": token, "name": "Nina", "password": PASSWORD, "timezone": "Asia/Jakarta"})
}

#[tokio::test]
async fn an_invited_person_registers_and_joins() {
    let f = with_mail().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    outbox(&f).await;

    let sent = owner
        .post(
            "/v1/users/invite",
            json!({"email": " Nina@Example.com", "role": "agent", "locale": "id"}),
        )
        .await;
    assert_eq!(sent.status, 201);
    let sent = sent.ok();
    assert_eq!(sent["accept_url"], serde_json::Value::Null);
    assert_eq!(sent["invitation"]["email"], "nina@example.com");
    let mails = outbox(&f).await;
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].to, "nina@example.com");
    assert!(mails[0].subject().contains("Undangan"));
    let token = token_in(&mails[0].body());

    let mut nina = f.client();
    let info = nina
        .post("/v1/auth/invitations/lookup", json!({"token": token}))
        .await
        .ok();
    assert_eq!(info["tenant_name"], "alpha");
    assert_eq!(info["account_exists"], false);
    let mut weak = registration(&token);
    weak["password"] = "short".into();
    nina.post("/v1/auth/invitations/register", weak)
        .await
        .err(422, "WEAK_PASSWORD");
    let mut odd = registration(&token);
    odd["timezone"] = "Mars/Base".into();
    nina.post("/v1/auth/invitations/register", odd)
        .await
        .err(422, "VALIDATION_ERROR");

    // Two parallel submissions create one account.
    let mut twin = nina.clone();
    let (a, b) = tokio::join!(
        nina.post("/v1/auth/invitations/register", registration(&token)),
        twin.post("/v1/auth/invitations/register", registration(&token)),
    );
    let (won, lost, mut nina) = if a.status == 200 {
        (a, b, nina)
    } else {
        (b, a, twin)
    };
    let me = won.ok();
    assert_eq!(me["tenant"]["id"], ten(t));
    assert_eq!(me["tenant"]["role"], "agent");
    assert!(["LINK_INVALID", "CONFLICT"].contains(&lost.code()));
    nina.get("/v1/auth/me").await.ok();
    nina.post("/v1/auth/invitations/lookup", json!({"token": token}))
        .await
        .err(410, "LINK_INVALID");
    assert_eq!(owner.get("/v1/users/invitations").await.ok(), json!([]));
    assert_eq!(f.audit_count("member.joined").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn an_existing_account_accepts_only_its_own_invitation() {
    let f = with_mail().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(a, "owner@example.com", "owner").await;
    f.member(b, "bea@example.com", "owner").await;
    f.member(b, "eve@example.com", "viewer").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let mut bea = f.login("bea@example.com").await;
    let mut eve = f.login("eve@example.com").await;
    outbox(&f).await;
    invite(&mut owner, "bea@example.com", "viewer").await;
    let token = token_in(&outbox(&f).await[0].body());

    let info = bea
        .post("/v1/auth/invitations/lookup", json!({"token": token}))
        .await
        .ok();
    assert_eq!(info["account_exists"], true);
    let details = f
        .client()
        .post("/v1/auth/invitations/register", registration(&token))
        .await
        .err(409, "CONFLICT");
    assert_eq!(details["reason"], "account_exists");
    let details = eve
        .post("/v1/auth/invitations/accept", json!({"token": token}))
        .await
        .err(403, "FORBIDDEN");
    assert_eq!(details["reason"], "other_account");
    let me = bea
        .post("/v1/auth/invitations/accept", json!({"token": token}))
        .await
        .ok();
    assert_eq!(me["tenant"]["id"], ten(a));
    assert_eq!(me["tenants"].as_array().unwrap().len(), 2);
    bea.post("/v1/auth/invitations/accept", json!({"token": token}))
        .await
        .err(410, "LINK_INVALID");
    f.cleanup().await;
}

#[tokio::test]
async fn invitations_can_be_listed_resent_and_withdrawn() {
    let f = with_mail().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(a, "owner@example.com", "owner").await;
    f.member(a, "admin@example.com", "admin").await;
    f.member(b, "other@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let mut admin = f.login_step_up("admin@example.com").await;
    let mut other = f.login_step_up("other@example.com").await;
    outbox(&f).await;

    let id = invite(&mut owner, "nina@example.com", "owner").await;
    let first = token_in(&outbox(&f).await[0].body());
    for (email, reason) in [
        ("nina@example.com", "already_invited"),
        ("admin@example.com", "already_member"),
    ] {
        let details = owner
            .post("/v1/users/invite", json!({"email": email, "role": "agent"}))
            .await
            .err(409, "CONFLICT");
        assert_eq!(details["reason"], reason);
    }
    for (email, role) in [("nope", "agent"), ("x@example.com", "king")] {
        owner
            .post("/v1/users/invite", json!({"email": email, "role": role}))
            .await
            .err(422, "VALIDATION_ERROR");
    }
    // Only owners deal with owner invitations.
    let resend = format!("/v1/users/invitations/{id}/resend");
    let one = format!("/v1/users/invitations/{id}");
    admin
        .post(
            "/v1/users/invite",
            json!({"email": "x@example.com", "role": "owner"}),
        )
        .await
        .err(403, "FORBIDDEN");
    admin.post(&resend, json!({})).await.err(403, "FORBIDDEN");
    admin.delete(&one).await.err(403, "FORBIDDEN");
    // Another tenant sees and changes nothing.
    assert_eq!(other.get("/v1/users/invitations").await.ok(), json!([]));
    other.post(&resend, json!({})).await.err(404, "NOT_FOUND");
    other.delete(&one).await.err(404, "NOT_FOUND");

    let listed = admin.get("/v1/users/invitations").await.ok();
    assert_eq!(listed[0]["id"], id);
    assert!(!listed.to_string().contains("rwlink_"));

    owner.post(&resend, json!({})).await.ok();
    let second = token_in(&outbox(&f).await[0].body());
    let mut nina = f.client();
    nina.post("/v1/auth/invitations/lookup", json!({"token": first}))
        .await
        .err(410, "LINK_INVALID");
    nina.post("/v1/auth/invitations/lookup", json!({"token": second}))
        .await
        .ok();
    owner.post(&resend, json!({})).await.ok();
    owner.delete(&one).await.ok();
    assert!(outbox(&f).await.is_empty(), "withdrawn before it was sent");
    nina.post("/v1/auth/invitations/register", registration(&second))
        .await
        .err(410, "LINK_INVALID");
    owner.delete(&one).await.err(404, "NOT_FOUND");
    f.cleanup().await;
}

/// Somebody who loses the right to invite cannot come back through an old link.
#[tokio::test]
async fn an_invitation_ends_with_the_authority_of_its_sender() {
    let f = with_mail().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let admin_id = f.member(t, "admin@example.com", "admin").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let mut admin = f.login_step_up("admin@example.com").await;
    outbox(&f).await;
    let id = invite(&mut admin, "spare@example.com", "admin").await;
    let token = token_in(&outbox(&f).await[0].body());
    let lookup = json!({"token": token});
    let mut spare = f.client();
    let user = format!("/v1/users/{}", usr(admin_id));

    owner.patch(&user, json!({"role": "viewer"})).await.ok();
    spare
        .post("/v1/auth/invitations/lookup", lookup.clone())
        .await
        .err(410, "LINK_INVALID");
    owner.patch(&user, json!({"role": "admin"})).await.ok();
    spare
        .post("/v1/auth/invitations/lookup", lookup.clone())
        .await
        .ok();
    owner.delete(&user).await.ok();
    spare
        .post("/v1/auth/invitations/register", registration(&token))
        .await
        .err(410, "LINK_INVALID");

    // Still listed, and an owner can vouch for it.
    let listed = owner.get("/v1/users/invitations").await.ok();
    assert_eq!(listed[0]["invited_by"], serde_json::Value::Null);
    owner
        .post(&format!("/v1/users/invitations/{id}/resend"), json!({}))
        .await
        .ok();
    let token = token_in(&outbox(&f).await[0].body());
    f.exec("UPDATE tenants SET status = 'suspended' WHERE id = $1", t)
        .await;
    spare
        .post("/v1/auth/invitations/register", registration(&token))
        .await
        .err(403, "TENANT_SUSPENDED");
    f.exec("UPDATE tenants SET status = 'active' WHERE id = $1", t)
        .await;
    f.exec(
        "UPDATE tenant_invitations SET expires_at = now() - interval '1 second'
         WHERE tenant_id = $1",
        t,
    )
    .await;
    spare
        .post("/v1/auth/invitations/register", registration(&token))
        .await
        .err(410, "LINK_INVALID");
    // An expired invitation does not block a new one.
    invite(&mut owner, "spare@example.com", "viewer").await;
    f.cleanup().await;
}

#[tokio::test]
async fn the_user_quota_applies_when_accepting() {
    let f = with_mail().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    outbox(&f).await;
    f.exec(
        "UPDATE tenants SET quota_overrides = '{\"max_users\": 2}' WHERE id = $1",
        t,
    )
    .await;
    invite(&mut owner, "a@example.com", "viewer").await;
    invite(&mut owner, "b@example.com", "viewer").await;
    let tokens: Vec<String> = outbox(&f)
        .await
        .iter()
        .map(|m| token_in(&m.body()))
        .collect();
    f.client()
        .post("/v1/auth/invitations/register", registration(&tokens[0]))
        .await
        .ok();
    f.client()
        .post("/v1/auth/invitations/register", registration(&tokens[1]))
        .await
        .err(429, "QUOTA_EXCEEDED");
    // Nothing half-done: no account without a membership.
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(users, 2);
    owner
        .post(
            "/v1/users/invite",
            json!({"email": "c@example.com", "role": "viewer"}),
        )
        .await
        .err(429, "QUOTA_EXCEEDED");
    f.cleanup().await;
}

#[tokio::test]
async fn without_a_mail_server_the_link_is_handed_over() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login("owner@example.com").await;
    let body = json!({"email": "nina@example.com", "role": "viewer"});
    owner
        .post("/v1/users/invite", body.clone())
        .await
        .err(403, "STEP_UP_REQUIRED");
    let mut owner = f.login_step_up("owner@example.com").await;
    let sent = owner.post("/v1/users/invite", body).await.ok();
    let url = sent["accept_url"].as_str().unwrap();
    assert!(url.starts_with("http://localhost:8080/invite#token="));
    f.client()
        .post(
            "/v1/auth/invitations/register",
            registration(&token_in(url)),
        )
        .await
        .ok();
    let details = f
        .client()
        .post(
            "/v1/auth/password/forgot",
            json!({"email": "owner@example.com"}),
        )
        .await
        .err(422, "CAPABILITY_NOT_SUPPORTED");
    assert_eq!(details["reason"], "mail_not_configured");
    // No notices pile up in the queue either.
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs")
        .fetch_one(f.sql())
        .await
        .unwrap();
    assert_eq!(jobs, 0);

    // The operator can still help with a password.
    let link = f
        .state
        .auth()
        .operator_password_link("Owner@example.com")
        .await
        .unwrap();
    f.client()
        .post(
            "/v1/auth/password/reset",
            json!({"token": token_in(link.expose()), "new_password": NEW_PASSWORD}),
        )
        .await
        .ok();
    f.cleanup().await;
}

async fn forgot(f: &Fixture, email: &str) -> common::Reply {
    f.client()
        .post("/v1/auth/password/forgot", json!({"email": email}))
        .await
}

#[tokio::test]
async fn a_reset_link_replaces_the_password_and_ends_sessions() {
    let f = with_mail().await;
    let user = f.user("ann@example.com").await;
    let mut session = f.login("ann@example.com").await;
    outbox(&f).await;
    forgot(&f, "Ann@example.com ").await.ok();
    forgot(&f, "ann@example.com").await.ok();
    let mails = outbox(&f).await;
    let tokens: Vec<String> = mails.iter().map(|m| token_in(&m.body())).collect();
    assert_eq!(tokens.len(), 2);

    let reset = |token: &str, password: &str| json!({"token": token, "new_password": password});
    let mut c = f.client();
    let uri = "/v1/auth/password/reset";
    c.post(uri, reset(&tokens[0], "short"))
        .await
        .err(422, "WEAK_PASSWORD");
    c.post(uri, reset("rwlink_wrong", NEW_PASSWORD))
        .await
        .err(410, "LINK_INVALID");
    let reply = c.post(uri, reset(&tokens[0], NEW_PASSWORD)).await;
    assert!(reply.headers.get("set-cookie").is_none(), "signs nobody in");
    reply.ok();
    // Neither this link nor the other one works now.
    for token in &tokens {
        c.post(uri, reset(token, NEW_PASSWORD))
            .await
            .err(410, "LINK_INVALID");
    }
    assert_eq!(session.get("/v1/auth/me").await.status, 401);
    let login = |p: &str| json!({"email": "ann@example.com", "password": p});
    c.post("/v1/auth/login", login(PASSWORD))
        .await
        .err(401, "INVALID_CREDENTIALS");
    c.post("/v1/auth/login", login(NEW_PASSWORD)).await.ok();
    let notice = &outbox(&f).await[0];
    assert!(notice.subject().contains("password was reset"));

    // Expired, or the account was disabled meanwhile.
    for change in [
        "UPDATE password_resets SET expires_at = now() WHERE user_id = $1",
        "UPDATE users SET status = 'disabled' WHERE id = $1",
    ] {
        forgot(&f, "ann@example.com").await.ok();
        let token = token_in(&outbox(&f).await[0].body());
        f.exec(change, user).await;
        c.post(uri, reset(&token, PASSWORD))
            .await
            .err(410, "LINK_INVALID");
    }
    f.cleanup().await;
}

#[tokio::test]
async fn a_password_change_kills_open_reset_links() {
    let f = with_mail().await;
    f.user("ann@example.com").await;
    let mut ann = f.login("ann@example.com").await;
    outbox(&f).await;
    forgot(&f, "ann@example.com").await.ok();
    let token = token_in(&outbox(&f).await[0].body());
    ann.post(
        "/v1/auth/password",
        json!({"current_password": PASSWORD, "new_password": NEW_PASSWORD}),
    )
    .await
    .ok();
    let mail = &outbox(&f).await[0];
    assert!(mail.subject().contains("password was changed"));
    assert!(mail.body().contains("203.0.113.10"));
    f.client()
        .post(
            "/v1/auth/password/reset",
            json!({"token": token, "new_password": PASSWORD}),
        )
        .await
        .err(410, "LINK_INVALID");
    f.cleanup().await;
}

#[tokio::test]
async fn a_reset_does_not_get_around_the_second_factor() {
    let f = with_mail().await;
    let user = f.user("ann@example.com").await;
    f.exec(
        "INSERT INTO user_totp (user_id, secret_encrypted, confirmed_at) VALUES ($1, 'x', now())",
        user,
    )
    .await;
    forgot(&f, "ann@example.com").await.ok();
    let token = token_in(&outbox(&f).await[0].body());
    let mut c = f.client();
    c.post(
        "/v1/auth/password/reset",
        json!({"token": token, "new_password": NEW_PASSWORD}),
    )
    .await
    .ok();
    let data = c
        .post(
            "/v1/auth/login",
            json!({"email": "ann@example.com", "password": NEW_PASSWORD}),
        )
        .await
        .ok();
    assert_eq!(data["mfa_required"], true);
    f.cleanup().await;
}

/// Unknown and known addresses get the same answer, leave the same traces in the queue, and hit
/// the same limit.
#[tokio::test]
async fn reset_requests_do_not_reveal_accounts() {
    let f = with_mail().await;
    f.user("ann@example.com").await;
    let mut seen = Vec::new();
    for email in [
        "ann@example.com",
        "nobody@example.com",
        "a\u{0}b@example.com",
    ] {
        let reply = forgot(&f, email).await;
        assert_eq!(reply.status, 200);
        let traces: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM jobs), (SELECT count(*) FROM password_resets)",
        )
        .fetch_one(f.sql())
        .await
        .unwrap();
        seen.push(traces);
    }
    assert_eq!(seen, [(1, 1), (2, 2), (3, 3)]);
    assert_eq!(outbox(&f).await.len(), 1);

    for email in ["ann@example.com", "nobody@example.com"] {
        let mut statuses = Vec::new();
        for n in 0..6 {
            let mut c = f.client();
            c.ip = format!("198.51.100.{n}");
            let reply = c
                .post("/v1/auth/password/forgot", json!({"email": email}))
                .await;
            statuses.push(reply.status.as_u16());
        }
        assert_eq!(statuses, [200, 200, 200, 200, 429, 429], "{email}");
    }
    f.cleanup().await;
}

#[tokio::test]
async fn sign_ins_from_unknown_places_are_reported() {
    let f = with_mail().await;
    f.user("ann@example.com").await;
    let login = json!({"email": "ann@example.com", "password": PASSWORD});
    let firefox = "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/140.0";
    for (ip, agent, mails) in [
        ("203.0.113.10", None, 1),
        ("203.0.113.10", None, 0),
        // The provider assigned another address.
        ("203.0.7.1", None, 0),
        ("198.51.100.1", None, 1),
        ("2001:db8:1::1", None, 1),
        ("2001:db8:1:ff::2", None, 0),
        ("203.0.113.10", Some(firefox), 1),
        ("203.0.113.10", Some(firefox), 0),
    ] {
        let mut c = f.client();
        c.ip = ip.to_owned();
        if let Some(agent) = agent {
            c = c.with_header("user-agent", agent);
        }
        c.post("/v1/auth/login", login.clone()).await.ok();
        let sent = outbox(&f).await;
        assert_eq!(sent.len(), mails, "{ip} {agent:?}");
        if let Some(mail) = sent.first() {
            assert!(mail.body().contains(ip), "{}", mail.body());
        }
    }
    f.cleanup().await;
}

#[tokio::test]
async fn jobs_for_things_that_are_gone_send_nothing() {
    let f = with_mail().await;
    let id: Uuid = new_uuid();
    for job in [
        MailJob::Invitation { id },
        MailJob::PasswordReset { id },
        MailJob::Security {
            user_id: id,
            notice: "mfa_reset".into(),
            at: time::OffsetDateTime::now_utc(),
            session_id: None,
        },
    ] {
        assert!(f.state.auth().prepare_mail(&job).await.unwrap().is_none());
    }
    f.cleanup().await;
}
