//! Platform administration: quotas, accounts, and the audit log of the whole instance.

mod common;

use base64::Engine as _;
use common::{Client, Fixture, ten, usr};
use rustwa_config::Config;
use rustwa_core::new_uuid;
use rustwa_crypto::MasterKey;
use rustwa_storage::audit_chain;
use serde_json::{Value, json};
use uuid::Uuid;

async fn staff(f: &Fixture, role: &str) -> Client {
    let email = format!("{role}@example.com");
    let user = f.user(&email).await;
    f.platform(user, role).await;
    f.login_step_up(&email).await
}

async fn add_key(c: &mut Client) -> common::Reply {
    c.post(
        "/v1/api-keys",
        json!({"name": "k", "permissions": ["message.send"]}),
    )
    .await
}

fn quota<'a>(data: &'a Value, key: &str) -> &'a Value {
    let all = data["quotas"].as_array().unwrap();
    all.iter().find(|q| q["key"] == key).unwrap()
}

#[tokio::test]
async fn quota_overrides_are_enforced_and_audited() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    add_key(&mut owner).await.ok();
    add_key(&mut owner).await.ok();
    let mut admin = staff(&f, "platform_admin").await;
    let uri = format!("/admin/v1/tenants/{}/quotas", ten(t));

    let before = admin.get(&uri).await.ok();
    assert_eq!(before["plan"]["code"], "self-hosted");
    assert_eq!(before["quotas"].as_array().unwrap().len(), 4);
    let unlimited = json!({"key": "max_api_keys", "plan_limit": null, "overridden": false,
        "override_limit": null, "effective_limit": null, "used": 2});
    assert_eq!(quota(&before, "max_api_keys"), &unlimited);
    assert_eq!(quota(&before, "max_users")["used"], 1);

    // A limit below the current use blocks additions and removes nothing.
    let after = admin
        .patch(
            &uri,
            json!({"set": {"max_api_keys": 1}, "reason": " trial ended "}),
        )
        .await
        .ok();
    let limited = json!({"key": "max_api_keys", "plan_limit": null, "overridden": true,
        "override_limit": 1, "effective_limit": 1, "used": 2});
    assert_eq!(quota(&after, "max_api_keys"), &limited);
    assert_eq!(admin.get(&uri).await.ok(), after);
    let d = add_key(&mut owner).await.err(429, "QUOTA_EXCEEDED");
    assert_eq!(d, json!({"quota": "max_api_keys", "limit": 1}));
    let keys = owner.get("/v1/api-keys").await.ok();
    assert_eq!(keys.as_array().unwrap().len(), 2);

    // An override of "unlimited" wins over a limit of the plan; reset returns to the plan.
    sqlx::query("UPDATE plans SET quotas = '{\"max_api_keys\": 2, \"max_users\": 9}'")
        .execute(f.sql())
        .await
        .unwrap();
    let data = admin
        .patch(
            &uri,
            json!({"set": {"max_api_keys": null, "max_users": 5}, "reason": "partner"}),
        )
        .await
        .ok();
    let q = quota(&data, "max_api_keys");
    assert_eq!(
        (&q["overridden"], &q["effective_limit"]),
        (&json!(true), &Value::Null)
    );
    assert_eq!(q["plan_limit"], 2);
    add_key(&mut owner).await.ok();
    let data = admin
        .patch(&uri, json!({"reset": ["max_api_keys"], "reason": "over"}))
        .await
        .ok();
    let q = quota(&data, "max_api_keys");
    assert_eq!(
        (&q["overridden"], &q["effective_limit"]),
        (&json!(false), &json!(2))
    );
    assert_eq!(quota(&data, "max_users")["effective_limit"], 5);
    add_key(&mut owner).await.err(429, "QUOTA_EXCEEDED");

    // The tenant sees each change in its own log, with old and new values.
    let log = owner.get("/v1/audit-logs").await.ok();
    let changes: Vec<&Value> = log
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "tenant.quotas_changed")
        .collect();
    assert_eq!(changes.len(), 3);
    assert_eq!(changes[2]["actor_type"], "platform_user");
    assert_eq!(changes[2]["resource_id"], ten(t));
    assert_eq!(
        changes[2]["metadata"]["changes"],
        json!({"max_api_keys": {"old": {"overridden": false, "override_limit": null},
                                "new": {"overridden": true, "override_limit": 1}}})
    );
    assert_eq!(
        changes[0]["metadata"]["changes"],
        json!({"max_api_keys": {"old": {"overridden": true, "override_limit": null},
                                "new": {"overridden": false, "override_limit": null}}})
    );
    // Platform staff also see the reasons.
    let log = admin
        .get("/admin/v1/audit-logs?action=tenant.quotas_changed")
        .await
        .ok();
    let reasons: Vec<&Value> = log
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["reason"])
        .collect();
    assert_eq!(reasons, ["over", "partner", "trial ended"]);
    f.cleanup().await;
}

#[tokio::test]
async fn quota_changes_are_validated() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    let mut admin = staff(&f, "platform_admin").await;
    let uri = format!("/admin/v1/tenants/{}/quotas", ten(t));
    let one = json!({"max_users": 1});
    for (body, details) in [
        (
            json!({"set": {"max_x": 1}, "reason": "x"}),
            json!({"max_x": "unknown"}),
        ),
        (
            json!({"reset": ["max_x"], "reason": "x"}),
            json!({"max_x": "unknown"}),
        ),
        (
            json!({"set": {"max_users": -1, "max_api_keys": 1.5}, "reason": "x"}),
            json!({"max_users": "invalid", "max_api_keys": "invalid"}),
        ),
        (
            json!({"set": {"max_users": "5"}, "reason": "x"}),
            json!({"max_users": "invalid"}),
        ),
        (
            json!({"set": one, "reset": ["max_users"], "reason": "x"}),
            json!({"max_users": "set_and_reset"}),
        ),
        (json!({"reason": "x"}), json!({"set": "required"})),
        // Already on the plan.
        (
            json!({"reset": ["max_users"], "reason": "x"}),
            json!({"max_users": "unchanged"}),
        ),
        (json!({"set": one}), json!({"reason": "required"})),
        (
            json!({"set": one, "reason": "  "}),
            json!({"reason": "required"}),
        ),
        (
            json!({"set": one, "reason": "a\nb"}),
            json!({"reason": "invalid"}),
        ),
        (
            json!({"set": one, "reason": "x".repeat(501)}),
            json!({"reason": "too_long"}),
        ),
    ] {
        let d = admin
            .patch(&uri, body.clone())
            .await
            .err(422, "VALIDATION_ERROR");
        assert_eq!(d, details, "{body}");
    }
    let body = json!({"set": one, "reason": "x"});
    let nowhere = format!("/admin/v1/tenants/{}/quotas", ten(new_uuid()));
    admin.get(&nowhere).await.err(404, "NOT_FOUND");
    admin
        .patch(&nowhere, body.clone())
        .await
        .err(404, "NOT_FOUND");
    assert_eq!(f.audit_count("tenant.quotas_changed").await, 0);

    // A second factor alone is not enough; the change needs a recent confirmation.
    let mut unconfirmed = f.login("platform_admin@example.com").await;
    unconfirmed.get(&uri).await.ok();
    unconfirmed
        .patch(&uri, body.clone())
        .await
        .err(403, "STEP_UP_REQUIRED");
    // A role taken away while the request runs no longer counts.
    f.overtaken_by(
        "DELETE FROM platform_memberships",
        admin,
        http::Method::PATCH,
        &uri,
        Some(body),
    )
    .await
    .err(403, "FORBIDDEN");
    f.cleanup().await;
}

#[tokio::test]
async fn accounts_can_be_searched() {
    let f = Fixture::ready().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    let ann = f.member(a, "ann_lee@example.com", "owner").await;
    f.join(b, ann, "viewer").await;
    let bob = f.member(a, "bob@example.com", "viewer").await;
    f.exec(
        "UPDATE users SET name = '100% Bob', status = 'disabled' WHERE id = $1",
        bob,
    )
    .await;
    // Only a confirmed authenticator app counts.
    f.exec(
        "INSERT INTO user_totp (user_id, secret_encrypted) VALUES ($1, 'x')",
        bob,
    )
    .await;
    f.exec(
        "INSERT INTO user_totp (user_id, secret_encrypted, confirmed_at) VALUES ($1, 'x', now())",
        ann,
    )
    .await;
    let mut support = staff(&f, "platform_support").await;
    let staff_id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email LIKE 'platform%'")
        .fetch_one(f.sql())
        .await
        .unwrap();
    f.platform(staff_id, "platform_billing").await;

    let all = support.get("/admin/v1/users").await.ok();
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0]["id"], usr(staff_id));
    assert_eq!(all[0]["platform_role"], "platform_support");
    assert!(all[0]["last_login_at"].is_string());
    let created = all[1]["created_at"].clone();
    assert_eq!(
        all[1],
        json!({"id": usr(bob), "email": "bob@example.com", "name": "100% Bob",
               "status": "disabled", "platform_role": null, "two_factor_enabled": false,
               "tenant_count": 1, "last_login_at": null, "created_at": created})
    );
    assert_eq!(all[2]["two_factor_enabled"], true);
    assert_eq!(all[2]["tenant_count"], 2);

    for (params, expected) in [
        ("query=ANN_", &["ann_lee@example.com"][..]),
        ("query=100%25%20bOB", &["bob@example.com"]),
        // Wildcards and backslashes are ordinary characters.
        ("query=%25", &["bob@example.com"]),
        ("query=n_l", &["ann_lee@example.com"]),
        ("query=b%25b", &[]),
        ("query=%5C", &[]),
        ("status=disabled", &["bob@example.com"]),
        ("status=disabled&query=ann", &[]),
    ] {
        let data = support.get(&format!("/admin/v1/users?{params}")).await.ok();
        let emails: Vec<&Value> = data
            .as_array()
            .unwrap()
            .iter()
            .map(|u| &u["email"])
            .collect();
        assert_eq!(emails, expected, "{params}");
    }
    let data = support.get("/admin/v1/users?query=&status=").await.ok();
    assert_eq!(data.as_array().unwrap().len(), 3);

    let page = support.get("/admin/v1/users?limit=2").await;
    let cursor = page.body["meta"]["next_cursor"]
        .as_str()
        .unwrap()
        .to_owned();
    let rest = support
        .get(&format!("/admin/v1/users?limit=2&cursor={cursor}"))
        .await;
    assert_eq!(rest.body["meta"]["has_more"], false);
    assert_eq!(rest.ok().as_array().unwrap().len(), 1);

    let long = format!("query={}", "x".repeat(201));
    for bad in [long.as_str(), "query=a%00b", "status=gone", "limit=0"] {
        support
            .get(&format!("/admin/v1/users?{bad}"))
            .await
            .err(422, "VALIDATION_ERROR");
    }
    f.cleanup().await;
}

#[tokio::test]
async fn audit_log_of_the_instance_is_scoped() {
    let f = Fixture::ready().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    for (tenant, email) in [(a, "a@example.com"), (b, "b@example.com")] {
        f.member(tenant, email, "owner").await;
        add_key(&mut f.login_step_up(email).await).await.ok();
    }
    let admin = staff(&f, "platform_admin").await;
    let entries = async |params: &str| -> Vec<Value> {
        let uri = format!("/admin/v1/audit-logs?limit=100&{params}");
        let data = admin.clone().get(&uri).await.ok();
        data.as_array().unwrap().clone()
    };
    let everything = entries("").await;
    let of_a = entries(&format!("scope={}", ten(a))).await;
    let of_b = entries(&format!("scope={}", ten(b))).await;
    let platform = entries("scope=platform").await;
    assert!(!of_a.is_empty() && !of_b.is_empty() && !platform.is_empty());
    assert!(of_a.iter().all(|e| e["tenant_id"] == ten(a)));
    assert!(of_b.iter().all(|e| e["tenant_id"] == ten(b)));
    assert!(platform.iter().all(|e| e["tenant_id"].is_null()));
    assert_eq!(everything.len(), of_a.len() + of_b.len() + platform.len());
    assert_eq!(entries("action=api_key.created").await.len(), 2);
    let created = entries(&format!("action=api_key.created&scope={}", ten(b))).await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["tenant_id"], ten(b));
    assert!(entries("action=api_key").await.is_empty());
    assert!(
        entries(&format!("scope={}", ten(new_uuid())))
            .await
            .is_empty()
    );

    // Same fields as the log a tenant sees, plus tenant and reason.
    let own = f
        .login("a@example.com")
        .await
        .get("/v1/audit-logs")
        .await
        .ok();
    let id = &of_a[0]["id"];
    let mut same = own
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == *id)
        .unwrap()
        .clone();
    assert!(same.get("reason").is_none());
    same["tenant_id"] = ten(a).into();
    same["reason"] = Value::Null;
    assert_eq!(same, of_a[0]);

    let long = format!("action={}", "x".repeat(129));
    for bad in ["scope=everything", "scope=usr_x", "action=a%00", &long] {
        admin
            .clone()
            .get(&format!("/admin/v1/audit-logs?{bad}"))
            .await
            .err(422, "VALIDATION_ERROR");
    }
    f.cleanup().await;
}

/// Someone with full write access to the database.
async fn tamper(f: &Fixture, sql: &'static str, id: Uuid) {
    let mut tx = f.sql().begin().await.unwrap();
    sqlx::query("ALTER TABLE audit_logs DISABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    let changed = sqlx::query(sql).bind(id).execute(&mut *tx).await.unwrap();
    assert!(changed.rows_affected() > 0);
    sqlx::query("ALTER TABLE audit_logs ENABLE TRIGGER USER")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn audit_verification_reports_damage() {
    let dir = tempfile::tempdir().unwrap();
    let key_file = dir.path().join("master_key");
    let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
    std::fs::write(&key_file, &encoded).unwrap();
    let f = Fixture::with_config(Config {
        master_key_file: Some(key_file.clone()),
        secondary_master_key_file: Some(dir.path().join("old")),
        ..Config::default()
    })
    .await;
    f.finish_setup().await;
    let (a, b) = (f.tenant("alpha").await, f.tenant("beta").await);
    for (tenant, email) in [(a, "a@example.com"), (b, "b@example.com")] {
        f.member(tenant, email, "owner").await;
        let mut c = f.login_step_up(email).await;
        add_key(&mut c).await.ok();
        add_key(&mut c).await.ok();
    }
    let admin = staff(&f, "platform_admin").await;
    let key = MasterKey::from_base64(encoded.as_bytes())
        .unwrap()
        .audit_checkpoint_key();
    let mut conn = f.sql().acquire().await.unwrap();
    let made = audit_chain::create_checkpoints(&mut conn, &[key])
        .await
        .unwrap();
    assert_eq!(made.len(), 3);
    drop(conn);

    let verify = async |scope: &str| {
        let mut admin = admin.clone();
        admin
            .post("/admin/v1/audit-logs/verify", json!({"scope": scope}))
            .await
    };
    for scope in ["platform", &ten(a), &ten(b)] {
        let r = verify(scope).await.ok();
        assert_eq!((&r["scope"], &r["valid"]), (&json!(scope), &json!(true)));
        assert!(r["entries_checked"].as_i64().unwrap() >= 2);
        assert_eq!(r["checkpoints_checked"], 1);
        assert_eq!(r["checkpoints_unchecked"], 0);
        assert_eq!(r["unchained_entries"], 0);
        assert!(r["problem"].is_null() && r["verified_at"].is_string());
    }

    // Without the key the chain is still checked, and the reply says what was not.
    std::fs::rename(&key_file, dir.path().join("gone")).unwrap();
    let r = verify(&ten(a)).await.ok();
    assert_eq!(
        (
            &r["valid"],
            &r["checkpoints_checked"],
            &r["checkpoints_unchecked"]
        ),
        (&json!(true), &json!(0), &json!(1))
    );

    // After a rotation the secondary key still covers the older checkpoints.
    let new_key = base64::engine::general_purpose::STANDARD.encode([8; 32]);
    std::fs::write(&key_file, new_key).unwrap();
    std::fs::rename(dir.path().join("gone"), dir.path().join("old")).unwrap();
    let r = verify(&ten(a)).await.ok();
    assert_eq!(
        (&r["checkpoints_checked"], &r["checkpoints_unchecked"]),
        (&json!(1), &json!(0))
    );

    // Damage in one tenant is found there and nowhere else.
    tamper(
        &f,
        "UPDATE audit_logs SET action = 'nothing.happened' WHERE tenant_id = $1 AND chain_seq = 2",
        a,
    )
    .await;
    let r = verify(&ten(a)).await.ok();
    assert_eq!(r["valid"], false);
    assert_eq!(r["problem"], json!({"kind": "modified_entry", "seq": 2}));
    assert_eq!(r["entries_checked"], 1);
    for scope in ["platform", &ten(b)] {
        assert_eq!(verify(scope).await.ok()["valid"], true);
    }
    tamper(&f, "DELETE FROM audit_logs WHERE tenant_id = $1", b).await;
    let r = verify(&ten(b)).await.ok();
    assert_eq!(r["problem"], json!({"kind": "truncated_tail", "seq": 1}));

    // A tenant without entries is fine, an unknown one is not.
    let quiet = f.tenant("quiet").await;
    let r = verify(&ten(quiet)).await.ok();
    assert_eq!(
        (&r["valid"], &r["entries_checked"]),
        (&json!(true), &json!(0))
    );
    verify(&ten(new_uuid())).await.err(404, "NOT_FOUND");
    for bad in ["", "everything", "usr_x"] {
        verify(bad).await.err(422, "VALIDATION_ERROR");
    }

    let running = f.state.audit_verification().lock().await;
    let d = verify("platform").await.err(409, "CONFLICT");
    assert_eq!(d["reason"], "verification_running");
    drop(running);
    verify("platform").await.ok();
    f.cleanup().await;
}
