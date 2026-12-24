//! Second factors: passkeys with a software authenticator, authenticator app, recovery codes,
//! confirmation, and the rules that need them.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use common::{Client, Fixture, PASSWORD};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use rustwa_auth::AuthService;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use totp_rs::{Builder, Secret};

const ORIGIN: &str = "http://localhost:8080";

/// Software passkey that signs like a real authenticator.
struct Authenticator {
    key: SigningKey,
    id: [u8; 16],
    counter: u32,
    origin: &'static str,
    user_verified: bool,
}

impl Authenticator {
    fn new() -> Self {
        let id = uuid::Uuid::now_v7().into_bytes();
        let seed = Sha256::digest(id);
        Self {
            key: SigningKey::from_slice(&seed).unwrap(),
            id,
            counter: 0,
            origin: ORIGIN,
            user_verified: true,
        }
    }

    fn client_data(&self, kind: &str, challenge: &Value) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    /// RP ID hash, flags (present, verified, attested data), and counter.
    fn auth_data(&mut self, attested: bool) -> Vec<u8> {
        self.counter += 1;
        let mut out = Sha256::digest(b"localhost").to_vec();
        let verified = if self.user_verified { 0x04 } else { 0 };
        out.push(0x01 | verified | if attested { 0x40 } else { 0 });
        out.extend(self.counter.to_be_bytes());
        out
    }

    fn create(&mut self, options: &Value) -> Value {
        let mut auth = self.auth_data(true);
        auth.extend([0; 16]);
        auth.extend([0, 16]);
        auth.extend(self.id);
        // COSE key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
        let point = self.key.verifying_key().to_sec1_point(false);
        auth.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        auth.extend(point.x().unwrap());
        auth.extend([0x22, 0x58, 0x20]);
        auth.extend(point.y().unwrap());
        // {"fmt": "none", "attStmt": {}, "authData": bytes}
        let mut object = vec![0xa3, 0x63];
        object.extend(b"fmt\x64none\x67attStmt\xa0\x68authData\x58");
        object.push(u8::try_from(auth.len()).unwrap());
        object.extend(auth);
        let client = self.client_data("webauthn.create", &options["publicKey"]["challenge"]);
        json!({
            "id": B64.encode(self.id), "rawId": B64.encode(self.id), "type": "public-key",
            "response": {
                "attestationObject": B64.encode(object), "clientDataJSON": B64.encode(client),
                "transports": ["internal"]
            },
            "clientExtensionResults": {}
        })
    }

    fn get(&mut self, options: &Value) -> Value {
        let auth = self.auth_data(false);
        let client = self.client_data("webauthn.get", &options["publicKey"]["challenge"]);
        let mut signed = auth.clone();
        signed.extend(Sha256::digest(&client));
        let signature: DerSignature = self.key.sign(&signed);
        json!({
            "id": B64.encode(self.id), "rawId": B64.encode(self.id), "type": "public-key",
            "response": {
                "authenticatorData": B64.encode(auth), "clientDataJSON": B64.encode(client),
                "signature": B64.encode(signature.as_bytes()), "userHandle": null
            },
            "clientExtensionResults": {}
        })
    }
}

/// Code of the time step `offset` steps from now.
fn code(secret: &str, offset: i64) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp() + offset * 30;
    Builder::new()
        .with_secret(Secret::try_from_base32(secret).unwrap())
        .build()
        .unwrap()
        .generate(u64::try_from(now).unwrap())
        .to_string()
}

async fn confirm_password(c: &mut Client) {
    c.post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .ok();
}

/// Register a passkey in a confirmed session. Returns the reply data.
async fn enrol_passkey(c: &mut Client, a: &mut Authenticator) -> Value {
    let options = c.post("/v1/auth/passkeys/options", json!({})).await.ok();
    c.post(
        "/v1/auth/passkeys",
        json!({"credential": a.create(&options)}),
    )
    .await
    .ok()
}

/// Turn on the authenticator app in a confirmed session. Returns secret and recovery codes.
async fn enrol_totp(c: &mut Client) -> (String, Value) {
    let setup = c.post("/v1/auth/totp", json!({})).await.ok();
    let secret = setup["secret"].as_str().unwrap().to_owned();
    let done = c
        .post("/v1/auth/totp/confirm", json!({"code": code(&secret, 0)}))
        .await
        .ok();
    (secret, done["recovery_codes"].clone())
}

/// Password step of a sign-in that needs a second factor. No session exists yet.
async fn begin(f: &Fixture, email: &str) -> (Client, String, Value) {
    let mut c = f.client();
    let data = c
        .post(
            "/v1/auth/login",
            json!({"email": email, "password": PASSWORD}),
        )
        .await
        .ok();
    assert_eq!(data["mfa_required"], true, "{data}");
    assert!(c.cookies.is_empty());
    let token = data["mfa_token"].as_str().unwrap().to_owned();
    (c, token, data["methods"].clone())
}

async fn sign_in_with_passkey(f: &Fixture, email: &str, a: &mut Authenticator) -> Client {
    let (mut c, token, _) = begin(f, email).await;
    let options = c
        .post("/v1/auth/login/options", json!({"mfa_token": token}))
        .await
        .ok();
    let me = c
        .post(
            "/v1/auth/login/mfa",
            json!({"mfa_token": token, "passkey": a.get(&options)}),
        )
        .await
        .ok();
    assert_eq!(me["session"]["mfa_method"], "passkey");
    c
}

#[tokio::test]
async fn passkey_sign_in_and_confirmation() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut other = f.login("a@example.com").await;
    let mut c = f.login("a@example.com").await;
    c.post("/v1/auth/passkeys/options", json!({}))
        .await
        .err(403, "STEP_UP_REQUIRED");
    confirm_password(&mut c).await;
    let mut a = Authenticator::new();
    let added = enrol_passkey(&mut c, &mut a).await;
    assert_eq!(added["recovery_codes"].as_array().unwrap().len(), 10);
    assert!(added["passkey"]["id"].as_str().unwrap().starts_with("psk_"));
    // This session has proven the passkey, all others ended.
    let me = c.get("/v1/auth/me").await.ok();
    assert_eq!(me["session"]["mfa_method"], "passkey");
    other.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");

    let mut c = sign_in_with_passkey(&f, "a@example.com", &mut a).await;
    // The password alone no longer unlocks sensitive actions, the passkey alone does.
    let d = c
        .post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .err(403, "MFA_REQUIRED");
    assert_eq!(d["methods"], json!(["passkey", "recovery_code"]));
    let options = c.post("/v1/auth/step-up/options", json!({})).await.ok();
    let proof = json!({"passkey": a.get(&options)});
    c.post("/v1/auth/step-up", proof.clone()).await.ok();
    // The challenge is used up.
    c.post("/v1/auth/step-up", proof)
        .await
        .err(401, "MFA_EXPIRED");

    let status = c.get("/v1/auth/mfa").await.ok();
    assert_eq!(status["passkeys"].as_array().unwrap().len(), 1);
    assert!(status["passkeys"][0]["last_used_at"].is_string());
    // Removing the last factor returns the account to password sign-in.
    let id = status["passkeys"][0]["id"].as_str().unwrap();
    c.delete(&format!("/v1/auth/passkeys/{id}")).await.ok();
    let me = c.get("/v1/auth/me").await.ok();
    assert!(me["session"]["mfa_method"].is_null());
    f.login("a@example.com").await;
    f.cleanup().await;
}

#[tokio::test]
async fn forged_passkey_proofs_are_refused() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    f.user("b@example.com").await;
    let mut a = Authenticator::new();
    let mut c = f.login_step_up("a@example.com").await;
    enrol_passkey(&mut c, &mut a).await;
    // The same credential cannot belong to a second account.
    let mut b = f.login_step_up("b@example.com").await;
    let options = b.post("/v1/auth/passkeys/options", json!({})).await.ok();
    let d = b
        .post(
            "/v1/auth/passkeys",
            json!({"credential": a.create(&options)}),
        )
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "passkey_exists");
    // Registration without verifying the person.
    let mut weak = Authenticator::new();
    weak.user_verified = false;
    let options = b.post("/v1/auth/passkeys/options", json!({})).await.ok();
    b.post(
        "/v1/auth/passkeys",
        json!({"credential": weak.create(&options)}),
    )
    .await
    .err(401, "MFA_INVALID");

    let (mut c, token, _) = begin(&f, "a@example.com").await;
    let proof = |p: Value| json!({"mfa_token": token, "passkey": p});
    // Without a challenge.
    let made_up = json!({"publicKey": {"challenge": B64.encode([1; 32])}});
    c.post("/v1/auth/login/mfa", proof(a.get(&made_up)))
        .await
        .err(401, "MFA_EXPIRED");
    let options = c
        .post("/v1/auth/login/options", json!({"mfa_token": token}))
        .await
        .ok();
    let mut stranger = Authenticator::new();
    let mut phished = Authenticator { ..a };
    phished.origin = "https://localhost.evil.example";
    let mut imposter = Authenticator::new();
    imposter.id = phished.id;
    for bad in [
        phished.get(&made_up),
        phished.get(&options),
        stranger.get(&options),
        imposter.get(&options),
    ] {
        c.post("/v1/auth/login/mfa", proof(bad))
            .await
            .err(401, "MFA_INVALID");
    }
    let mut a = phished;
    a.origin = ORIGIN;
    a.user_verified = false;
    c.post("/v1/auth/login/mfa", proof(a.get(&options)))
        .await
        .err(401, "MFA_INVALID");
    a.user_verified = true;
    let good = proof(a.get(&options));
    c.post("/v1/auth/login/mfa", good.clone()).await.ok();
    f.client()
        .post("/v1/auth/login/mfa", good)
        .await
        .err(401, "MFA_EXPIRED");

    // A copied key shows up through its old counter.
    a.counter = 0;
    let (mut c, token, _) = begin(&f, "a@example.com").await;
    let options = c
        .post("/v1/auth/login/options", json!({"mfa_token": token}))
        .await
        .ok();
    c.post(
        "/v1/auth/login/mfa",
        json!({"mfa_token": token, "passkey": a.get(&options)}),
    )
    .await
    .err(401, "MFA_INVALID");
    assert!(f.audit_count("auth.mfa_failed").await >= 6);
    f.cleanup().await;
}

#[tokio::test]
async fn authenticator_app_codes_work_once() {
    let f = Fixture::ready().await;
    let user = f.user("a+b@example.com").await;
    let mut c = f.login_step_up("a+b@example.com").await;
    let setup = c.post("/v1/auth/totp", json!({})).await.ok();
    let url = setup["otpauth_url"].as_str().unwrap();
    assert!(
        url.starts_with("otpauth://totp/RustWa:a%2Bb%40example.com?secret="),
        "{url}"
    );
    // Not confirmed yet, so it is not a factor.
    f.login("a+b@example.com").await;
    c.post("/v1/auth/totp/confirm", json!({"code": "000000x"}))
        .await
        .err(401, "MFA_INVALID");
    // Starting again replaces the unconfirmed secret.
    let (secret, codes) = enrol_totp(&mut c).await;
    assert_ne!(setup["secret"], secret);
    assert_eq!(codes.as_array().unwrap().len(), 10);
    let d = c
        .post("/v1/auth/totp", json!({}))
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "totp_enabled");

    // Neither secret nor codes are readable in the database.
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT secret_encrypted FROM user_totp WHERE user_id = $1")
            .bind(user)
            .fetch_one(f.sql())
            .await
            .unwrap();
    let raw = Secret::try_from_base32(&secret).unwrap();
    assert!(!stored.windows(20).any(|w| w == raw.as_bytes()));

    let (mut c, token, methods) = begin(&f, "a+b@example.com").await;
    assert_eq!(methods, json!(["totp", "recovery_code"]));
    let body = |code: &str| json!({"mfa_token": token, "code": code});
    // The code that confirmed the enrolment is used up.
    let used = code(&secret, 0);
    let next = code(&secret, 1);
    c.post("/v1/auth/login/mfa", body(&used))
        .await
        .err(401, "MFA_INVALID");
    // Two parallel submissions of one valid code: one session.
    let mut twin = c.clone();
    let (x, y) = tokio::join!(
        c.post("/v1/auth/login/mfa", body(&next)),
        twin.post("/v1/auth/login/mfa", body(&next))
    );
    let mut statuses = [x.status.as_u16(), y.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 401], "{} {}", x.body, y.body);
    let (_, token, _) = begin(&f, "a+b@example.com").await;
    f.client()
        .post(
            "/v1/auth/login/mfa",
            json!({"mfa_token": token, "code": next}),
        )
        .await
        .err(401, "MFA_INVALID");
    f.cleanup().await;
}

#[tokio::test]
async fn confirmation_needs_password_and_code() {
    let f = Fixture::ready().await;
    let user = f.user("a@example.com").await;
    let mut c = f.login_step_up("a@example.com").await;
    let (secret, _) = enrol_totp(&mut c).await;
    let forget = "UPDATE user_totp SET last_used_step = NULL WHERE user_id = $1";
    f.exec(forget, user).await;
    let d = c
        .post("/v1/auth/step-up", json!({"password": PASSWORD}))
        .await
        .err(403, "MFA_REQUIRED");
    assert_eq!(d["methods"], json!(["totp", "recovery_code"]));
    c.post("/v1/auth/step-up", json!({"code": code(&secret, 0)}))
        .await
        .err(422, "VALIDATION_ERROR");
    c.post(
        "/v1/auth/step-up",
        json!({"password": "wrong", "code": code(&secret, 0)}),
    )
    .await
    .err(401, "INVALID_CREDENTIALS");
    c.post(
        "/v1/auth/step-up",
        json!({"password": PASSWORD, "code": "000", "recovery_code": "x"}),
    )
    .await
    .err(422, "VALIDATION_ERROR");
    c.post(
        "/v1/auth/step-up",
        json!({"password": PASSWORD, "code": code(&secret, 0)}),
    )
    .await
    .ok();
    c.delete("/v1/auth/totp").await.ok();
    c.delete("/v1/auth/totp").await.err(404, "NOT_FOUND");
    let status = c.get("/v1/auth/mfa").await.ok();
    assert_eq!(status["totp_enabled"], false);
    assert_eq!(status["recovery_codes_left"], 0);
    f.cleanup().await;
}

#[tokio::test]
async fn wrong_codes_are_throttled_but_passkeys_still_work() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut a = Authenticator::new();
    let mut c = f.login_step_up("a@example.com").await;
    enrol_passkey(&mut c, &mut a).await;
    let (secret, codes) = enrol_totp(&mut c).await;
    assert!(codes.is_null(), "the first codes stay valid");
    let (mut c, token, _) = begin(&f, "a@example.com").await;
    for _ in 0..5 {
        c.post(
            "/v1/auth/login/mfa",
            json!({"mfa_token": token, "recovery_code": "WRONG"}),
        )
        .await
        .err(401, "MFA_INVALID");
    }
    // Also for a new sign-in from elsewhere, and for the right code.
    let (mut c, token, _) = begin(&f, "a@example.com").await;
    c.ip = "198.51.100.9".into();
    c.post(
        "/v1/auth/login/mfa",
        json!({"mfa_token": token, "code": code(&secret, 1)}),
    )
    .await
    .err(429, "RATE_LIMITED");
    sign_in_with_passkey(&f, "a@example.com", &mut a).await;
    f.cleanup().await;
}

#[tokio::test]
async fn recovery_code_replaces_a_lost_passkey() {
    let f = Fixture::ready().await;
    let root = f.user("root@example.com").await;
    f.platform(root, "platform_owner").await;
    let mut c = f.login_password_only("root@example.com").await;
    // Platform administration stays closed until there is a passkey.
    c.get("/admin/v1/tenants")
        .await
        .err(403, "PASSKEY_REQUIRED");
    confirm_password(&mut c).await;
    let d = c
        .post("/v1/auth/totp", json!({}))
        .await
        .err(422, "CAPABILITY_NOT_SUPPORTED");
    assert_eq!(d["reason"], "platform_roles_need_a_passkey");
    let mut a = Authenticator::new();
    let added = enrol_passkey(&mut c, &mut a).await;
    c.get("/admin/v1/tenants").await.ok();
    let old_id = added["passkey"]["id"].as_str().unwrap().to_owned();
    let d = c
        .delete(&format!("/v1/auth/passkeys/{old_id}"))
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "last_passkey");

    let lost = added["recovery_codes"][0].as_str().unwrap();
    let sloppy = lost.to_lowercase().replace('-', " ");
    let (mut c, token, _) = begin(&f, "root@example.com").await;
    let body = json!({"mfa_token": token, "recovery_code": sloppy});
    let me = c.post("/v1/auth/login/mfa", body).await.ok();
    assert_eq!(me["session"]["mfa_method"], "recovery_code");
    let (mut again, token, _) = begin(&f, "root@example.com").await;
    again
        .post(
            "/v1/auth/login/mfa",
            json!({"mfa_token": token, "recovery_code": lost}),
        )
        .await
        .err(401, "MFA_INVALID");
    // Enough to replace the passkey, not to administer the platform.
    c.get("/admin/v1/tenants")
        .await
        .err(403, "PASSKEY_REQUIRED");
    confirm_password(&mut c).await;
    let mut b = Authenticator::new();
    enrol_passkey(&mut c, &mut b).await;
    c.get("/admin/v1/tenants").await.ok();
    c.delete(&format!("/v1/auth/passkeys/{old_id}")).await.ok();
    let status = c.get("/v1/auth/mfa").await.ok();
    assert_eq!(status["recovery_codes_left"], 9);

    let fresh = c.post("/v1/auth/recovery-codes", json!({})).await.ok();
    assert_eq!(fresh["recovery_codes"].as_array().unwrap().len(), 10);
    let (mut c, token, _) = begin(&f, "root@example.com").await;
    let stale = added["recovery_codes"][1].clone();
    c.post(
        "/v1/auth/login/mfa",
        json!({"mfa_token": token, "recovery_code": stale}),
    )
    .await
    .err(401, "MFA_INVALID");
    f.cleanup().await;
}

/// Somebody whose tenant role was fine with an app and who later joins the platform staff.
#[tokio::test]
async fn new_platform_staff_upgrade_from_the_app_to_a_passkey() {
    let f = Fixture::ready().await;
    let user = f.user("a@example.com").await;
    let mut c = f.login_step_up("a@example.com").await;
    let (secret, _) = enrol_totp(&mut c).await;
    f.platform(user, "platform_viewer").await;
    let (mut c, token, _) = begin(&f, "a@example.com").await;
    c.post(
        "/v1/auth/login/mfa",
        json!({"mfa_token": token, "code": code(&secret, 1)}),
    )
    .await
    .ok();
    c.get("/admin/v1/tenants")
        .await
        .err(403, "PASSKEY_REQUIRED");
    f.exec(
        "UPDATE user_totp SET last_used_step = NULL WHERE user_id = $1",
        user,
    )
    .await;
    c.post(
        "/v1/auth/step-up",
        json!({"password": PASSWORD, "code": code(&secret, 0)}),
    )
    .await
    .ok();
    let mut a = Authenticator::new();
    enrol_passkey(&mut c, &mut a).await;
    c.get("/admin/v1/tenants").await.ok();
    // From now on codes, which can be phished, are not accepted.
    let (_, _, methods) = begin(&f, "a@example.com").await;
    assert_eq!(methods, json!(["passkey", "recovery_code"]));
    f.cleanup().await;
}

#[tokio::test]
async fn password_change_cancels_pending_sign_ins() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut a = Authenticator::new();
    let mut owner = f.login_step_up("a@example.com").await;
    enrol_passkey(&mut owner, &mut a).await;
    let (mut thief, token, _) = begin(&f, "a@example.com").await;
    owner
        .post(
            "/v1/auth/password",
            json!({"current_password": PASSWORD, "new_password": "a perfectly fine phrase"}),
        )
        .await
        .ok();
    thief
        .post("/v1/auth/login/options", json!({"mfa_token": token}))
        .await
        .err(401, "MFA_EXPIRED");
    // Expiry has the same effect.
    let mut c = f.client();
    let data = c
        .post(
            "/v1/auth/login",
            json!({"email": "a@example.com", "password": "a perfectly fine phrase"}),
        )
        .await
        .ok();
    sqlx::query("UPDATE auth_challenges SET expires_at = now()")
        .execute(f.sql())
        .await
        .unwrap();
    c.post(
        "/v1/auth/login/options",
        json!({"mfa_token": data["mfa_token"]}),
    )
    .await
    .err(401, "MFA_EXPIRED");
    f.cleanup().await;
}

#[tokio::test]
async fn operator_reset_restores_password_sign_in() {
    let f = Fixture::ready().await;
    f.user("a@example.com").await;
    let mut a = Authenticator::new();
    let mut c = f.login_step_up("a@example.com").await;
    enrol_passkey(&mut c, &mut a).await;
    let service = AuthService::new(f.state.pool().clone());
    assert!(
        service
            .operator_reset_mfa("nobody@example.com")
            .await
            .is_err()
    );
    service.operator_reset_mfa(" A@example.com ").await.unwrap();
    c.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    f.login("a@example.com").await;
    assert_eq!(f.audit_count("auth.mfa_reset_by_operator").await, 1);
    f.cleanup().await;
}

#[tokio::test]
async fn tenant_can_require_a_second_factor() {
    let f = Fixture::ready().await;
    let t = f.tenant("alpha").await;
    f.member(t, "owner@example.com", "owner").await;
    f.member(t, "admin@example.com", "admin").await;
    let mut owner = f.login_step_up("owner@example.com").await;
    let mut admin = f.login_step_up("admin@example.com").await;
    let key = owner
        .post(
            "/v1/api-keys",
            json!({"name": "k", "permissions": ["audit.read"]}),
        )
        .await
        .ok()["secret"]
        .as_str()
        .unwrap()
        .to_owned();
    let on = json!({"require_2fa": true});
    let d = owner
        .patch("/v1/security/settings", on.clone())
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "own_second_factor_missing");
    enrol_totp(&mut owner).await;
    let s = owner.patch("/v1/security/settings", on).await.ok();
    assert_eq!(s["require_2fa"], true);

    admin
        .get("/v1/users")
        .await
        .err(403, "MFA_ENROLLMENT_REQUIRED");
    assert_eq!(
        admin.get("/v1/auth/me").await.ok()["tenant"]["require_2fa"],
        true
    );
    f.client().bearer(&key).get("/v1/audit-logs").await.ok();
    enrol_totp(&mut admin).await;
    admin.get("/v1/users").await.ok();
    f.cleanup().await;
}

#[tokio::test]
async fn security_settings_are_validated_and_isolated() {
    let f = Fixture::ready().await;
    let (t, u) = (f.tenant("alpha").await, f.tenant("beta").await);
    f.member(t, "owner@example.com", "owner").await;
    f.member(u, "other@example.com", "owner").await;
    let mut c = f.login_step_up("owner@example.com").await;
    let uri = "/v1/security/settings";
    for bad in [
        json!({"idle_timeout_minutes": 4}),
        json!({"max_session_hours": 721}),
        json!({"ip_allowlist": ["nonsense"]}),
        json!({"require_2fa": "yes"}),
    ] {
        c.patch(uri, bad).await.err(422, "VALIDATION_ERROR");
    }
    let d = c
        .patch(uri, json!({"ip_allowlist": ["198.51.100.0/24"]}))
        .await
        .err(409, "CONFLICT");
    assert_eq!(d["reason"], "own_address_not_included");
    let all = json!({
        "idle_timeout_minutes": 30, "max_session_hours": 12,
        "ip_allowlist": ["203.0.113.10", "198.51.100.7/24"]
    });
    let s = c.patch(uri, all).await.ok();
    assert_eq!(
        s["ip_allowlist"],
        json!(["203.0.113.10/32", "198.51.100.0/24"])
    );
    // A missing field stays, an explicit null removes the limit.
    let s = c
        .patch(uri, json!({"idle_timeout_minutes": null}))
        .await
        .ok();
    assert!(s["idle_timeout_minutes"].is_null());
    assert_eq!(s["max_session_hours"], 12);
    assert_eq!(c.get(uri).await.ok(), s);
    assert_eq!(f.audit_count("security.settings_changed").await, 2);
    c.patch(uri, json!({})).await.ok();
    assert_eq!(f.audit_count("security.settings_changed").await, 2);

    let other = f.login("other@example.com").await.get(uri).await.ok();
    assert!(other["max_session_hours"].is_null());
    assert_eq!(other["ip_allowlist"], json!([]));

    sqlx::query("UPDATE user_sessions SET created_at = now() - interval '13 hours'")
        .execute(f.sql())
        .await
        .unwrap();
    c.get("/v1/users").await.err(401, "SESSION_EXPIRED");
    f.cleanup().await;
}

#[tokio::test]
async fn platform_sessions_end_after_eight_hours() {
    let f = Fixture::ready().await;
    let root = f.user("root@example.com").await;
    f.platform(root, "platform_owner").await;
    f.user("a@example.com").await;
    let mut root = f.login("root@example.com").await;
    let mut a = f.login("a@example.com").await;
    sqlx::query("UPDATE user_sessions SET created_at = now() - interval '481 minutes'")
        .execute(f.sql())
        .await
        .unwrap();
    root.get("/v1/auth/me").await.err(401, "SESSION_EXPIRED");
    root.post("/v1/auth/refresh", json!({}))
        .await
        .err(401, "SESSION_EXPIRED");
    a.get("/v1/auth/me").await.ok();
    f.cleanup().await;
}

/// With a separate admin address, passkeys work there too, and nowhere else.
#[tokio::test]
async fn passkeys_are_accepted_at_the_admin_address() {
    let f = Fixture::with_config(rustwa_config::Config {
        // Development accepts every port, which would prove nothing.
        env: rustwa_config::Environment::Production,
        public_url: Some(ORIGIN.into()),
        admin_bind: Some("127.0.0.1:8081".into()),
        admin_url: Some("http://localhost:8081".into()),
        ..Default::default()
    })
    .await;
    f.finish_setup().await;
    f.user("a@example.com").await;
    let mut c = f.login_step_up("a@example.com").await;
    let mut a = Authenticator::new();
    enrol_passkey(&mut c, &mut a).await;
    sign_in_with_passkey(&f, "a@example.com", &mut a).await;
    a.origin = "http://localhost:8081";
    sign_in_with_passkey(&f, "a@example.com", &mut a).await;

    a.origin = "http://localhost:8082";
    let (mut c, token, _) = begin(&f, "a@example.com").await;
    let options = c
        .post("/v1/auth/login/options", json!({"mfa_token": token}))
        .await
        .ok();
    c.post(
        "/v1/auth/login/mfa",
        json!({"mfa_token": token, "passkey": a.get(&options)}),
    )
    .await
    .err(401, "MFA_INVALID");
    f.cleanup().await;
}
