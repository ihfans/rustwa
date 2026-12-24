//! Provider accounts and sessions against PostgreSQL, under the unprivileged application role.

use base64::Engine as _;
use rustwa_core::{Error, ErrorCode, SecretBytes, new_uuid};
use rustwa_crypto::{FileKms, MasterKey};
use rustwa_provider::ProviderType;
use rustwa_session::accounts::{self, AccountStatus, NewAccount, ProviderAccount};
use rustwa_session::sessions::{self, NewSession, Session, SessionStatus};
use rustwa_storage::PgPool;
use rustwa_storage::encryption_keys::{self, PURPOSE_DATA};
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{
    PlatformAccess, TenantAccess, TenantContext, TenantTx, platform_tx, tenant_tx,
};
use uuid::Uuid;

const SECRET: &[u8] = b"EAAG-very-secret-token";

struct World {
    db: TestDb,
    app: PgPool,
    kms: FileKms,
    a: TenantContext,
    b: TenantContext,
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
    TenantAccess::for_member(&mut tx, user, tenant)
        .await
        .unwrap()
        .unwrap()
        .context()
        .clone()
}

async fn world() -> World {
    let db = TestDb::new().await;
    let app = db.app_pool().await;
    let encoded = base64::engine::general_purpose::STANDARD.encode([7; 32]);
    World {
        kms: FileKms::new(&MasterKey::from_base64(encoded.as_bytes()).unwrap()),
        a: tenant(&db, &app, "a").await,
        b: tenant(&db, &app, "b").await,
        db,
        app,
    }
}

impl World {
    async fn tx(&self, ctx: &TenantContext) -> TenantTx {
        tenant_tx(&self.app, ctx).await.unwrap()
    }

    /// Account with credentials, and a session with a reference.
    async fn seed(&self, ctx: &TenantContext) -> (ProviderAccount, Session) {
        let mut tx = self.tx(ctx).await;
        let secret = SecretBytes::new(SECRET);
        let account = accounts::create(&mut tx, &self.kms, &new_account(Some(&secret)))
            .await
            .unwrap();
        let session = sessions::create(&mut tx, &new_session(account.id))
            .await
            .unwrap();
        sessions::replace_reference(&mut tx, &self.kms, session.id, Some(&secret))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (account, session)
    }

    async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

fn new_account(credentials: Option<&SecretBytes>) -> NewAccount<'_> {
    NewAccount {
        provider_type: ProviderType::Sandbox,
        external_account_id: None,
        metadata: serde_json::json!({ "label": "test" }),
        credentials,
    }
}

fn new_session(provider_account_id: Uuid) -> NewSession<'static> {
    NewSession {
        provider_account_id,
        name: "Support",
        phone_number: None,
    }
}

#[track_caller]
fn expect_code<T: std::fmt::Debug>(result: Result<T, Error>, code: ErrorCode) {
    assert_eq!(result.unwrap_err().code(), code);
}

fn sql_state(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> String {
    let err = result.expect_err("must be refused");
    err.as_database_error()
        .unwrap()
        .code()
        .unwrap()
        .into_owned()
}

#[tokio::test]
async fn accounts_and_sessions_through_their_life() {
    let w = world().await;
    let (account, session) = w.seed(&w.a).await;
    assert!(account.has_credentials);
    assert_eq!(account.status, AccountStatus::Active);
    assert_eq!(session.status, SessionStatus::Created);
    assert_eq!(session.provider_type, ProviderType::Sandbox);

    let mut tx = w.tx(&w.a).await;
    let loaded = accounts::load_credentials(&mut tx, &w.kms, account.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.expose(), SECRET);

    let newer = SecretBytes::new(*b"newer");
    accounts::replace_credentials(&mut tx, &w.kms, account.id, Some(&newer))
        .await
        .unwrap();
    let loaded = accounts::load_credentials(&mut tx, &w.kms, account.id).await;
    assert_eq!(loaded.unwrap().unwrap().expose(), b"newer");
    accounts::replace_credentials(&mut tx, &w.kms, account.id, None)
        .await
        .unwrap();
    let loaded = accounts::load_credentials(&mut tx, &w.kms, account.id).await;
    assert!(loaded.unwrap().is_none());

    accounts::update_status(&mut tx, account.id, AccountStatus::Disabled)
        .await
        .unwrap();
    let account = accounts::get(&mut tx, account.id).await.unwrap();
    assert_eq!(account.status, AccountStatus::Disabled);
    assert!(!account.has_credentials);

    // Every state the code knows is accepted by the database, and every change is an event.
    use SessionStatus as S;
    let path = [
        (S::Initializing, "session.status_changed"),
        (S::WaitingForPairing, "session.status_changed"),
        (S::Connecting, "session.status_changed"),
        (S::Connected, "session.connected"),
        (S::Degraded, "session.status_changed"),
        (S::Reconnecting, "session.reconnecting"),
        (S::Disconnected, "session.disconnected"),
        (S::AuthenticationRequired, "session.status_changed"),
        (S::Initializing, "session.status_changed"),
        (S::Failed, "session.status_changed"),
        (S::Initializing, "session.status_changed"),
        (S::Stopping, "session.status_changed"),
        (S::BannedOrLoggedOut, "session.logged_out"),
        (S::Stopped, "session.disconnected"),
    ];
    for (status, _) in path {
        assert!(
            sessions::transition(&mut tx, session.id, status)
                .await
                .unwrap()
        );
        assert!(
            !sessions::transition(&mut tx, session.id, status)
                .await
                .unwrap()
        );
        let now = sessions::get(&mut tx, session.id).await.unwrap();
        assert_eq!(now.status, status);
    }
    let now = sessions::get(&mut tx, session.id).await.unwrap();
    assert!(now.last_connected_at.is_some() && now.last_disconnected_at.is_some());
    expect_code(
        sessions::transition(&mut tx, session.id, S::Connected).await,
        ErrorCode::Conflict,
    );
    let events = rustwa_events::list_for_session(&mut tx, session.id, 0, 100)
        .await
        .unwrap();
    let types: Vec<_> = events.iter().map(|e| e.event_type.as_str()).collect();
    let expected: Vec<_> = std::iter::once("session.created")
        .chain(path.iter().map(|(_, event)| *event))
        .collect();
    assert_eq!(types, expected);
    assert_eq!(
        events[1].payload,
        serde_json::json!({ "from": "CREATED", "to": "INITIALIZING" })
    );
    assert_eq!(SessionStatus::ALL.len(), 13);
    for status in SessionStatus::ALL {
        sqlx::query("UPDATE sessions SET status = $1")
            .bind(status.as_str())
            .execute(&mut *tx)
            .await
            .unwrap();
    }

    expect_code(
        accounts::delete(&mut tx, account.id).await,
        ErrorCode::Conflict,
    );
    sqlx::query(
        "UPDATE sessions SET lease_owner = 'w1', lease_expires_at = now() + interval '1 minute'",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    expect_code(
        sessions::delete(&mut tx, session.id).await,
        ErrorCode::Conflict,
    );
    sqlx::query("UPDATE sessions SET lease_expires_at = now() - interval '1 second'")
        .execute(&mut *tx)
        .await
        .unwrap();
    sessions::delete(&mut tx, session.id).await.unwrap();
    expect_code(
        sessions::get(&mut tx, session.id).await,
        ErrorCode::NotFound,
    );
    expect_code(
        sessions::delete(&mut tx, session.id).await,
        ErrorCode::NotFound,
    );
    accounts::delete(&mut tx, account.id).await.unwrap();
    expect_code(
        accounts::get(&mut tx, account.id).await,
        ErrorCode::NotFound,
    );
    expect_code(
        sessions::create(&mut tx, &new_session(account.id)).await,
        ErrorCode::NotFound,
    );
    let leftovers: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM provider_accounts WHERE encrypted_credentials IS NOT NULL)
              + (SELECT count(*) FROM sessions WHERE encrypted_session_reference IS NOT NULL)",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(leftovers, 0);
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn lists_are_paged_and_input_is_checked() {
    let w = world().await;
    let mut tx = w.tx(&w.a).await;
    let mut ids = Vec::new();
    let account = accounts::create(&mut tx, &w.kms, &new_account(None))
        .await
        .unwrap();
    for _ in 0..3 {
        let session = sessions::create(&mut tx, &new_session(account.id)).await;
        ids.insert(0, session.unwrap().id);
    }
    let first = sessions::list(&mut tx, 2, None).await.unwrap();
    let rest = sessions::list(&mut tx, 2, first.next).await.unwrap();
    assert!(rest.next.is_none());
    let seen: Vec<_> = first
        .items
        .iter()
        .chain(&rest.items)
        .map(|s| s.id)
        .collect();
    assert_eq!(seen, ids);
    assert_eq!(
        accounts::list(&mut tx, 10, None).await.unwrap().items.len(),
        1
    );

    let mut named = new_account(None);
    named.external_account_id = Some("waba-1");
    accounts::create(&mut tx, &w.kms, &named).await.unwrap();
    let mut listed = new_account(None);
    listed.metadata = serde_json::json!([]);
    expect_code(
        accounts::create(&mut tx, &w.kms, &listed).await,
        ErrorCode::ValidationError,
    );
    for name in ["", "  ", "a\nb"] {
        let mut new = new_session(account.id);
        new.name = name;
        expect_code(
            sessions::create(&mut tx, &new).await,
            ErrorCode::ValidationError,
        );
    }
    let empty = SecretBytes::new([]);
    expect_code(
        accounts::replace_credentials(&mut tx, &w.kms, account.id, Some(&empty)).await,
        ErrorCode::ValidationError,
    );
    // Last: a constraint violation ends the transaction.
    expect_code(
        accounts::create(&mut tx, &w.kms, &named).await,
        ErrorCode::Conflict,
    );
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn tenants_are_isolated() {
    let w = world().await;
    let (account_b, session_b) = w.seed(&w.b).await;
    let mut tx = w.tx(&w.a).await;
    let secret = SecretBytes::new(SECRET);
    let not_found = ErrorCode::NotFound;

    expect_code(accounts::get(&mut tx, account_b.id).await, not_found);
    expect_code(sessions::get(&mut tx, session_b.id).await, not_found);
    assert!(
        accounts::list(&mut tx, 10, None)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    assert!(
        sessions::list(&mut tx, 10, None)
            .await
            .unwrap()
            .items
            .is_empty()
    );
    expect_code(
        accounts::load_credentials(&mut tx, &w.kms, account_b.id).await,
        not_found,
    );
    expect_code(
        sessions::load_reference(&mut tx, &w.kms, session_b.id).await,
        not_found,
    );
    expect_code(
        accounts::replace_credentials(&mut tx, &w.kms, account_b.id, Some(&secret)).await,
        not_found,
    );
    expect_code(
        accounts::update_status(&mut tx, account_b.id, AccountStatus::Disabled).await,
        not_found,
    );
    expect_code(
        sessions::transition(&mut tx, session_b.id, SessionStatus::Failed).await,
        not_found,
    );
    expect_code(accounts::delete(&mut tx, account_b.id).await, not_found);
    expect_code(sessions::delete(&mut tx, session_b.id).await, not_found);
    expect_code(
        sessions::create(&mut tx, &new_session(account_b.id)).await,
        not_found,
    );

    // Row-level security alone, without the filters of the repository.
    for table in ["provider_accounts", "sessions", "events"] {
        for sql in [
            format!("UPDATE {table} SET tenant_id = tenant_id"),
            format!("DELETE FROM {table}"),
        ] {
            let done = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&mut *tx)
                .await
                .unwrap();
            assert_eq!(done.rows_affected(), 0, "{sql}");
        }
    }
    let insert = sqlx::query(
        "INSERT INTO provider_accounts (id, tenant_id, provider_type) VALUES ($1, $2, 'sandbox')",
    )
    .bind(new_uuid())
    .bind(w.b.tenant_id())
    .execute(&mut *tx)
    .await;
    assert_eq!(sql_state(insert), "42501");
    drop(tx);
    w.cleanup().await;
}

/// Constraints hold even for a role that bypasses row-level security.
#[tokio::test]
async fn constraints_reject_inconsistent_rows() {
    let w = world().await;
    let (account_a, session_a) = w.seed(&w.a).await;
    let (account_b, _) = w.seed(&w.b).await;
    let insert = |account: Uuid, provider: &'static str| {
        sqlx::query(
            "INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name)
             VALUES ($1, $2, $3, $4, 'x')",
        )
        .bind(new_uuid())
        .bind(w.a.tenant_id())
        .bind(account)
        .bind(provider)
        .execute(w.db.pool())
    };
    insert(account_a.id, "sandbox").await.unwrap();
    // Account of another tenant, then the right account with another provider.
    assert_eq!(sql_state(insert(account_b.id, "sandbox").await), "23503");
    assert_eq!(
        sql_state(insert(account_a.id, "cloud_official").await),
        "23503"
    );

    // Data key of another tenant.
    let foreign_key = sqlx::query(
        "UPDATE provider_accounts SET credentials_key_id =
             (SELECT credentials_key_id FROM provider_accounts WHERE id = $2)
         WHERE id = $1",
    )
    .bind(account_a.id)
    .bind(account_b.id)
    .execute(w.db.pool())
    .await;
    assert_eq!(sql_state(foreign_key), "23503");

    for change in [
        "status = 'connected'",
        "status = 'UNKNOWN'",
        "lease_owner = 'w1'",
        "desired_state = 'paused'",
        "pairing_method = 'code'",
        "encrypted_pairing = 'x'",
        "phone_number = '0812'",
        "session_reference_key_id = NULL",
        "deleted_at = now()",
    ] {
        let result = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE sessions SET {change} WHERE id = $1"
        )))
        .bind(session_a.id)
        .execute(w.db.pool())
        .await;
        assert_eq!(sql_state(result), "23514", "{change}");
    }
    w.cleanup().await;
}

#[tokio::test]
async fn moved_ciphertext_does_not_decrypt() {
    let w = world().await;
    let (from, session) = w.seed(&w.a).await;
    let (other, other_session) = w.seed(&w.a).await;
    let (foreign, _) = w.seed(&w.b).await;

    // Another row of the same tenant, encrypted with the same key.
    for (table, column, from, to) in [
        (
            "provider_accounts",
            "encrypted_credentials",
            from.id,
            other.id,
        ),
        (
            "sessions",
            "encrypted_session_reference",
            session.id,
            other_session.id,
        ),
    ] {
        copy(&w, table, column, (table, column, from), to).await;
    }
    let mut tx = w.tx(&w.a).await;
    let moved = accounts::load_credentials(&mut tx, &w.kms, other.id).await;
    expect_decryption_failure(moved);
    let moved = sessions::load_reference(&mut tx, &w.kms, other_session.id).await;
    expect_decryption_failure(moved);
    let original = accounts::load_credentials(&mut tx, &w.kms, from.id).await;
    assert_eq!(original.unwrap().unwrap().expose(), SECRET);
    drop(tx);

    // Another table and column.
    let source = ("provider_accounts", "encrypted_credentials", from.id);
    copy(
        &w,
        "sessions",
        "encrypted_session_reference",
        source,
        other_session.id,
    )
    .await;
    let mut tx = w.tx(&w.a).await;
    let moved = sessions::load_reference(&mut tx, &w.kms, other_session.id).await;
    expect_decryption_failure(moved);
    drop(tx);

    // Another tenant: its transaction cannot even see the key.
    copy(
        &w,
        "provider_accounts",
        "encrypted_credentials",
        source,
        foreign.id,
    )
    .await;
    let mut tx = w.tx(&w.b).await;
    let moved = accounts::load_credentials(&mut tx, &w.kms, foreign.id).await;
    expect_code(moved, ErrorCode::InternalError);
    drop(tx);
    w.cleanup().await;
}

/// Copy only the ciphertext, as somebody with full access to the database could.
async fn copy(w: &World, table: &str, column: &str, from: (&str, &str, Uuid), to: Uuid) {
    let (from_table, from_column, from_id) = from;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET {column} = (SELECT {from_column} FROM {from_table} WHERE id = $1)
         WHERE id = $2"
    )))
    .bind(from_id)
    .bind(to)
    .execute(w.db.pool())
    .await
    .unwrap();
}

#[track_caller]
fn expect_decryption_failure(result: Result<Option<SecretBytes>, Error>) {
    let err = result.unwrap_err();
    assert_eq!(err.code(), ErrorCode::InternalError);
    assert!(err.to_string().contains("decryption failed"), "{err}");
}

#[tokio::test]
async fn stored_secrets_are_encrypted_and_survive_key_rotation() {
    let w = world().await;
    let (account, session) = w.seed(&w.a).await;
    let (ciphertext, key_id): (Vec<u8>, Uuid) = sqlx::query_as(
        "SELECT encrypted_credentials, credentials_key_id FROM provider_accounts WHERE id = $1",
    )
    .bind(account.id)
    .fetch_one(w.db.pool())
    .await
    .unwrap();
    assert!(
        !ciphertext
            .windows(4)
            .any(|part| SECRET.windows(4).any(|s| s == part))
    );
    assert_eq!(ciphertext[0], rustwa_crypto::FORMAT_V1);
    assert_eq!(rustwa_crypto::key_id_of(&ciphertext).unwrap(), key_id);

    let mut tx = w.tx(&w.a).await;
    let tenant_id = Some(w.a.tenant_id());
    let key = encryption_keys::rotate(&mut tx, &w.kms, tenant_id, PURPOSE_DATA)
        .await
        .unwrap();
    let old = accounts::load_credentials(&mut tx, &w.kms, account.id).await;
    let old = old.unwrap().unwrap();
    assert_eq!(old.expose(), SECRET);
    accounts::replace_credentials(&mut tx, &w.kms, account.id, Some(&old))
        .await
        .unwrap();
    let key_id: Uuid = sqlx::query_scalar("SELECT credentials_key_id FROM provider_accounts")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(key_id, key.id());

    let account = accounts::get(&mut tx, account.id).await.unwrap();
    let session = sessions::get(&mut tx, session.id).await.unwrap();
    let new = new_account(Some(&old));
    let debug = format!("{account:?} {session:?} {new:?} {old:?}");
    assert!(!debug.contains("very-secret") && !debug.contains("69, 65, 65, 71"));
    drop(tx);
    w.cleanup().await;
}
