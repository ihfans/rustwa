//! Row-level security, tested at the SQL level under a role without superuser or `BYPASSRLS`.
//!
//! The tables come from the catalog, so a new table with a `tenant_id` column is covered
//! automatically: it fails here until it has RLS and a seed row below.

use rustwa_core::{ErrorCode, new_uuid};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::{APP_ROLE, TestDb};
use rustwa_tenancy::{
    PlatformAccess, TenantAccess, TenantContext, TenantRole, members, platform_tx, tenant_tx,
    user_tx,
};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

/// Tables without RLS, each for a reason.
const WITHOUT_RLS: &[&str] = &[
    "_sqlx_migrations",  // schema history
    "audit_chain_heads", // counters and hashes; appends happen without a context
    "instance_setup",    // singleton, token hashes only
    "login_throttles",   // hashes only, needed before anyone is identified
];

/// Tables that a connection without any context may read: the job worker is cross-tenant.
const VISIBLE_WITHOUT_CONTEXT: &[&str] = &["jobs"];

/// One row for tenant $1 and user $2 with primary key $3.
fn seed_sql(table: &str) -> &'static str {
    match table {
        "tenant_memberships" => {
            "INSERT INTO tenant_memberships (id, tenant_id, user_id, role)
             VALUES ($3, $1, $2, 'owner')"
        }
        "user_sessions" => {
            "INSERT INTO user_sessions (id, tenant_id, user_id, access_hash, access_expires_at,
                                        refresh_hash, csrf_hash, expires_at, absolute_expires_at)
             SELECT $3, $1, $2, h, now() + interval '1 hour', h, h, now() + interval '1 hour',
                    now() + interval '1 hour'
             FROM (SELECT sha256($3::text::bytea) AS h) x"
        }
        "api_keys" => {
            "INSERT INTO api_keys (id, tenant_id, created_by, name, key_hash, key_prefix, permissions)
             VALUES ($3, $1, $2, 'k', sha256($3::text::bytea), 'rwk_live_x', '{message.send}')"
        }
        "tenant_invitations" => {
            "INSERT INTO tenant_invitations (id, tenant_id, invited_by, email, role, locale, expires_at)
             VALUES ($3, $1, $2, 'x@example.com', 'viewer', 'en', now() + interval '1 day')"
        }
        "security_settings" => {
            "INSERT INTO security_settings (tenant_id)
             SELECT $1 WHERE $2::uuid IS NOT NULL AND $3::uuid IS NOT NULL"
        }
        "jobs" => {
            "INSERT INTO jobs (id, tenant_id, queue, kind)
             SELECT $3, $1, 'default', 'test' WHERE $2::uuid IS NOT NULL"
        }
        "encryption_keys" => {
            "INSERT INTO encryption_keys (id, scope, tenant_id, purpose, version, algorithm,
                                          kms_provider, kms_key_ref, wrapped_dek)
             SELECT $3, 'tenant', $1, 'test', 1, 'test', 'file', 'ref',
                    sha256('x'::bytea) WHERE $2::uuid IS NOT NULL"
        }
        "audit_logs" => {
            "INSERT INTO audit_logs (id, tenant_id, actor_type, actor_id, action, chain_seq,
                                     prev_hash, entry_hash)
             SELECT $3, $1, 'user', $2::text, 'test', 1, h, h
             FROM (SELECT sha256('x'::bytea) AS h) x"
        }
        "provider_accounts" => {
            "INSERT INTO provider_accounts (id, tenant_id, provider_type)
             SELECT $3, $1, 'sandbox' WHERE $2::uuid IS NOT NULL"
        }
        "sessions" => {
            "INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name)
             SELECT $3, $1, id, provider_type, 's' FROM provider_accounts
             WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "events" => {
            "INSERT INTO events (id, tenant_id, event_type)
             SELECT $3, $1, 'session.created' WHERE $2::uuid IS NOT NULL"
        }
        "event_retention_marks" => {
            "INSERT INTO event_retention_marks (tenant_id, scope_id, purged_seq)
             SELECT $1, $3, 1 WHERE $2::uuid IS NOT NULL"
        }
        "conversations" => {
            "INSERT INTO conversations (id, tenant_id, session_id, kind, address, last_message_id,
                                        last_message_at)
             SELECT $3, $1, id, 'group', 'g', $3, now() FROM sessions
             WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "messages" => {
            "INSERT INTO messages (id, tenant_id, session_id, conversation_id, direction,
                                   message_type, payload, status, next_attempt_at, ttl_seconds,
                                   expires_at)
             SELECT $3, $1, session_id, id, 'outbound', 'text', '{}', 'QUEUED', now(), 60, now()
             FROM conversations WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "message_attempts" => {
            "INSERT INTO message_attempts (id, tenant_id, message_id, attempt_number, status)
             SELECT $3, $1, id, 1, 'PROCESSING' FROM messages
             WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "media_files" => {
            "INSERT INTO media_files (id, tenant_id, origin, kind, mime_type, size_bytes, sha256)
             SELECT $3, $1, 'upload', 'image', 'image/png', 1, sha256('x'::bytea)
             WHERE $2::uuid IS NOT NULL"
        }
        "idempotency_keys" => {
            "INSERT INTO idempotency_keys (id, tenant_id, key, request_hash, expires_at)
             SELECT $3, $1, 'k', sha256('x'::bytea), now() WHERE $2::uuid IS NOT NULL"
        }
        "webhooks" => {
            "INSERT INTO webhooks (id, tenant_id, url, events, encrypted_secret, secret_key_id,
                                   secret_hint)
             SELECT $3, $1, 'https://example.com/', '{*}', 'x', id, 'abcd' FROM encryption_keys
             WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "webhook_deliveries" => {
            "INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, event_id, next_attempt_at)
             SELECT $3, $1, w.id, e.id, now() FROM webhooks w JOIN events e USING (tenant_id)
             WHERE tenant_id = $1 AND $2::uuid IS NOT NULL"
        }
        "notification_channels" => {
            "INSERT INTO notification_channels (id, tenant_id, name, channel_type, events, address,
                                                destination, created_by)
             VALUES ($3, $1, 'c', 'email', '{webhook.disabled}', 'x@example.com', 'x', $2)"
        }
        "notifications" => {
            "INSERT INTO notifications (id, tenant_id, event_type, subject)
             SELECT $3, $1, 'webhook.disabled', 'x' WHERE $2::uuid IS NOT NULL"
        }
        "notification_reads" => {
            "INSERT INTO notification_reads (tenant_id, user_id, read_up_to) VALUES ($1, $2, $3)"
        }
        "session_incidents" => {
            "INSERT INTO session_incidents (session_id, tenant_id, down_since)
             SELECT $3, $1, now() WHERE $2::uuid IS NOT NULL"
        }
        other => panic!(
            "table {other} has tenant_id but no seed row here; add one so its isolation is tested"
        ),
    }
}

struct World {
    db: TestDb,
    app: PgPool,
    a: Uuid,
    b: Uuid,
    user_a: Uuid,
    user_b: Uuid,
    tables: Vec<String>,
}

async fn world() -> World {
    let db = TestDb::new().await;
    let app = db.app_pool().await;
    let mut tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_class c
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
         WHERE c.relnamespace = $1::text::regnamespace AND c.relkind IN ('r', 'p')
         ORDER BY 1",
    )
    .bind(db.schema())
    .fetch_all(db.pool())
    .await
    .unwrap();
    assert!(tables.len() >= 7, "{tables:?}");
    // Rows of these refer to the ones before.
    let last = [
        "conversations",
        "messages",
        "message_attempts",
        "webhooks",
        "webhook_deliveries",
    ];
    tables.sort_by_key(|t| last.iter().position(|l| l == t).map_or(0, |i| i + 1));
    let mut ids = Vec::new();
    for name in ["a", "b"] {
        let (tenant, user) = (new_uuid(), new_uuid());
        sqlx::query(
            "INSERT INTO tenants (id, plan_id, name, slug)
             VALUES ($1, (SELECT id FROM plans WHERE is_default), $2, $2)",
        )
        .bind(tenant)
        .bind(name)
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, name, password_hash)
             VALUES ($1, $2 || '@example.com', $2, '$argon2id$x')",
        )
        .bind(user)
        .bind(name)
        .execute(db.pool())
        .await
        .unwrap();
        for table in &tables {
            sqlx::query(seed_sql(table))
                .bind(tenant)
                .bind(user)
                .bind(new_uuid())
                .execute(db.pool())
                .await
                .unwrap_or_else(|e| panic!("seed {table}: {e}"));
        }
        ids.push((tenant, user));
    }
    let [(a, user_a), (b, user_b)] = ids[..] else {
        unreachable!()
    };
    World {
        db,
        app,
        a,
        b,
        user_a,
        user_b,
        tables,
    }
}

impl World {
    async fn context(&self, user: Uuid, tenant: Uuid) -> TenantContext {
        let mut tx = platform_tx(&self.app, PlatformAccess::SessionResolution)
            .await
            .unwrap();
        TenantAccess::for_member(&mut tx, user, tenant)
            .await
            .unwrap()
            .expect("member")
            .context()
            .clone()
    }

    async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

async fn count(conn: &mut sqlx::PgConnection, sql: String) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(sql.clone()))
        .fetch_one(conn)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

fn is_denied(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .and_then(|e| e.code())
        .is_some_and(|c| c == "42501")
}

#[tokio::test]
async fn every_table_has_forced_rls_or_a_documented_reason() {
    let w = world().await;
    let rows: Vec<(String, bool, i64)> = sqlx::query_as(
        "SELECT c.relname::text, c.relrowsecurity AND c.relforcerowsecurity,
                (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
         FROM pg_class c
         WHERE c.relnamespace = $1::text::regnamespace AND c.relkind IN ('r', 'p')",
    )
    .bind(w.db.schema())
    .fetch_all(w.db.pool())
    .await
    .unwrap();
    for (table, forced, policies) in rows {
        if WITHOUT_RLS.contains(&table.as_str()) {
            assert!(!w.tables.contains(&table), "{table} has tenant_id");
            continue;
        }
        assert!(
            forced && policies > 0,
            "{table} lacks forced RLS or a policy"
        );
    }
    // The tests below mean something only if the role is really unprivileged.
    let (role, privileged): (String, bool) = sqlx::query_as(
        "SELECT current_user::text, rolsuper OR rolbypassrls FROM pg_roles
         WHERE rolname = current_user",
    )
    .fetch_one(&w.app)
    .await
    .unwrap();
    assert_eq!((role.as_str(), privileged), (APP_ROLE, false));
    w.cleanup().await;
}

#[tokio::test]
async fn without_context_nothing_is_visible() {
    let w = world().await;
    let mut conn = w.app.acquire().await.unwrap();
    let extra = [
        "tenants",
        "users",
        "platform_memberships",
        "resellers",
        "user_session_rotated_tokens",
    ];
    // The second round runs on a connection where the settings were used before and are now ''.
    for round in 0..2 {
        for table in w.tables.iter().map(String::as_str).chain(extra) {
            let visible = count(&mut conn, format!("SELECT count(*) FROM {table}")).await;
            let expected = if VISIBLE_WITHOUT_CONTEXT.contains(&table) {
                2
            } else {
                0
            };
            assert_eq!(visible, expected, "{table} in round {round}");
        }
        sqlx::raw_sql(
            "BEGIN; SELECT set_config('app.tenant_id', gen_random_uuid()::text, true),
                    set_config('app.user_id', gen_random_uuid()::text, true),
                    set_config('app.api_key_hash', 'ab', true),
                    set_config('app.platform', 'on', true); COMMIT",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    drop(conn);
    w.cleanup().await;
}

#[tokio::test]
async fn a_tenant_cannot_read_or_write_another() {
    let w = world().await;
    let ctx = w.context(w.user_a, w.a).await;
    let (a, b) = (w.a, w.b);
    for table in &w.tables {
        let mut tx = tenant_tx(&w.app, &ctx).await.unwrap();
        let own = count(
            &mut tx,
            format!("SELECT count(*) FROM {table} WHERE tenant_id = '{a}'"),
        )
        .await;
        // Login sessions belong to people and stay hidden even from their own tenant.
        assert_eq!(own, i64::from(table != "user_sessions"), "{table}: own row");
        let total = count(&mut tx, format!("SELECT count(*) FROM {table}")).await;
        assert_eq!(total, own, "{table}: foreign rows visible");
        drop(tx);

        for sql in [
            format!("UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = '{b}'"),
            format!("DELETE FROM {table} WHERE tenant_id = '{b}'"),
            // Moving an own row into the other tenant.
            format!("UPDATE {table} SET tenant_id = '{b}' WHERE tenant_id = '{a}'"),
        ] {
            let mut tx = tenant_tx(&w.app, &ctx).await.unwrap();
            match sqlx::query(AssertSqlSafe(sql.clone()))
                .execute(&mut *tx)
                .await
            {
                Ok(done) => assert_eq!(done.rows_affected(), 0, "{sql}"),
                Err(e) => assert!(is_denied(&e), "{sql}: {e}"),
            }
        }

        // Anyone may append to the audit log; the chain protects it, not the tenant policy.
        if table == "audit_logs" {
            continue;
        }
        let row: serde_json::Value = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT to_jsonb(t) FROM {table} t WHERE tenant_id = '{b}'"
        )))
        .fetch_one(w.db.pool())
        .await
        .unwrap();
        let mut tx = tenant_tx(&w.app, &ctx).await.unwrap();
        let err = sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {table} OVERRIDING SYSTEM VALUE
             SELECT * FROM jsonb_populate_record(NULL::{table}, $1)"
        )))
        .bind(row)
        .execute(&mut *tx)
        .await
        .expect_err(table);
        assert!(is_denied(&err), "{table}: {err}");
    }
    w.cleanup().await;
}

#[tokio::test]
async fn a_tenant_sees_itself_and_its_members_only() {
    let w = world().await;
    let ctx = w.context(w.user_a, w.a).await;
    let mut tx = tenant_tx(&w.app, &ctx).await.unwrap();
    for (table, id) in [("tenants", w.a), ("users", w.user_a)] {
        let ids: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!("SELECT id FROM {table}")))
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert_eq!(ids, [id], "{table}");
        // Status, plan, quota overrides, and accounts are not the tenant's to change.
        let changed = sqlx::query(AssertSqlSafe(format!(
            "UPDATE {table} SET status = 'active'"
        )))
        .execute(&mut *tx)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 0, "{table}");
    }
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn a_user_sees_only_their_own_rows() {
    let w = world().await;
    let mut tx = user_tx(&w.app, w.user_a).await.unwrap();
    for table in ["user_sessions", "tenant_memberships"] {
        let users: Vec<Uuid> =
            sqlx::query_scalar(AssertSqlSafe(format!("SELECT user_id FROM {table}")))
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        assert_eq!(users, [w.user_a], "{table}");
    }
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenants")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(tenants, [w.a]);
    // Knowing a membership is not a right to change it.
    for sql in [
        "UPDATE tenant_memberships SET role = 'owner'",
        "DELETE FROM tenant_memberships",
        "UPDATE platform_memberships SET role = 'platform_owner'",
    ] {
        let done = sqlx::query(sql).execute(&mut *tx).await.unwrap();
        assert_eq!(done.rows_affected(), 0, "{sql}");
    }
    let err = sqlx::query(
        "INSERT INTO platform_memberships (id, user_id, role) VALUES ($1, $2, 'platform_owner')",
    )
    .bind(new_uuid())
    .bind(w.user_a)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(is_denied(&err));
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn second_factors_belong_to_one_person() {
    let w = world().await;
    let seeds = [
        (
            "passkeys",
            "INSERT INTO passkeys (id, user_id, credential_id, credential, name)
             VALUES (gen_random_uuid(), $1, sha256($1::text::bytea), '{}', 'key')",
        ),
        (
            "user_totp",
            "INSERT INTO user_totp (user_id, secret_encrypted) VALUES ($1, 'x')",
        ),
        (
            "user_recovery_codes",
            "INSERT INTO user_recovery_codes (user_id, code_hash)
             VALUES ($1, sha256(gen_random_uuid()::text::bytea))",
        ),
        (
            "auth_challenges",
            "INSERT INTO auth_challenges (id, user_id, purpose, token_hash, expires_at)
             VALUES (gen_random_uuid(), $1, 'login', sha256(gen_random_uuid()::text::bytea), now())",
        ),
    ];
    for (_, sql) in seeds {
        for user in [w.user_a, w.user_b] {
            sqlx::query(sql)
                .bind(user)
                .execute(w.db.pool())
                .await
                .unwrap();
        }
    }
    let b = w.context(w.user_b, w.b).await;
    for (table, insert) in seeds {
        let mut conn = w.app.acquire().await.unwrap();
        let visible = count(&mut conn, format!("SELECT count(*) FROM {table}")).await;
        assert_eq!(visible, 0, "{table} without context");
        drop(conn);

        let mut tx = user_tx(&w.app, w.user_a).await.unwrap();
        let owners: Vec<Uuid> =
            sqlx::query_scalar(AssertSqlSafe(format!("SELECT user_id FROM {table}")))
                .fetch_all(&mut *tx)
                .await
                .unwrap();
        assert_eq!(owners, [w.user_a], "{table}");
        let err = sqlx::query(insert)
            .bind(w.user_b)
            .execute(&mut *tx)
            .await
            .unwrap_err();
        assert!(is_denied(&err), "{table}: {err}");
        drop(tx);

        // Working in a tenant never exposes the factors of anyone else.
        let mut tx = tenant_tx(&w.app, &b).await.unwrap();
        let others = count(
            &mut tx,
            format!(
                "SELECT count(*) FROM {table} WHERE user_id <> '{}'",
                w.user_b
            ),
        )
        .await;
        assert_eq!(others, 0, "{table} in tenant context");
    }
    w.cleanup().await;
}

#[tokio::test]
async fn an_api_key_hash_reveals_only_that_key() {
    let w = world().await;
    let hash: Vec<u8> = sqlx::query_scalar("SELECT key_hash FROM api_keys WHERE tenant_id = $1")
        .bind(w.a)
        .fetch_one(w.db.pool())
        .await
        .unwrap();
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    let mut tx = w.app.begin().await.unwrap();
    sqlx::query("SELECT set_config('app.api_key_hash', $1, true)")
        .bind(hex)
        .execute(&mut *tx)
        .await
        .unwrap();
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT tenant_id FROM api_keys")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(tenants, [w.a]);
    let done = sqlx::query("UPDATE api_keys SET permissions = '{contact.export}'")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 0);
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn context_requires_membership() {
    let w = world().await;
    let mut tx = platform_tx(&w.app, PlatformAccess::SessionResolution)
        .await
        .unwrap();
    assert!(
        TenantAccess::for_member(&mut tx, w.user_a, w.b)
            .await
            .unwrap()
            .is_none()
    );
    drop(tx);
    w.cleanup().await;
}

#[tokio::test]
async fn user_quota_holds_under_concurrency() {
    let w = world().await;
    // One member exists; the plan allows two, the override three.
    sqlx::raw_sql(
        "UPDATE plans SET quotas = '{\"max_users\": 2}';
         UPDATE tenants SET quota_overrides = '{\"max_users\": 3}' WHERE slug = 'a'",
    )
    .execute(w.db.pool())
    .await
    .unwrap();
    for (tenant, user, room) in [(w.a, w.user_a, 2), (w.b, w.user_b, 1)] {
        let ctx = w.context(user, tenant).await;
        let mut tasks = tokio::task::JoinSet::new();
        for n in 0..5 {
            let id = new_uuid();
            sqlx::query(
                "INSERT INTO users (id, email, name, password_hash)
                 VALUES ($1, $2, 'x', '$argon2id$x')",
            )
            .bind(id)
            .bind(format!("{n}-{tenant}@example.com"))
            .execute(w.db.pool())
            .await
            .unwrap();
            let (pool, ctx) = (w.app.clone(), ctx.clone());
            tasks.spawn(async move {
                let mut tx = tenant_tx(&pool, &ctx).await?;
                members::add(&mut tx, &ctx, id, TenantRole::Viewer).await?;
                tx.commit().await
            });
        }
        let mut added = 0;
        while let Some(r) = tasks.join_next().await {
            match r.unwrap() {
                Ok(()) => added += 1,
                Err(e) => assert_eq!(e.code(), ErrorCode::QuotaExceeded, "{e}"),
            }
        }
        assert_eq!(added, room);
    }
    w.cleanup().await;
}
