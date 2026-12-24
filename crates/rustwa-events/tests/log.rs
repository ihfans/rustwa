//! Reading the event log while it is written, under a role that is subject to row-level security.

use std::time::Duration;

use rustwa_core::new_uuid;
use rustwa_events::{Cursor, EventHub, HubLimits, Page, Reader, Scope, TooManyStreams, retention};
use rustwa_storage::PgPool;
use rustwa_storage::test_support::TestDb;
use rustwa_tenancy::{PlatformAccess, TenantAccess, TenantContext, platform_tx, tenant_tx};
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

const SETTLED: Duration = Duration::from_secs(20);

struct World {
    db: TestDb,
    app: PgPool,
    hub: EventHub,
}

impl World {
    async fn new() -> Self {
        let db = TestDb::new().await;
        let app = db.app_pool().await;
        let limits = HubLimits {
            total: 3,
            per_tenant: 2,
            per_caller: 1,
        };
        let hub = EventHub::new(app.clone(), limits);
        Self { db, app, hub }
    }

    async fn tenant(&self, name: &str) -> TenantContext {
        let (tenant, user) = (new_uuid(), new_uuid());
        for sql in [
            "INSERT INTO tenants (id, plan_id, name, slug)
             SELECT $1, id, $3, $3 FROM plans WHERE is_default AND $2::uuid IS NOT NULL",
            "INSERT INTO security_settings (tenant_id)
             SELECT $1 WHERE $2::uuid IS NOT NULL AND $3::text IS NOT NULL",
            "INSERT INTO users (id, email, name, password_hash)
             SELECT $2, $3 || '@example.com', $3, '$argon2id$x' WHERE $1::uuid IS NOT NULL",
            "INSERT INTO tenant_memberships (id, tenant_id, user_id, role)
             SELECT gen_random_uuid(), $1, $2, 'owner' WHERE $3::text IS NOT NULL",
        ] {
            sqlx::query(sql)
                .bind(tenant)
                .bind(user)
                .bind(name)
                .execute(self.db.pool())
                .await
                .unwrap();
        }
        let mut tx = platform_tx(&self.app, PlatformAccess::SessionResolution)
            .await
            .unwrap();
        let access = TenantAccess::for_member(&mut tx, user, tenant).await;
        access.unwrap().unwrap().context().clone()
    }

    async fn session(&self, ctx: &TenantContext) -> Uuid {
        let id = new_uuid();
        sqlx::query(
            "WITH a AS (INSERT INTO provider_accounts (id, tenant_id, provider_type)
                        VALUES ($1, $2, 'sandbox') RETURNING id)
             INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name)
             SELECT $1, $2, id, 'sandbox', 's' FROM a",
        )
        .bind(id)
        .bind(ctx.tenant_id())
        .execute(self.db.pool())
        .await
        .unwrap();
        id
    }

    async fn begin(&self) -> Transaction<'static, Postgres> {
        self.db.pool().begin().await.unwrap()
    }

    async fn insert(&self, ctx: &TenantContext, session: Option<Uuid>) -> i64 {
        let mut conn = self.db.pool().acquire().await.unwrap();
        insert(&mut conn, ctx, session).await
    }

    async fn reader(&self, ctx: &TenantContext, scope: Scope, cursor: Option<i64>) -> Reader {
        let cursor = cursor.map(|seq| Cursor::new(ctx.tenant_id(), scope, seq));
        Reader::open(&self.hub, ctx, scope, cursor).await.unwrap()
    }

    async fn page(&self, ctx: &TenantContext, reader: &mut Reader) -> Page {
        let settled = self.hub.settled();
        let mut tx = tenant_tx(&self.app, ctx).await.unwrap();
        let page = reader.read(&mut tx, &self.hub, settled).await.unwrap();
        tx.commit().await.unwrap();
        page
    }

    async fn read(&self, ctx: &TenantContext, reader: &mut Reader) -> Vec<i64> {
        let page = self.page(ctx, reader).await;
        page.events.iter().map(|e| e.event.seq).collect()
    }

    async fn cleanup(self) {
        self.app.close().await;
        self.db.cleanup().await;
    }
}

async fn insert(conn: &mut PgConnection, ctx: &TenantContext, session: Option<Uuid>) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO events (id, tenant_id, session_id, event_type, dispatched_at)
         VALUES ($1, $2, $3, 'session.connected', now()) RETURNING seq",
    )
    .bind(new_uuid())
    .bind(ctx.tenant_id())
    .bind(session)
    .fetch_one(conn)
    .await
    .unwrap()
}

/// Both orders of transaction IDs: the transaction that commits late may be older or newer than
/// the one that overtakes it.
#[tokio::test]
async fn an_event_committed_late_is_not_lost() {
    let w = World::new().await;
    let t = w.tenant("a").await;
    let _place = w.hub.subscribe(t.tenant_id(), new_uuid()).unwrap();
    for late_is_newer in [false, true] {
        let mut reader = w.reader(&t, Scope::Tenant, None).await;
        let start = reader.position();

        let (mut late, mut fast) = (w.begin().await, w.begin().await);
        let order = if late_is_newer {
            [&mut fast, &mut late]
        } else {
            [&mut late, &mut fast]
        };
        for tx in order {
            sqlx::query("SELECT pg_current_xact_id()")
                .execute(&mut **tx)
                .await
                .unwrap();
        }
        let low = insert(&mut late, &t, None).await;
        let high = insert(&mut fast, &t, None).await;
        assert!(low < high);
        fast.commit().await.unwrap();

        assert_eq!(w.read(&t, &mut reader).await, [high]);
        assert!(!w.hub.wait_settled(high, Duration::from_millis(700)).await);
        assert_eq!(w.read(&t, &mut reader).await, [0; 0], "delivered once");
        assert_eq!(reader.position(), start, "a reconnect starts before both");
        assert!(reader.is_unsettled());

        // Someone who connects now has not missed the late one either.
        let mut newcomer = w.reader(&t, Scope::Tenant, None).await;
        assert_eq!(w.read(&t, &mut newcomer).await, [0; 0]);

        late.commit().await.unwrap();
        let mut again = w.reader(&t, Scope::Tenant, Some(reader.position())).await;
        assert_eq!(w.read(&t, &mut again).await, [low, high]);
        assert_eq!(w.read(&t, &mut reader).await, [low]);
        assert_eq!(w.read(&t, &mut newcomer).await, [low]);

        assert!(w.hub.wait_settled(high, SETTLED).await);
        assert_eq!(w.read(&t, &mut reader).await, [0; 0]);
        assert_eq!(reader.position(), high);
        assert!(!reader.is_unsettled());
    }
    w.cleanup().await;
}

/// The position is only sound if a transaction has an ID before it takes a number.
#[tokio::test]
async fn inserting_takes_a_transaction_id_first() {
    let w = World::new().await;
    let mut tx = w.begin().await;
    let xid = "SELECT pg_current_xact_id_if_assigned()::text";
    let before: Option<String> = sqlx::query_scalar(xid).fetch_one(&mut *tx).await.unwrap();
    // No row, so nothing but the statement trigger can assign it.
    sqlx::query(
        "INSERT INTO events (id, tenant_id, event_type)
         SELECT id, id, 'session.created' FROM tenants WHERE false",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let after: Option<String> = sqlx::query_scalar(xid).fetch_one(&mut *tx).await.unwrap();
    assert!(before.is_none() && after.is_some());
    tx.rollback().await.unwrap();
    w.cleanup().await;
}

#[tokio::test]
async fn a_long_replay_moves_the_position_and_keeps_to_its_scope() {
    let w = World::new().await;
    let (a, b) = (w.tenant("a").await, w.tenant("b").await);
    let _place = w.hub.subscribe(a.tenant_id(), new_uuid()).unwrap();
    let (s1, s2) = (w.session(&a).await, w.session(&a).await);
    let mut expected = Vec::new();
    for i in 0..230 {
        let seq = w.insert(&a, Some(if i % 2 == 0 { s1 } else { s2 })).await;
        expected.push((seq, i % 2 == 0));
        if i % 50 == 0 {
            w.insert(&b, None).await;
        }
    }
    let all: Vec<i64> = expected.iter().map(|e| e.0).collect();
    assert!(w.hub.wait_settled(all[229], SETTLED).await);

    let mut reader = w.reader(&a, Scope::Tenant, Some(0)).await;
    let first = w.page(&a, &mut reader).await;
    assert!(first.more && !first.gap);
    let got: Vec<(i64, i64)> = first
        .events
        .iter()
        .map(|e| (e.event.seq, e.position))
        .collect();
    let steps: Vec<(i64, i64)> = all[..100].iter().map(|s| (*s, *s)).collect();
    assert_eq!(got, steps);
    // Interrupted after 60 events.
    let mut reader = w.reader(&a, Scope::Tenant, Some(got[59].1)).await;
    let mut rest = Vec::new();
    loop {
        let page = w.page(&a, &mut reader).await;
        rest.extend(page.events.iter().map(|e| e.event.seq));
        if !page.more {
            break;
        }
    }
    assert_eq!(rest, all[60..]);

    let mut reader = w.reader(&a, Scope::Session(s1), Some(0)).await;
    let mut of_session = w.read(&a, &mut reader).await;
    of_session.extend(w.read(&a, &mut reader).await);
    let expected: Vec<i64> = expected.iter().filter(|e| e.1).map(|e| e.0).collect();
    assert_eq!(of_session, expected);

    // Another tenant sees none of it, not even with the ID of the session.
    let mut foreign = w.reader(&b, Scope::Session(s1), Some(0)).await;
    assert_eq!(w.read(&b, &mut foreign).await, [0; 0]);
    let mut own = w.reader(&b, Scope::Tenant, Some(0)).await;
    assert_eq!(w.read(&b, &mut own).await.len(), 5);
    w.cleanup().await;
}

#[tokio::test]
async fn retention_leaves_a_mark() {
    let w = World::new().await;
    let (a, b) = (w.tenant("a").await, w.tenant("b").await);
    let _place = w.hub.subscribe(a.tenant_id(), new_uuid()).unwrap();
    let (s1, s2) = (w.session(&a).await, w.session(&a).await);
    let mut seqs = Vec::new();
    for s in [s1, s1, s1, s2, s1] {
        seqs.push(w.insert(&a, Some(s)).await);
    }
    w.insert(&b, None).await;
    // The first three are old. One was not dispatched, one waits for a webhook.
    for (seq, dispatched) in [(seqs[0], true), (seqs[1], false), (seqs[2], true)] {
        sqlx::query(
            "UPDATE events SET occurred_at = now() - interval '8 days',
                               dispatched_at = CASE WHEN $2 THEN now() END WHERE seq = $1",
        )
        .bind(seq)
        .bind(dispatched)
        .execute(w.db.pool())
        .await
        .unwrap();
    }
    sqlx::query(
        "WITH k AS (INSERT INTO encryption_keys (id, scope, tenant_id, purpose, version, algorithm,
                                                 kms_provider, kms_key_ref, wrapped_dek)
                    VALUES ($1, 'tenant', $1, 't', 1, 't', 'file', 'r', sha256('x'::bytea))
                    RETURNING id)
         INSERT INTO webhooks (id, tenant_id, url, events, encrypted_secret, secret_key_id,
                               secret_hint)
         SELECT $1, $1, 'https://example.com', '{*}', 'x', id, 'hint' FROM k",
    )
    .bind(a.tenant_id())
    .execute(w.db.pool())
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO webhook_deliveries (id, tenant_id, webhook_id, event_id, next_attempt_at)
         SELECT gen_random_uuid(), $1, $1, id, now() FROM events WHERE seq = $2",
    )
    .bind(a.tenant_id())
    .bind(seqs[2])
    .execute(w.db.pool())
    .await
    .unwrap();

    let week = Duration::from_secs(7 * 24 * 3600);
    assert_eq!(retention::purge(&w.app, week).await.unwrap(), 1);
    sqlx::query("UPDATE webhook_deliveries SET status = 'DELIVERED', next_attempt_at = NULL")
        .execute(w.db.pool())
        .await
        .unwrap();
    assert_eq!(retention::purge(&w.app, week).await.unwrap(), 1);
    assert_eq!(retention::purge(&w.app, week).await.unwrap(), 0);
    assert!(w.hub.wait_settled(seqs[4], SETTLED).await);

    // From before the loss: told once, then what is left.
    let mut reader = w.reader(&a, Scope::Tenant, Some(seqs[0])).await;
    let page = w.page(&a, &mut reader).await;
    assert!(page.gap);
    let got: Vec<i64> = page.events.iter().map(|e| e.event.seq).collect();
    assert_eq!(got, [seqs[1], seqs[3], seqs[4]]);
    assert!(!w.page(&a, &mut reader).await.gap);
    // Nothing was lost after this position, in the other session, for a newcomer, or elsewhere.
    for (ctx, scope, cursor) in [
        (&a, Scope::Tenant, Some(seqs[2])),
        (&a, Scope::Session(s2), Some(0)),
        (&a, Scope::Tenant, None),
        (&b, Scope::Tenant, Some(0)),
    ] {
        let mut reader = w.reader(ctx, scope, cursor).await;
        assert!(!w.page(ctx, &mut reader).await.gap, "{scope:?} {cursor:?}");
    }
    w.cleanup().await;
}

#[tokio::test]
async fn inserts_wake_the_streams_of_their_tenant_and_places_are_limited() {
    let w = World::new().await;
    let (a, b) = (w.tenant("a").await, w.tenant("b").await);
    let caller = new_uuid();
    let mut of_a = w.hub.subscribe(a.tenant_id(), caller).unwrap();
    let mut of_b = w.hub.subscribe(b.tenant_id(), new_uuid()).unwrap();
    // The listener wakes everyone once it is ready.
    let wait = Duration::from_secs(20);
    tokio::time::timeout(wait, of_a.changed(None))
        .await
        .unwrap();
    of_b.reset();
    w.insert(&a, None).await;
    tokio::time::timeout(wait, of_a.changed(None))
        .await
        .unwrap();
    let quiet = tokio::time::timeout(Duration::from_millis(200), of_b.changed(None)).await;
    assert!(quiet.is_err(), "another tenant was woken");

    // One place per caller, two per tenant, three in all: two are taken.
    let again = w.hub.subscribe(a.tenant_id(), caller);
    assert_eq!(again.err(), Some(TooManyStreams));
    let second = w.hub.subscribe(a.tenant_id(), new_uuid()).unwrap();
    let third = w.hub.subscribe(a.tenant_id(), new_uuid());
    assert_eq!(third.err(), Some(TooManyStreams));
    assert_eq!(
        w.hub.subscribe(b.tenant_id(), new_uuid()).err(),
        Some(TooManyStreams)
    );
    drop(second);
    drop(w.hub.subscribe(b.tenant_id(), new_uuid()).unwrap());
    drop((of_a, of_b));
    assert_eq!(w.hub.open_streams(), 0);
    w.cleanup().await;
}

/// Somebody else's open transaction must not stop all streams while a new one waits for it.
#[tokio::test]
async fn opening_a_stream_does_not_keep_the_others_waiting() {
    let w = World::new().await;
    let a = w.tenant("a").await;
    let _place = w.hub.subscribe(a.tenant_id(), new_uuid()).unwrap();
    let mut blocker = w.db.pool().begin().await.unwrap();
    sqlx::query("SELECT pg_current_xact_id()")
        .execute(&mut *blocker)
        .await
        .unwrap();
    w.insert(&a, None).await;
    let opening = (0..4).map(|_| {
        let (hub, ctx) = (w.hub.clone(), a.clone());
        tokio::spawn(async move { Reader::open(&hub, &ctx, Scope::Tenant, None).await })
    });
    let opening: Vec<_> = opening.collect();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(opening.iter().all(|o| !o.is_finished()));
    let turn = tokio::time::timeout(Duration::from_millis(200), w.hub.turn()).await;
    assert!(turn.is_ok(), "the waiting streams hold all turns");
    drop(turn);
    for o in opening {
        o.await.unwrap().unwrap();
    }
    blocker.rollback().await.unwrap();
    w.cleanup().await;
}
