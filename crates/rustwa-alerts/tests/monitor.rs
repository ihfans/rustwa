//! Incidents of real sessions: the simulated provider, and supervisors that can die.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{World, tenant};
use rustwa_alerts::channels::Target;
use rustwa_alerts::inbox;
use rustwa_jobs::BackoffPolicy;
use rustwa_media::{MediaService, Store};
use rustwa_provider::sandbox::{PairingScript, SandboxConfig, SandboxProvider};
use rustwa_provider::{ProviderRegistry, ProviderType, StaticSwitch};
use rustwa_session::sessions::{self, NewSession, SessionStatus as S};
use rustwa_session::{Supervisor, SupervisorConfig, accounts};
use rustwa_tenancy::{TenantContext, tenant_tx};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct Sessions {
    w: World,
    sandbox: Arc<SandboxProvider>,
}

impl Sessions {
    async fn new() -> Self {
        let sandbox = Arc::new(SandboxProvider::new(SandboxConfig {
            pairing: PairingScript::Manual,
            connect_delay: Duration::from_millis(10),
            ..SandboxConfig::default()
        }));
        Self {
            w: World::new().await,
            sandbox,
        }
    }

    /// A worker with the usual lease. It tries a lost connection again after `retry`.
    fn worker(&self, retry: Duration) -> (JoinHandle<()>, CancellationToken) {
        let mut registry = ProviderRegistry::new(Arc::new(StaticSwitch::default()));
        registry.register(self.sandbox.clone());
        let mut config = SupervisorConfig::new(10);
        config.poll_interval = Duration::from_millis(50);
        config.retry.backoff = BackoffPolicy {
            base: retry,
            max: retry,
            jitter: false,
        };
        // No files are sent here, so the directory is never used.
        let store = Store::Local("unused".into());
        let media = MediaService::new(self.w.app.clone(), store, None, 1024);
        let supervisor = Supervisor::new(
            self.w.app.clone(),
            self.w.kms.clone(),
            Arc::new(registry),
            Arc::new(media),
            config,
        );
        let stop = CancellationToken::new();
        (tokio::spawn(supervisor.run(stop.clone())), stop)
    }

    async fn session_of(&self, ctx: &TenantContext) -> Uuid {
        let mut tx = tenant_tx(&self.w.app, ctx).await.unwrap();
        let account = accounts::shared(&mut tx, &*self.w.kms, ProviderType::Sandbox)
            .await
            .unwrap();
        let new = NewSession {
            provider_account_id: account.id,
            name: "Shop",
            phone_number: None,
        };
        let id = sessions::create(&mut tx, &new).await.unwrap().id;
        sessions::request_connect(&mut tx, id).await.unwrap();
        tx.commit().await.unwrap();
        self.until(ctx, id, S::WaitingForPairing).await;
        id
    }

    async fn paired_of(&self, ctx: &TenantContext) -> Uuid {
        let id = self.session_of(ctx).await;
        self.sandbox.control(id).unwrap().complete_pairing();
        self.until(ctx, id, S::Connected).await;
        id
    }

    async fn paired(&self) -> Uuid {
        self.paired_of(&self.w.ctx).await
    }

    async fn until(&self, ctx: &TenantContext, id: Uuid, status: S) {
        let mut last = None;
        for _ in 0..1000 {
            let mut tx = tenant_tx(&self.w.app, ctx).await.unwrap();
            let now = sessions::get(&mut tx, id).await.unwrap().status;
            if now == status {
                return;
            }
            last = Some(now);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("never {status:?}, but {last:?}");
    }

    async fn check(&self) -> usize {
        self.w.monitor().check().await.unwrap().alerts
    }

    /// Half a minute passes for incidents and connections.
    async fn time_passes(&self) {
        self.w
            .sql(
                "UPDATE session_incidents SET down_since = down_since - interval '30 seconds',
                                              up_since = up_since - interval '30 seconds';
                 UPDATE sessions SET last_connected_at = last_connected_at - interval '30 seconds'",
            )
            .await;
    }

    async fn incidents(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM session_incidents")
            .fetch_one(self.w.db.pool())
            .await
            .unwrap()
    }
}

const NEVER: Duration = Duration::from_secs(3600);

#[tokio::test]
async fn a_lost_connection_is_told_once_and_so_is_its_return() {
    let s = Sessions::new().await;
    let (worker, stop) = s.worker(NEVER);
    let id = s.paired().await;
    let chat = Target::telegram(&common::token().into(), "-100123456").unwrap();
    s.w.channel(&chat, &["session.disconnected"]).await;
    s.w.channel(&chat, &["webhook.disabled"]).await;
    assert_eq!(s.check().await, 0);

    s.sandbox.control(id).unwrap().lose_connection();
    s.until(&s.w.ctx, id, S::Disconnected).await;
    assert_eq!(s.check().await, 0, "too early");
    s.time_passes().await;
    // Several monitors at the same moment, and again later.
    let (a, b) = (s.w.monitor(), s.w.monitor());
    let (a, b) = tokio::join!(a.check(), b.check());
    let given = a.unwrap().alerts + b.unwrap().alerts;
    // Both may have found the other one busy only if one of them did the work.
    assert_eq!(given, 1);
    for _ in 0..3 {
        s.time_passes().await;
        assert_eq!(s.check().await, 0);
    }
    let all = s.w.inbox_of(&s.w.ctx).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].event_type, "session.disconnected");
    assert_eq!(
        (all[0].session_id, all[0].subject.as_str()),
        (Some(id), "Shop")
    );
    assert_eq!(all[0].reason.as_deref(), Some("PROVIDER_UNAVAILABLE"));
    let jobs = s.w.jobs().await;
    assert_eq!(jobs.len(), 1, "one channel asked for it: {jobs:?}");
    assert_eq!(jobs[0].1.notification_id, Some(all[0].id));

    // Back, gone again before it was stable, and back for good.
    for _ in 0..2 {
        s.w.sql("UPDATE sessions SET next_retry_at = NULL").await;
        s.until(&s.w.ctx, id, S::Connected).await;
        assert_eq!(s.check().await, 0);
        s.sandbox.control(id).unwrap().lose_connection();
        s.until(&s.w.ctx, id, S::Disconnected).await;
        assert_eq!(s.check().await, 0);
        s.time_passes().await;
        assert_eq!(s.check().await, 0);
    }
    s.w.sql("UPDATE sessions SET next_retry_at = NULL").await;
    s.until(&s.w.ctx, id, S::Connected).await;
    assert_eq!(s.check().await, 0);
    s.time_passes().await;
    assert_eq!(s.check().await, 1);
    assert_eq!(s.check().await, 0);
    assert_eq!(
        s.w.alerts().await,
        ["session.disconnected", "session.recovered"]
    );
    assert_eq!(s.incidents().await, 0);
    stop.cancel();
    worker.await.unwrap();
    s.w.cleanup().await;
}

#[tokio::test]
async fn a_dead_worker_is_noticed() {
    let s = Sessions::new().await;
    let (worker, _stop) = s.worker(NEVER);
    let id = s.paired().await;
    // Nothing is stored any more. The session still says that it is connected.
    worker.abort();
    let _ = worker.await;
    assert_eq!(s.check().await, 0);
    let mut waited = 0;
    while s.check().await == 0 {
        s.w.sql(
            "UPDATE sessions SET lease_expires_at = lease_expires_at - interval '5 seconds';
             UPDATE session_incidents SET down_since = down_since - interval '5 seconds'",
        )
        .await;
        waited += 5;
        assert!(waited <= 45, "no alert in time");
    }
    assert!(waited >= 30, "{waited}");
    assert_eq!(s.w.alerts().await, ["session.disconnected"]);

    // Another worker takes over. Until it connects, the status is still the one of the dead worker.
    sqlx::query("UPDATE sessions SET last_connected_at = 'epoch'")
        .execute(s.w.db.pool())
        .await
        .unwrap();
    s.w.sql("UPDATE sessions SET lease_expires_at = now()")
        .await;
    let (other, stop) = s.worker(NEVER);
    for _ in 0..1000 {
        let back: bool = sqlx::query_scalar("SELECT last_connected_at > 'epoch' FROM sessions")
            .fetch_one(s.w.db.pool())
            .await
            .unwrap();
        if back {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.until(&s.w.ctx, id, S::Connected).await;
    s.check().await;
    s.time_passes().await;
    s.check().await;
    assert_eq!(
        s.w.alerts().await,
        ["session.disconnected", "session.recovered"]
    );
    stop.cancel();
    other.await.unwrap();
    s.w.cleanup().await;
}

#[tokio::test]
async fn a_logout_on_the_phone_needs_a_person() {
    let s = Sessions::new().await;
    let (worker, stop) = s.worker(NEVER);
    let id = s.paired().await;
    s.sandbox.control(id).unwrap().log_out();
    s.until(&s.w.ctx, id, S::BannedOrLoggedOut).await;
    assert_eq!(s.check().await, 1, "at once");
    s.time_passes().await;
    assert_eq!(s.check().await, 0);
    let all = s.w.inbox_of(&s.w.ctx).await;
    assert_eq!(all[0].event_type, "session.action_required");
    assert_eq!(all[0].reason.as_deref(), Some("SESSION_LOGGED_OUT"));

    // Somebody pairs it again, which takes a while.
    let mut tx = s.w.tx().await;
    sessions::request_connect(&mut tx, id).await.unwrap();
    tx.commit().await.unwrap();
    s.until(&s.w.ctx, id, S::WaitingForPairing).await;
    s.check().await;
    s.time_passes().await;
    assert_eq!(s.check().await, 0);
    s.sandbox.control(id).unwrap().complete_pairing();
    s.until(&s.w.ctx, id, S::Connected).await;
    s.check().await;
    s.time_passes().await;
    s.check().await;
    assert_eq!(
        s.w.alerts().await,
        ["session.action_required", "session.recovered"]
    );
    stop.cancel();
    worker.await.unwrap();
    s.w.cleanup().await;
}

#[tokio::test]
async fn what_people_do_themselves_gives_no_alert() {
    let s = Sessions::new().await;
    let (worker, stop) = s.worker(NEVER);
    let quiet = async |what: &str| {
        for _ in 0..3 {
            assert_eq!(s.check().await, 0, "{what}");
            s.time_passes().await;
        }
    };
    // A first pairing that nobody completes, also after it timed out.
    let pairing = s.session_of(&s.w.ctx).await;
    quiet("pairing").await;
    s.w.sql(
        "UPDATE sessions SET desired_state = 'stopped', status = 'AUTHENTICATION_REQUIRED',
                last_error_code = 'PROVIDER_AUTH_FAILED', last_error_reason = 'pairing_timed_out'",
    )
    .await;
    quiet("pairing timed out").await;
    s.w.sql("UPDATE sessions SET status = 'STOPPED'").await;
    let _ = pairing;

    let id = s.paired().await;
    let mut tx = s.w.tx().await;
    sessions::request_disconnect(&mut tx, id, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    s.until(&s.w.ctx, id, S::Stopped).await;
    quiet("disconnected on request").await;

    // An outage that has begun, and then the tenant is suspended or the session is deleted.
    let id = s.paired().await;
    s.sandbox.control(id).unwrap().lose_connection();
    s.until(&s.w.ctx, id, S::Disconnected).await;
    assert_eq!(s.check().await, 0);
    assert_eq!(s.incidents().await, 1);
    s.w.sql("UPDATE tenants SET status = 'suspended'").await;
    s.time_passes().await;
    quiet("suspended").await;
    s.w.sql("UPDATE tenants SET status = 'active'").await;
    assert_eq!(s.check().await, 0, "a new start");
    let mut tx = s.w.tx().await;
    sessions::delete(&mut tx, id).await.unwrap();
    tx.commit().await.unwrap();
    s.time_passes().await;
    quiet("deleted").await;
    assert_eq!(s.incidents().await, 0);
    assert!(s.w.alerts().await.is_empty());
    stop.cancel();
    worker.await.unwrap();
    s.w.cleanup().await;
}

#[tokio::test]
async fn every_tenant_gets_its_own_alerts_and_none_is_lost_in_a_mass_outage() {
    let s = Sessions::new().await;
    let (worker, stop) = s.worker(NEVER);
    let (other, _) = tenant(&s.w.db, &s.w.app, "b").await;
    let (mine, theirs) = (s.paired().await, s.paired_of(&other).await);
    let chat = Target::telegram(&common::token().into(), "-100123456").unwrap();
    let channel = s.w.channel(&chat, &["session.action_required"]).await;
    for id in [mine, theirs] {
        s.sandbox.control(id).unwrap().log_out();
    }
    s.until(&s.w.ctx, mine, S::BannedOrLoggedOut).await;
    s.until(&other, theirs, S::BannedOrLoggedOut).await;
    assert_eq!(s.check().await, 2);
    for (ctx, id) in [(&s.w.ctx, mine), (&other, theirs)] {
        let all = s.w.inbox_of(ctx).await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].session_id, Some(id));
    }
    let jobs = s.w.jobs().await;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].1.channel_id, channel.id);

    // More than one transaction takes.
    s.w.sql(
        "INSERT INTO sessions (id, tenant_id, provider_account_id, provider_type, name, status)
         SELECT gen_random_uuid(), tenant_id, provider_account_id, provider_type, 'x', 'FAILED'
         FROM sessions CROSS JOIN generate_series(1, 150)",
    )
    .await;
    let first = s.w.monitor().check().await.unwrap();
    assert_eq!((first.alerts, first.more), (200, true));
    let second = s.w.monitor().check().await.unwrap();
    assert_eq!((second.alerts, second.more), (100, false));
    assert_eq!(s.check().await, 0);

    // Retention.
    s.w.sql(
        "UPDATE notifications SET created_at = now() - interval '91 days'
         WHERE event_type <> 'session.action_required' OR subject = 'x'",
    )
    .await;
    assert_eq!(inbox::purge(&s.w.app, inbox::RETENTION).await.unwrap(), 300);
    assert_eq!(s.w.inbox_of(&s.w.ctx).await.len(), 1);
    stop.cancel();
    worker.await.unwrap();
    s.w.cleanup().await;
}
