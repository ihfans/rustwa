//! Notices when a session that should be connected is not.
//!
//! The monitor looks at the stored state of all sessions every few seconds instead of listening
//! to the workers that hold them, so it also notices when such a worker is gone: its lease is no
//! longer renewed. Any number of monitors may run. They take turns, and what they know about an
//! incident is in the database, so each alert is given once, whoever notices and however often a
//! process restarts.
//!
//! An incident begins when a session goes down and ends when it was connected for a while. In
//! between it gives at most one `session.disconnected` and one `session.action_required`, however
//! often the connection comes and goes. Time in which it was connected does not count as downtime.

use std::time::Duration;

use rustwa_core::Error;
use rustwa_storage::PgPool;
use rustwa_tenancy::{PlatformAccess, PlatformTx, db_err, platform_tx};
use time::OffsetDateTime;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use uuid::Uuid;

use crate::AlertType;
use crate::inbox::{self, NewAlert};

const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// Alerts per transaction. The rest follows at once in the next one.
const MAX_ALERTS: usize = 200;

#[derive(Debug, Clone)]
pub struct MonitorConfig {
    pub poll_interval: Duration,
    /// How long a session may be down before anybody is told.
    pub grace: Duration,
    /// How long it must be connected again before the incident is over.
    pub stable_after: Duration,
    /// Length of the lease that workers hold on a session. They renew it every third of it.
    pub lease: Duration,
}

impl MonitorConfig {
    /// With a lease of 30 seconds an alert is on its way at most 45 seconds after the connection
    /// or its worker was lost.
    pub fn new(lease: Duration) -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            grace: Duration::from_secs(30),
            stable_after: Duration::from_secs(30),
            lease,
        }
    }
}

pub struct Monitor {
    pool: PgPool,
    config: MonitorConfig,
}

/// What a session is doing, as far as alerts are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Connected, and its worker is alive.
    Up,
    /// Should be connected.
    Down,
    /// Stopped by itself. Trying again is pointless until a person acts.
    Action,
    /// Being paired, or its tenant is suspended: nothing new, but an incident stays open.
    Paused,
    /// Not meant to be connected, or deleted.
    Off,
}

impl State {
    fn parse(raw: &str) -> Self {
        match raw {
            "up" => Self::Up,
            "down" => Self::Down,
            "action" => Self::Action,
            "paused" => Self::Paused,
            _ => Self::Off,
        }
    }
}

/// An incident, or one that may be starting. See the table `session_incidents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Incident {
    down_since: OffsetDateTime,
    up_since: Option<OffsetDateTime>,
    alerted: Option<AlertType>,
}

/// What follows from the state of a session: the incident from now on, if any, and an alert.
fn judge(
    state: State,
    before: Option<Incident>,
    now: OffsetDateTime,
    // Best guess for the start of an incident that is seen for the first time.
    lost_at: OffsetDateTime,
    last_connected_at: Option<OffsetDateTime>,
    config: &MonitorConfig,
) -> (Option<Incident>, Option<AlertType>) {
    let begin = Incident {
        down_since: lost_at.min(now),
        up_since: None,
        alerted: None,
    };
    match state {
        State::Off => (None, None),
        State::Paused => {
            let open = before.filter(|i| i.alerted.is_some());
            (
                open.map(|i| Incident {
                    up_since: None,
                    ..i
                }),
                None,
            )
        }
        State::Action => {
            let mut incident = before.unwrap_or(begin);
            incident.up_since = None;
            let alert = AlertType::SessionActionRequired;
            if incident.alerted == Some(alert) {
                return (Some(incident), None);
            }
            incident.alerted = Some(alert);
            (Some(incident), Some(alert))
        }
        State::Down => {
            let mut incident = before.unwrap_or(begin);
            if let Some(up) = incident.up_since.take() {
                incident.down_since += now - up;
            }
            if incident.alerted.is_none() && now - incident.down_since >= config.grace {
                incident.alerted = Some(AlertType::SessionDisconnected);
                return (Some(incident), incident.alerted);
            }
            (Some(incident), None)
        }
        State::Up => {
            let Some(mut incident) = before else {
                return (None, None);
            };
            // It may have been down in between without being seen.
            let up = incident
                .up_since
                .map_or(now, |up| last_connected_at.map_or(up, |c| up.max(c)));
            if now - up >= config.stable_after {
                return (None, incident.alerted.map(|_| AlertType::SessionRecovered));
            }
            incident.up_since = Some(up);
            (Some(incident), None)
        }
    }
}

#[derive(sqlx::FromRow)]
struct Row {
    session_id: Uuid,
    tenant_id: Uuid,
    name: String,
    state: String,
    reason: Option<String>,
    now: OffsetDateTime,
    lost_at: OffsetDateTime,
    last_connected_at: Option<OffsetDateTime>,
    down_since: Option<OffsetDateTime>,
    up_since: Option<OffsetDateTime>,
    alerted: Option<String>,
}

impl Row {
    fn incident(&self) -> Option<Incident> {
        self.down_since.map(|down_since| Incident {
            down_since,
            up_since: self.up_since,
            alerted: self.alerted.as_deref().and_then(AlertType::from_name),
        })
    }
}

/// Outcome of one round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    pub alerts: usize,
    /// More alerts are due.
    pub more: bool,
}

impl Monitor {
    pub fn new(pool: PgPool, config: MonitorConfig) -> Self {
        Self { pool, config }
    }

    /// Run until `shutdown`. Also removes old alerts.
    pub async fn run(self, shutdown: CancellationToken) {
        info!("session monitor started");
        let watch = async {
            loop {
                match self.check().await {
                    Ok(Round { more: true, .. }) => continue,
                    Ok(_) => {}
                    Err(e) => warn!(error = %e, "cannot check the sessions"),
                }
                sleep(self.config.poll_interval).await;
            }
        };
        let purge = async {
            loop {
                match inbox::purge(&self.pool, inbox::RETENTION).await {
                    Ok(0) => {}
                    Ok(removed) => info!(removed, "old notifications removed"),
                    Err(e) => warn!(error = %e, "cannot remove old notifications"),
                }
                sleep(PURGE_INTERVAL).await;
            }
        };
        // Interrupting a round is harmless: it is one transaction.
        tokio::select! {
            () = shutdown.cancelled() => {}
            () = watch => {}
            () = purge => {}
        }
        info!("session monitor stopped");
    }

    /// Look at all sessions once. Does nothing while another monitor is doing that.
    pub async fn check(&self) -> Result<Round, Error> {
        let mut tx = platform_tx(&self.pool, PlatformAccess::Alerts).await?;
        // A monitor whose host vanishes must not keep the others waiting.
        sqlx::raw_sql(
            "SET LOCAL idle_in_transaction_session_timeout = '15s'; SET LOCAL lock_timeout = '5s'",
        )
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let my_turn: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(
                        hashtextextended('rustwa:session_monitor:' || current_schema(), 0))",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut round = Round {
            alerts: 0,
            more: false,
        };
        if !my_turn {
            return Ok(round);
        }
        let rows = self.observe(&mut tx).await?;
        let mut alerts = Vec::new();
        let mut over = Vec::new();
        let mut open = Vec::new();
        for row in rows {
            let before = row.incident();
            let (after, alert) = judge(
                State::parse(&row.state),
                before,
                row.now,
                row.lost_at,
                row.last_connected_at,
                &self.config,
            );
            if let Some(alert) = alert {
                if alerts.len() == MAX_ALERTS {
                    // Left as it is, so the next round comes to the same conclusion.
                    round.more = true;
                    continue;
                }
                info!(session_id = %row.session_id, tenant_id = %row.tenant_id,
                      alert = alert.as_str(), "session alert");
                alerts.push(NewAlert {
                    tenant_id: row.tenant_id,
                    alert,
                    session_id: Some(row.session_id),
                    webhook_id: None,
                    subject: row.name,
                    reason: row.reason.filter(|_| alert != AlertType::SessionRecovered),
                });
            }
            match after {
                None if before.is_some() => over.push(row.session_id),
                Some(incident) if after != before => {
                    open.push((row.session_id, row.tenant_id, incident));
                }
                _ => {}
            }
        }
        store(&mut tx, &over, &open).await?;
        inbox::publish(&mut tx, &alerts).await?;
        tx.commit().await?;
        round.alerts = alerts.len();
        Ok(round)
    }

    /// Sessions that are in trouble or have an incident, except where nothing can follow.
    async fn observe(&self, tx: &mut PlatformTx) -> Result<Vec<Row>, Error> {
        // A healthy lease never has less than two thirds left, apart from a renewal that is under
        // way. With less than half its worker is probably gone, and was last seen at the latest
        // when two thirds were left.
        let lease = self.config.lease.as_secs_f64();
        sqlx::query_as(
            "WITH observed AS (
                 SELECT s.id AS session_id, s.tenant_id, s.name, s.last_connected_at,
                        s.last_error_code AS reason, i.down_since, i.up_since, i.alerted,
                        CASE WHEN s.status IN ('CONNECTED', 'DEGRADED')
                             THEN coalesce(s.lease_expires_at - make_interval(secs => $2), now())
                             ELSE now() END AS lost_at,
                        CASE
                        WHEN s.deleted_at IS NOT NULL THEN 'off'
                        WHEN t.status <> 'active' THEN 'paused'
                        WHEN s.desired_state = 'stopped' THEN CASE
                            WHEN s.status NOT IN ('AUTHENTICATION_REQUIRED',
                                                  'BANNED_OR_LOGGED_OUT', 'FAILED') THEN 'off'
                            -- Somebody started a pairing and left it.
                            WHEN s.last_error_reason = 'pairing_timed_out' THEN 'paused'
                            ELSE 'action' END
                        WHEN s.status IN ('CONNECTED', 'DEGRADED')
                             AND s.lease_expires_at > now() + make_interval(secs => $1) THEN 'up'
                        -- Never connected, or not linked to a phone at the moment. Only the
                        -- official API works without something stored by a pairing.
                        WHEN s.last_connected_at IS NULL OR s.status = 'WAITING_FOR_PAIRING'
                             OR (s.encrypted_session_reference IS NULL
                                 AND s.provider_type <> 'cloud_official') THEN 'paused'
                        ELSE 'down' END AS state
                 FROM sessions s
                 JOIN tenants t ON t.id = s.tenant_id
                 LEFT JOIN session_incidents i ON i.session_id = s.id
                 WHERE i.session_id IS NOT NULL
                    OR (s.deleted_at IS NULL AND t.status = 'active'
                        AND (s.desired_state = 'running'
                             OR s.status IN ('AUTHENTICATION_REQUIRED', 'BANNED_OR_LOGGED_OUT',
                                             'FAILED')))
             )
             SELECT *, now() AS now FROM observed
             WHERE (down_since IS NOT NULL OR state IN ('down', 'action'))
               AND NOT (alerted IS NOT NULL AND up_since IS NULL
                        AND (state IN ('down', 'paused')
                             OR state = 'action' AND alerted = 'session.action_required'))
             ORDER BY session_id",
        )
        .bind(lease / 2.0)
        .bind(lease * 2.0 / 3.0)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)
    }
}

async fn store(
    tx: &mut PlatformTx,
    over: &[Uuid],
    open: &[(Uuid, Uuid, Incident)],
) -> Result<(), Error> {
    if !over.is_empty() {
        sqlx::query("DELETE FROM session_incidents WHERE session_id = ANY($1)")
            .bind(over)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    if !open.is_empty() {
        sqlx::query(
            "INSERT INTO session_incidents (session_id, tenant_id, down_since, up_since, alerted)
             SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::timestamptz[], $4::timestamptz[],
                                  $5::text[])
             ON CONFLICT (session_id) DO UPDATE
             SET down_since = EXCLUDED.down_since, up_since = EXCLUDED.up_since,
                 alerted = EXCLUDED.alerted",
        )
        .bind(open.iter().map(|o| o.0).collect::<Vec<_>>())
        .bind(open.iter().map(|o| o.1).collect::<Vec<_>>())
        .bind(open.iter().map(|o| o.2.down_since).collect::<Vec<_>>())
        .bind(open.iter().map(|o| o.2.up_since).collect::<Vec<_>>())
        .bind(
            open.iter()
                .map(|o| o.2.alerted.map(AlertType::as_str))
                .collect::<Vec<_>>(),
        )
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds one state per second into the rules. Returns the alerts with their second.
    fn simulate(states: impl IntoIterator<Item = (State, u32)>) -> Vec<(i64, AlertType)> {
        let config = MonitorConfig::new(Duration::from_secs(30));
        let start = OffsetDateTime::UNIX_EPOCH;
        let (mut second, mut incident, mut connected, mut last) = (0, None, None, State::Off);
        let mut alerts = Vec::new();
        for (state, seconds) in states {
            for _ in 0..seconds {
                let now = start + Duration::from_secs(second);
                if state == State::Up && last != State::Up {
                    connected = Some(now);
                }
                last = state;
                let (after, alert) = judge(state, incident, now, now, connected, &config);
                incident = after;
                alerts.extend(alert.map(|a| (second as i64, a)));
                second += 1;
            }
        }
        alerts
    }

    use AlertType::{
        SessionActionRequired as Action, SessionDisconnected as Disconnected,
        SessionRecovered as Recovered,
    };
    use State::{Down, Off, Paused, Up};

    #[test]
    fn an_outage_gives_one_alert_and_one_recovery() {
        assert_eq!(
            simulate([(Up, 60), (Down, 300), (Up, 300)]),
            [(90, Disconnected), (390, Recovered)]
        );
        assert_eq!(simulate([(Up, 60), (Down, 29), (Up, 300)]), []);
    }

    #[test]
    fn a_flapping_session_gives_one_alert() {
        let flapping = |down, up| std::iter::repeat_n([(Down, down), (Up, up)], 50).flatten();
        // Mostly down.
        let alerts = simulate(flapping(10, 5).chain([(Up, 60)]));
        assert_eq!(alerts.len(), 2, "{alerts:?}");
        assert_eq!((alerts[0].1, alerts[1].1), (Disconnected, Recovered));
        assert!(alerts[0].0 < 60, "{alerts:?}");
        // Short interruptions of a connection that is stable in between.
        assert_eq!(simulate(flapping(10, 60)), []);
    }

    #[test]
    fn giving_up_is_told_once_more() {
        assert_eq!(
            simulate([
                (Down, 100),
                (State::Action, 100),
                (Down, 5),
                (State::Action, 9)
            ]),
            [(30, Disconnected), (100, Action)]
        );
        // Scanned again.
        assert_eq!(
            simulate([
                (State::Action, 50),
                (Paused, 60),
                (Down, 3),
                (Up, 40),
                (State::Action, 9)
            ]),
            [(0, Action), (143, Recovered), (153, Action)]
        );
    }

    #[test]
    fn what_a_person_does_gives_no_alert() {
        assert_eq!(simulate([(Up, 60), (Off, 100), (Down, 9), (Up, 60)]), []);
        assert_eq!(simulate([(Down, 20), (Paused, 100), (Down, 20)]), []);
        // Turned off during an incident: nothing recovered.
        assert_eq!(
            simulate([(Down, 60), (Off, 60), (Up, 60)]),
            [(30, Disconnected)]
        );
    }
}
