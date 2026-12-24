//! Position of one consumer in the event log.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use rustwa_core::Error;
use rustwa_tenancy::{TenantContext, TenantTx, db_err, tenant_tx};
use uuid::Uuid;

use crate::{Event, EventHub};

/// Events read at once.
const PAGE: usize = 100;
/// Delivered events above the position that are remembered. When a transaction stays open for so
/// long that there are more, the reader waits for it.
const MAX_UNSETTLED: usize = 10_000;
/// How long a new reader waits for transactions that are about to end.
const START_WAIT: Duration = Duration::from_secs(1);

/// Which events of the tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Tenant,
    Session(Uuid),
}

impl Scope {
    fn session(self) -> Option<Uuid> {
        match self {
            Scope::Tenant => None,
            Scope::Session(id) => Some(id),
        }
    }
}

/// Place to continue from, opaque to clients. It belongs to one scope: a position in the events
/// of a session says nothing about those of the tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    scope: Uuid,
    seq: i64,
}

impl Cursor {
    pub fn new(tenant_id: Uuid, scope: Scope, seq: i64) -> Self {
        Self {
            scope: scope.session().unwrap_or(tenant_id),
            seq,
        }
    }

    /// `None` when it is malformed or belongs to something else.
    pub fn parse(raw: &str, tenant_id: Uuid, scope: Scope) -> Option<Self> {
        let (id, seq) = raw.split_once('-')?;
        let cursor = Self {
            scope: Uuid::try_parse(id).ok()?,
            seq: i64::from_str_radix(seq, 16).ok().filter(|s| *s >= 0)?,
        };
        // Only the spelling that was handed out.
        let expected = Self::new(tenant_id, scope, cursor.seq);
        (cursor == expected && cursor.to_string() == raw).then_some(cursor)
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{:x}", self.scope.simple(), self.seq)
    }
}

/// An event with the position a consumer has reached once it processed the event.
#[derive(Debug, Clone)]
pub struct Positioned {
    pub event: Event,
    pub position: i64,
}

#[derive(Debug, Default)]
pub struct Page {
    /// Retention removed events that this reader has not seen.
    pub gap: bool,
    pub events: Vec<Positioned>,
    /// There may be more to read right away.
    pub more: bool,
}

/// Reads every event of a scope at least once, those of one session in order. An event that is
/// committed late, after others with a higher number, is still delivered.
#[derive(Debug)]
pub struct Reader {
    scope: Scope,
    /// Everything up to here was delivered, and nothing can be added to it.
    position: i64,
    /// Highest number seen.
    highest: i64,
    /// What was delivered above `position`.
    delivered: BTreeSet<i64>,
    /// Up to where the loss of events was already reported.
    reported: i64,
}

impl Reader {
    /// Start after `cursor`, or with what happens from now on. Takes its own turns at the hub.
    pub async fn open(
        hub: &EventHub,
        ctx: &TenantContext,
        scope: Scope,
        cursor: Option<Cursor>,
    ) -> Result<Self, Error> {
        let turn = hub.turn().await;
        let mut tx = tenant_tx(hub.pool(), ctx).await?;
        let highest: i64 = sqlx::query_scalar(match scope {
            Scope::Tenant => {
                "SELECT COALESCE(max(seq), 0) FROM events
                 WHERE tenant_id = $1 AND $2::uuid IS NULL"
            }
            Scope::Session(_) => {
                "SELECT COALESCE(max(seq), 0) FROM events WHERE tenant_id = $1 AND session_id = $2"
            }
        })
        .bind(ctx.tenant_id())
        .bind(scope.session())
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let purged = purged(&mut tx, scope).await?;
        tx.commit().await?;
        drop(turn);

        let end = highest.max(purged);
        let mut reader = Self {
            scope,
            position: end,
            highest: end,
            delivered: BTreeSet::new(),
            reported: purged,
        };
        if let Some(cursor) = cursor {
            hub.observe(end);
            // Beyond the end only if the database was restored from an older backup.
            reader.position = cursor.seq.min(end);
            reader.highest = reader.position;
            reader.reported = 0;
        } else if !hub.wait_settled(end, START_WAIT).await {
            // Something below `end` may still be committed. Go back to where that is impossible
            // and mark what is already there as delivered. Limited, as only recent numbers can
            // realistically belong to a running transaction.
            let _turn = hub.turn().await;
            reader.position = hub.settled().min(end);
            let mut tx = tenant_tx(hub.pool(), ctx).await?;
            let known = reader.latest(&mut tx, MAX_UNSETTLED / 2).await?;
            tx.commit().await?;
            if known.len() == MAX_UNSETTLED / 2
                && let Some(first) = known.first()
            {
                reader.position = first - 1;
            }
            reader.highest = known.last().map_or(end, |last| end.max(*last));
            reader.delivered = known;
        }
        Ok(reader)
    }

    /// Numbers of the latest events above the position.
    async fn latest(&self, tx: &mut TenantTx, limit: usize) -> Result<BTreeSet<i64>, Error> {
        let seqs: Vec<i64> = sqlx::query_scalar(match self.scope {
            Scope::Tenant => {
                "SELECT seq FROM events WHERE tenant_id = $1 AND $2::uuid IS NULL AND seq > $3
                 ORDER BY seq DESC LIMIT $4"
            }
            Scope::Session(_) => {
                "SELECT seq FROM events WHERE tenant_id = $1 AND session_id = $2 AND seq > $3
                 ORDER BY seq DESC LIMIT $4"
            }
        })
        .bind(tx.tenant_id())
        .bind(self.scope.session())
        .bind(self.position)
        .bind(limit as i64)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(seqs.into_iter().collect())
    }

    pub fn position(&self) -> i64 {
        self.position
    }

    /// Whether events were delivered that a reconnect would repeat.
    pub fn is_unsettled(&self) -> bool {
        self.position < self.highest
    }

    /// Next events. `settled` is [`EventHub::settled`] from before `tx` began.
    pub async fn read(
        &mut self,
        tx: &mut TenantTx,
        hub: &EventHub,
        settled: i64,
    ) -> Result<Page, Error> {
        if self.delivered.len() >= MAX_UNSETTLED && settled <= self.position {
            return Ok(Page::default());
        }
        let delivered: Vec<i64> = self.delivered.iter().copied().collect();
        let events: Vec<Event> = sqlx::query_as(match self.scope {
            Scope::Tenant => {
                "SELECT id, seq, session_id, event_type, event_version, payload, occurred_at
                 FROM events WHERE tenant_id = $1 AND $2::uuid IS NULL AND seq > $3
                               AND seq <> ALL ($4)
                 ORDER BY seq LIMIT $5"
            }
            Scope::Session(_) => {
                "SELECT id, seq, session_id, event_type, event_version, payload, occurred_at
                 FROM events WHERE tenant_id = $1 AND session_id = $2 AND seq > $3
                               AND seq <> ALL ($4)
                 ORDER BY seq LIMIT $5"
            }
        })
        .bind(tx.tenant_id())
        .bind(self.scope.session())
        .bind(self.position)
        .bind(delivered)
        .bind(PAGE as i64)
        .fetch_all(&mut **tx)
        .await
        .map_err(db_err)?;
        // After the events: what was removed before they were read is noticed.
        let purged = purged(tx, self.scope).await?;
        let gap = purged > self.position.max(self.reported);
        self.reported = self.reported.max(purged);

        let full = events.len() == PAGE;
        let mut page = Page {
            gap,
            events: Vec::with_capacity(events.len()),
            more: full,
        };
        for event in events {
            self.highest = self.highest.max(event.seq);
            self.delivered.insert(event.seq);
            // Events come in order, so none is left below this one.
            self.advance(event.seq.min(settled));
            page.events.push(Positioned {
                event,
                position: self.position,
            });
        }
        if !full {
            self.highest = self.highest.max(purged);
            self.advance(self.highest.min(settled));
        }
        hub.observe(self.highest);
        Ok(page)
    }

    fn advance(&mut self, position: i64) {
        if position > self.position {
            self.position = position;
            self.delivered = self.delivered.split_off(&(position + 1));
        }
    }
}

/// Highest number that retention removed from the scope, or 0.
async fn purged(tx: &mut TenantTx, scope: Scope) -> Result<i64, Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(max(purged_seq), 0) FROM event_retention_marks
         WHERE tenant_id = $1 AND ($2::uuid IS NULL OR scope_id = $2)",
    )
    .bind(tx.tenant_id())
    .bind(scope.session())
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_are_bound_to_their_scope() {
        let (tenant, session) = (Uuid::now_v7(), Uuid::now_v7());
        let scope = Scope::Session(session);
        let raw = Cursor::new(tenant, scope, 0xabc).to_string();
        assert_eq!(Cursor::parse(&raw, tenant, scope).unwrap().seq, 0xabc);
        assert_eq!(Cursor::parse(&raw, tenant, Scope::Tenant), None);
        let other = Scope::Session(Uuid::now_v7());
        assert_eq!(Cursor::parse(&raw, tenant, other), None);

        let id = session.simple();
        for bad in [
            String::new(),
            "1".into(),
            format!("{id}-"),
            format!("{id}--1"),
            format!("{id}-+1"),
            format!("{id}-01"),
            format!("{id}-A"),
            format!("{session}-1"),
            format!("{id}-ffffffffffffffff"),
        ] {
            assert_eq!(Cursor::parse(&bad, tenant, scope), None, "{bad}");
        }
    }
}
