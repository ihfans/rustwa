//! Progressive throttling of credential checks, shared by all instances through the database.
//!
//! An attempt is charged *before* the credential is checked, so parallel guesses cannot slip
//! past the limit, and refunded after success.
//!
//! Sign-in has three limits. The strict one is per account *and* client network, so failures
//! elsewhere do not lock a person out. One per network slows guessing across many accounts. A
//! high account-wide one bounds guessing spread over many networks. Whoever controls dozens of
//! networks can still exhaust that last one and block new sign-ins to the account until the
//! window ends; open sessions are unaffected.

use std::net::IpAddr;

use rustwa_core::token::hash_token;
use rustwa_core::{Error, ErrorCode};
use rustwa_storage::PgPool;
use rustwa_tenancy::db_err;
use time::OffsetDateTime;
use uuid::Uuid;

/// Limits of one kind of check.
#[derive(Debug, Clone, Copy)]
struct Rule {
    scope: &'static str,
    /// Attempts before the first lock.
    free: i32,
    lock: Lock,
}

#[derive(Debug, Clone, Copy)]
enum Lock {
    /// `base_secs`, doubling with every further failure up to `max_secs`. Failures are forgotten
    /// after `reset_secs` without an attempt.
    Progressive {
        base_secs: i64,
        max_secs: i64,
        reset_secs: i64,
    },
    /// Locked until the window that began with the first attempt ends, then counted afresh. A
    /// slow stream of failures therefore never adds up to a lock.
    Window { secs: i64 },
}

/// One account from one client network.
const LOGIN_CLIENT: Rule = Rule {
    scope: "login_client",
    free: 5,
    lock: Lock::Progressive {
        base_secs: 30,
        max_secs: 900,
        reset_secs: 24 * 3600,
    },
};
/// One account from everywhere. `LOGIN_CLIENT` lets one network make at most 12 attempts in an
/// hour, so reaching this takes at least 17 networks.
const LOGIN_ACCOUNT: Rule = Rule {
    scope: "login_account",
    free: 200,
    lock: Lock::Window { secs: 3600 },
};
const LOGIN_IP: Rule = Rule {
    scope: "login_ip",
    free: 20,
    lock: Lock::Progressive {
        base_secs: 30,
        max_secs: 900,
        reset_secs: 3600,
    },
};
const STEP_UP: Rule = Rule {
    scope: "step_up",
    free: 5,
    lock: Lock::Progressive {
        base_secs: 30,
        max_secs: 900,
        reset_secs: 24 * 3600,
    },
};
/// Authenticator and recovery codes of one account. Reached only with the right password or from
/// inside a session.
const MFA: Rule = Rule {
    scope: "mfa",
    ..STEP_UP
};
const SETUP_IP: Rule = Rule {
    scope: "setup_ip",
    free: 10,
    lock: Lock::Progressive {
        base_secs: 30,
        max_secs: 900,
        reset_secs: 3600,
    },
};

/// Password reset requests from one network.
const RESET_IP: Rule = Rule {
    scope: "reset_ip",
    ..SETUP_IP
};
/// Password reset emails to one address.
const RESET_ACCOUNT: Rule = Rule {
    scope: "reset_account",
    free: 5,
    lock: Lock::Window { secs: 3600 },
};
/// Invitation emails of one tenant.
const INVITE: Rule = Rule {
    scope: "invite",
    free: 50,
    lock: Lock::Window { secs: 3600 },
};

/// What is being throttled.
#[derive(Debug, Clone)]
pub struct Subject {
    rule: Rule,
    key_hash: [u8; 32],
    /// Success wipes the counter. For subjects shared with others (addresses, the account as a
    /// whole) it only takes back this attempt, otherwise one success would reset the limit for
    /// everybody else's guesses.
    clear_on_success: bool,
}

impl Subject {
    /// All limits of one sign-in, in locking order. They apply whether or not the account exists.
    pub fn login(email: &str, ip: Option<IpAddr>) -> [Self; 3] {
        [
            Self::login_ip(ip),
            Self::login_client(email, ip),
            Self::login_account(email),
        ]
    }

    fn login_client(email: &str, ip: Option<IpAddr>) -> Self {
        Self {
            rule: LOGIN_CLIENT,
            // A network never contains a newline, so the pair is unambiguous.
            key_hash: hash_token(&format!("{}\n{email}", network_key(ip))),
            clear_on_success: true,
        }
    }

    fn login_account(email: &str) -> Self {
        Self {
            rule: LOGIN_ACCOUNT,
            key_hash: hash_token(email),
            clear_on_success: false,
        }
    }

    fn login_ip(ip: Option<IpAddr>) -> Self {
        Self {
            rule: LOGIN_IP,
            key_hash: hash_token(&network_key(ip)),
            clear_on_success: false,
        }
    }

    /// Password confirmation inside a session. Separate from login so that a stolen session
    /// cannot lock the owner out of signing in.
    pub fn step_up(user_id: Uuid) -> Self {
        Self {
            rule: STEP_UP,
            key_hash: hash_token(&user_id.to_string()),
            clear_on_success: true,
        }
    }

    /// Codes entered as the second factor.
    pub fn mfa(user_id: Uuid) -> Self {
        Self {
            rule: MFA,
            key_hash: hash_token(&user_id.to_string()),
            clear_on_success: true,
        }
    }

    /// All limits of one password reset request, in locking order. They apply whether or not the
    /// account exists.
    pub fn password_reset(email: &str, ip: Option<IpAddr>) -> [Self; 2] {
        [
            Self {
                rule: RESET_IP,
                key_hash: hash_token(&network_key(ip)),
                clear_on_success: false,
            },
            Self {
                rule: RESET_ACCOUNT,
                key_hash: hash_token(email),
                clear_on_success: false,
            },
        ]
    }

    pub fn invite(tenant_id: Uuid) -> Self {
        Self {
            rule: INVITE,
            key_hash: hash_token(&tenant_id.to_string()),
            clear_on_success: false,
        }
    }

    pub fn setup_ip(ip: Option<IpAddr>) -> Self {
        Self {
            rule: SETUP_IP,
            key_hash: hash_token(&network_key(ip)),
            clear_on_success: false,
        }
    }
}

/// IPv6 clients usually control a whole /64.
fn network_key(ip: Option<IpAddr>) -> String {
    match ip.map(|ip| ip.to_canonical()) {
        None => "unknown".to_owned(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// Length of the lock after `failures` attempts; `window_left` is the rest of the window.
fn lock_secs(rule: &Rule, failures: i32, window_left: f64) -> Option<f64> {
    if failures < rule.free {
        return None;
    }
    Some(match rule.lock {
        Lock::Progressive {
            base_secs,
            max_secs,
            ..
        } => {
            let doublings = u32::try_from(failures - rule.free).unwrap_or(0).min(20);
            (base_secs << doublings).min(max_secs) as f64
        }
        Lock::Window { .. } => window_left,
    })
}

/// Attempts charged by [`charge`], needed to take them back.
#[must_use]
#[derive(Debug)]
pub struct Charged(Vec<(Subject, Option<OffsetDateTime>)>);

/// Error for a locked subject, with `details.retry_after_seconds`.
fn limited(retry_after: i64) -> Error {
    Error::new(ErrorCode::RateLimited)
        .with_details(serde_json::json!({ "retry_after_seconds": retry_after.max(1) }))
}

/// Charge one attempt to every subject, or fail with `RATE_LIMITED` without charging any.
/// Subjects must be passed in a consistent order (address first) to avoid deadlocks.
pub async fn charge(pool: &PgPool, subjects: &[Subject]) -> Result<Charged, Error> {
    let mut tx = pool.begin().await.map_err(db_err)?;
    let mut charged = Vec::with_capacity(subjects.len());
    for s in subjects {
        sqlx::query(
            "INSERT INTO login_throttles (scope, key_hash) VALUES ($1, $2)
             ON CONFLICT (scope, key_hash) DO NOTHING",
        )
        .bind(s.rule.scope)
        .bind(s.key_hash.as_slice())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        // The row lock serializes concurrent attempts; clock_timestamp() is read after waiting.
        sqlx::query("SELECT 1 FROM login_throttles WHERE scope = $1 AND key_hash = $2 FOR UPDATE")
            .bind(s.rule.scope)
            .bind(s.key_hash.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let (reset_secs, windowed) = match s.rule.lock {
            Lock::Progressive { reset_secs, .. } => (reset_secs as f64, false),
            Lock::Window { secs } => (secs as f64, true),
        };
        let (reset, failures, window_left, wait): (bool, i32, f64, Option<i64>) = sqlx::query_as(
            "SELECT since < now - make_interval(secs => $3), failures,
                    greatest(extract(epoch FROM since - now) + $3, 0)::float8,
                    CASE WHEN locked_until > now
                         THEN ceil(extract(epoch FROM locked_until - now))::bigint END
             FROM (SELECT failures, locked_until, clock_timestamp() AS now,
                          CASE WHEN $4 THEN window_started_at ELSE last_attempt_at END AS since
                   FROM login_throttles WHERE scope = $1 AND key_hash = $2) t",
        )
        .bind(s.rule.scope)
        .bind(s.key_hash.as_slice())
        .bind(reset_secs)
        .bind(windowed)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if let Some(wait) = wait {
            metrics::counter!("rustwa_auth_throttled_total", "scope" => s.rule.scope).increment(1);
            tracing::warn!(
                scope = s.rule.scope,
                retry_after = wait,
                "credential check throttled"
            );
            return Err(limited(wait));
        }
        let (failures, window_left) = if reset {
            (1, reset_secs)
        } else {
            (failures.saturating_add(1), window_left)
        };
        let locked_until: Option<OffsetDateTime> = sqlx::query_scalar(
            "UPDATE login_throttles SET failures = $3, last_attempt_at = clock_timestamp(),
                    window_started_at = CASE WHEN $5 THEN clock_timestamp()
                                             ELSE window_started_at END,
                    locked_until = clock_timestamp() + make_interval(secs => $4)
             WHERE scope = $1 AND key_hash = $2
             RETURNING locked_until",
        )
        .bind(s.rule.scope)
        .bind(s.key_hash.as_slice())
        .bind(failures)
        .bind(lock_secs(&s.rule, failures, window_left))
        .bind(reset)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        charged.push((s.clone(), locked_until));
    }
    tx.commit().await.map_err(db_err)?;
    Ok(Charged(charged))
}

/// Take back a successful attempt, including a lock that it set itself.
pub async fn refund(pool: &PgPool, charged: Charged) -> Result<(), Error> {
    for (s, own_lock) in &charged.0 {
        let query = if s.clear_on_success {
            sqlx::query("DELETE FROM login_throttles WHERE scope = $1 AND key_hash = $2")
                .bind(s.rule.scope)
                .bind(s.key_hash.as_slice())
        } else {
            sqlx::query(
                "UPDATE login_throttles
                 SET failures = greatest(failures - 1, 0),
                     locked_until = CASE WHEN failures - 1 < $3 OR locked_until = $4
                                         THEN NULL ELSE locked_until END
                 WHERE scope = $1 AND key_hash = $2",
            )
            .bind(s.rule.scope)
            .bind(s.key_hash.as_slice())
            .bind(s.rule.free)
            .bind(own_lock)
        };
        query.execute(pool).await.map_err(db_err)?;
    }
    Ok(())
}

/// Delete counters that no longer have any effect.
pub(crate) async fn prune(pool: &PgPool) -> Result<(), Error> {
    sqlx::query("DELETE FROM login_throttles WHERE last_attempt_at < now() - interval '2 days'")
        .execute(pool)
        .await
        .map_err(db_err)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustwa_storage::test_support::TestDb;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[test]
    fn locks_grow_and_are_capped() {
        let lock = |failures| lock_secs(&LOGIN_CLIENT, failures, 0.0);
        assert_eq!(lock(4), None);
        assert_eq!(lock(5), Some(30.0));
        assert_eq!(lock(6), Some(60.0));
        assert_eq!(lock(7), Some(120.0));
        assert_eq!(lock(i32::MAX), Some(900.0));
    }

    /// The figures stated at `LOGIN_ACCOUNT`.
    #[test]
    fn a_few_networks_cannot_reach_the_account_wide_limit() {
        let (mut elapsed, mut attempts) = (0.0, 0);
        while elapsed < 3600.0 {
            attempts += 1;
            elapsed += lock_secs(&LOGIN_CLIENT, attempts, 0.0).unwrap_or(0.0);
        }
        assert_eq!(attempts, 12);
        assert_eq!((LOGIN_ACCOUNT.free + attempts - 1) / attempts, 17);
    }

    #[test]
    fn ipv6_is_grouped_by_prefix() {
        let key = |s: &str| network_key(ip(s));
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:10.0.0.1"), key("10.0.0.1"));
        let client = |s: &str| Subject::login_client("a@example.com", ip(s)).key_hash;
        assert_eq!(client("2001:db8:1:2::1"), client("2001:db8:1:2:ffff::9"));
        assert_ne!(client("2001:db8:1:2::1"), client("2001:db8:1:3::1"));
    }

    #[tokio::test]
    async fn concurrent_attempts_cannot_exceed_the_limit() {
        let db = TestDb::new().await;
        let subject = Subject::login_client("a@example.com", ip("192.0.2.1"));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..20 {
            let (pool, s) = (db.pool().clone(), subject.clone());
            tasks.spawn(async move { charge(&pool, &[s]).await.map(drop) });
        }
        let mut allowed = 0;
        while let Some(r) = tasks.join_next().await {
            match r.unwrap() {
                Ok(()) => allowed += 1,
                Err(e) => assert_eq!(e.code(), ErrorCode::RateLimited),
            }
        }
        assert_eq!(allowed, LOGIN_CLIENT.free);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn success_clears_only_the_client_on_that_account() {
        let db = TestDb::new().await;
        let subjects = Subject::login("a@example.com", ip("192.0.2.1"));
        for _ in 0..2 {
            let _ = charge(db.pool(), &subjects).await.unwrap();
        }
        let last = charge(db.pool(), &subjects).await.unwrap();
        refund(db.pool(), last).await.unwrap();
        let rows: Vec<(String, i32)> =
            sqlx::query_as("SELECT scope, failures FROM login_throttles ORDER BY scope")
                .fetch_all(db.pool())
                .await
                .unwrap();
        assert_eq!(
            rows,
            [("login_account".to_owned(), 2), ("login_ip".to_owned(), 2)]
        );
        db.cleanup().await;
    }

    #[tokio::test]
    async fn success_removes_its_own_lock_but_not_a_later_one() {
        let db = TestDb::new().await;
        let subject = [Subject::login_ip(ip("192.0.2.1"))];
        let expire = || async {
            sqlx::query("UPDATE login_throttles SET locked_until = now() - interval '1 second'")
                .execute(db.pool())
                .await
                .unwrap();
        };
        for _ in 0..LOGIN_IP.free {
            let _ = charge(db.pool(), &subject).await.unwrap();
        }
        // The lock ran out; this attempt succeeds although it set the next one.
        expire().await;
        let own = charge(db.pool(), &subject).await.unwrap();
        refund(db.pool(), own).await.unwrap();
        let slow = charge(db.pool(), &subject)
            .await
            .expect("no lock left behind");

        // While that attempt is still being checked its lock runs out and another one fails.
        expire().await;
        let _ = charge(db.pool(), &subject).await.unwrap();
        refund(db.pool(), slow).await.unwrap();
        let err = charge(db.pool(), &subject).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::RateLimited);
        db.cleanup().await;
    }

    #[tokio::test]
    async fn account_wide_limit_is_counted_per_window() {
        let db = TestDb::new().await;
        let subject = [Subject::login_account("a@example.com")];
        for _ in 0..LOGIN_ACCOUNT.free - 1 {
            let _ = charge(db.pool(), &subject).await.unwrap();
        }
        // A success at the limit does not lock the account.
        let last = charge(db.pool(), &subject).await.unwrap();
        refund(db.pool(), last).await.unwrap();
        let _ = charge(db.pool(), &subject).await.unwrap();
        let err = charge(db.pool(), &subject).await.unwrap_err();
        let wait = err.details().unwrap()["retry_after_seconds"]
            .as_i64()
            .unwrap();
        assert!((3000..=3600).contains(&wait), "{wait}");
        // Attempts kept coming, but the window is over: counted afresh.
        sqlx::query(
            "UPDATE login_throttles SET locked_until = now() - interval '1 second',
                    window_started_at = now() - interval '3601 seconds'",
        )
        .execute(db.pool())
        .await
        .unwrap();
        for _ in 0..2 {
            let _ = charge(db.pool(), &subject).await.unwrap();
        }
        db.cleanup().await;
    }
}
