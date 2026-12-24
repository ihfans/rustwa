//! Rate limits for requests to the API.
//!
//! Every limit is a number per minute that may also be used at once, and refills evenly. A request
//! passes these layers:
//!
//! 1. Before authentication, per client address: generous, it bounds how often one address can
//!    make the server look up credentials. Sign-in and other public writes have a lower limit on
//!    top. These requests stay charged even when a later layer refuses them, because the lookup
//!    is what they are charged for.
//! 2. After authentication and authorization: per caller (a person or an API key), per tenant, and
//!    for the whole instance. A refused request is charged to none of them, and a request with a
//!    wrong key never gets here, so it costs no tenant anything.
//! 3. In the handlers that queue messages: per WhatsApp session, counted in messages.
//!
//! Two limits keep a share free. All API keys of a tenant together get [`SHARED_PERCENT`] of the
//! tenant limit, the rest is left for people in the dashboard. Messages without transactional
//! priority get the same share of the session limit, the rest is left for one-time codes.
//!
//! The state is in memory, so each API process counts on its own: behind a load balancer the
//! effective limit is the configured one times the number of processes. These limits protect this
//! server and its tenants from each other. They are unrelated to limits of the messaging provider.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use governor::clock::Clock;
use governor::middleware::StateInformationMiddleware;
use governor::nanos::Nanos;
use governor::state::StateStore;
use governor::state::keyed::ShrinkableKeyedStateStore;
use governor::{Quota, RateLimiter};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rustwa_config::Config;
use rustwa_core::{Error, ErrorCode};
use rustwa_tenancy::Permission;
use serde_json::json;
use uuid::Uuid;

use crate::ApiError;
use crate::access::{Access, Principal, RouteAccess};

/// Share of a limit for API keys as a whole, and for messages that are not transactional.
const SHARED_PERCENT: u64 = 80;
/// Callers remembered per layer. Further ones share one allowance until there is room again.
const MAX_KEYS: usize = 100_000;
/// How often callers whose allowance is full again are forgotten.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// The same while a layer is at [`MAX_KEYS`].
const FULL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

const REJECTED_TOTAL: &str = "rustwa_rate_limited_total";

/// Probes and scrapes must work especially when the instance is busy.
const EXEMPT: &[&str] = &["/v1/health", "/v1/ready", "/metrics"];

/// Kind of endpoint, derived from its declaration so that new routes are covered by themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Exempt,
    General,
    /// Writes without a signed-in caller: sign-in, setup, password reset, invitations.
    PublicAuth,
    /// Writes of a signed-in caller, except sending messages, which has its own limit.
    Write,
}

impl Class {
    pub fn of(method: &Method, path: &str, rule: RouteAccess) -> Self {
        if EXEMPT.contains(&path) {
            return Self::Exempt;
        }
        if method.is_safe() {
            return Self::General;
        }
        match rule.access {
            Access::Open | Access::Public | Access::RefreshCookie => Self::PublicAuth,
            Access::Tenant(Permission::MessageSend) => Self::General,
            Access::Session
            | Access::SessionTenant(_)
            | Access::Tenant(_)
            | Access::Platform(_) => Self::Write,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    Ip,
    PublicAuth,
    Write,
    User,
    ApiKey,
    /// All API keys of a tenant.
    TenantKeys,
    Tenant,
    Instance,
    /// Messages of a session that are not transactional.
    SessionOrdinary,
    Session,
}

impl Layer {
    const ALL: [Self; 10] = [
        Self::Ip,
        Self::PublicAuth,
        Self::Write,
        Self::User,
        Self::ApiKey,
        Self::TenantKeys,
        Self::Tenant,
        Self::Instance,
        Self::SessionOrdinary,
        Self::Session,
    ];

    /// `details.scope` of the error and label of the metric.
    const fn scope(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::PublicAuth => "public_auth",
            Self::Write => "write",
            Self::User => "user",
            Self::ApiKey => "api_key",
            Self::TenantKeys | Self::Tenant => "tenant",
            Self::Instance => "instance",
            Self::SessionOrdinary | Self::Session => "session",
        }
    }

    /// 0 = no limit.
    fn per_minute(self, config: &Config) -> u32 {
        let shared = |limit: u32| match limit {
            0 => 0,
            _ => u32::try_from(u64::from(limit) * SHARED_PERCENT / 100)
                .unwrap_or(limit)
                .max(1),
        };
        match self {
            Self::Ip => config.rate_limit_ip_per_minute,
            Self::PublicAuth => config.rate_limit_public_auth_per_minute,
            Self::Write => config.rate_limit_write_per_minute,
            Self::User => config.rate_limit_user_per_minute,
            Self::ApiKey => config.rate_limit_api_key_per_minute,
            Self::TenantKeys => shared(config.rate_limit_tenant_per_minute),
            Self::Tenant => config.rate_limit_tenant_per_minute,
            Self::Instance => config.rate_limit_instance_per_minute,
            Self::SessionOrdinary => shared(config.rate_limit_session_messages_per_minute),
            Self::Session => config.rate_limit_session_messages_per_minute,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    /// `None` = unknown address; those share one allowance.
    Ip(Option<IpAddr>),
    Id(Uuid),
    Instance,
}

impl Key {
    /// One IPv6 customer has at least a /64 and could otherwise use a new address per request.
    fn ip(ip: Option<IpAddr>) -> Self {
        Self::Ip(ip.map(|ip| match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX))),
            v4 => v4,
        }))
    }
}

/// Time since the limiter was created. Tests can stop it and move it forward.
#[derive(Debug, Clone)]
struct Monotonic {
    started: Instant,
    /// Reading at which the clock stands still, 0 = it runs.
    stopped_at: Arc<AtomicU64>,
    skipped: Arc<AtomicU64>,
}

impl Monotonic {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            stopped_at: Arc::default(),
            skipped: Arc::default(),
        }
    }

    fn elapsed(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

impl Clock for Monotonic {
    type Instant = Nanos;

    fn now(&self) -> Nanos {
        let elapsed = match self.stopped_at.load(Ordering::Relaxed) {
            0 => self.elapsed(),
            stopped => stopped,
        };
        Nanos::new(elapsed.saturating_add(self.skipped.load(Ordering::Relaxed)))
    }
}

/// State per key with an upper bound on the number of keys. Unlike the stores of `governor` it can
/// give back what was taken.
#[derive(Debug)]
struct Store<K> {
    states: Mutex<States<K>>,
    max_keys: usize,
}

#[derive(Debug)]
struct States<K> {
    by_key: HashMap<K, Nanos>,
    /// Shared by the keys that do not fit.
    overflow: Option<Nanos>,
}

impl<K: Hash + Eq + Clone> Store<K> {
    fn new(max_keys: usize) -> Self {
        Self {
            states: Mutex::new(States {
                by_key: HashMap::new(),
                overflow: None,
            }),
            max_keys,
        }
    }

    fn lock(&self) -> MutexGuard<'_, States<K>> {
        // Every update is a single assignment, so a panic cannot leave a broken state behind.
        self.states.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn give_back(&self, key: &K, amount: Nanos) {
        let mut states = self.lock();
        let full = states.by_key.len() >= self.max_keys;
        let States { by_key, overflow } = &mut *states;
        let state = match by_key.get_mut(key) {
            Some(state) => Some(state),
            None if full => overflow.as_mut(),
            None => None,
        };
        if let Some(state) = state {
            *state = state.saturating_sub(amount);
        }
    }
}

/// Lets the limiter and [`Bucket`] share a store.
#[derive(Debug)]
struct Shared<K>(Arc<Store<K>>);

impl<K: Hash + Eq + Clone> StateStore for Shared<K> {
    type Key = K;

    fn measure_and_replace<T, F, E>(&self, key: &K, f: F) -> Result<T, E>
    where
        F: Fn(Option<Nanos>) -> Result<(T, Nanos), E>,
    {
        let mut states = self.0.lock();
        if let Some(state) = states.by_key.get_mut(key) {
            let (outcome, next) = f(Some(*state))?;
            *state = next;
            return Ok(outcome);
        }
        if states.by_key.len() >= self.0.max_keys {
            let (outcome, next) = f(states.overflow)?;
            states.overflow = Some(next);
            return Ok(outcome);
        }
        let (outcome, next) = f(None)?;
        states.by_key.insert(key.clone(), next);
        Ok(outcome)
    }
}

impl<K: Hash + Eq + Clone> ShrinkableKeyedStateStore<K> for Shared<K> {
    fn retain_recent(&self, drop_below: Nanos) {
        let mut states = self.0.lock();
        states.by_key.retain(|_, state| *state >= drop_below);
        let len = states.by_key.len();
        if states.by_key.capacity() > 4 * len.max(256) {
            states.by_key.shrink_to(2 * len);
        }
    }

    fn len(&self) -> usize {
        self.0.lock().by_key.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One layer: the same limit for each of its keys.
struct Bucket {
    layer: Layer,
    limit: NonZeroU32,
    store: Arc<Store<Key>>,
    limiter: RateLimiter<Key, Shared<Key>, Monotonic, StateInformationMiddleware>,
    last_sweep: AtomicU64,
}

impl Bucket {
    fn new(layer: Layer, limit: NonZeroU32, clock: Monotonic, max_keys: usize) -> Self {
        let store = Arc::new(Store::new(max_keys));
        Self {
            layer,
            limit,
            last_sweep: AtomicU64::new(clock.now().as_u64()),
            limiter: RateLimiter::new(Quota::per_minute(limit), Shared(store.clone()), clock),
            store,
        }
    }

    /// Batches larger than the limit are refused before, see [`RateLimits::batch_exceeds`].
    fn clamp(&self, amount: NonZeroU32) -> NonZeroU32 {
        amount.min(self.limit)
    }

    fn take(&self, key: &Key, amount: NonZeroU32) -> Result<Level, Denied> {
        self.sweep_if_due();
        let denied = |wait: Duration| Denied {
            layer: self.layer,
            limit: self.limit.get(),
            retry_after: wait,
        };
        match self.limiter.check_key_n(key, self.clamp(amount)) {
            Ok(Ok(state)) => Ok(Level {
                limit: self.limit.get(),
                remaining: state.remaining_burst_capacity(),
            }),
            Ok(Err(until)) => Err(denied(until.wait_time_from(self.limiter.clock().now()))),
            // Excluded by `clamp`.
            Err(_) => Err(denied(Duration::from_secs(60))),
        }
    }

    fn give_back(&self, key: &Key, amount: NonZeroU32) {
        let each = Nanos::from(Quota::per_minute(self.limit).replenish_interval());
        self.store
            .give_back(key, each * u64::from(self.clamp(amount).get()));
    }

    /// Done by the requests themselves: without requests nothing grows.
    fn sweep_if_due(&self) {
        let now = self.limiter.clock().now().as_u64();
        let last = self.last_sweep.load(Ordering::Relaxed);
        let age = Duration::from_nanos(now.saturating_sub(last));
        let due = age >= SWEEP_INTERVAL
            || (age >= FULL_SWEEP_INTERVAL && self.limiter.len() >= self.store.max_keys);
        if due
            && self
                .last_sweep
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.limiter.retain_recent();
        }
    }
}

/// What is left of a limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level {
    limit: u32,
    remaining: u32,
}

impl Level {
    pub fn write_headers(self, headers: &mut HeaderMap) {
        let missing = u64::from(self.limit.saturating_sub(self.remaining));
        let full_in = (missing * 60).div_ceil(u64::from(self.limit.max(1)));
        for (name, value) in [
            ("ratelimit-limit", u64::from(self.limit)),
            ("ratelimit-remaining", u64::from(self.remaining)),
            ("ratelimit-reset", full_in),
        ] {
            headers.insert(HeaderName::from_static(name), HeaderValue::from(value));
        }
    }
}

/// A limit is used up.
#[derive(Debug, Clone, Copy)]
pub struct Denied {
    layer: Layer,
    limit: u32,
    retry_after: Duration,
}

impl Denied {
    pub fn level(&self) -> Level {
        Level {
            limit: self.limit,
            remaining: 0,
        }
    }

    fn retry_after_seconds(&self) -> u64 {
        let partial = u64::from(self.retry_after.subsec_nanos() > 0);
        (self.retry_after.as_secs() + partial).max(1)
    }
}

impl From<Denied> for ApiError {
    /// The response gets its `Retry-After` header from the details.
    fn from(denied: Denied) -> Self {
        Error::new(ErrorCode::RateLimited)
            .with_details(json!({
                "scope": denied.layer.scope(),
                "retry_after_seconds": denied.retry_after_seconds(),
            }))
            .into()
    }
}

/// What a request has taken. Given back when dropped, unless [kept](Self::keep).
#[must_use = "dropping it gives everything back"]
pub struct Charge {
    limits: RateLimits,
    taken: Vec<(Layer, Key, NonZeroU32)>,
}

impl Charge {
    /// The work was done.
    pub fn keep(mut self) {
        self.taken.clear();
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        for (layer, key, amount) in self.taken.drain(..) {
            if let Some(bucket) = self.limits.bucket(layer) {
                bucket.give_back(&key, amount);
            }
        }
    }
}

impl fmt::Debug for Charge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Charge")
            .field("taken", &self.taken)
            .finish_non_exhaustive()
    }
}

/// All limits of this process.
#[derive(Clone)]
pub struct RateLimits {
    /// In the order of [`Layer::ALL`], `None` = no limit.
    buckets: Arc<[Option<Bucket>]>,
    clock: Monotonic,
}

impl RateLimits {
    pub fn new(config: &Config) -> Self {
        Self::build(config, MAX_KEYS)
    }

    /// Stop refilling, so that slow tests do not get more than the limits say.
    #[doc(hidden)]
    pub fn stop_clock(&self) {
        let now = self.clock.elapsed().max(1);
        self.clock.stopped_at.store(now, Ordering::Relaxed);
    }

    fn build(config: &Config, max_keys: usize) -> Self {
        let clock = Monotonic::start();
        let bucket = |layer: Layer| {
            let limit = NonZeroU32::new(layer.per_minute(config))?;
            config
                .rate_limit_enabled
                .then(|| Bucket::new(layer, limit, clock.clone(), max_keys))
        };
        Self {
            buckets: Layer::ALL.into_iter().map(bucket).collect(),
            clock,
        }
    }

    fn bucket(&self, layer: Layer) -> Option<&Bucket> {
        self.buckets.get(layer as usize)?.as_ref()
    }

    /// Take from every layer or from none. Returns the level of the layer closest to its limit.
    fn take(&self, wanted: &[(Layer, Key, u32)]) -> Result<(Charge, Option<Level>), Denied> {
        let mut charge = Charge {
            limits: self.clone(),
            taken: Vec::with_capacity(wanted.len()),
        };
        let mut lowest: Option<Level> = None;
        for &(layer, key, amount) in wanted {
            let (Some(bucket), Some(amount)) = (self.bucket(layer), NonZeroU32::new(amount)) else {
                continue;
            };
            let level = bucket.take(&key, amount).inspect_err(|denied| {
                metrics::counter!(REJECTED_TOTAL, "scope" => denied.layer.scope()).increment(1);
            })?;
            charge.taken.push((layer, key, amount));
            if lowest.is_none_or(|l| level.remaining < l.remaining) {
                lowest = Some(level);
            }
        }
        Ok((charge, lowest))
    }

    /// Before authentication.
    pub fn check_address(&self, class: Class, ip: Option<IpAddr>) -> Result<(), Denied> {
        let key = Key::ip(ip);
        let wanted = match class {
            Class::Exempt => return Ok(()),
            Class::PublicAuth => &[(Layer::PublicAuth, key, 1), (Layer::Ip, key, 1)][..],
            Class::General | Class::Write => &[(Layer::Ip, key, 1)][..],
        };
        let (charge, _) = self.take(wanted)?;
        charge.keep();
        Ok(())
    }

    /// After authorization. Returns what to tell the caller about its limits.
    pub fn check_caller(
        &self,
        class: Class,
        access: Access,
        principal: &Principal,
    ) -> Result<Option<Level>, Denied> {
        if class == Class::Exempt {
            return Ok(None);
        }
        let (caller, tenant) = match principal {
            Principal::Session(s) => (
                (Layer::User, s.user_id),
                s.tenant.as_ref().map(|t| t.context().tenant_id()),
            ),
            Principal::ApiKey(k) => (
                (Layer::ApiKey, k.key_id),
                Some(k.tenant.context().tenant_id()),
            ),
        };
        let mut wanted = Vec::with_capacity(5);
        if class == Class::Write {
            wanted.push((Layer::Write, Key::Id(caller.1), 1));
        }
        wanted.push((caller.0, Key::Id(caller.1), 1));
        // Operators must get through while tenants use up the instance: they are the ones who can
        // stop it.
        if !matches!(access, Access::Platform(_)) {
            if let Some(tenant) = tenant {
                if caller.0 == Layer::ApiKey {
                    wanted.push((Layer::TenantKeys, Key::Id(tenant), 1));
                }
                wanted.push((Layer::Tenant, Key::Id(tenant), 1));
            }
            wanted.push((Layer::Instance, Key::Instance, 1));
        }
        let (charge, level) = self.take(&wanted)?;
        charge.keep();
        Ok(level)
    }

    /// The limit per session that a request can never fit into, if there is one.
    pub fn batch_exceeds(&self, transactional: usize, other: usize) -> Option<u32> {
        let limit = |layer, n: usize| {
            let limit = self.bucket(layer)?.limit.get();
            (n > limit as usize).then_some(limit)
        };
        limit(Layer::SessionOrdinary, other)
            .or_else(|| limit(Layer::Session, transactional.saturating_add(other)))
    }

    /// Messages about to be queued for a session, which must belong to the caller. Keep the charge
    /// once they are stored.
    pub fn check_messages(
        &self,
        session_id: Uuid,
        transactional: usize,
        other: usize,
    ) -> Result<Charge, Denied> {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let key = Key::Id(session_id);
        let (charge, _) = self.take(&[
            (Layer::SessionOrdinary, key, count(other)),
            (
                Layer::Session,
                key,
                count(transactional.saturating_add(other)),
            ),
        ])?;
        Ok(charge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(config: Config, max_keys: usize) -> (RateLimits, impl Fn(u64)) {
        let limits = RateLimits::build(&config, max_keys);
        limits.stop_clock();
        let skipped = limits.clock.skipped.clone();
        let advance = move |secs: u64| {
            skipped.fetch_add(secs * 1_000_000_000, Ordering::Relaxed);
        };
        (limits, advance)
    }

    fn ip(raw: &str) -> Option<IpAddr> {
        Some(raw.parse().unwrap())
    }

    fn keys(limits: &RateLimits, layer: Layer) -> usize {
        limits.bucket(layer).unwrap().limiter.len()
    }

    #[test]
    fn layers_are_indexed_by_their_position() {
        for (i, layer) in Layer::ALL.into_iter().enumerate() {
            assert_eq!(layer as usize, i);
        }
    }

    #[test]
    fn an_allowance_is_used_up_and_refills() {
        let (l, advance) = limits(
            Config {
                rate_limit_ip_per_minute: 6,
                ..Config::default()
            },
            10,
        );
        let check = |raw| l.check_address(Class::General, ip(raw));
        for _ in 0..6 {
            check("192.0.2.1").unwrap();
        }
        let denied = check("192.0.2.1").unwrap_err();
        assert_eq!(denied.layer, Layer::Ip);
        assert_eq!(denied.retry_after_seconds(), 10);
        check("192.0.2.2").unwrap();
        l.check_address(Class::Exempt, ip("192.0.2.1")).unwrap();
        advance(10);
        check("192.0.2.1").unwrap();
        check("192.0.2.1").unwrap_err();
    }

    #[test]
    fn an_ipv6_network_counts_as_one_address() {
        let (l, _) = limits(
            Config {
                rate_limit_ip_per_minute: 1,
                ..Config::default()
            },
            10,
        );
        let check = |raw| l.check_address(Class::General, ip(raw));
        check("2001:db8:0:1::1").unwrap();
        check("2001:db8:0:1:ffff::2").unwrap_err();
        check("2001:db8:0:2::1").unwrap();
        check("192.0.2.1").unwrap();
        check("::ffff:192.0.2.1").unwrap_err();
    }

    #[test]
    fn a_refused_request_is_charged_nowhere() {
        let (l, _) = limits(
            Config {
                rate_limit_ip_per_minute: 1,
                rate_limit_public_auth_per_minute: 5,
                ..Config::default()
            },
            10,
        );
        let a = ip("192.0.2.1");
        l.check_address(Class::General, a).unwrap();
        for _ in 0..20 {
            let denied = l.check_address(Class::PublicAuth, a).unwrap_err();
            assert_eq!(denied.layer, Layer::Ip);
        }
        let auth = l.bucket(Layer::PublicAuth).unwrap();
        let left = auth.take(&Key::ip(a), NonZeroU32::MIN).unwrap();
        assert_eq!(left.remaining, 4);
    }

    #[test]
    fn transactional_messages_have_room_when_others_flood() {
        let (l, advance) = limits(
            Config {
                rate_limit_session_messages_per_minute: 10,
                ..Config::default()
            },
            10,
        );
        let (s, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        // Given back unless kept.
        drop(l.check_messages(s, 0, 8).unwrap());
        l.check_messages(s, 0, 8).unwrap().keep();
        let denied = l.check_messages(s, 0, 1).unwrap_err();
        assert_eq!(denied.layer.scope(), "session");
        l.check_messages(s, 2, 0).unwrap().keep();
        l.check_messages(s, 1, 0).unwrap_err();
        l.check_messages(other, 0, 8).unwrap().keep();
        // More than the limit at once passes when nothing else was sent.
        advance(30);
        l.check_messages(s, 0, 100).unwrap_err();
        advance(31);
        l.check_messages(s, 0, 100).unwrap().keep();
        l.check_messages(s, 0, 1).unwrap_err();
    }

    #[test]
    fn refusals_are_counted_by_layer_only() {
        let (l, _) = limits(
            Config {
                rate_limit_ip_per_minute: 1,
                ..Config::default()
            },
            10,
        );
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        metrics::with_local_recorder(&recorder, || {
            for _ in 0..3 {
                let _ = l.check_address(Class::General, ip("192.0.2.1"));
            }
        });
        let rendered = recorder.handle().render();
        assert!(
            rendered.contains("rustwa_rate_limited_total{scope=\"ip\"} 2"),
            "{rendered}"
        );
        assert!(!rendered.contains("192.0.2.1"));
    }

    #[test]
    fn idle_callers_are_forgotten() {
        let (l, advance) = limits(
            Config {
                rate_limit_ip_per_minute: 60,
                ..Config::default()
            },
            MAX_KEYS,
        );
        for n in 0..5000_u32 {
            l.check_address(Class::General, Some(IpAddr::from(n.to_be_bytes())))
                .unwrap();
        }
        assert_eq!(keys(&l, Layer::Ip), 5000);
        advance(61);
        l.check_address(Class::General, ip("192.0.2.1")).unwrap();
        assert_eq!(keys(&l, Layer::Ip), 1);
        let store = &l.bucket(Layer::Ip).unwrap().store;
        assert!(store.lock().by_key.capacity() < 2000);
    }

    #[test]
    fn the_number_of_callers_is_bounded() {
        let (l, advance) = limits(
            Config {
                rate_limit_ip_per_minute: 2,
                ..Config::default()
            },
            3,
        );
        let check = |n: u8| l.check_address(Class::General, Some(IpAddr::from([192, 0, 2, n])));
        for n in 0..3 {
            check(n).unwrap();
        }
        // The rest share one allowance; those already known keep their own.
        check(10).unwrap();
        check(11).unwrap();
        check(12).unwrap_err();
        check(0).unwrap();
        assert_eq!(keys(&l, Layer::Ip), 3);
        // Room again once the others are idle.
        advance(120);
        check(12).unwrap();
        assert_eq!(keys(&l, Layer::Ip), 1);
    }

    #[test]
    fn limits_can_be_turned_off() {
        let one = Config {
            rate_limit_ip_per_minute: 0,
            rate_limit_public_auth_per_minute: 1,
            ..Config::default()
        };
        let all = Config {
            rate_limit_enabled: false,
            ..one.clone()
        };
        let a = ip("192.0.2.1");
        let (l, _) = limits(one, 10);
        for _ in 0..100 {
            l.check_address(Class::General, a).unwrap();
        }
        l.check_address(Class::PublicAuth, a).unwrap();
        l.check_address(Class::PublicAuth, a).unwrap_err();
        let (l, _) = limits(all, 10);
        for _ in 0..100 {
            l.check_address(Class::PublicAuth, a).unwrap();
        }
    }

    #[test]
    fn classes_follow_the_declaration() {
        let of = |method: Method, path, access: Access| Class::of(&method, path, access.into());
        let send = Access::Tenant(Permission::MessageSend);
        for (class, expected) in [
            (of(Method::GET, "/v1/ready", Access::Open), Class::Exempt),
            (of(Method::GET, "/docs", Access::Open), Class::General),
            (of(Method::POST, "/x", Access::Open), Class::PublicAuth),
            (
                of(Method::POST, "/x", Access::RefreshCookie),
                Class::PublicAuth,
            ),
            (of(Method::POST, "/x", Access::Session), Class::Write),
            (of(Method::GET, "/x", Access::Session), Class::General),
            (of(Method::POST, "/x", send), Class::General),
        ] {
            assert_eq!(class, expected);
        }
    }
}
