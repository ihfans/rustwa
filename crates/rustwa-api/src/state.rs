//! State aplikasi bersama untuk handler.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use ipnet::IpNet;
use metrics_exporter_prometheus::PrometheusHandle;
use rustwa_auth::AuthService;
use rustwa_config::Config;
use rustwa_crypto::KeyManagementProvider;
use rustwa_events::{EventHub, HubLimits};
use rustwa_media::MediaService;
use rustwa_provider::ProviderRegistry;
use rustwa_storage::PgPool;
use tokio::sync::Mutex;

use crate::rate_limit::RateLimits;
use crate::routes::media::Slots;
use crate::routes::system::ReadyChecks;

/// Informasi build (diisi oleh binary dari env saat kompilasi).
#[derive(Debug, Clone, Default)]
pub struct BuildInfo {
    pub version: &'static str,
    pub commit: Option<&'static str>,
    pub build_date: Option<&'static str>,
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    pool: PgPool,
    config: Arc<Config>,
    metrics: Option<PrometheusHandle>,
    build: BuildInfo,
    started_at: Instant,
    setup_completed: AtomicBool,
    auth: AuthService,
    kms: Option<Arc<dyn KeyManagementProvider>>,
    providers: Arc<ProviderRegistry>,
    trusted_proxies: Vec<IpNet>,
    audit_verification: Mutex<()>,
    events: EventHub,
    rate_limits: RateLimits,
    readiness: Mutex<Option<(Instant, ReadyChecks)>>,
    media: OnceLock<Arc<MediaService>>,
    media_slots: Slots,
    media_link_slots: Slots,
}

impl AppState {
    pub fn new(
        pool: PgPool,
        config: Arc<Config>,
        metrics: Option<PrometheusHandle>,
        build: BuildInfo,
        kms: Option<Arc<dyn KeyManagementProvider>>,
        providers: Arc<ProviderRegistry>,
    ) -> Self {
        let auth = AuthService::new(pool.clone())
            .with_passkeys(
                &config.site_url(),
                config.admin_url().as_ref(),
                !config.is_production(),
            )
            .with_kms(kms.clone())
            .with_site(config.site_url(), config.mail_enabled());
        let events = EventHub::new(
            pool.clone(),
            HubLimits {
                total: config.events_max_streams,
                per_tenant: config.events_max_streams_per_tenant,
                per_caller: config.events_max_streams_per_caller,
            },
        );
        Self {
            inner: Arc::new(Inner {
                events,
                auth,
                kms,
                providers,
                trusted_proxies: config.trusted_proxies(),
                rate_limits: RateLimits::new(&config),
                pool,
                config,
                metrics,
                build,
                started_at: Instant::now(),
                setup_completed: AtomicBool::new(false),
                audit_verification: Mutex::new(()),
                readiness: Mutex::new(None),
                media: OnceLock::new(),
                media_slots: Slots::api(),
                media_link_slots: Slots::links(),
            }),
        }
    }

    /// Set the media storage, once. Without it the media routes answer `SERVICE_UNAVAILABLE`.
    #[must_use]
    pub fn with_media(self, media: Arc<MediaService>) -> Self {
        self.inner.media.get_or_init(|| media);
        self
    }

    pub fn media(&self) -> Option<&MediaService> {
        self.inner.media.get().map(Arc::as_ref)
    }

    pub fn media_slots(&self) -> &Slots {
        &self.inner.media_slots
    }

    pub fn media_link_slots(&self) -> &Slots {
        &self.inner.media_link_slots
    }

    pub fn pool(&self) -> &PgPool {
        &self.inner.pool
    }

    pub fn auth(&self) -> &AuthService {
        &self.inner.auth
    }

    /// `None` when the instance has no master key.
    pub fn kms(&self) -> Option<&dyn KeyManagementProvider> {
        self.inner.kms.as_deref()
    }

    /// Providers of this instance. The API asks for capabilities only; connections belong to
    /// the worker.
    pub fn providers(&self) -> &ProviderRegistry {
        &self.inner.providers
    }

    pub fn trusted_proxies(&self) -> &[IpNet] {
        &self.inner.trusted_proxies
    }

    /// Held while an audit log is being verified, which reads all of it: one at a time.
    pub fn audit_verification(&self) -> &Mutex<()> {
        &self.inner.audit_verification
    }

    /// Last result of the readiness checks. Held while they run, so that they run once however
    /// many ask.
    pub(crate) fn readiness(&self) -> &Mutex<Option<(Instant, ReadyChecks)>> {
        &self.inner.readiness
    }

    pub fn rate_limits(&self) -> &RateLimits {
        &self.inner.rate_limits
    }

    /// Shared by the event streams.
    pub fn events(&self) -> &EventHub {
        &self.inner.events
    }

    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    pub fn metrics(&self) -> Option<&PrometheusHandle> {
        self.inner.metrics.as_ref()
    }

    pub fn build(&self) -> &BuildInfo {
        &self.inner.build
    }

    pub fn uptime_secs(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    /// Cache status setup selesai (status tidak pernah kembali ke belum-setup).
    pub fn setup_completed_cached(&self) -> bool {
        self.inner.setup_completed.load(Ordering::Relaxed)
    }

    pub fn mark_setup_completed(&self) {
        self.inner.setup_completed.store(true, Ordering::Relaxed);
    }
}
