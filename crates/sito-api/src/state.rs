//! Shared server context and Axum state extractors.

use crate::auth::manager::AuthManager;
use arc_swap::ArcSwap;
use sito_cache::DnsCache;
use sito_clients::ClientRegistry;
use sito_core::config::Config;
use sito_filter::HostsFilterEngine;
use sito_ha_types::{HaError, HaReadiness, PublishOutcome};
use sito_rewrites::RewriteTable;
use sito_stats::{MetricsRegistry, QueryLogSender, StatsDb};
use sito_transport::{AcmeServiceConfig, CertificateValidity, CertificateValidityCache};
use sito_upstream::UpstreamManager;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;

/// Master-side HA coordinator handle.
///
/// The concrete coordinator lives in `sito-ha`; a build without the `ha`
/// feature aliases the handle to `()` so [`ServerContext`] keeps the same
/// field names and `Option<...>` shape in both modes. `()` is only a unit
/// placeholder, not an HA handle: the no-HA runtime never constructs one, so
/// these fields stay `None` and the HA routes answer 501.
#[cfg(feature = "ha")]
pub type MasterCoordinatorHandle = sito_ha::MasterCoordinator;
/// Master-side HA coordinator handle (unit placeholder in no-HA builds).
#[cfg(not(feature = "ha"))]
pub type MasterCoordinatorHandle = ();

/// Slave-side HA tracker handle.
#[cfg(feature = "ha")]
pub type SlaveTrackerHandle = sito_ha::SlaveStatusTracker;
/// Slave-side HA tracker handle (unit placeholder in no-HA builds).
#[cfg(not(feature = "ha"))]
pub type SlaveTrackerHandle = ();

/// Slot shared with the promotion supervisor for a coordinator created when a
/// slave is promoted to master. `config.toml` keeps `role = "slave"`, so the
/// normal `master_coordinator` field stays `None`; publish/resync paths must
/// consult this slot as the effective master coordinator.
pub type PromotedMasterCoordinator = Arc<Mutex<Option<MasterCoordinatorHandle>>>;

/// Runtime write gate for ADR-0010 automatic promotion.
///
/// While blocked, every mutating API request returns `409 Conflict` with a
/// stable `urn:sito:ha:promotion_read_only` type for witness/quiesce reasons or
/// `urn:sito:ha:promotion_fenced` for a durable fence, plus the specific reason
/// in `detail`. The gate is independent of the configured role: an enabled
/// master is blocked from startup until it holds the lease and has published,
/// and a fenced node stays blocked across restarts.
#[derive(Debug, Default)]
pub struct HaWriteGate {
    blocked: AtomicBool,
    fenced: AtomicBool,
    effective_master: AtomicBool,
    reason: Mutex<Option<String>>,
}

impl HaWriteGate {
    /// Creates an open gate (the pre-promotion default).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Blocks mutating requests until [`Self::allow`] is called.
    pub fn block(&self, reason: impl Into<String>) {
        *self
            .reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason.into());
        self.blocked.store(true, Ordering::SeqCst);
    }

    /// Blocks and marks the node durably fenced.
    pub fn fence(&self, reason: impl Into<String>) {
        self.fenced.store(true, Ordering::SeqCst);
        self.block(reason);
    }

    /// Marks the in-memory effective role as master after promotion.
    ///
    /// `config.toml` intentionally remains `role = "slave"`; the API must use
    /// this effective-role flag instead of the configured role.
    pub fn mark_effective_master(&self) {
        self.effective_master.store(true, Ordering::SeqCst);
    }

    /// Whether this process has been promoted to the master role in memory.
    #[must_use]
    pub fn is_effective_master(&self) -> bool {
        self.effective_master.load(Ordering::SeqCst)
    }

    /// Opens the gate after a successful first publish.
    pub fn allow(&self) {
        *self
            .reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.blocked.store(false, Ordering::SeqCst);
    }

    /// Returns `(reason, fenced)` when mutating requests are blocked.
    #[must_use]
    pub fn blocked(&self) -> Option<(String, bool)> {
        if !self.blocked.load(Ordering::SeqCst) {
            return None;
        }
        let reason = self
            .reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| "ha_promotion_read_only".to_string());
        Some((reason, self.fenced.load(Ordering::SeqCst)))
    }
}

/// Shared handle for the ADR-0010 promotion status snapshot.
///
/// The promotion supervisor publishes its internal engine snapshot here after
/// every attempt/loop step; the API reads it without contacting the engine or
/// the witness. Default is the stable disabled shape, so a no-HA build or a
/// node with promotion off reports exactly that.
#[derive(Debug, Clone)]
pub struct PromotionStatusHandle {
    inner: Arc<ArcSwap<crate::models::PromotionStatus>>,
}

impl Default for PromotionStatusHandle {
    fn default() -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(
                crate::models::PromotionStatus::disabled(),
            )),
        }
    }
}

impl PromotionStatusHandle {
    /// Creates a handle with an explicit initial status.
    #[must_use]
    pub fn new(status: crate::models::PromotionStatus) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(status)),
        }
    }

    /// Publishes a new status snapshot.
    pub fn store(&self, status: crate::models::PromotionStatus) {
        self.inner.store(Arc::new(status));
    }

    /// Returns the current status snapshot.
    #[must_use]
    pub fn load(&self) -> Arc<crate::models::PromotionStatus> {
        self.inner.load_full()
    }
}

/// Shared application state container across all REST API handlers.
#[derive(Clone)]
pub struct ServerContext {
    pub config: Arc<ArcSwap<Config>>,
    /// Atomic view over config, clients and rewrites for the DNS pipeline.
    pub runtime: Arc<sito_runtime::RuntimeState>,
    /// Hot-swappable parental/service registries and their refresh status.
    pub runtime_lists: Arc<sito_clients::RuntimeLists>,
    pub config_path: PathBuf,
    pub auth_mgr: Arc<AuthManager>,
    pub stats_db: StatsDb,
    /// Node-local API replay store (`idempotency.db`), separate from stats.
    pub idempotency: crate::idempotency::IdempotencyStore,
    pub querylog_sender: QueryLogSender,
    pub metrics: MetricsRegistry,
    pub filter: Arc<HostsFilterEngine>,
    pub cache: Arc<DnsCache>,
    pub upstream: Arc<UpstreamManager>,
    pub clients: Arc<ArcSwap<ClientRegistry>>,
    pub rewrites: Arc<ArcSwap<RewriteTable>>,
    pub start_time: Instant,
    /// Pending backup restorations awaiting confirmation token: token -> (toml_content, expires_at).
    pub restore_tokens: Arc<Mutex<HashMap<String, (String, Instant)>>>,
    pub master_coordinator: Option<MasterCoordinatorHandle>,
    /// Coordinator created by an in-memory slave→master promotion.
    pub promoted_master_coordinator: PromotedMasterCoordinator,
    pub slave_tracker: Option<SlaveTrackerHandle>,
    pub resync_sender: Option<tokio::sync::mpsc::Sender<()>>,
    pub setup_pending: Arc<AtomicBool>,
    /// Server-owned readiness (listeners/TLS) published by the DNS startup
    /// path and read by `/health` and `/status`.
    pub readiness: Arc<crate::readiness::ReadinessState>,
    /// Mtime/size cache for certificate validity so the unauthenticated
    /// `/health` probe does not re-read and parse `cert.pem` on every request.
    pub cert_validity_cache: Arc<CertificateValidityCache>,
    /// Live ACME challenge-listener state when ACME is enabled; used by
    /// readiness reporting (D12 `acme_challenge_unavailable`).
    pub acme_challenges: Option<sito_transport::AcmeChallengeAvailability>,
    pub dns_starter: Option<UnboundedSender<()>>,
    /// Serializes every configuration apply/persist path (HA applier, file
    /// watcher, REST/UI handlers) so a slower older document cannot overwrite
    /// a newer one after the newer push already reached the runtime.
    pub apply_lock: Arc<tokio::sync::Mutex<()>>,
    /// ADR-0010 write gate for opt-in automatic promotion.
    pub ha_write_gate: Arc<HaWriteGate>,
    /// ADR-0010 promotion status snapshot shared with the promotion runtime.
    pub promotion_status: PromotionStatusHandle,
}

impl ServerContext {
    /// Publishes the current response-cache footprint after a manual flush,
    /// invalidation or filter/config apply. Without this, `sito_cache_size_bytes`
    /// keeps reporting memory that was already reclaimed.
    pub(crate) fn publish_cache_size(&self) {
        self.metrics
            .set_cache_size_bytes(cache_size_bytes(&self.cache));
        self.metrics
            .set_cache_ttl_reclamps(self.cache.ttl_reclamps());
    }

    /// The coordinator actually running the master role.
    ///
    /// A configured master has `master_coordinator`; a promoted slave has only
    /// the shared promotion slot. Every publish/resync/status path must use this
    /// accessor so an in-memory promotion is not silently dropped.
    #[must_use]
    #[cfg(feature = "ha")]
    pub fn active_master_coordinator(&self) -> Option<MasterCoordinatorHandle> {
        self.master_coordinator.clone().or_else(|| {
            self.promoted_master_coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        })
    }

    /// No HA build has no coordinator.
    #[must_use]
    #[cfg(not(feature = "ha"))]
    pub fn active_master_coordinator(&self) -> Option<MasterCoordinatorHandle> {
        None
    }
}

/// Converts a cache footprint into the `i64` gauge value (saturating).
pub(crate) fn cache_size_bytes(cache: &DnsCache) -> i64 {
    i64::try_from(cache.weighted_size()).unwrap_or(i64::MAX)
}

/// ACME readiness derived from the live challenge-listener state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeReadiness {
    /// ACME is enabled in the effective configuration.
    pub enabled: bool,
    /// A challenge path is available and the last issuance check succeeded.
    pub ready: bool,
    /// HTTP-01 listener bound.
    pub http01_available: bool,
    /// TCP 443 DoH listener bound with `acme-tls/1`.
    pub tls_alpn_available: bool,
    /// Stable reason code when not ready.
    pub reason: Option<&'static str>,
    /// Most recent issuance/renewal error, for the authenticated status view.
    pub last_error: Option<String>,
}

/// Computes ACME readiness from the live challenge state and configuration.
fn acme_readiness_for(
    challenges: Option<&sito_transport::AcmeChallengeAvailability>,
    config: &Config,
    cert_validity_cache: &CertificateValidityCache,
) -> AcmeReadiness {
    let acme_cfg = config.get_acme_config();
    let enabled = acme_cfg.as_ref().is_some_and(|acme| acme.enabled);
    if !enabled {
        return AcmeReadiness {
            enabled: false,
            ready: true,
            http01_available: false,
            tls_alpn_available: false,
            reason: None,
            last_error: None,
        };
    }
    let Some(challenges) = challenges else {
        return AcmeReadiness {
            enabled: true,
            ready: false,
            http01_available: false,
            tls_alpn_available: false,
            reason: Some("acme_challenge_unavailable"),
            last_error: None,
        };
    };
    let options = challenges.options();
    let last_error = challenges.last_error();
    let validity = acme_cfg
        .as_ref()
        .map_or(CertificateValidity::Missing, |acme| {
            acme_certificate_validity(config, acme, cert_validity_cache)
        });
    let (ready, reason) = acme_readiness_state(
        challenges.challenge_unavailable(),
        validity,
        last_error.is_some(),
    );
    AcmeReadiness {
        enabled,
        ready,
        http01_available: options.http01_available,
        tls_alpn_available: options.tls_alpn_available,
        reason,
        last_error,
    }
}

/// Returns the effective ACME certificate validity for readiness.
fn acme_certificate_validity(
    config: &Config,
    acme: &sito_core::config::AcmeConfig,
    cert_validity_cache: &CertificateValidityCache,
) -> CertificateValidity {
    let storage_dir = acme
        .cache_dir
        .clone()
        .unwrap_or_else(|| config.server.data_dir.join("acme"));
    let service = AcmeServiceConfig::new(
        acme.email
            .clone()
            .unwrap_or_else(|| "admin@example.com".to_string()),
        acme.domains.clone(),
        storage_dir,
    );
    cert_validity_cache.acme_validity(&service)
}

/// Maps a certificate validity to TLS component readiness (D12).
///
/// A valid certificate is ready, one expiring inside the warning window is
/// degraded (still serving), and an expired/unparseable certificate is
/// not-ready.
#[must_use]
pub fn tls_certificate_readiness(
    validity: CertificateValidity,
) -> crate::readiness::ComponentReadiness {
    match validity {
        CertificateValidity::Expired => crate::readiness::ComponentReadiness::unavailable(
            "tls_cert_expired",
            "configured static TLS certificate is expired; encrypted listeners cannot serve",
        ),
        CertificateValidity::Expiring { days_remaining } => {
            crate::readiness::ComponentReadiness::degraded(
                "tls_cert_expiring",
                format!("configured static TLS certificate expires in {days_remaining} day(s)"),
            )
        }
        CertificateValidity::Valid { .. }
        | CertificateValidity::Missing
        | CertificateValidity::Bootstrap => crate::readiness::ComponentReadiness::ready(),
    }
}

/// Whether an enabled ACME deployment has a usable current certificate that
/// takes precedence over the static pair (D12 ACME + static matrix).
fn acme_has_serving_certificate(
    config: &Config,
    cert_validity_cache: &CertificateValidityCache,
) -> bool {
    config.get_acme_config().is_some_and(|acme| {
        acme.enabled
            && matches!(
                acme_certificate_validity(config, &acme, cert_validity_cache),
                CertificateValidity::Valid { .. } | CertificateValidity::Expiring { .. }
            )
    })
}

/// Re-evaluates the configured static certificate's validity after startup.
///
/// D12 requires an expired static certificate to make `/health` not-ready even
/// when the process started with a valid one, and a hot-reloaded replacement to
/// clear the previous `tls_cert_expired`/`tls_cert_expiring` reason. Startup and
/// the certificate watcher call this directly; readiness aggregation also calls
/// it so a process that simply runs past expiry is observed on the next probe.
/// The mtime/size cache keeps the unauthenticated `/health` path cheap.
pub fn refresh_tls_certificate_readiness(
    readiness: &crate::readiness::ReadinessState,
    config: &Config,
    cert_validity_cache: &CertificateValidityCache,
) {
    // Never overwrite a startup/acceptor failure with a certificate verdict.
    // Only a previous certificate reason (or no reason at all) may be revised.
    if let Some(code) = readiness.tls().code
        && code != "tls_cert_expired"
        && code != "tls_cert_expiring"
    {
        return;
    }

    // A removed or incomplete static pair cannot carry a certificate reason.
    // Clear a stale `tls_cert_expired`/`tls_cert_expiring` left by an earlier
    // configuration; otherwise `/health` would stay not-ready forever after
    // the operator removes `[tls]` material.
    let Some(cert) =
        config
            .get_tls_config()
            .and_then(|tls| match (tls.cert.as_deref(), tls.key.as_deref()) {
                (Some(cert), Some(_key)) => Some(cert),
                _ => None,
            })
    else {
        readiness.set_tls_ready();
        return;
    };

    if acme_has_serving_certificate(config, cert_validity_cache) {
        readiness.set_tls_ready();
        return;
    }

    let state = tls_certificate_readiness(cert_validity_cache.validity(cert));
    if !state.ready {
        readiness.set_tls_unavailable(
            state.code.unwrap_or("tls_cert_expired"),
            state
                .message
                .unwrap_or_else(|| "static TLS certificate is expired".to_string()),
        );
    } else if state.code.is_some() {
        readiness.set_tls_degraded(
            state.code.unwrap_or("tls_cert_expiring"),
            state
                .message
                .unwrap_or_else(|| "static TLS certificate is expiring".to_string()),
        );
    } else {
        readiness.set_tls_ready();
    }
}

/// D12 readiness ladder for a challenge path and certificate lifetime.
///
/// A valid certificate keeps serving while renewal retries (degraded, not
/// blocking); an expiring certificate is also degraded; an expired certificate
/// or a missing challenge path is not-ready. A first boot with no certificate
/// yet and no error is issuance-pending (advisory): DNS listeners still bind.
fn acme_readiness_state(
    challenge_unavailable: bool,
    validity: CertificateValidity,
    renewal_error: bool,
) -> (bool, Option<&'static str>) {
    if challenge_unavailable {
        return (false, Some("acme_challenge_unavailable"));
    }
    match validity {
        CertificateValidity::Missing => {
            if renewal_error {
                (false, Some("acme_issuance_failed"))
            } else {
                (true, Some("acme_issuance_pending"))
            }
        }
        CertificateValidity::Bootstrap => (true, Some("acme_bootstrap_cert")),
        CertificateValidity::Expired => (false, Some("acme_cert_expired")),
        CertificateValidity::Expiring { .. } => (
            true,
            Some(if renewal_error {
                "acme_renewal_failed"
            } else {
                "acme_cert_expiring"
            }),
        ),
        CertificateValidity::Valid { .. } => {
            if renewal_error {
                (true, Some("acme_renewal_failed"))
            } else {
                (true, None)
            }
        }
    }
}

/// Whether the configuration makes HA replication part of the node's role.
///
/// `/health` and the healthcheck use this to avoid gating non-HA deployments
/// while still failing closed for a master with a listener or a slave enrolled
/// in a cluster.
#[must_use]
#[cfg(feature = "ha")]
pub fn ha_readiness_required(config: &Config) -> bool {
    sito_ha::readiness_required(config)
}

/// A build without `sito-ha` never makes replication part of the node's role,
/// so health and the healthcheck must not gate on it.
#[must_use]
#[cfg(not(feature = "ha"))]
pub fn ha_readiness_required(_config: &Config) -> bool {
    false
}

/// Whether a write-gate reason is a witness/TLS/auth failure that makes the
/// node not-ready even when it is still a slave (ADR-0010 §Observability).
#[cfg(feature = "ha")]
fn is_witness_failure_reason(reason: &str) -> bool {
    matches!(
        reason,
        "witness_unavailable"
            | "witness_auth_failed"
            | "witness_tls_failed"
            | "witness_cluster_mismatch"
            | "witness_protocol_mismatch"
            | "promotion_config_invalid"
    ) || reason.starts_with("witness_config_invalid")
        || reason.starts_with("promotion_config_invalid")
}

impl ServerContext {
    /// Current HA readiness for the configured role.
    ///
    /// Returns ready when replication is not part of the deployment. When it
    /// is, a missing runtime or an unready listener/worker is reported with a
    /// reason instead of silently treating the node as healthy.
    #[must_use]
    #[cfg(feature = "ha")]
    pub fn ha_readiness(&self, config: &Config) -> HaReadiness {
        if let Some((reason, fenced)) = self.ha_write_gate.blocked()
            && (fenced
                || config.server.role == "master"
                || self.ha_write_gate.is_effective_master()
                || is_witness_failure_reason(&reason))
        {
            // A waiting candidate is still a healthy replica; readiness follows
            // its slave tracker until it actually becomes master. A witness
            // failure or a fence, however, is not-ready even on the candidate:
            // promotion cannot proceed and the ADR defines those conditions as
            // not-ready.
            return HaReadiness::not_ready(reason);
        }
        // A role with no `[ha]` section is simply not an HA deployment. A
        // master that *did* configure `[ha]` but explicitly disabled the
        // listener (`replication_port = 0`) still has a meaningful state: the
        // coordinator carries the "replication disabled" explanation and must
        // be surfaced instead of being discarded as a generic ready.
        let effective_master = self.ha_write_gate.is_effective_master();
        if !ha_readiness_required(config) {
            if config.ha.is_some()
                && (config.server.role == "master" || effective_master)
                && let Some(coordinator) = self.active_master_coordinator()
            {
                return coordinator.readiness();
            }
            return HaReadiness::ready();
        }
        if config.server.role == "master" || effective_master {
            return self.active_master_coordinator().map_or_else(
                || {
                    HaReadiness::not_ready(
                        "master coordinator is not initialized; replication cannot run",
                    )
                },
                |coordinator| coordinator.readiness(),
            );
        }
        self.slave_tracker.as_ref().map_or_else(
            || HaReadiness::not_ready("slave tracker is not initialized; replication cannot run"),
            sito_ha::SlaveStatusTracker::readiness,
        )
    }

    /// Without HA support there is no coordinator that could be unready.
    #[must_use]
    #[cfg(not(feature = "ha"))]
    pub fn ha_readiness(&self, _config: &Config) -> HaReadiness {
        // The handles are `Option<()>` in this build; no coordinator or
        // tracker can exist, so readiness is always the disabled/ready state.
        let _ = &self.master_coordinator;
        let _ = &self.slave_tracker;
        HaReadiness::ready()
    }

    /// Current ACME readiness.
    ///
    /// D12: when ACME is enabled but neither port 80 (HTTP-01) nor a TCP 443
    /// DoH listener (TLS-ALPN-01) is available, readiness is false with the
    /// stable reason `acme_challenge_unavailable`. A failed issuance is
    /// reported separately so an existing certificate can still serve traffic.
    #[must_use]
    pub fn acme_readiness(&self, config: &Config) -> AcmeReadiness {
        acme_readiness_for(
            self.acme_challenges.as_ref(),
            config,
            &self.cert_validity_cache,
        )
    }

    /// Blocking-only readiness used by the unauthenticated `/health` probe.
    ///
    /// The advisory stats database probe is deliberately excluded: `/health`
    /// only renders the status word, so running a `SELECT 1` there would add
    /// unauthenticated storage I/O without changing the response. `/status` and
    /// the UI use [`Self::readiness_report`], which includes the probe.
    #[must_use]
    pub fn health_report(&self) -> crate::readiness::ReadinessReport {
        self.build_readiness_report(None)
    }

    /// Aggregated readiness used by `/status` and the UI.
    ///
    /// Blocking components are listeners, TLS, ACME, HA and a filter engine
    /// with no usable snapshot. A retained/partial filter snapshot, an expiring
    /// certificate and a stats database/writer outage are advisory reasons
    /// only: resolution still works, so they are surfaced in `/status` without
    /// failing `/health` (P2-89/D8/D12 policy).
    pub async fn readiness_report(&self) -> crate::readiness::ReadinessReport {
        let stats = self.stats_readiness_message().await;
        self.build_readiness_report(stats.as_deref())
    }

    fn build_readiness_report(&self, stats: Option<&str>) -> crate::readiness::ReadinessReport {
        let config = self.config.load();
        // A process can outlive its static certificate. Re-evaluate it on every
        // readiness build (cached by mtime/size) so `/health` flips to not-ready
        // at expiry and recovers after a watcher reload, without a rebind or
        // restart. Startup/acceptor failures are preserved by the guard inside.
        refresh_tls_certificate_readiness(&self.readiness, &config, &self.cert_validity_cache);
        let acme = self.acme_readiness(&config);
        let ha = self.ha_readiness(&config);
        let filter = self.filter.status();

        crate::readiness::ReadinessReport::from_parts(crate::readiness::ReadinessInputs {
            listeners: self.readiness.listeners(),
            tls: self.readiness.tls(),
            acme: &acme,
            ha: &ha,
            filter: &filter,
            stats,
        })
    }

    /// Probes the stats database/writer for `/status`.
    ///
    /// The probe is bounded so a locked SQLite pool cannot stall an admin
    /// request or the container healthcheck. A failure is advisory: it is
    /// reported as a readiness reason but does not make the DNS service
    /// not-ready.
    async fn stats_readiness_message(&self) -> Option<String> {
        if self.stats_db.is_closed() || self.querylog_sender.is_closed() {
            return Some("stats database or query-log writer is closed".to_string());
        }
        let probe = tokio::time::timeout(
            std::time::Duration::from_millis(750),
            self.stats_db.health_check(),
        )
        .await;
        match probe {
            Ok(Ok(())) => None,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "Stats readiness probe failed");
                Some("stats database probe failed".to_string())
            }
            Err(_) => {
                tracing::warn!("Stats readiness probe timed out");
                Some("stats database probe timed out".to_string())
            }
        }
    }

    /// Acquires the configuration apply/persist lock.
    ///
    /// Every writer must hold this guard from *before* it reads
    /// [`ServerContext::config`] until it has called a `*_locked` apply variant,
    /// so a concurrent writer cannot read an older snapshot and overwrite a
    /// newer one (lost update).
    pub async fn lock_config_apply(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.apply_lock.clone().lock_owned().await
    }

    /// Publishes a mirror config handle for startup/test helpers.
    ///
    /// This is not an apply: it does not advance the runtime generation, does
    /// not update the DNSSEC validator/cache epoch, and does not publish the
    /// filter. Admin writes, the watcher, restore and HA must go through
    /// [`crate::config_apply::apply_and_persist_config`] or its `_locked`
    /// variant. Retained for test/bootstrap code only.
    pub fn set_config(&self, config: Config) {
        self.runtime.set_config(config);
    }

    /// Publishes a mirror client-registry handle for startup/test helpers.
    ///
    /// Not an apply; production client changes go through the config apply
    /// pipeline so the registry and the published config generation agree.
    pub fn set_clients(&self, clients: ClientRegistry) {
        self.runtime.set_clients(clients);
    }

    /// Publishes a mirror rewrite-table handle for startup/test helpers.
    ///
    /// Not an apply; production rewrite changes go through the config apply
    /// pipeline.
    pub fn set_rewrites(&self, rewrites: RewriteTable) {
        self.runtime.set_rewrites(rewrites);
    }

    /// Returns whether the server is running in setup-pending bootstrap mode.
    pub fn is_setup_pending(&self) -> bool {
        self.setup_pending.load(Ordering::SeqCst)
    }

    /// Updates the setup-pending state.
    pub fn set_setup_pending(&self, pending: bool) {
        self.setup_pending.store(pending, Ordering::SeqCst);
    }

    /// Resolves the URL of the master node for redirect headers (`X-Dnsd-Master`).
    #[cfg(feature = "ha")]
    pub fn resolve_master_url(&self) -> String {
        if let Some(ref tracker) = self.slave_tracker
            && let Some(ref url) = tracker.master_url
        {
            return url.clone();
        }
        let config = self.config.load();
        if let Ok(ha_cfg) = sito_ha::config_from_unvalidated(&config)
            && let Some(ref url) = ha_cfg.master_url
        {
            return url.clone();
        }
        // No configured master URL: return empty and let callers omit the
        // header rather than pointing clients at a placeholder host.
        String::new()
    }

    /// Resolves the URL of the master node for redirect headers (`X-Dnsd-Master`).
    ///
    /// Without `sito-ha` no slave tracker exists, but the raw `[ha]` section
    /// still carries the operator's `master_url`. Parsing the portable type
    /// keeps the header behavior unchanged even for a config the validator
    /// would reject before startup.
    #[cfg(not(feature = "ha"))]
    pub fn resolve_master_url(&self) -> String {
        let config = self.config.load();
        if let Some(value) = config.ha.as_ref()
            && let Ok(ha_cfg) = sito_ha_types::HaConfig::from_toml_value(value)
            && let Some(ref url) = ha_cfg.master_url
        {
            return url.clone();
        }
        String::new()
    }

    /// Publishes an updated HA configuration bundle to all connected replica slaves,
    /// incrementing the configuration version monotonic counter.
    ///
    /// Returns the observable publish outcome. Sanitization/read/persist
    /// failures are errors, never an empty bundle; an oversized envelope is
    /// `TooLarge` because it is a configuration error the caller must surface
    /// (and roll back). A failed publish is also recorded in HA readiness and
    /// a bounded background retry is scheduled.
    ///
    /// A build without the `ha` feature has no coordinator and returns
    /// [`PublishOutcome::NoSlaves`] without touching the filesystem.
    pub async fn publish_bundle(&self) -> Result<PublishOutcome, HaError> {
        self.publish_bundle_with_retry().await.0
    }

    /// Like [`Self::publish_bundle`], but also reports the delay before the
    /// first attempt of a newly scheduled background retry.
    ///
    /// `None` means no new retry loop was started (no HA coordinator, or one is
    /// already running with its own backoff schedule). Callers that expose a
    /// `retry_at` timestamp must omit it in that case instead of guessing.
    #[cfg(feature = "ha")]
    pub async fn publish_bundle_with_retry(
        &self,
    ) -> (Result<PublishOutcome, HaError>, Option<std::time::Duration>) {
        let result = self.publish_bundle_inner().await;
        let mut retry_delay = None;
        if let Err(e) = &result {
            // Some failures happen before the coordinator sees a bundle
            // (unreadable/empty/sanitize/secret/version errors). They must
            // still make HA readiness false, not only return an API error.
            if let Some(coordinator) = self.active_master_coordinator() {
                coordinator.mark_publish_failed(e.to_string());
            }
            retry_delay = self.schedule_publish_retry();
        }
        (result, retry_delay)
    }

    /// Without HA there is no coordinator to publish to: this is a successful
    /// no-op so a local apply is never rolled back for an absent feature.
    #[cfg(not(feature = "ha"))]
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)] // Shared call-site signature with the HA build.
    pub async fn publish_bundle_with_retry(
        &self,
    ) -> (Result<PublishOutcome, HaError>, Option<std::time::Duration>) {
        let _ = &self.master_coordinator;
        (Ok(PublishOutcome::NoSlaves), None)
    }

    #[cfg(feature = "ha")]
    async fn publish_bundle_inner(&self) -> Result<PublishOutcome, HaError> {
        if let Some((reason, fenced)) = self.ha_write_gate.blocked() {
            return Err(HaError::Validation {
                field: "ha_promotion".to_string(),
                reason: format!(
                    "{}: {reason}",
                    if fenced {
                        "ha_promotion_fenced"
                    } else {
                        "ha_promotion_read_only"
                    }
                ),
            });
        }
        let Some(coordinator) = self.active_master_coordinator() else {
            return Ok(PublishOutcome::NoSlaves);
        };

        let config = self.config.load();
        let raw_toml = match tokio::fs::read_to_string(&self.config_path).await {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::to_string_pretty(&**config)
                .map_err(|e| {
                    HaError::Serialization(format!(
                        "Failed to serialize the running configuration for HA publication: {e}"
                    ))
                })?,
            Err(e) => {
                return Err(HaError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to read '{}' for HA publication: {e}",
                        self.config_path.display()
                    ),
                )));
            }
        };
        // Defense in depth: refuse to broadcast a bundle that embeds a known
        // secret in plaintext. Keep the parsed HA config alive so its token can
        // be borrowed for the builder's final-bundle scan. An unparseable
        // `[ha]` section must fail the publish: silently skipping the scan
        // would broadcast a bundle without the token redaction check.
        let ha_cfg = sito_ha::config_from_unvalidated(&config).map_err(|e| match e {
            HaError::Validation { field, reason } => HaError::Validation {
                field,
                reason: format!("{reason} (source: '{}')", self.config_path.display()),
            },
            other => other,
        })?;
        let known_secrets: Vec<&str> = ha_cfg.slave_token.as_deref().into_iter().collect();

        let new_version = coordinator
            .get_current_version()
            .checked_add(1)
            .ok_or_else(|| HaError::Validation {
                field: "version".to_string(),
                reason:
                    "Refusing to publish HA bundle: the configuration version sequence is exhausted"
                        .to_string(),
            })?;
        let bundle = sito_ha::build_config_bundle(
            &config,
            &raw_toml,
            new_version,
            coordinator.get_current_term(),
            &known_secrets,
        )
        .map_err(|e| match e {
            // Preserve the variant; add the source path only to validation
            // failures so operators can find the offending file.
            HaError::Validation { field, reason } if field == "config_toml" => {
                HaError::Validation {
                    field,
                    reason: format!("{reason} (source: '{}')", self.config_path.display()),
                }
            }
            other => other,
        })?;

        match coordinator.publish_bundle_async(bundle).await {
            Ok(outcome) => {
                tracing::info!(
                    version = new_version,
                    outcome = ?outcome,
                    "Updated HA bundle"
                );
                Ok(outcome)
            }
            Err(e) => {
                tracing::error!(
                    version = new_version,
                    "Failed to update HA bundle and broadcast to slaves: {e}"
                );
                Err(e)
            }
        }
    }

    /// Publishes the current generation while holding the config apply lock.
    ///
    /// The background retry loop runs outside an apply request, so without this
    /// lock it could read `config.toml` and publish a snapshot behind a
    /// concurrent apply, replacing a newer bundle with a stale one (R-25).
    /// Taking the lock per attempt keeps each retry coherent with the writer
    /// that currently owns the apply/persist transaction.
    #[cfg(feature = "ha")]
    async fn publish_bundle_serialized(&self) -> Result<PublishOutcome, HaError> {
        let _apply_guard = self.lock_config_apply().await;
        self.publish_bundle().await
    }

    /// Spawns the bounded background retry loop for an already-claimed
    /// coordinator retry guard.
    ///
    /// Kept separate from [`Self::schedule_publish_retry`] so tests can observe
    /// the spawned loop itself: every attempt goes through
    /// [`Self::publish_bundle_serialized`], and the loop releases the
    /// coordinator retry guard when it finishes.
    #[cfg(feature = "ha")]
    fn spawn_publish_retry(
        &self,
        coordinator: MasterCoordinatorHandle,
        initial_delay: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let retry_ctx = self.clone();
        tokio::spawn(async move {
            let mut delay = initial_delay;
            for attempt in 1..=5 {
                tokio::time::sleep(delay).await;
                match retry_ctx.publish_bundle_serialized().await {
                    Ok(outcome) => {
                        tracing::info!(
                            attempt,
                            outcome = ?outcome,
                            "HA publish retry completed"
                        );
                        break;
                    }
                    Err(e) => {
                        tracing::warn!(
                            attempt,
                            error = %e,
                            "HA publish retry failed; backing off"
                        );
                        delay = (delay * 2).min(std::time::Duration::from_secs(30));
                    }
                }
            }
            coordinator.end_publish_retry();
        })
    }

    /// Schedules one bounded background retry loop with exponential backoff.
    ///
    /// The local configuration has already been persisted by the caller and
    /// must not be rolled back because of an HA failure (D8). The coordinator
    /// guard keeps a burst of failed API writes from spawning many loops.
    ///
    /// Returns the initial delay only when this call started a new loop;
    /// `None` means an existing loop owns the schedule (or HA is not active).
    #[cfg(feature = "ha")]
    fn schedule_publish_retry(&self) -> Option<std::time::Duration> {
        if self.ha_write_gate.blocked().is_some() {
            return None;
        }
        let coordinator = self.active_master_coordinator()?;
        if !coordinator.begin_publish_retry() {
            return None;
        }
        let initial_delay = std::time::Duration::from_secs(1);
        // Detached: the loop owns the retry guard and releases it on finish.
        drop(self.spawn_publish_retry(coordinator, initial_delay));
        Some(initial_delay)
    }
}

/// Helper function to publish an updated configuration bundle to replica slaves.
pub async fn publish_bundle(ctx: &ServerContext) -> Result<PublishOutcome, HaError> {
    ctx.publish_bundle().await
}

// Axum FromRef implementations for modular extractors

impl axum::extract::FromRef<ServerContext> for Arc<AuthManager> {
    fn from_ref(input: &ServerContext) -> Self {
        input.auth_mgr.clone()
    }
}

impl axum::extract::FromRef<ServerContext> for StatsDb {
    fn from_ref(input: &ServerContext) -> Self {
        input.stats_db.clone()
    }
}

impl axum::extract::FromRef<ServerContext> for QueryLogSender {
    fn from_ref(input: &ServerContext) -> Self {
        input.querylog_sender.clone()
    }
}

impl axum::extract::FromRef<ServerContext> for MetricsRegistry {
    fn from_ref(input: &ServerContext) -> Self {
        input.metrics.clone()
    }
}

#[cfg(all(test, not(feature = "ha")))]
mod no_ha_tests {
    use super::*;
    use sito_ha_types::PublishOutcome;

    /// A build without `sito-ha` has no coordinator, so publication is a
    /// successful no-op: callers must not roll back a local apply or schedule
    /// a retry loop that can never succeed.
    #[tokio::test]
    async fn test_publish_bundle_is_no_slaves_without_ha_support() {
        let temp_dir = crate::test_support::temp_dir("sito_no_ha_publish");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let (result, retry_delay) = ctx.publish_bundle_with_retry().await;
        assert_eq!(
            result.expect("publication without HA must succeed"),
            PublishOutcome::NoSlaves
        );
        assert_eq!(
            retry_delay, None,
            "without HA there is no retry loop to report"
        );
        assert_eq!(
            ctx.publish_bundle()
                .await
                .expect("publication without HA must succeed"),
            PublishOutcome::NoSlaves
        );
        assert_eq!(
            publish_bundle(&ctx)
                .await
                .expect("the free helper must behave like the method"),
            PublishOutcome::NoSlaves
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// HA is not part of this build, so readiness must report the feature as
    /// disabled/ready instead of failing on a missing coordinator.
    #[tokio::test]
    async fn test_ha_readiness_is_ready_without_ha_support() {
        let temp_dir = crate::test_support::temp_dir("sito_no_ha_readiness");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let mut config = (*ctx.config.load_full()).clone();
        config.server.role = "master".to_string();
        config.ha =
            Some(toml::from_str("replication_port = 8953").expect("valid [ha] table for the test"));

        assert!(
            !ha_readiness_required(&config),
            "a build without HA must never gate health on replication"
        );
        assert_eq!(
            ctx.ha_readiness(&config),
            sito_ha_types::HaReadiness::ready()
        );
        assert!(ctx.health_report().ready);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "ha")]
    use std::time::Duration;

    /// Deferred D4b review: `publish_bundle_with_retry` must report the delay
    /// only for a newly started retry loop. A second failure while that loop is
    /// still active returns `None`, so the REST `retry_at` is omitted instead
    /// of advertising a duplicate schedule.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_publish_bundle_with_retry_reports_only_new_loop_delay() {
        let temp_dir = crate::test_support::temp_dir("sito_ha_retry_report");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "retry-report-test".to_string(),
            0,
            Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        // Force a deterministic pre-coordinator publish failure: reading the
        // configured path as a file fails when it is a directory.
        std::fs::create_dir_all(&ctx.config_path).expect("create directory at config path");

        let (first, first_delay) = ctx.publish_bundle_with_retry().await;
        assert!(first.is_err(), "the first publish must fail");
        assert_eq!(
            first_delay,
            Some(Duration::from_secs(1)),
            "the call that starts the retry loop reports its initial delay"
        );
        let first_report =
            crate::config_apply::HaPublishReport::failed_with_retry("publish failed", first_delay);
        assert!(
            first_report.retry_at.is_some(),
            "REST retry_at must be present for the newly scheduled loop"
        );

        let (second, second_delay) = ctx.publish_bundle_with_retry().await;
        assert!(second.is_err(), "the second publish must fail too");
        assert_eq!(
            second_delay, None,
            "an already-running retry loop must not report a second schedule"
        );
        let second_report =
            crate::config_apply::HaPublishReport::failed_with_retry("publish failed", second_delay);
        assert!(
            second_report.retry_at.is_none(),
            "REST retry_at must be omitted while the existing loop owns the schedule"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// R-25: the background publish retry must take the apply lock for each
    /// attempt. While another writer holds the lock, the retry is parked; the
    /// pre-fix retry read and published the stale document immediately.
    #[cfg(feature = "ha")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_publish_retry_waits_for_apply_lock() {
        let temp_dir = crate::test_support::temp_dir("sito_ha_retry_apply_lock");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "retry-apply-lock-test".to_string(),
            0,
            Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        let coordinator = ctx
            .master_coordinator
            .as_ref()
            .expect("test coordinator")
            .clone();

        let apply_guard = ctx.lock_config_apply().await;
        let retry_ctx = ctx.clone();
        let mut retry_publish =
            tokio::spawn(async move { retry_ctx.publish_bundle_serialized().await });

        // The fixed retry path is parked on the lock. A pre-fix path ignores
        // it and finishes this publish while the guard is still held.
        let finished_while_apply_held =
            tokio::time::timeout(Duration::from_millis(500), &mut retry_publish).await;
        assert!(
            finished_while_apply_held.is_err(),
            "the retry publish must not finish while another writer holds the apply lock"
        );
        assert_eq!(
            coordinator.get_current_version(),
            0,
            "no bundle may be published behind the held apply lock"
        );

        drop(apply_guard);
        let outcome = tokio::time::timeout(Duration::from_secs(5), retry_publish)
            .await
            .expect("the retry publish must complete after the apply lock is released")
            .expect("the retry task must not panic")
            .expect("the retry publish must succeed");
        assert_eq!(outcome, PublishOutcome::NoSlaves);
        assert_eq!(
            coordinator.get_current_version(),
            1,
            "the retry must publish the coherent current generation once the lock is free"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// R-25 scheduler wiring: the spawned retry loop itself (not only the
    /// serialization helper) must take the apply lock before its first publish.
    /// Reverting the loop to a bare `publish_bundle()` advances the bundle
    /// version while the test still holds the apply guard, so this test fails
    /// even though the direct serialization test above would still pass.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_scheduled_publish_retry_waits_for_apply_lock() {
        let temp_dir = crate::test_support::temp_dir("sito_ha_scheduled_retry_lock");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "scheduled-retry-apply-lock-test".to_string(),
            0,
            Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        let coordinator = ctx
            .master_coordinator
            .as_ref()
            .expect("test coordinator")
            .clone();

        // The mock context opens SQLite pools, so pause only after it exists.
        tokio::time::pause();
        let apply_guard = ctx.lock_config_apply().await;
        let initial_delay = ctx
            .schedule_publish_retry()
            .expect("an active coordinator must start a retry loop");
        assert_eq!(initial_delay, Duration::from_secs(1));

        // Run the spawned loop to its first sleep, fire that timer, then
        // return to real time so the publish IO can make progress. The loop is
        // now at its first publish attempt, parked on the held apply lock.
        tokio::task::yield_now().await;
        tokio::time::advance(initial_delay).await;
        tokio::time::resume();

        // Pre-fix the first attempt publishes immediately and advances the
        // version; post-fix it cannot finish until the guard is released.
        let published_while_blocked = tokio::time::timeout(Duration::from_millis(500), async {
            while coordinator.get_current_version() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert!(
            published_while_blocked.is_err(),
            "the scheduled retry must not publish while another writer holds the apply lock"
        );
        assert_eq!(
            coordinator.get_current_version(),
            0,
            "no bundle may be published behind the held apply lock"
        );
        assert!(
            !coordinator.begin_publish_retry(),
            "the scheduled loop must still own the coordinator retry guard"
        );

        drop(apply_guard);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                // Version 1 proves the publish ran; a successful begin proves
                // the loop reached its `end_publish_retry()` after that publish.
                if coordinator.get_current_version() == 1 && coordinator.begin_publish_retry() {
                    coordinator.end_publish_retry();
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the scheduled retry must publish and release its guard after the lock is free");
        assert_eq!(
            coordinator.get_current_version(),
            1,
            "the retry must publish exactly the coherent current generation"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// An unparseable `[ha]` section must fail the publish: skipping the
    /// known-secret scan because the section could not be parsed would let the
    /// slave token travel unredacted.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_publish_bundle_propagates_unparseable_ha_section() {
        let temp_dir = crate::test_support::temp_dir("sito_ha_bad_section_publish");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "bad-ha-section-test".to_string(),
            0,
            Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        let mut config = (*ctx.config.load_full()).clone();
        config.server.role = "master".to_string();
        // Syntactically valid TOML that fails the typed `[ha]` parse.
        config.ha = Some(
            toml::from_str("replication_port = \"not-a-port\"")
                .expect("syntactically valid [ha] table"),
        );
        ctx.set_config(config);

        let err = ctx
            .publish_bundle()
            .await
            .expect_err("an unparseable [ha] section must fail the publish");
        match err {
            HaError::Validation { field, reason } => {
                assert_eq!(field, "ha");
                assert!(
                    reason.contains("Failed to parse [ha]"),
                    "the error must name the [ha] parse failure: {reason}"
                );
            }
            other => panic!("expected an [ha] validation error, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D12: an ACME deployment with neither a port 80 listener nor a TCP 443
    /// TLS-ALPN challenge path must report `acme_challenge_unavailable`.
    #[test]
    fn test_acme_readiness_no_80_no_443() {
        let mut config = Config::default();
        config.acme = Some(sito_core::config::AcmeConfig {
            enabled: true,
            email: Some("admin@example.com".to_string()),
            domains: vec!["dns.example.com".to_string()],
            ..Default::default()
        });

        // No challenge listener at all (fresh defaults are fail-safe false).
        let challenges = sito_transport::AcmeChallengeAvailability::new(false, false);
        let readiness =
            acme_readiness_for(Some(&challenges), &config, &CertificateValidityCache::new());
        assert!(!readiness.ready);
        assert_eq!(readiness.reason, Some("acme_challenge_unavailable"));

        // Either bound listener makes ACME issuable.
        let http = sito_transport::AcmeChallengeAvailability::new(false, true);
        let readiness = acme_readiness_for(Some(&http), &config, &CertificateValidityCache::new());
        assert!(
            readiness.ready,
            "HTTP-01 on port 80 is a usable path: {readiness:?}"
        );

        let tls_alpn = sito_transport::AcmeChallengeAvailability::new(true, false);
        let readiness =
            acme_readiness_for(Some(&tls_alpn), &config, &CertificateValidityCache::new());
        assert!(
            readiness.ready,
            "TLS-ALPN-01 on 443 is a usable path: {readiness:?}"
        );

        // A failed issuance is surfaced separately but does not claim the
        // challenge path is missing.
        tls_alpn.record_error("order failed");
        let readiness =
            acme_readiness_for(Some(&tls_alpn), &config, &CertificateValidityCache::new());
        assert!(!readiness.ready);
        assert_eq!(readiness.reason, Some("acme_issuance_failed"));
        assert_eq!(readiness.last_error.as_deref(), Some("order failed"));

        // Disabled ACME is always "ready" and produces no warning signal.
        config.acme.as_mut().unwrap().enabled = false;
        let readiness =
            acme_readiness_for(Some(&challenges), &config, &CertificateValidityCache::new());
        assert!(readiness.ready);
        assert!(!readiness.enabled);
        assert_eq!(readiness.reason, None);
    }
}

#[cfg(test)]
mod readiness_tests {
    /// `/health` must not run the advisory stats `SELECT 1`; the authenticated
    /// `/status` report keeps it.
    #[tokio::test]
    async fn test_health_report_skips_the_stats_probe() {
        let dir = crate::test_support::temp_dir("sito_health_stats_split");
        let ctx = crate::test_support::mock_context(&dir).await;
        ctx.stats_db.pool().close().await;

        let health = ctx.health_report();
        assert!(health.ready);
        assert!(
            health
                .reasons
                .iter()
                .all(|reason| reason.component != "stats"),
            "/health must not spend an advisory stats probe: {:?}",
            health.reasons
        );

        let status = ctx.readiness_report().await;
        assert!(
            status
                .reasons
                .iter()
                .any(|reason| reason.component == "stats" && reason.code == "stats_unavailable"),
            "/status must still report the stats outage: {:?}",
            status.reasons
        );
        assert!(status.ready, "a stats outage stays advisory");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod acme_readiness_ladder_tests {
    use super::*;

    #[test]
    fn test_valid_certificate_is_ready() {
        assert_eq!(
            acme_readiness_state(
                false,
                CertificateValidity::Valid { days_remaining: 90 },
                false
            ),
            (true, None)
        );
    }

    #[test]
    fn test_valid_certificate_with_renewal_error_is_degraded() {
        assert_eq!(
            acme_readiness_state(
                false,
                CertificateValidity::Valid { days_remaining: 90 },
                true
            ),
            (true, Some("acme_renewal_failed"))
        );
    }

    #[test]
    fn test_expiring_certificate_is_degraded() {
        assert_eq!(
            acme_readiness_state(
                false,
                CertificateValidity::Expiring { days_remaining: 10 },
                false
            ),
            (true, Some("acme_cert_expiring"))
        );
        assert_eq!(
            acme_readiness_state(
                false,
                CertificateValidity::Expiring { days_remaining: 10 },
                true
            ),
            (true, Some("acme_renewal_failed"))
        );
    }

    #[test]
    fn test_expired_certificate_is_not_ready() {
        assert_eq!(
            acme_readiness_state(false, CertificateValidity::Expired, true),
            (false, Some("acme_cert_expired"))
        );
    }

    #[test]
    fn test_missing_certificate_is_pending_or_failed() {
        assert_eq!(
            acme_readiness_state(false, CertificateValidity::Missing, false),
            (true, Some("acme_issuance_pending"))
        );
        assert_eq!(
            acme_readiness_state(false, CertificateValidity::Missing, true),
            (false, Some("acme_issuance_failed"))
        );
    }

    #[test]
    fn test_bootstrap_certificate_is_advisory() {
        assert_eq!(
            acme_readiness_state(false, CertificateValidity::Bootstrap, false),
            (true, Some("acme_bootstrap_cert"))
        );
    }

    #[test]
    fn test_challenge_unavailable_is_not_ready_regardless_of_certificate() {
        assert_eq!(
            acme_readiness_state(
                true,
                CertificateValidity::Valid { days_remaining: 90 },
                false
            ),
            (false, Some("acme_challenge_unavailable"))
        );
    }
}

#[cfg(all(test, feature = "ha"))]
mod ha_promotion_readiness_tests {
    use super::*;

    async fn slave_context() -> (std::path::PathBuf, ServerContext) {
        let dir = crate::test_support::temp_dir("sito_ha_promotion_readiness");
        let ctx = crate::test_support::mock_context(&dir).await;
        let mut config = (*ctx.config.load_full()).clone();
        config.server.role = "slave".to_string();
        config.ha = Some(toml::from_str("replication_port = 0").expect("[ha] table"));
        ctx.config.store(std::sync::Arc::new(config));
        (dir, ctx)
    }

    #[tokio::test]
    async fn witness_failure_is_not_ready_even_for_a_candidate_but_waiting_is_ready() {
        let (dir, ctx) = slave_context().await;
        let config = ctx.config.load();

        // The candidate tracker is absent, so an unrelated readiness path is
        // not ready; start from the witness failure we care about.
        ctx.ha_write_gate.block("witness_unavailable");
        let readiness = ctx.ha_readiness(&config);
        assert!(!readiness.ready);
        assert_eq!(readiness.reason.as_deref(), Some("witness_unavailable"));

        for code in [
            "witness_auth_failed",
            "witness_tls_failed",
            "witness_cluster_mismatch",
            "witness_protocol_mismatch",
        ] {
            ctx.ha_write_gate.block(code);
            assert!(
                !ctx.ha_readiness(&config).ready,
                "{code} must make the candidate not-ready"
            );
        }

        // Waiting for master loss / confirmation is normal replica operation
        // and must not flip readiness by itself.
        ctx.ha_write_gate.block("master_alive");
        let readiness = ctx.ha_readiness(&config);
        assert_ne!(
            readiness.reason.as_deref(),
            Some("master_alive"),
            "a waiting candidate must not become not-ready merely for waiting"
        );

        // A fence is always not-ready.
        ctx.ha_write_gate.fence("ha_promotion_fenced");
        let readiness = ctx.ha_readiness(&config);
        assert!(!readiness.ready);
        assert_eq!(readiness.reason.as_deref(), Some("ha_promotion_fenced"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
