//! Client-side automatic-promotion engine (ADR-0010).
//!
//! The engine owns the safety-critical sequence:
//!
//! 1. startup acquisition / read-only fallback,
//! 2. candidate eligibility and heartbeat wait,
//! 3. acquire (`term + 1`) with the published baseline only,
//! 4. atomic promotion state write,
//! 5. pre-publish quiesce with baseline renewal,
//! 6. hello-only reconciliation against witness + baseline + peers,
//! 7. `publishing` state, first push, `published` state, renewal,
//! 8. effective-role switch, and
//! 9. renewal conflict handling and durable self-fencing.
//!
//! The engine is transport-agnostic through [`LeaseBackend`] and
//! runtime-agnostic through [`PromotionHost`]. The production witness client and
//! master/slave runtime implement those traits; tests use the real in-process
//! TLS witness with a deterministic host.
mod install;
mod publish;
mod recovery;

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sito_ha_types::bundle::{AppliedWatermark, ConfigBundle};
use sito_ha_types::config::PromotionConfig;
use sito_ha_types::status::PublicationState;
use sito_stats::MetricsRegistry;
use tracing::{error, info, warn};

use crate::error::HaError;
use crate::witness::{AcquireRequest, LeaseInfo, LeaseRecord, RenewRequest};

use super::audit::{
    COMPLETED, FENCED, LEASE_ACQUIRED, LEASE_LOST, LEASE_RENEWED, MANUAL_CONFIRMATION_CONFIRMED,
    MANUAL_CONFIRMATION_REQUIRED, PUBLISH_ABORTED, PromotionAudit, QUIESCED, RECONCILED, REFUSED,
};
use super::witness_client::{WITNESS_REQUEST_TIMEOUT, WitnessClient, WitnessClientError};

use super::acquisition::{AcquisitionDecision, AcquisitionRole, LocalContent, decide_acquisition};
use super::clock::{
    BoxFuture, ManualMonotonicClock, MonotonicClock, PromotionTimers, SystemMonotonicClock,
    SystemTimers,
};
use super::confirm::ConfirmationStore;
use super::fence::{FenceMarker, FencePersistOutcome, FenceReason, FenceStore};
use super::reconcile::{LatePeerLatch, PeerReport, ReconcileDecision, ReconcileInput, evaluate};
use super::renewal::{RenewalAction, SelfFenceCheck, SelfFenceDeadline, classify_renewal_error};
use super::state::{
    HaStateStore, LoadedState, PersistedMasterState, PromotionBookkeeping, PublicationBaseline,
};

/// Minimal witness operations the engine needs.
///
/// Boxed futures keep the trait object-safe without an async-trait dependency.
pub trait LeaseBackend: Send + Sync + 'static {
    /// `GET /v1/info`.
    fn info(&self) -> BoxFuture<'_, Result<LeaseInfo, WitnessClientError>>;
    /// `GET /v1/lease`.
    fn lease(&self) -> BoxFuture<'_, Result<Option<LeaseRecord>, WitnessClientError>>;
    /// `POST /v1/lease/acquire`.
    fn acquire(
        &self,
        request: AcquireRequest,
    ) -> BoxFuture<'_, Result<LeaseRecord, WitnessClientError>>;
    /// `POST /v1/lease/renew`.
    fn renew(
        &self,
        request: RenewRequest,
    ) -> BoxFuture<'_, Result<LeaseRecord, WitnessClientError>>;
}

impl LeaseBackend for WitnessClient {
    fn info(&self) -> BoxFuture<'_, Result<LeaseInfo, WitnessClientError>> {
        Box::pin(async move { WitnessClient::info(self).await })
    }

    fn lease(&self) -> BoxFuture<'_, Result<Option<LeaseRecord>, WitnessClientError>> {
        Box::pin(async move { WitnessClient::lease(self).await })
    }

    fn acquire(
        &self,
        request: AcquireRequest,
    ) -> BoxFuture<'_, Result<LeaseRecord, WitnessClientError>> {
        Box::pin(async move { WitnessClient::acquire(self, &request).await })
    }

    fn renew(
        &self,
        request: RenewRequest,
    ) -> BoxFuture<'_, Result<LeaseRecord, WitnessClientError>> {
        Box::pin(async move { WitnessClient::renew(self, &request).await })
    }
}

/// Configured node role from `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredRole {
    /// `server.role = "master"`.
    Master,
    /// `server.role = "slave"`.
    Slave,
}

impl ConfiguredRole {
    /// Parses the configured role string. Only the two supported roles are
    /// promotion-aware; anything else is treated as a slave (never writable
    /// from promotion).
    #[must_use]
    pub fn from_config(role: &str) -> Self {
        if role == "master" {
            Self::Master
        } else {
            Self::Slave
        }
    }
}

/// Effective in-memory role. Promotion never rewrites `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveRole {
    /// Running the slave replication worker.
    Slave,
    /// Running the master listener.
    Master,
}

/// Eligibility facts supplied by the runtime.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Eligibility {
    /// The slave is degraded (apply/mTLS/transport failure).
    pub degraded: bool,
    /// A sticky divergence/fork latch is active.
    pub diverged_or_forked: bool,
    /// A pushed configuration requires a restart that has not happened.
    pub restart_required: bool,
    /// A foreign/stale `ha_state.toml` exists that is not this node's own
    /// in-progress promotion.
    pub foreign_or_stale_state: bool,
    /// The master signing key or mTLS certificate expected by slaves is not
    /// provisioned/matching on this node.
    pub identity_mismatch: bool,
}

/// A signed pending bundle prepared by the host.
#[derive(Debug, Clone)]
pub struct PreparedBundle {
    /// The bundle at `(term, version)`.
    pub bundle: ConfigBundle,
    /// BLAKE3 hash of the signed payload (normalized).
    pub hash: String,
}

/// A monotonic self-fence deadline handle for the first publish.
///
/// The first publish performs a durable state write before it enqueues the
/// bundle. A slow fsync must not let the push happen after the local deadline
/// (or the witness expiry). The host consults [`Self::is_safe`] immediately
/// before installing/enqueueing the bundle; the engine fences when the host
/// reports that the deadline was missed.
#[derive(Clone)]
pub struct PublishDeadline {
    clock: Arc<dyn MonotonicClock>,
    deadline_millis: u64,
}

impl PublishDeadline {
    /// Builds a deadline handle for `deadline_millis` (monotonic milliseconds).
    #[must_use]
    pub fn new(clock: Arc<dyn MonotonicClock>, deadline_millis: u64) -> Self {
        Self {
            clock,
            deadline_millis,
        }
    }

    /// Whether the local self-fence deadline is still in the future.
    #[must_use]
    pub fn is_safe(&self) -> bool {
        self.clock
            .boot_millis()
            .is_ok_and(|now| now < self.deadline_millis)
    }

    /// The remaining safe time, if the boot clock is readable.
    #[must_use]
    pub fn remaining(&self) -> Option<Duration> {
        let now = self.clock.boot_millis().ok()?;
        Some(Duration::from_millis(
            self.deadline_millis.saturating_sub(now),
        ))
    }
}

/// Runtime integration points for the engine.
pub trait PromotionHost: Send + Sync + 'static {
    /// Applies the slave watermark and current local document to a bundle built
    /// at `(term, version)`. Must not install or persist the bundle.
    fn prepare_bundle(&self, term: u64, version: u64) -> Result<PreparedBundle, String>;

    /// Returns the durable applied watermark, if any.
    fn applied_watermark(&self) -> Option<AppliedWatermark>;

    /// Returns the latest **durably published** bundle baseline, if any.
    ///
    /// The engine refreshes its witness renewal baseline from this hook so a
    /// normal configuration publish does not leave the witness at the first
    /// promoted version. The implementation must read durable state only
    /// (`ha_state.toml`): an in-memory value that has not completed its second
    /// durable write is an uncommitted/pending version and must never be sent
    /// to the witness (ADR-0010, "Publish baseline vs pending promotion
    /// version").
    fn current_published_baseline(&self) -> Option<PublicationBaseline> {
        None
    }

    /// Returns the public key recorded with the persisted master state, if the
    /// runtime can supply it.
    ///
    /// A promoted candidate may have no prior `ha_state.toml` and therefore no
    /// recorded key; the engine writes this value with its own state so key
    /// loss stays detectable after a promotion.
    fn signing_key_pubkey(&self) -> Option<String> {
        None
    }

    /// Computes the signed-payload hash of a bundle already on disk.
    ///
    /// Used only for legacy state files that predate the promotion bookkeeping;
    /// a host that cannot recompute it leaves the state unknown and the engine
    /// stays read-only.
    fn hash_bundle(&self, _bundle: &ConfigBundle) -> Result<String, String> {
        Err("the host cannot recompute a legacy bundle hash".to_string())
    }

    /// Returns peer reports observed after the reconcile window, draining the
    /// runtime's queue.
    ///
    /// A peer that reports a term/version above this master after the
    /// reconciliation window is a late ahead peer: it must be latched, never
    /// overwritten, and the master must stop pushing to it.
    fn take_late_peer_reports(&self) -> Vec<PeerReport> {
        Vec::new()
    }

    /// Records a late ahead/diverged peer after reconciliation: mark it
    /// diverged and stop pushing to it.
    fn latch_peer(&self, _report: &PeerReport, _reason: &str) {}

    /// Returns local eligibility facts.
    fn eligibility(&self) -> Eligibility;

    /// Whether a master frame arrived within the effective heartbeat timeout.
    fn master_alive(&self) -> bool;

    /// Enables or disables mutating API requests. `reason` is the stable
    /// readiness/status reason.
    fn set_writable(&self, writable: bool, reason: Option<String>);

    /// Switches the effective role, stopping the other role first. The host
    /// must never run both roles at once.
    fn switch_role(&self, role: EffectiveRole) -> BoxFuture<'_, Result<(), String>>;

    /// Starts the replication listener in hello-only mode (no `ConfigPush`).
    fn begin_hello_only(&self) -> BoxFuture<'_, Result<(), String>>;

    /// Ends hello-only mode and closes/wakes sessions without sending a push.
    fn end_hello_only(&self) -> BoxFuture<'_, Result<(), String>>;

    /// Waits for the reconcile window and returns the peer reports observed.
    fn collect_reconcile_reports(&self) -> BoxFuture<'_, Result<Vec<PeerReport>, String>>;

    /// Publishes the first bundle: enqueue it to connected slaves and make it
    /// the active bundle. Returns the signed-payload hash that was pushed.
    ///
    /// The host must consult `deadline` after its durable pre-publish write and
    /// immediately before installing/enqueueing the bundle. If the deadline is
    /// no longer safe, it must return an error without pushing.
    fn publish_first<'a>(
        &'a self,
        prepared: &'a PreparedBundle,
        deadline: &'a PublishDeadline,
    ) -> BoxFuture<'a, Result<String, String>>;

    /// Stops publishing immediately (fence step 2).
    fn stop_publishing(&self);

    /// Closes replication sessions with `reason` (fence step 2).
    fn close_replication_sessions(&self, reason: &str);

    /// Critical local failure (both fence writes failed): log and exit non-zero.
    fn critical_local_failure(&self, reason: &str);
}

/// Promotion phase for the internal/status surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromotionPhase {
    /// Feature disabled.
    Disabled,
    /// Candidate waiting for master loss.
    WaitingForMasterLoss,
    /// Manual confirmation file required/awaited.
    ManualConfirmationRequired,
    /// Acquiring the lease.
    Acquiring,
    /// Pre-publish quiesce.
    Quiescing,
    /// Hello-only reconciliation.
    Reconciling,
    /// First push in progress.
    Publishing,
    /// Writable master.
    Master,
    /// Durable fence; never re-acquires.
    Fenced,
    /// Refused/aborted; stays read-only.
    Aborted,
    /// Witness unavailable/auth/TLS; retrying.
    Unavailable,
}

impl PromotionPhase {
    /// Stable status state string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::WaitingForMasterLoss => "waiting_for_master_loss",
            Self::ManualConfirmationRequired => "manual_confirmation_required",
            Self::Acquiring => "acquiring",
            Self::Quiescing => "quiescing",
            Self::Reconciling => "reconciling",
            Self::Publishing => "publishing",
            Self::Master => "master",
            Self::Fenced => "fenced",
            Self::Aborted => "aborted",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Internal promotion snapshot used by the engine and C3b2c's public status
/// builder. This is an implementation detail; the public JSON object is C3b2c.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionSnapshot {
    /// Feature enabled.
    pub enabled: bool,
    /// Node is the designated candidate.
    pub candidate: bool,
    /// Cluster identifier.
    pub cluster_id: Option<String>,
    /// Node identifier.
    pub node_id: Option<String>,
    /// Current phase.
    pub phase: PromotionPhase,
    /// Stable reason code, if any.
    pub reason: Option<String>,
    /// Term held or attempted.
    pub term: u64,
    /// Active bundle version.
    pub version: u64,
    /// Active bundle hash.
    pub bundle_hash: String,
    /// Active publication state.
    pub publication_state: PublicationState,
    /// Last published version.
    pub published_version: u64,
    /// Last published hash.
    pub published_hash: String,
    /// Witness revision of the current grant.
    pub lease_revision: Option<u64>,
    /// Last witness probe reachable.
    pub witness_reachable: bool,
    /// Remaining quiesce time.
    pub quiesce_remaining_secs: u64,
    /// Remaining reconcile time.
    pub reconcile_remaining_secs: u64,
    /// Witness-reported expiry of the current grant, Unix milliseconds.
    pub lease_expires_unix_ms: Option<i64>,
    /// Seconds until `lease_expires_unix_ms`, computed at snapshot time from
    /// the local wall clock. Display-only; never a safety input.
    pub lease_expires_in_secs: Option<u64>,
    /// Unix milliseconds of the last acquisition/renewal attempt.
    pub last_attempt_unix_ms: Option<i64>,
    /// Whether this node currently holds a live lease grant.
    ///
    /// Computed from the in-memory grant plus the self-fence deadline, not from
    /// the last status phase: a terminal read-only/abort must report false even
    /// while the supervisor is still shutting down.
    pub lease_held: bool,
    /// Promotion start timestamp.
    pub promoted_at_unix_ms: Option<i64>,
    /// Durable fence present.
    pub fenced: bool,
}

impl PromotionSnapshot {
    fn disabled() -> Self {
        Self {
            enabled: false,
            candidate: false,
            cluster_id: None,
            node_id: None,
            phase: PromotionPhase::Disabled,
            reason: Some("promotion_disabled".to_string()),
            term: 0,
            version: 0,
            bundle_hash: "none".to_string(),
            publication_state: PublicationState::Published,
            published_version: 0,
            published_hash: "none".to_string(),
            lease_revision: None,
            witness_reachable: false,
            quiesce_remaining_secs: 0,
            reconcile_remaining_secs: 0,
            lease_expires_unix_ms: None,
            lease_expires_in_secs: None,
            last_attempt_unix_ms: None,
            lease_held: false,
            promoted_at_unix_ms: None,
            fenced: false,
        }
    }
}

#[derive(Debug, Clone)]
struct LeaseGrant {
    holder: String,
    term: u64,
    revision: u64,
    baseline: PublicationBaseline,
}

/// Outcome of one acquisition/publication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromotionOutcome {
    /// Feature disabled.
    Disabled,
    /// Became a writable master.
    Master,
    /// Waiting for master loss (candidate).
    Waiting,
    /// Manual confirmation required.
    ManualConfirmationRequired,
    /// A fence marker blocks the node.
    Fenced,
    /// Read-only with a stable reason; retry later where appropriate.
    ReadOnly {
        /// Stable reason code.
        reason: String,
        /// Whether a later retry can succeed (witness/transport).
        retryable: bool,
    },
}

#[derive(Debug)]
struct EngineInner {
    snapshot: PromotionSnapshot,
    loaded: Option<PersistedMasterState>,
    bookkeeping: Option<PromotionBookkeeping>,
    grant: Option<LeaseGrant>,
    deadline: Option<SelfFenceDeadline>,
    boot_id: Option<String>,
    last_wall_unix_ms: Option<i64>,
    last_witness_now_unix_ms: Option<i64>,
    pending: Option<PreparedBundle>,
    /// Hash of the bundle staged by the crashed promotion at the version being
    /// reused. Reconciliation may use it as proof that the old publish
    /// succeeded; it is never sent to the witness as a new baseline.
    reconcile_proof_hash: Option<String>,
    latched: LatePeerLatch,
    last_acquire_conflict: bool,
    booted: bool,
}

/// The promotion engine.
pub struct PromotionEngine {
    config: PromotionConfig,
    role: ConfiguredRole,
    cluster_id: String,
    node_id: String,
    holder: String,
    backend: Arc<dyn LeaseBackend>,
    host: Arc<dyn PromotionHost>,
    state: HaStateStore,
    fence: FenceStore,
    confirm: ConfirmationStore,
    clock: Arc<dyn MonotonicClock>,
    timers: Arc<dyn PromotionTimers>,
    /// Optional ADR-0010 metrics sink owned by the runtime.
    metrics: Option<MetricsRegistry>,
    inner: Mutex<EngineInner>,
    data_dir: std::path::PathBuf,
    /// Effective candidate heartbeat timeout from `ha.ping_interval_secs`.
    heartbeat_timeout_secs: u64,
    /// Test-only hook to fail the durable `published` state write after a
    /// successful first push (the ADR's crash-window test).
    #[cfg(test)]
    fail_published_state_write: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_pending_state_write: std::sync::atomic::AtomicBool,
    /// Test-only hook invoked after the quiesce window completes and before
    /// reconciliation starts. Lets a test fail the boot clock exactly at the
    /// reconcile-window read.
    #[cfg(test)]
    quiesce_complete_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl PromotionEngine {
    /// Builds the engine for a validated promotion configuration.
    ///
    /// `data_dir` supplies `ha_state.toml`, the fence markers and the one-shot
    /// confirmation file.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: PromotionConfig,
        role: ConfiguredRole,
        data_dir: impl Into<std::path::PathBuf>,
        backend: Arc<dyn LeaseBackend>,
        host: Arc<dyn PromotionHost>,
    ) -> Result<Self, HaError> {
        Self::with_runtime(
            config,
            role,
            data_dir,
            backend,
            host,
            Arc::new(SystemMonotonicClock),
            Arc::new(SystemTimers),
        )
    }

    /// Builds the engine with injected clocks/timers (deterministic tests).
    #[allow(clippy::too_many_arguments)]
    pub fn with_runtime(
        config: PromotionConfig,
        role: ConfiguredRole,
        data_dir: impl Into<std::path::PathBuf>,
        backend: Arc<dyn LeaseBackend>,
        host: Arc<dyn PromotionHost>,
        clock: Arc<dyn MonotonicClock>,
        timers: Arc<dyn PromotionTimers>,
    ) -> Result<Self, HaError> {
        let data_dir = data_dir.into();
        let heartbeat_timeout_secs = config.effective_heartbeat_timeout_secs(15);
        if !config.enabled {
            return Ok(Self {
                config,
                role,
                cluster_id: String::new(),
                node_id: String::new(),
                holder: String::new(),
                backend,
                host,
                state: HaStateStore::new(data_dir.join("ha_state.toml")),
                fence: FenceStore::new(data_dir.clone(), "", ""),
                confirm: ConfirmationStore::with_path(data_dir.join("ha_promote.confirm"), "", ""),
                clock,
                timers,
                metrics: None,
                inner: Mutex::new(EngineInner {
                    snapshot: PromotionSnapshot::disabled(),
                    loaded: None,
                    bookkeeping: None,
                    grant: None,
                    deadline: None,
                    boot_id: None,
                    last_wall_unix_ms: None,
                    last_witness_now_unix_ms: None,
                    pending: None,
                    reconcile_proof_hash: None,
                    latched: LatePeerLatch::default(),
                    last_acquire_conflict: false,
                    booted: false,
                }),
                data_dir,
                heartbeat_timeout_secs,
                #[cfg(test)]
                fail_published_state_write: std::sync::atomic::AtomicBool::new(false),
                #[cfg(test)]
                fail_pending_state_write: std::sync::atomic::AtomicBool::new(false),
                #[cfg(test)]
                quiesce_complete_hook: Mutex::new(None),
            });
        }
        let cluster_id = config
            .cluster_id
            .clone()
            .ok_or_else(|| HaError::Validation {
                field: "ha.promotion.cluster_id".to_string(),
                reason: "cluster_id is required when promotion is enabled".to_string(),
            })?;
        let node_id = config.node_id.clone().ok_or_else(|| HaError::Validation {
            field: "ha.promotion.node_id".to_string(),
            reason: "node_id is required when promotion is enabled".to_string(),
        })?;
        let boot_id = format!(
            "{:016x}{:016x}",
            rand::random::<u64>(),
            rand::random::<u64>()
        );
        let holder = format!("{node_id}/{boot_id}");
        let mut state = HaStateStore::new(data_dir.join("ha_state.toml"))
            .with_identity(cluster_id.clone(), node_id.clone());
        // Bind the signing key at load time so a state file re-sealed with a
        // different key is refused by the store itself, not only by the
        // engine's secondary identity check.
        if let Some(pubkey) = host
            .signing_key_pubkey()
            .and_then(|hex| crate::crypto::parse_public_key(&hex).ok())
        {
            state = state.with_signing_key(pubkey);
        }
        let fence = FenceStore::new(data_dir.clone(), cluster_id.clone(), node_id.clone());
        let confirm = ConfirmationStore::new(data_dir.clone(), cluster_id.clone(), node_id.clone());
        let (initial_phase, initial_reason) = match (role, config.candidate) {
            (ConfiguredRole::Master, _) => (PromotionPhase::Acquiring, None),
            (ConfiguredRole::Slave, true) => {
                (PromotionPhase::WaitingForMasterLoss, Some("not_candidate"))
            }
            (ConfiguredRole::Slave, false) => (PromotionPhase::Aborted, Some("not_candidate")),
        };
        let snapshot = PromotionSnapshot {
            enabled: true,
            candidate: config.candidate,
            cluster_id: Some(cluster_id.clone()),
            node_id: Some(node_id.clone()),
            phase: initial_phase,
            reason: initial_reason.map(str::to_string),
            term: 0,
            version: 0,
            bundle_hash: "none".to_string(),
            publication_state: PublicationState::Published,
            published_version: 0,
            published_hash: "none".to_string(),
            lease_revision: None,
            witness_reachable: false,
            quiesce_remaining_secs: 0,
            reconcile_remaining_secs: 0,
            lease_expires_unix_ms: None,
            lease_expires_in_secs: None,
            last_attempt_unix_ms: None,
            lease_held: false,
            promoted_at_unix_ms: None,
            fenced: false,
        };
        Ok(Self {
            config,
            role,
            cluster_id,
            node_id,
            holder,
            backend,
            host,
            state,
            fence,
            confirm,
            clock,
            timers,
            metrics: None,
            inner: Mutex::new(EngineInner {
                snapshot,
                loaded: None,
                bookkeeping: None,
                grant: None,
                deadline: None,
                boot_id: None,
                last_wall_unix_ms: None,
                last_witness_now_unix_ms: None,
                pending: None,
                reconcile_proof_hash: None,
                latched: LatePeerLatch::default(),
                last_acquire_conflict: false,
                booted: false,
            }),
            data_dir,
            heartbeat_timeout_secs,
            #[cfg(test)]
            fail_published_state_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_pending_state_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            quiesce_complete_hook: Mutex::new(None),
        })
    }

    /// Overrides the effective heartbeat timeout (the runtime passes
    /// `max(45, 3 * ha.ping_interval_secs)` when the config omits it).
    #[must_use]
    pub fn with_heartbeat_timeout_secs(mut self, secs: u64) -> Self {
        self.heartbeat_timeout_secs = secs.max(1);
        self
    }

    /// Attaches the runtime metrics registry for the ADR-0010 families.
    #[must_use]
    pub fn with_metrics(mut self, metrics: MetricsRegistry) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Test-only: make the next durable `published` state write fail.
    #[cfg(test)]
    pub fn fail_published_state_write(&self) {
        self.fail_published_state_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test-only: make the next pending-state write fail.
    #[cfg(test)]
    pub fn fail_pending_state_write(&self) {
        self.fail_pending_state_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Test-only: run `hook` after quiesce and before the reconcile-window
    /// clock read.
    #[cfg(test)]
    pub fn set_quiesce_complete_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .quiesce_complete_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    #[cfg(test)]
    fn run_quiesce_complete_hook(&self) {
        let hook = self
            .quiesce_complete_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Current internal snapshot.
    #[must_use]
    pub fn snapshot(&self) -> PromotionSnapshot {
        let (mut snapshot, grant_present, deadline_safe) = {
            let inner = self.lock();
            let deadline_safe = inner.deadline.as_ref().is_some_and(|deadline| {
                matches!(deadline.check(self.clock.as_ref()), SelfFenceCheck::Safe)
            });
            (inner.snapshot.clone(), inner.grant.is_some(), deadline_safe)
        };
        snapshot.lease_expires_in_secs = snapshot.lease_expires_unix_ms.map(|expires| {
            let now = self.clock.wall_unix_ms();
            let remaining_ms = expires.saturating_sub(now);
            u64::try_from(remaining_ms / 1_000).unwrap_or(0)
        });
        snapshot.lease_held = !snapshot.fenced && grant_present && deadline_safe;
        snapshot
    }

    /// Test-only: the armed self-fence deadline in monotonic milliseconds.
    #[cfg(test)]
    #[must_use]
    pub fn self_fence_deadline_millis(&self) -> Option<u64> {
        self.lock()
            .deadline
            .as_ref()
            .map(SelfFenceDeadline::deadline_millis)
    }

    /// The current self-fence deadline as a monotonic handle for the first
    /// publish. `None` before a lease is held or after a fence.
    #[must_use]
    pub fn publish_deadline(&self) -> Option<PublishDeadline> {
        let deadline_millis = self
            .lock()
            .deadline
            .as_ref()
            .map(SelfFenceDeadline::deadline_millis)?;
        Some(PublishDeadline::new(
            Arc::clone(&self.clock),
            deadline_millis,
        ))
    }

    /// Updates the status-only waiting phase for a candidate whose master is
    /// still alive. This does not acquire, discard a confirmation or touch the
    /// write gate.
    pub fn note_waiting_for_master(&self, reason: &str) {
        self.set_phase(PromotionPhase::WaitingForMasterLoss, Some(reason));
    }

    /// The per-process witness holder identity (`node_id/boot_uuid`).
    #[must_use]
    pub fn holder(&self) -> &str {
        &self.holder
    }

    /// The data directory.
    #[must_use]
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }

    /// The fence store, exposed for the C3b2c `clear-fence` CLI.
    #[must_use]
    pub fn fence_store(&self) -> &FenceStore {
        &self.fence
    }

    /// The confirmation store, exposed for the C3b2c `confirm-promotion` CLI.
    #[must_use]
    pub fn confirmation_store(&self) -> &ConfirmationStore {
        &self.confirm
    }

    /// Validates that persisted state and the runtime signing key are the same
    /// identity.
    ///
    /// `MasterCoordinator::restore_state` performs this check on the normal
    /// (non-promotion) startup path. A promotion-enabled master loads
    /// `ha_state.toml` directly in [`Self::boot`], so it must apply the same
    /// fail-closed rule before acquisition. A rotated state paired with the old
    /// key (or vice versa) must never be signed or rewritten under a different
    /// identity.
    ///
    /// A legacy state without `signing_key_pubkey` is allowed: there is no
    /// recorded identity to compare. A configured master must expose its
    /// runtime key when the state records one; a candidate that has not loaded
    /// its key yet is checked again after eligibility loads it.
    fn validate_persisted_signing_key(&self, loaded: &LoadedState) -> Result<(), HaError> {
        let LoadedState::Present { state, .. } = loaded else {
            return Ok(());
        };
        let Some(recorded) = state.signing_key_pubkey.as_deref() else {
            return Ok(());
        };
        let Some(actual_hex) = self.host.signing_key_pubkey() else {
            if self.role == ConfiguredRole::Master {
                return Err(HaError::Validation {
                    field: "ha_signing_key".to_string(),
                    reason: format!(
                        "HA state at {} records signing key {recorded}, but the runtime did not provide its signing key; refusing to acquire or re-sign state without verifying the identity",
                        self.state.path().display()
                    ),
                });
            }
            return Ok(());
        };
        let recorded =
            crate::crypto::parse_public_key(recorded).map_err(|error| HaError::Validation {
                field: "ha_signing_key".to_string(),
                reason: format!(
                    "HA state at {} records an invalid signing key '{recorded}': {error}",
                    self.state.path().display()
                ),
            })?;
        let actual =
            crate::crypto::parse_public_key(&actual_hex).map_err(|error| HaError::Validation {
                field: "ha_signing_key".to_string(),
                reason: format!("the runtime signing key '{actual_hex}' is invalid: {error}"),
            })?;
        if recorded != actual {
            return Err(HaError::Validation {
                field: "ha_signing_key".to_string(),
                reason: format!(
                    "HA state at {} was written by signing key {}, but the loaded key is {}. ha_signing.key was lost or replaced. Restore the original key from backup, or rotate/re-enroll explicitly after an offline signing-key rotation",
                    self.state.path().display(),
                    hex::encode(recorded),
                    actual_hex
                ),
            });
        }
        Ok(())
    }

    /// Re-loads and validates the persisted signing-key identity.
    fn reload_and_validate_signing_key(&self) -> Result<LoadedState, HaError> {
        let loaded = self.state.load()?;
        self.validate_persisted_signing_key(&loaded)?;
        Ok(loaded)
    }
}

enum AcquireOutcome {
    Acquired,
    Outcome(PromotionOutcome),
}

fn fence_reason_from_code(code: &str) -> FenceReason {
    match code {
        "lease_version_regression" => FenceReason::LeaseVersionRegression,
        "lease_record_missing" => FenceReason::LeaseRecordMissing,
        "witness_auth_failed" => FenceReason::WitnessAuthFailed,
        "witness_protocol_mismatch" => FenceReason::WitnessProtocolMismatch,
        "clock_step" => FenceReason::ClockAnomaly,
        _ => FenceReason::LeaseLost,
    }
}

fn lease_is_live(record: &LeaseRecord, grant: &LeaseGrant, witness_now: Option<i64>) -> bool {
    let not_expired = witness_now.is_some_and(|now| !record.is_expired(now));
    record.holder == grant.holder
        && record.term == grant.term
        && record.revision >= grant.revision
        && not_expired
}

fn hashes_equal(left: &str, right: &str) -> bool {
    left.trim()
        .trim_start_matches("blake3:")
        .eq_ignore_ascii_case(right.trim().trim_start_matches("blake3:"))
}

/// Convenience constructor for a deterministic test clock.
#[must_use]
pub fn manual_clock(boot_millis: u64, wall_unix_ms: i64) -> Arc<ManualMonotonicClock> {
    Arc::new(ManualMonotonicClock::new(boot_millis, wall_unix_ms))
}
