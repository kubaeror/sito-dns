//! Coordinator construction, readiness, term, and persisted state.

#[allow(clippy::wildcard_imports)]
use super::*;

/// Compares normalized signed-payload hashes, accepting an optional prefix.
pub(super) fn hashes_equal(left: &str, right: &str) -> bool {
    left.trim()
        .trim_start_matches("blake3:")
        .eq_ignore_ascii_case(right.trim().trim_start_matches("blake3:"))
}

impl MasterCoordinator {
    pub fn new(
        instance_name: String,
        initial_version: u64,
        signing_key: Arc<Ed25519SigningKey>,
        metrics: MetricsRegistry,
    ) -> Self {
        #[allow(clippy::cast_precision_loss)]
        {
            metrics.set_ha_config_version("local", initial_version as f64);
            metrics.set_ha_config_version(&instance_name, initial_version as f64);
        }
        metrics.set_ha_slaves_connected(0);

        Self {
            instance_name,
            signing_key,
            current_version: Arc::new(AtomicU64::new(initial_version)),
            current_term: Arc::new(AtomicU64::new(0)),
            active_bundle: Arc::new(Mutex::new(None)),
            active_push: Arc::new(Mutex::new(None)),
            slaves: Arc::new(Mutex::new(HashMap::new())),
            metrics,
            slave_token: None,
            ping_interval_secs: 15,
            state_path: Arc::new(Mutex::new(None)),
            pending_fallbacks: Arc::new(Mutex::new(HashSet::new())),
            stale_repushes: Arc::new(Mutex::new(HashMap::new())),
            publish_lock: Arc::new(Mutex::new(())),
            persist_lock: Arc::new(tokio::sync::Mutex::new(())),
            next_connection_id: Arc::new(AtomicU64::new(1)),
            #[cfg(test)]
            state_write_hook: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            state_write_fail_after: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            before_broadcast_hook: Arc::new(Mutex::new(None)),
            diverged: Arc::new(Mutex::new(HashMap::new())),
            active_push_history: Arc::new(Mutex::new(VecDeque::new())),
            ack_history: Arc::new(Mutex::new(HashMap::new())),
            queued_bytes: Arc::new(Mutex::new(HashMap::new())),
            last_publish_error: Arc::new(Mutex::new(None)),
            publish_retry_running: Arc::new(AtomicBool::new(false)),
            readiness: HaReadinessState::not_ready("master replication listener has not started"),
            require_slaves: Arc::new(AtomicBool::new(false)),
            require_all_slaves: Arc::new(AtomicBool::new(false)),
            acl_enforcement: Arc::new(AtomicBool::new(false)),
            promotion_enabled: Arc::new(AtomicBool::new(false)),
            promotion_bookkeeping: Arc::new(Mutex::new(None)),
            fenced: Arc::new(AtomicBool::new(false)),
            accepting_sessions: Arc::new(AtomicBool::new(true)),
            session_refusal_reason: Arc::new(Mutex::new("read_only".to_string())),
            serving: Arc::new(AtomicBool::new(true)),
            hello_only: Arc::new(AtomicBool::new(false)),
            reconcile_complete: Arc::new(AtomicBool::new(false)),
            late_peer_reports: Arc::new(Mutex::new(Vec::new())),
            latched_slaves: Arc::new(Mutex::new(HashSet::new())),
            distribution: Arc::new(Mutex::new(None)),
            distribution_last_sent: Arc::new(Mutex::new(HashMap::new())),
            peer_certificate_fingerprints: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Installs the phase-1 automatic distribution settings.
    ///
    /// Called by the runtime only when promotion is enabled and
    /// `ha.promotion.state_distribution` is not `manual`.
    #[must_use]
    pub fn with_distribution(
        self,
        distribution: Option<Arc<crate::distribution::MasterDistribution>>,
    ) -> Self {
        *sito_core::sync::lock_or_recover(&self.distribution) = distribution;
        self
    }

    /// Returns the configured phase-1 distribution settings, if enabled.
    #[must_use]
    pub fn distribution(&self) -> Option<Arc<crate::distribution::MasterDistribution>> {
        sito_core::sync::lock_or_recover(&self.distribution).clone()
    }

    /// Sets whether the listener may serve configuration pushes.
    ///
    /// This is the synchronous replication half of the promotion write gate:
    /// it is cleared before a fence/read-only transition and never inferred
    /// from the API gate afterwards.
    pub fn set_serving(&self, serving: bool) {
        if serving && self.fenced.load(Ordering::SeqCst) {
            return;
        }
        self.serving.store(serving, Ordering::SeqCst);
    }

    /// Whether the listener may queue/push configuration bundles.
    #[must_use]
    pub fn is_serving(&self) -> bool {
        self.serving.load(Ordering::SeqCst)
    }

    /// Allows new slave Hellos without enabling configuration pushes.
    ///
    /// A fenced coordinator can never re-enable admission.
    pub fn allow_sessions(&self) {
        if self.fenced.load(Ordering::SeqCst) {
            return;
        }
        self.accepting_sessions.store(true, Ordering::SeqCst);
    }

    /// Permanently disables admission/serving for the current process.
    ///
    /// Transitions are owned by the single promotion supervisor for this
    /// coordinator; cross-thread readers use the SeqCst atomics. The sticky
    /// fence bit is checked by every later transition, so a racing
    /// `allow_sessions` can never re-enable a fenced node.
    pub fn mark_fenced(&self) {
        self.fenced.store(true, Ordering::SeqCst);
        self.serving.store(false, Ordering::SeqCst);
        self.hello_only.store(false, Ordering::SeqCst);
        *sito_core::sync::lock_or_recover(&self.session_refusal_reason) = "fenced".to_string();
        self.accepting_sessions.store(false, Ordering::SeqCst);
    }

    /// Whether this coordinator has been fenced.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }

    /// Refuses new slave Hellos with a specific reason.
    pub fn deny_sessions(&self, reason: impl Into<String>) {
        *sito_core::sync::lock_or_recover(&self.session_refusal_reason) = reason.into();
        self.accepting_sessions.store(false, Ordering::SeqCst);
    }

    /// Whether new slave Hellos may be admitted.
    #[must_use]
    pub fn is_accepting_sessions(&self) -> bool {
        self.accepting_sessions.load(Ordering::SeqCst)
    }

    /// The stable reason returned for a refused Hello.
    #[must_use]
    pub fn session_refusal_reason(&self) -> String {
        sito_core::sync::lock_or_recover(&self.session_refusal_reason).clone()
    }

    /// Installs (or clears) the ADR-0010 promotion bookkeeping persisted with
    /// the master state.
    ///
    /// The caller (the promotion engine or its runtime adapter) is responsible
    /// for writing the state file when the bookkeeping changes; this method
    /// only ensures subsequent normal publishes preserve it.
    pub fn set_promotion_bookkeeping(
        &self,
        bookkeeping: Option<crate::promotion::state::PromotionBookkeeping>,
    ) {
        *sito_core::sync::lock_or_recover(&self.promotion_bookkeeping) = bookkeeping;
    }

    /// Returns a copy of the current promotion bookkeeping.
    pub fn promotion_bookkeeping(&self) -> Option<crate::promotion::state::PromotionBookkeeping> {
        sito_core::sync::lock_or_recover(&self.promotion_bookkeeping).clone()
    }

    /// Records the published baseline after a successful publish.
    ///
    /// A normal publish advances the cluster sequence, so the published
    /// baseline must advance with it; otherwise a later promotion would send an
    /// older baseline to the witness. Only updates when promotion bookkeeping
    /// is installed (promotion enabled).
    pub fn record_published_baseline(&self, version: u64, payload_hash: &str) {
        let mut bookkeeping = sito_core::sync::lock_or_recover(&self.promotion_bookkeeping);
        if let Some(ref mut bookkeeping) = *bookkeeping {
            bookkeeping.publication_state = sito_ha_types::status::PublicationState::Published;
            bookkeeping.published_version = version;
            bookkeeping.published_hash = payload_hash.trim_start_matches("blake3:").to_string();
            bookkeeping.pending_hash = None;
        }
    }

    /// Reads the durable published baseline from `ha_state.toml`, if any.
    ///
    /// Used to keep the in-memory bookkeeping from rewriting an older baseline
    /// over the engine's recovered/promoted `published_version`.
    fn durable_published_baseline(&self) -> Option<(u64, String)> {
        let path = sito_core::sync::lock_or_recover(&self.state_path).clone()?;
        match crate::promotion::state::HaStateStore::new(path).load() {
            Ok(crate::promotion::state::LoadedState::Present {
                bookkeeping: Some(bookkeeping),
                ..
            }) => Some((bookkeeping.published_version, bookkeeping.published_hash)),
            _ => None,
        }
    }

    /// Prepares the in-memory promotion bookkeeping for a normal publish.
    ///
    /// The durable published baseline is adopted when it is newer than the
    /// in-memory copy (for example after the promotion engine wrote the first
    /// promoted `"published"` state), and the active bundle is marked
    /// `publishing` with its signed hash before the first state write. This
    /// makes a crash between the two writes recoverable and ensures a later
    /// publish never rewrites an older published version.
    ///
    /// Returns the refreshed bookkeeping so a failed publish can restore it.
    pub(super) fn begin_promotion_publish(
        &self,
        push: &HaMessage,
    ) -> Option<crate::promotion::state::PromotionBookkeeping> {
        let durable = self.durable_published_baseline();
        let mut current = sito_core::sync::lock_or_recover(&self.promotion_bookkeeping).clone()?;
        if let Some((version, hash)) = durable
            && (version > current.published_version
                || (version == current.published_version
                    && !hashes_equal(&hash, &current.published_hash)))
        {
            current.published_version = version;
            current.published_hash = hash;
        }
        if let HaMessage::ConfigPush {
            payload_hash_blake3,
            ..
        } = push
        {
            current.publication_state = sito_ha_types::status::PublicationState::Publishing;
            current.pending_hash = Some(
                payload_hash_blake3
                    .trim_start_matches("blake3:")
                    .to_string(),
            );
        }
        *sito_core::sync::lock_or_recover(&self.promotion_bookkeeping) = Some(current.clone());
        Some(current)
    }

    /// Restores the bookkeeping captured before a failed publish attempt.
    pub(super) fn restore_promotion_bookkeeping(
        &self,
        bookkeeping: Option<crate::promotion::state::PromotionBookkeeping>,
    ) {
        *sito_core::sync::lock_or_recover(&self.promotion_bookkeeping) = bookkeeping;
    }

    /// Starts hello-only reconciliation mode.
    ///
    /// While active the listener admits TLS/WebSocket/Hello and answers
    /// ping/pong, but never enqueues a `ConfigPush`. This prevents a forked
    /// slave from applying a pending bundle before reconciliation completes.
    pub fn begin_hello_only(&self) {
        if self.fenced.load(Ordering::SeqCst) {
            return;
        }
        self.reconcile_complete.store(false, Ordering::SeqCst);
        sito_core::sync::lock_or_recover(&self.late_peer_reports).clear();
        self.hello_only.store(true, Ordering::SeqCst);
    }

    /// Leaves hello-only mode. Normal push-on-Hello resumes.
    ///
    /// From this point a peer that connects and reports a term/version above
    /// this master is a late ahead peer: it is queued for the promotion engine
    /// ([`Self::take_late_peer_reports`]) and never overwritten.
    pub fn end_hello_only(&self) {
        self.hello_only.store(false, Ordering::SeqCst);
        self.reconcile_complete.store(true, Ordering::SeqCst);
    }

    /// Drains peer reports observed after the reconciliation window.
    pub fn take_late_peer_reports(&self) -> Vec<crate::promotion::reconcile::PeerReport> {
        std::mem::take(&mut *sito_core::sync::lock_or_recover(
            &self.late_peer_reports,
        ))
    }

    /// Whether an instance has been latched as a late ahead/diverged peer.
    #[must_use]
    pub fn is_late_peer_latched(&self, instance: &str) -> bool {
        sito_core::sync::lock_or_recover(&self.latched_slaves).contains(instance)
    }

    /// Queues a Hello report that arrived after the reconciliation window and
    /// is ahead of this master.
    ///
    /// The peer is latched *synchronously* here, before `register` can queue
    /// the active push: the engine's asynchronous consumption is only for its
    /// own never-bump-above bookkeeping. A Hello that is ahead must never
    /// receive a `ConfigPush`, not even the active push queued during its own
    /// registration.
    pub(super) fn record_late_peer_report(
        &self,
        instance: &str,
        have_version: u64,
        have_term: u64,
        have_bundle_hash: Option<String>,
    ) {
        if !self.reconcile_complete.load(Ordering::SeqCst) {
            return;
        }
        let current_version = self.get_current_version();
        let current_term = self.get_current_term();
        if have_term <= current_term && have_version <= current_version {
            return;
        }
        let report = crate::promotion::reconcile::PeerReport {
            instance: instance.to_string(),
            have_term,
            have_version,
            have_bundle_hash,
        };
        self.latch_late_peer(
            &report,
            "peer reported a term/version above this master after the reconcile window",
        );
        let mut reports = sito_core::sync::lock_or_recover(&self.late_peer_reports);
        if reports.len() >= MAX_LATE_PEER_REPORTS {
            reports.remove(0);
        }
        reports.push(report);
        debug!(
            instance,
            have_version,
            have_term,
            current_version,
            current_term,
            "Latched a late ahead peer and recorded it for the promotion engine"
        );
    }

    /// Latches a late ahead peer: marks it diverged and stops every push path
    /// to it. The latch is sticky for the process lifetime.
    pub fn latch_late_peer(&self, report: &crate::promotion::reconcile::PeerReport, reason: &str) {
        let newly_latched =
            sito_core::sync::lock_or_recover(&self.latched_slaves).insert(report.instance.clone());
        if let Some(slave) =
            sito_core::sync::lock_or_recover(&self.slaves).get_mut(&report.instance)
        {
            slave.synced_version = 0;
        }
        let kind = if report.have_term > self.get_current_term() {
            DivergenceKind::Term
        } else {
            DivergenceKind::Ahead
        };
        self.mark_diverged(
            kind,
            &report.instance,
            report.have_version,
            report.have_term,
            reason.to_string(),
        );
        if newly_latched {
            warn!(
                instance = %report.instance,
                have_version = report.have_version,
                have_term = report.have_term,
                reason,
                "Latched a late ahead peer; no further pushes will be queued for it"
            );
        }
    }

    /// Whether the listener is currently hello-only.
    #[must_use]
    pub fn is_hello_only(&self) -> bool {
        self.hello_only.load(Ordering::SeqCst)
    }

    /// Snapshot of the peer reports collected during a reconciliation window.
    #[must_use]
    pub fn hello_only_peer_reports(&self) -> Vec<crate::promotion::reconcile::PeerReport> {
        let slaves = sito_core::sync::lock_or_recover(&self.slaves);
        slaves
            .values()
            .map(|slave| crate::promotion::reconcile::PeerReport {
                instance: slave.instance.clone(),
                have_term: slave.have_term,
                have_version: slave.have_version,
                have_bundle_hash: slave.have_bundle_hash.clone(),
            })
            .collect()
    }

    /// Current readiness of the master replication path.
    ///
    /// A running listener is not enough: a publish that failed to persist or
    /// broadcast must make the node unready until a later publish succeeds, so
    /// `/health` cannot stay green while slaves never receive the config.
    #[must_use]
    pub fn readiness(&self) -> HaReadiness {
        let listener = self.readiness.snapshot();
        if !listener.ready {
            return listener;
        }
        if let Some(error) = sito_core::sync::lock_or_recover(&self.last_publish_error).clone() {
            return HaReadiness::not_ready(format!(
                "last HA configuration publish failed: {error}"
            ));
        }
        if let Some(reason) = self.slave_requirement_violation() {
            return HaReadiness::not_ready(reason);
        }
        if let Some(reason) = self.acl_capability_violation() {
            return HaReadiness::not_ready(reason);
        }
        if let Some(reason) = self.promotion_capability_violation() {
            return HaReadiness::not_ready(reason);
        }
        listener
    }

    /// Readiness of the replication listener alone.
    ///
    /// Unlike [`Self::readiness`], this ignores publish failures, slave
    /// requirements and ACL capability, so a promotion can tell whether the
    /// listener task actually started (and did not refuse its TLS/plaintext
    /// configuration) without conflating that with cluster quorum settings.
    #[must_use]
    pub fn listener_readiness(&self) -> HaReadiness {
        self.readiness.snapshot()
    }

    /// Applies the effective DNS client ACL policy to readiness checks.
    ///
    /// Only `default_policy = "deny"` needs every connected slave to be
    /// ACL-aware; an allow-policy cluster keeps working with legacy peers.
    #[must_use]
    pub fn with_acl_enforcement(self, enforced: bool) -> Self {
        self.acl_enforcement.store(enforced, Ordering::SeqCst);
        self
    }

    /// Applies the opt-in promotion policy to readiness checks.
    ///
    /// A promotion-enabled master needs every connected v2 peer to report
    /// `have_bundle_hash`; legacy v2 peers omit it and must be upgraded before
    /// promotion is enabled.
    #[must_use]
    pub fn with_promotion_enabled(self, enabled: bool) -> Self {
        self.promotion_enabled.store(enabled, Ordering::SeqCst);
        self
    }

    /// Returns `promotion_peer_capability_missing` while promotion is enabled
    /// and a connected slave omitted `have_bundle_hash`.
    pub(crate) fn promotion_capability_violation(&self) -> Option<String> {
        if !self.promotion_enabled.load(Ordering::SeqCst) {
            return None;
        }
        let slaves = sito_core::sync::lock_or_recover(&self.slaves);
        let missing: Vec<&str> = slaves
            .values()
            .filter(|slave| slave.have_bundle_hash.is_none())
            .map(|slave| slave.instance.as_str())
            .collect();
        if missing.is_empty() {
            None
        } else {
            Some(format!(
                "promotion_peer_capability_missing: connected slave(s) did not report have_bundle_hash ({}); upgrade every DNS-serving node before enabling automatic promotion",
                missing.join(", ")
            ))
        }
    }

    /// Returns `acl_capability_missing` while a deny-enforcing master has a
    /// connected slave that did not advertise the `client_acl` capability.
    pub(crate) fn acl_capability_violation(&self) -> Option<String> {
        if !self.acl_enforcement.load(Ordering::SeqCst) {
            return None;
        }
        let slaves = sito_core::sync::lock_or_recover(&self.slaves);
        let missing: Vec<&str> = slaves
            .values()
            .filter(|slave| {
                !slave
                    .capabilities
                    .iter()
                    .any(|capability| capability == crate::protocol::CAPABILITY_CLIENT_ACL)
            })
            .map(|slave| slave.instance.as_str())
            .collect();
        if missing.is_empty() {
            None
        } else {
            Some(format!(
                "acl_capability_missing: connected slave(s) do not enforce the DNS client ACL ({}); keep default_policy = \"allow\" or upgrade every DNS-serving node before enabling deny",
                missing.join(", ")
            ))
        }
    }

    /// Applies the opt-in slave readiness requirements from `[ha]`.
    ///
    /// `require_all` also covers the "no slaves" case, so it implies
    /// `require_any` even when only `require_all_slaves` is set.
    #[must_use]
    pub fn with_slave_requirements(self, require_slaves: bool, require_all_slaves: bool) -> Self {
        self.require_slaves.store(require_slaves, Ordering::SeqCst);
        self.require_all_slaves
            .store(require_all_slaves, Ordering::SeqCst);
        self
    }

    /// Returns why `ha.require_slaves`/`ha.require_all_slaves` is unmet.
    ///
    /// The slave map and `current_version` are read as one snapshot: holding
    /// the map lock while reading the version keeps a concurrent publish from
    /// being observed halfway, so a freshly published version is not compared
    /// against the previous version's ACK state. Lock order (slaves, then
    /// diverged) matches `list_slaves` and `clear_divergence_for`; no await is
    /// held while either lock is held.
    fn slave_requirement_violation(&self) -> Option<String> {
        let require_all = self.require_all_slaves.load(Ordering::SeqCst);
        let require_any = self.require_slaves.load(Ordering::SeqCst);
        if !require_any && !require_all {
            return None;
        }

        let slaves = sito_core::sync::lock_or_recover(&self.slaves);
        let current_version = self.current_version.load(Ordering::SeqCst);
        let diverged = sito_core::sync::lock_or_recover(&self.diverged);
        let connected = slaves.len();
        // "Synced" is exactly the current published version and no latched
        // divergence (a slave ahead, behind, or forked is not synced).
        let synced = slaves
            .values()
            .filter(|slave| {
                slave.synced_version == current_version && !diverged.contains_key(&slave.instance)
            })
            .count();
        drop(diverged);
        drop(slaves);

        if require_all {
            if synced == connected && connected > 0 {
                None
            } else {
                Some(format!(
                    "HA requires all slaves synced ({synced}/{connected} synced)"
                ))
            }
        } else if synced == 0 {
            Some(format!(
                "HA requires at least one synced slave ({synced}/{connected} connected)"
            ))
        } else {
            None
        }
    }

    pub(super) fn set_publish_error(&self, error: Option<String>) {
        *sito_core::sync::lock_or_recover(&self.last_publish_error) = error;
    }

    /// Records a publish failure detected before the bundle reaches the
    /// coordinator (read/serialize/sanitize/empty/secret-scan errors).
    ///
    /// Keeps HA readiness false so `/health` cannot stay green while the API
    /// cannot build a replicable bundle.
    pub fn mark_publish_failed(&self, reason: impl Into<String>) {
        self.set_publish_error(Some(reason.into()));
    }

    /// Starts a publish retry if one is not already running.
    ///
    /// Returns false when a retry task is already in flight so a burst of
    /// failed API applies cannot spawn an unbounded number of retry loops.
    pub fn begin_publish_retry(&self) -> bool {
        !self.publish_retry_running.swap(true, Ordering::SeqCst)
    }

    /// Marks the background publish retry as finished.
    pub fn end_publish_retry(&self) {
        self.publish_retry_running.store(false, Ordering::SeqCst);
    }

    /// Marks the replication listener as serving connections.
    pub fn mark_replication_ready(&self) {
        self.readiness.mark_ready();
    }

    /// Records a listener/TLS failure that prevents replication.
    pub fn mark_replication_failed(&self, reason: impl Into<String>) {
        self.readiness.mark_failed(reason);
    }

    /// Records an intentionally disabled listener (`replication_port = 0`).
    ///
    /// This is not a failure: the operator explicitly turned HA off. Keeping a
    /// reason makes the disabled state visible in `/ha/status`.
    pub fn mark_replication_disabled(&self) {
        self.readiness
            .mark_ready_with_reason("replication_port is 0 (replication disabled)");
    }

    /// Enables persistence of the active configuration version/bundle to `path`.
    #[must_use]
    pub fn with_state_path(mut self, path: PathBuf) -> Self {
        self.state_path = Arc::new(Mutex::new(Some(path)));
        self
    }

    /// Sets the cluster epoch/term for an ex-post promotion runtime.
    pub fn set_term(&self, term: u64) {
        self.current_term.store(term, Ordering::SeqCst);
    }

    /// Sets the cluster epoch/term for an explicit promotion.
    ///
    /// Normal nodes restore the term from `ha_state.toml`. This builder exists
    /// for an embedded/operator promotion path (and tests): every bundle
    /// published afterwards must carry this term. A stale master that has not
    /// been promoted this way can never overwrite a newer slave.
    #[must_use]
    pub fn with_term(self, term: u64) -> Self {
        self.current_term.store(term, Ordering::SeqCst);
        self
    }

    /// Installs a test-only hook invoked inside the blocking state writer.
    #[cfg(test)]
    #[must_use]
    pub(super) fn with_state_write_hook(mut self, hook: StateWriteHook) -> Self {
        self.state_write_hook = Arc::new(Mutex::new(Some(hook)));
        self
    }

    /// Test-only: fail the state write after `successful_writes` writes.
    #[cfg(test)]
    pub(super) fn fail_state_write_after(&self, successful_writes: usize) {
        *sito_core::sync::lock_or_recover(&self.state_write_fail_after) = Some(successful_writes);
    }

    /// Test-only: install a hook invoked after the active bundle is installed
    /// and before the first broadcast.
    #[cfg(test)]
    pub(super) fn set_before_broadcast_hook(&self, hook: BeforeBroadcastHook) {
        *sito_core::sync::lock_or_recover(&self.before_broadcast_hook) = Some(hook);
    }

    /// Test-only: run the before-broadcast hook, if installed.
    #[cfg(test)]
    pub(super) fn run_before_broadcast_hook(&self) {
        let hook = sito_core::sync::lock_or_recover(&self.before_broadcast_hook);
        if let Some(hook) = hook.as_ref() {
            hook();
        }
    }

    /// Test-only injected write failure.
    #[cfg(test)]
    fn injected_state_write_failure(&self) -> Option<std::io::Error> {
        let mut remaining = sito_core::sync::lock_or_recover(&self.state_write_fail_after);
        match *remaining {
            None => None,
            Some(0) => Some(std::io::Error::other("injected state write failure")),
            Some(ref mut left) => {
                *left -= 1;
                None
            }
        }
    }

    /// Writes `payload` to `path` atomically through the shared 0600 writer
    /// (temp file, fsync, rename, directory fsync when supported).
    pub(super) fn write_state_file(path: &std::path::Path, payload: &[u8]) -> std::io::Result<()> {
        crate::promotion::state::write_atomic_private(path, payload)
    }

    /// Serializes `bundle` for the state file, if a state path exists.
    pub(super) fn serialized_bundle(
        &self,
        bundle: &ConfigBundle,
    ) -> std::io::Result<Option<(PathBuf, Vec<u8>)>> {
        let path = sito_core::sync::lock_or_recover(&self.state_path).clone();
        let Some(path) = path else {
            return Ok(None);
        };
        let mut state = PersistedMasterState {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            bundle: bundle.clone(),
            signing_key_pubkey: Some(self.signing_key.public_key_hex()),
            publication_state: None,
            published_version: None,
            published_hash: None,
            pending_hash: None,
            promotion_origin: None,
            lease_holder: None,
            cluster_id: None,
            node_id: None,
            promoted_at_unix_ms: None,
            last_applied_version: None,
            last_applied_hash: None,
        };
        if let Some(ref bookkeeping) =
            *sito_core::sync::lock_or_recover(&self.promotion_bookkeeping)
        {
            bookkeeping.apply_to(&mut state);
        }
        let payload = serde_json::to_vec_pretty(&state).map_err(|e| {
            std::io::Error::other(format!("failed to serialize HA master state: {e}"))
        })?;
        Ok(Some((path, payload)))
    }

    /// Persists `bundle` synchronously.
    pub(super) fn persist_bundle(&self, bundle: &ConfigBundle) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(error) = self.injected_state_write_failure() {
            return Err(error);
        }
        if let Some((path, payload)) = self.serialized_bundle(bundle)? {
            Self::write_state_file(&path, &payload)?;
        }
        Ok(())
    }

    /// Persists `bundle` on the blocking pool.
    ///
    /// The caller thread only clones the path/payload; all filesystem work
    /// (directory creation, 0600 write, `sync_all`, rename) runs in
    /// `spawn_blocking` so a slow disk cannot stall a tokio worker.
    pub(super) async fn persist_bundle_async(&self, bundle: &ConfigBundle) -> std::io::Result<()> {
        #[cfg(test)]
        if let Some(error) = self.injected_state_write_failure() {
            return Err(error);
        }
        let Some((path, payload)) = self.serialized_bundle(bundle)? else {
            return Ok(());
        };
        #[cfg(test)]
        let version = bundle.version;
        #[cfg(test)]
        let hook = sito_core::sync::lock_or_recover(&self.state_write_hook).clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(hook) = hook.as_ref() {
                hook(version);
            }
            Self::write_state_file(&path, &payload)
        })
        .await
        .map_err(|e| std::io::Error::other(format!("HA state writer task failed: {e}")))?
    }

    /// Restores the persisted version/bundle, if any.
    ///
    /// Corrupt, v1, foreign or partial state fails closed. The file is left
    /// byte-for-byte in place and is never treated as absent: resetting the
    /// configuration sequence would silently publish a rollback, and a
    /// service-manager restart loop must keep failing on the same file until
    /// the operator restores a backup or explicitly moves it aside.
    pub fn restore_state(&self) -> Result<Option<u64>, HaError> {
        let path = sito_core::sync::lock_or_recover(&self.state_path).clone();
        let Some(path) = path else {
            return Ok(None);
        };
        let data = match std::fs::read_to_string(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: format!("Failed to read {}: {e}", path.display()),
                });
            }
        };
        let state: PersistedMasterState = match serde_json::from_str(&data) {
            Ok(state) => state,
            Err(e) => {
                // A v1 state file is a bare flattened bundle. Do not silently
                // back it up and restart the sequence at version 0: make the
                // protocol break explicit so the operator can migrate/restore.
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(&data) {
                    if value.get("bundle").is_some() {
                        return Err(HaError::Validation {
                            field: "ha_protocol_version".to_string(),
                            reason: format!(
                                "protocol_mismatch: HA state at {} is missing the protocol v{} signed identity fields (config_digest/signing_key_fingerprint); restore a current state file/backup or re-enroll every slave after an explicit version promotion",
                                path.display(),
                                crate::protocol::PROTOCOL_VERSION
                            ),
                        });
                    }
                    if value.get("version").is_some() || value.get("config_toml").is_some() {
                        return Err(HaError::Validation {
                            field: "ha_protocol_version".to_string(),
                            reason: format!(
                                "protocol_mismatch: HA state at {} uses the v1 format (no protocol_version/bundle wrapper); this node requires HA protocol v{}. Restore a v2 state file/backup or re-enroll every slave after an explicit version promotion",
                                path.display(),
                                crate::protocol::PROTOCOL_VERSION
                            ),
                        });
                    }
                }
                warn!(
                    error = %e,
                    path = %path.display(),
                    "Corrupt HA state detected; leaving it in place and refusing to reset the configuration sequence"
                );
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: format!(
                        "corrupt HA state at {}: {e}; the file was left in place and every start keeps failing closed until you restore a matching backup over it or explicitly move it aside to re-seed. Refusing to reset the configuration sequence.",
                        path.display()
                    ),
                });
            }
        };
        if state.protocol_version != crate::protocol::PROTOCOL_VERSION {
            return Err(HaError::Validation {
                field: "ha_protocol_version".to_string(),
                reason: format!(
                    "protocol_mismatch: HA state at {} was written by protocol v{} but this node requires v{}; restore a matching state file/backup",
                    path.display(),
                    state.protocol_version,
                    crate::protocol::PROTOCOL_VERSION
                ),
            });
        }
        if state.bundle.protocol_version != state.protocol_version {
            return Err(HaError::Validation {
                field: "ha_protocol_version".to_string(),
                reason: format!(
                    "protocol_mismatch: HA state at {} declares protocol v{} but its bundle declares v{}",
                    path.display(),
                    state.protocol_version,
                    state.bundle.protocol_version
                ),
            });
        }
        if let Some(ref expected) = state.signing_key_pubkey {
            let actual = self.signing_key.public_key_hex();
            if *expected != actual {
                return Err(HaError::Validation {
                    field: "ha_signing_key".to_string(),
                    reason: format!(
                        "HA state at {} was written by signing key {expected}, but the loaded key is {actual}. ha_signing.key was lost or replaced. Restore the original key from backup, or delete the state file and re-enroll every slave with this master's new master_pubkey after an explicit higher-version promotion",
                        path.display()
                    ),
                });
            }
        }
        // Restore promotion bookkeeping before the bundle is re-sealed: a
        // normal restart must not drop the published baseline.
        match crate::promotion::state::PromotionBookkeeping::from_state(&state) {
            Ok(bookkeeping) => {
                *sito_core::sync::lock_or_recover(&self.promotion_bookkeeping) = bookkeeping;
            }
            Err(error) => {
                // A file that claims promotion bookkeeping but is malformed is
                // corrupt state: fail closed instead of silently discarding the
                // published baseline.
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: format!(
                        "invalid promotion bookkeeping in {}: {error}",
                        path.display()
                    ),
                });
            }
        }
        let bundle = state.bundle;
        if bundle.version == 0 {
            return Ok(None);
        }
        if bundle.version == u64::MAX {
            // A state file at the ceiling can never advance again. Treat it as
            // a hard error instead of silently resuming a frozen master; the
            // operator must restore a backup or re-seed the sequence.
            return Err(HaError::Validation {
                field: "version".to_string(),
                reason: format!(
                    "Persisted HA state at {} has version u64::MAX and can never advance; restore the state file from backup or re-seed an explicit version",
                    path.display()
                ),
            });
        }
        if bundle.term == u64::MAX {
            return Err(HaError::Validation {
                field: "term".to_string(),
                reason: format!(
                    "Persisted HA state at {} has term u64::MAX and can never advance; restore the state file from backup or re-seed an explicit term",
                    path.display()
                ),
            });
        }
        // State files written by older versions may still embed structured
        // client secrets; strip them before signing/broadcasting.
        let mut bundle = bundle;
        bundle.strip_structured_secrets();
        // Upgrade/repair the persisted identity: the state file must name the
        // key and digest that the restored push actually carries.
        crate::bundle::seal_bundle_identity(&mut bundle, &self.signing_key.public_key());
        let push = build_and_sign_push(&bundle, &self.signing_key)?;
        Self::ensure_push_fits(&push)?;
        self.current_version.store(bundle.version, Ordering::SeqCst);
        self.current_term.store(bundle.term, Ordering::SeqCst);
        *sito_core::sync::lock_or_recover(&self.active_bundle) = Some(bundle.clone());
        *sito_core::sync::lock_or_recover(&self.active_push) = Some(push.clone());
        self.record_published_envelope(&push);
        // Upgrade a legacy state file with the signing-key identity so a
        // future key loss is detectable. A write failure here is actionable:
        // silently continuing would keep the key-loss blind spot.
        self.persist_bundle(&bundle)?;
        #[allow(clippy::cast_precision_loss)]
        {
            self.metrics
                .set_ha_config_version("local", bundle.version as f64);
            self.metrics
                .set_ha_config_version(&self.instance_name, bundle.version as f64);
        }
        info!(
            version = bundle.version,
            "Restored persisted HA master state"
        );
        Ok(Some(bundle.version))
    }

    /// Sets the heartbeat ping interval (used for the liveness watchdog).
    #[must_use]
    pub fn with_ping_interval_secs(mut self, secs: u64) -> Self {
        self.ping_interval_secs = secs.max(1);
        self
    }

    /// Sets the required slave authentication token.
    #[must_use]
    pub fn with_token(mut self, token: Option<String>) -> Self {
        self.slave_token = token;
        self
    }

    /// Returns the currently active master configuration version.
    pub fn get_current_version(&self) -> u64 {
        self.current_version.load(Ordering::SeqCst)
    }

    /// Returns the current cluster epoch/term.
    pub fn get_current_term(&self) -> u64 {
        self.current_term.load(Ordering::SeqCst)
    }

    /// Returns true when any divergence (version gap, stale term, or fork) is
    /// currently latched.
    pub fn is_diverged(&self) -> bool {
        !sito_core::sync::lock_or_recover(&self.diverged).is_empty()
    }

    /// Returns the most severe recorded divergence reason, if any.
    pub fn diverged_reason(&self) -> Option<String> {
        sito_core::sync::lock_or_recover(&self.diverged)
            .values()
            .max_by_key(|d| (d.kind, d.acked_version, d.acked_term))
            .map(|d| d.reason.clone())
    }
}
