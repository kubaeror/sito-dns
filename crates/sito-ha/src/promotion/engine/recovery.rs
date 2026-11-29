//! Self-fencing, late-peer recovery, audit and metrics recording.

#[allow(clippy::wildcard_imports)]
use super::*;

impl PromotionEngine {
    /// Checks the self-fence deadline and fences when required.
    pub fn check_self_fence(&self) -> Result<bool, HaError> {
        let deadline = {
            let inner = self.lock();
            inner.deadline.clone()
        };
        let Some(deadline) = deadline else {
            return Ok(false);
        };
        match deadline.check(self.clock.as_ref()) {
            SelfFenceCheck::Safe => Ok(false),
            SelfFenceCheck::DeadlinePassed => {
                self.fence(FenceReason::LeaseLost, "self-fence deadline passed")?;
                Ok(true)
            }
            SelfFenceCheck::ClockUnavailable(detail) => {
                self.fence(
                    FenceReason::ClockAnomaly,
                    &format!("boot clock unavailable: {detail}"),
                )?;
                Ok(true)
            }
            SelfFenceCheck::BootIdChanged => {
                self.fence(FenceReason::ClockAnomaly, "boot identity changed")?;
                Ok(true)
            }
            SelfFenceCheck::WallStep => {
                self.fence(
                    FenceReason::ClockAnomaly,
                    "wall clock stepped beyond the lease TTL",
                )?;
                Ok(true)
            }
        }
    }

    /// Records a late ahead peer after reconciliation. The peer is latched and
    /// never overwritten; a healthy master keeps publishing to others.
    pub fn note_late_peer(&self, report: &PeerReport) -> bool {
        let (term, version) = {
            let inner = self.lock();
            (inner.snapshot.term, inner.snapshot.version)
        };
        let mut inner = self.lock();
        let newly_latched = inner.latched.record_late_report(report, term, version);
        drop(inner);
        if newly_latched {
            let reason = format!(
                "peer '{}' reported term {} version {} after the reconcile window; latched as diverged",
                report.instance, report.have_term, report.have_version
            );
            self.host.latch_peer(report, &reason);
            warn!(instance = %report.instance, reason, "latched a late ahead peer");
        }
        newly_latched
    }

    /// Drains late peer reports from the runtime and latches any ahead peer.
    ///
    /// Returns the number of newly latched instances. Called by the runtime's
    /// long-running renewal loop: a peer that connects after the reconcile
    /// window and reports a term/version above this master is never overwritten
    /// and receives no further pushes.
    pub fn process_late_peer_reports(&self) -> usize {
        let reports = self.host.take_late_peer_reports();
        reports
            .iter()
            .filter(|report| self.note_late_peer(report))
            .count()
    }

    /// Latched late-ahead peers.
    #[must_use]
    pub fn latched_peers(&self) -> Vec<String> {
        self.lock()
            .latched
            .instances()
            .map(str::to_string)
            .collect()
    }

    /// The current confirmation file path (C3b2c CLI helper).
    #[must_use]
    pub fn confirmation_path(&self) -> &std::path::Path {
        self.confirm.path()
    }

    /// Persists the durable fence, stops publishing/accepting writes, and
    /// refuses all future automatic acquisition.
    pub fn fence(&self, reason: FenceReason, detail: &str) -> Result<(), HaError> {
        let term = self.lock().snapshot.term;
        let marker = FenceMarker::new(
            self.cluster_id.clone(),
            self.node_id.clone(),
            term,
            reason,
            self.clock.wall_unix_ms(),
        );
        let outcome = self.fence.persist(&marker);
        // ADR order: the marker is written before the node stops accepting
        // writes. These steps are all local and must happen even when the
        // marker write failed.
        self.host.stop_publishing();
        self.host.close_replication_sessions("fenced");
        self.host
            .set_writable(false, Some("ha_promotion_fenced".to_string()));
        {
            let mut inner = self.lock();
            inner.snapshot.fenced = true;
            inner.snapshot.phase = PromotionPhase::Fenced;
            inner.snapshot.reason = Some(reason.code().to_string());
            inner.snapshot.term = marker.fenced_term;
            // A fence means no live grant: do not keep advertising the old
            // revision/expiry or a stale reachable witness.
            inner.snapshot.lease_revision = None;
            inner.snapshot.lease_expires_unix_ms = None;
            inner.snapshot.lease_expires_in_secs = None;
            inner.snapshot.lease_held = false;
            inner.snapshot.witness_reachable = false;
            inner.grant = None;
            inner.deadline = None;
        }
        warn!(
            node_id = %self.node_id,
            reason = reason.code(),
            detail,
            "HA promotion self-fenced; a restart stays read-only until an operator clears the marker"
        );
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.inc_ha_promotion_fenced(reason.code());
        }
        let (term, version) = {
            let inner = self.lock();
            (inner.snapshot.term, inner.snapshot.published_version)
        };
        if matches!(
            reason,
            FenceReason::LeaseLost
                | FenceReason::LeaseRecordMissing
                | FenceReason::LeaseVersionRegression
        ) {
            self.audit(
                LEASE_LOST,
                "lost",
                Some(reason.code()),
                term,
                version,
                Some(&self.holder),
            );
        }
        self.audit(
            FENCED,
            "fenced",
            Some(reason.code()),
            term,
            version,
            Some(&self.holder),
        );
        match outcome {
            FencePersistOutcome::Durable | FencePersistOutcome::PendingOnly => Ok(()),
            FencePersistOutcome::Undurable => {
                let integrity = self.fence.check_integrity();
                self.host.critical_local_failure(&format!(
                    "both fence markers failed: {detail}; data-dir integrity: {integrity:?}"
                ));
                Err(HaError::Validation {
                    field: "ha_fence".to_string(),
                    reason: format!(
                        "both fence writes failed; process must exit non-zero (data-dir integrity: {integrity:?})"
                    ),
                })
            }
        }
    }

    /// Latches an in-memory fence when the durable fence state is unreadable.
    ///
    /// The supervisor treats `PromotionOutcome::Fenced` as terminal, so this is
    /// sticky for the lifetime of the process: a later successful marker read
    /// does not resume serving. A restart re-runs `boot`, which fails closed on
    /// the same marker instead of trusting this in-memory flag.
    fn latch_unreadable_fence(&self, error: &HaError) {
        error!(
            node_id = %self.node_id,
            error = %error,
            "HA fence marker is unreadable; fencing in memory until reconciliation"
        );
        // Mirror the local (non-persisting) steps of `fence`: stop publishing
        // before reporting the terminal state, then clear any leased fields.
        self.host.stop_publishing();
        self.host.close_replication_sessions("fenced");
        self.host
            .set_writable(false, Some("ha_promotion_fenced".to_string()));
        let mut inner = self.lock();
        inner.snapshot.fenced = true;
        inner.snapshot.phase = PromotionPhase::Fenced;
        inner.snapshot.reason = Some("fenced_until_reconciled".to_string());
        inner.snapshot.lease_revision = None;
        inner.snapshot.lease_expires_unix_ms = None;
        inner.snapshot.lease_expires_in_secs = None;
        inner.snapshot.lease_held = false;
        inner.snapshot.witness_reachable = false;
        inner.grant = None;
        inner.deadline = None;
    }

    pub(super) fn is_fenced(&self) -> bool {
        // A marker read/parse failure must fail closed: `FenceStore::load`
        // documents that a corrupt marker refuses startup, and at runtime an
        // unreadable fence must not let the engine resume serving/publishing.
        // The error is logged and latched into the snapshot/host (sticky; see
        // `latch_unreadable_fence`), so status observers see `fenced: true`
        // even though this predicate is re-evaluated on every call.
        match self.fence.load() {
            Ok(marker) => marker.is_some() || self.lock().snapshot.fenced,
            Err(error) => {
                self.latch_unreadable_fence(&error);
                true
            }
        }
    }

    pub(super) fn set_phase(&self, phase: PromotionPhase, reason: Option<&str>) {
        let mut inner = self.lock();
        inner.snapshot.phase = phase;
        inner.snapshot.reason = reason.map(str::to_string);
    }

    pub(super) fn record_attempt(&self, result: &str) {
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.inc_ha_promotion_attempt(result);
        }
    }

    pub(super) fn record_witness_request(&self, op: &str, result: &str) {
        // The status field is a last-probe observation: only a successful call
        // proves reachability. A transport/auth/5xx failure (and any other
        // failed probe) clears it immediately instead of leaving a stale `true`
        // until fencing. A CAS conflict (409) is a real witness answer and
        // therefore still reachable.
        self.lock().snapshot.witness_reachable = matches!(result, "success" | "conflict");
        let bounded = if result == "error" {
            "witness_error"
        } else {
            result
        };
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.inc_ha_promotion_witness_request(op, bounded);
        }
    }

    pub(super) fn record_refusal(&self, reason: &str) {
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.inc_ha_promotion_refusal(reason);
        }
    }

    pub(super) fn record_publish_abort(&self, reason: &str) {
        if let Some(metrics) = self.metrics.as_ref() {
            metrics.inc_ha_promotion_publish_abort(reason);
        }
    }

    pub(super) fn record_last_success(&self) {
        if let Some(metrics) = self.metrics.as_ref() {
            let now = self.clock.wall_unix_ms().max(0);
            metrics.set_ha_promotion_last_success_seconds(u64::try_from(now / 1_000).unwrap_or(0));
        }
    }

    pub(super) fn audit(
        &self,
        event: &'static str,
        outcome: &str,
        reason: Option<&str>,
        term: u64,
        version: u64,
        holder: Option<&str>,
    ) {
        let mut record =
            PromotionAudit::new(event, &self.node_id, outcome).with_bundle(term, version);
        if let Some(reason) = reason {
            record = record.with_reason(reason);
        }
        if let Some(holder) = holder {
            record = record.with_holder(holder);
        }
        record.emit();
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, EngineInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
