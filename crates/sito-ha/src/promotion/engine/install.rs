//! Startup, acquisition, quiesce and first-publish promotion flow.

#[allow(clippy::wildcard_imports)]
use super::*;

impl PromotionEngine {
    /// Boots the engine: fence/state inspection, read-only gating, and
    /// role-appropriate initial phase. Never touches the witness.
    pub fn boot(&self) -> Result<PromotionOutcome, HaError> {
        if !self.config.enabled {
            return Ok(PromotionOutcome::Disabled);
        }
        // Fail closed before any load/refusal path: an enabled node is
        // read-only until it has a live lease and a successful first publish.
        self.host
            .set_writable(false, Some("ha_promotion_starting".to_string()));
        // A restart discards any unconsumed manual confirmation: it is
        // one-shot and must not authorize a second process incarnation.
        self.confirm.discard();
        self.fence.check_integrity()?;

        if let Some(marker) = self.fence.load()? {
            let mut inner = self.lock();
            inner.snapshot.fenced = true;
            inner.snapshot.phase = PromotionPhase::Fenced;
            inner.snapshot.reason = Some("fenced_until_reconciled".to_string());
            inner.snapshot.term = marker.fenced_term;
            drop(inner);
            self.host
                .set_writable(false, Some("ha_promotion_fenced".to_string()));
            // A fenced configured master must stop accepting new slaves too.
            self.host.stop_publishing();
            self.host.close_replication_sessions("fenced");
            self.lock().booted = true;
            return Ok(PromotionOutcome::Fenced);
        }

        let loaded = self.state.load()?;
        // Promotion-enabled masters load the state here instead of through
        // `MasterCoordinator::restore_state`. Apply the same signing-key
        // identity check the normal restore path performs before anything can
        // acquire a lease, prepare a bundle or re-seal the state with the
        // loaded key. Otherwise an old key paired with a rotated state would
        // silently re-sign the rotated state with the old key.
        self.validate_persisted_signing_key(&loaded)?;
        // Copy the active bundle hash as well as its term/version. A restarted
        // master with the witness down must not report `version = N` with
        // `bundle_hash = "none"`; "none" is valid only at version 0.
        let active_hash = match &loaded {
            LoadedState::Missing => None,
            LoadedState::Present { state, bookkeeping } => match bookkeeping {
                Some(bookkeeping) => Some(if bookkeeping.has_pending_bundle() {
                    bookkeeping
                        .pending_hash
                        .clone()
                        .unwrap_or_else(|| bookkeeping.published_hash.clone())
                } else {
                    bookkeeping.published_hash.clone()
                }),
                // Legacy state without promotion bookkeeping: compute the
                // signed-payload hash instead of assuming the bundle is absent.
                None => self.host.hash_bundle(&state.bundle).ok(),
            },
        };
        let (phase, reason) = {
            let mut inner = self.lock();
            match &loaded {
                LoadedState::Missing => {
                    inner.loaded = None;
                    inner.bookkeeping = None;
                }
                LoadedState::Present { state, bookkeeping } => {
                    inner.loaded = Some((**state).clone());
                    inner.bookkeeping.clone_from(bookkeeping);
                    inner.snapshot.term = state.bundle.term;
                    inner.snapshot.version = state.bundle.version;
                    if let Some(hash) = active_hash.clone() {
                        inner.snapshot.bundle_hash = hash;
                    }
                    inner.snapshot.publication_state = bookkeeping
                        .as_ref()
                        .map_or(PublicationState::Published, |b| b.publication_state);
                    if let Some(bookkeeping) = bookkeeping {
                        inner.snapshot.published_version = bookkeeping.published_version;
                        inner
                            .snapshot
                            .published_hash
                            .clone_from(&bookkeeping.published_hash);
                        inner.snapshot.promoted_at_unix_ms = bookkeeping.promoted_at_unix_ms;
                    }
                }
            }
            match (self.role, self.config.candidate) {
                (ConfiguredRole::Master, _) => {
                    // Do not claim the witness is unavailable before the first
                    // probe; the supervisor immediately enters acquisition.
                    inner.snapshot.phase = PromotionPhase::Acquiring;
                    inner.snapshot.reason = None;
                    (PromotionPhase::Acquiring, None)
                }
                (ConfiguredRole::Slave, true) => {
                    inner.snapshot.phase = PromotionPhase::WaitingForMasterLoss;
                    inner.snapshot.reason = Some("not_candidate".to_string());
                    (
                        PromotionPhase::WaitingForMasterLoss,
                        Some("not_candidate".to_string()),
                    )
                }
                (ConfiguredRole::Slave, false) => {
                    inner.snapshot.phase = PromotionPhase::Aborted;
                    inner.snapshot.reason = Some("not_candidate".to_string());
                    (PromotionPhase::Aborted, Some("not_candidate".to_string()))
                }
            }
        };
        if self.role == ConfiguredRole::Master {
            self.host
                .set_writable(false, Some("ha_promotion_witness_unavailable".to_string()));
        }
        self.lock().booted = true;
        Ok(match phase {
            PromotionPhase::WaitingForMasterLoss => PromotionOutcome::Waiting,
            _ if self.role == ConfiguredRole::Master => PromotionOutcome::ReadOnly {
                reason: "witness_unavailable".to_string(),
                retryable: true,
            },
            _ => PromotionOutcome::ReadOnly {
                reason: reason.unwrap_or_else(|| "not_candidate".to_string()),
                retryable: false,
            },
        })
    }

    /// Runs a full master startup: acquire, quiesce, reconcile, publish.
    pub async fn start_master(&self) -> PromotionOutcome {
        if !self.config.enabled {
            return PromotionOutcome::Disabled;
        }
        if self.role != ConfiguredRole::Master {
            return PromotionOutcome::ReadOnly {
                reason: "not_candidate".to_string(),
                retryable: false,
            };
        }
        let booted = self.lock().booted;
        if !booted {
            match self.boot() {
                Ok(PromotionOutcome::Fenced) => return PromotionOutcome::Fenced,
                Ok(_) => {}
                Err(error) => {
                    self.set_phase(PromotionPhase::Aborted, Some("promotion_interrupted"));
                    return PromotionOutcome::ReadOnly {
                        reason: format!("promotion_interrupted: {error}"),
                        retryable: false,
                    };
                }
            }
        }
        if self.is_fenced() {
            return PromotionOutcome::Fenced;
        }
        // Re-check immediately before acquisition. `boot` normally did this,
        // but the files can change between boot and the first acquire (for
        // example an operator restoring only one of the two rotation backups).
        if let Err(error) = self.reload_and_validate_signing_key() {
            self.host
                .set_writable(false, Some("promotion_interrupted".to_string()));
            self.set_phase(PromotionPhase::Aborted, Some("promotion_interrupted"));
            warn!(error = %error, "Refusing master acquisition: persisted signing-key identity mismatch");
            return PromotionOutcome::ReadOnly {
                reason: format!("promotion_interrupted: {error}"),
                retryable: false,
            };
        }
        match self.acquire(AcquisitionRole::Master, "restart").await {
            AcquireOutcome::Acquired => {}
            AcquireOutcome::Outcome(outcome) => return outcome,
        }
        self.finish_promotion().await
    }

    /// Runs one candidate attempt after the caller observed master loss.
    ///
    /// `master_alive` is the caller's liveness view. It is a gate for waiting,
    /// never the safety decision; the witness lease remains authoritative.
    pub async fn candidate_attempt(&self, master_alive: bool) -> PromotionOutcome {
        if !self.config.enabled {
            return PromotionOutcome::Disabled;
        }
        if self.role != ConfiguredRole::Slave || !self.config.candidate {
            self.set_phase(PromotionPhase::Aborted, Some("not_candidate"));
            self.record_refusal("not_candidate");
            self.audit(REFUSED, "refused", Some("not_candidate"), 0, 0, None);
            return PromotionOutcome::ReadOnly {
                reason: "not_candidate".to_string(),
                retryable: false,
            };
        }
        let booted = self.lock().booted;
        if !booted {
            match self.boot() {
                Ok(PromotionOutcome::Fenced) => return PromotionOutcome::Fenced,
                Ok(_) => {}
                Err(error) => {
                    self.set_phase(PromotionPhase::Aborted, Some("promotion_interrupted"));
                    return PromotionOutcome::ReadOnly {
                        reason: format!("promotion_interrupted: {error}"),
                        retryable: false,
                    };
                }
            }
        }
        if self.is_fenced() {
            self.set_phase(PromotionPhase::Fenced, Some("fenced_until_reconciled"));
            return PromotionOutcome::Fenced;
        }
        if master_alive || self.host.master_alive() {
            // The master returned before the confirmation was consumed.
            self.confirm.discard();
            self.set_phase(PromotionPhase::WaitingForMasterLoss, Some("master_alive"));
            return PromotionOutcome::Waiting;
        }

        let eligibility = self.host.eligibility();
        if eligibility.identity_mismatch {
            self.set_phase(PromotionPhase::Aborted, Some("candidate_identity_mismatch"));
            self.record_refusal("candidate_identity_mismatch");
            self.audit(
                REFUSED,
                "refused",
                Some("candidate_identity_mismatch"),
                0,
                0,
                None,
            );
            return PromotionOutcome::ReadOnly {
                reason: "candidate_identity_mismatch".to_string(),
                retryable: false,
            };
        }
        if eligibility.degraded
            || eligibility.diverged_or_forked
            || eligibility.restart_required
            || eligibility.foreign_or_stale_state
        {
            let reason = "candidate_diverged";
            self.set_phase(PromotionPhase::Aborted, Some(reason));
            self.record_refusal(reason);
            self.audit(REFUSED, "refused", Some(reason), 0, 0, None);
            return PromotionOutcome::ReadOnly {
                reason: reason.to_string(),
                retryable: false,
            };
        }

        // `eligibility` loads the candidate key (when one exists). Compare it
        // with the identity recorded in any local state before acquiring.
        if let Err(error) = self.reload_and_validate_signing_key() {
            let reason = "candidate_identity_mismatch";
            self.set_phase(PromotionPhase::Aborted, Some(reason));
            self.record_refusal(reason);
            self.audit(REFUSED, "refused", Some(reason), 0, 0, None);
            warn!(error = %error, "Refusing candidate acquisition: persisted signing-key identity mismatch");
            return PromotionOutcome::ReadOnly {
                reason: reason.to_string(),
                retryable: false,
            };
        }

        if self.config.require_manual_confirmation {
            // Do not consume a one-shot confirmation while another live holder
            // owns the lease. The file remains for a later attempt only if the
            // witness confirms master loss; a stale file is age-limited.
            let now = match self.backend.info().await {
                Ok(info) => {
                    self.record_witness_request("info", "success");
                    self.lock().last_witness_now_unix_ms = Some(info.now_unix_ms);
                    Some(info.now_unix_ms)
                }
                Err(error) => {
                    self.record_witness_request("info", "error");
                    let reason = error.reason_code();
                    self.set_phase(PromotionPhase::Unavailable, Some(reason));
                    self.record_refusal(reason);
                    self.audit(REFUSED, "witness_error", Some(reason), 0, 0, None);
                    return PromotionOutcome::ReadOnly {
                        reason: reason.to_string(),
                        retryable: error.is_retryable(),
                    };
                }
            };
            match self.backend.lease().await {
                Ok(Some(record))
                    if record.holder != self.holder
                        && now.is_some_and(|now| !record.is_expired(now)) =>
                {
                    self.record_witness_request("lease", "success");
                    self.set_phase(
                        PromotionPhase::WaitingForMasterLoss,
                        Some("lease_held_by_other"),
                    );
                    return PromotionOutcome::ReadOnly {
                        reason: "lease_held_by_other".to_string(),
                        retryable: true,
                    };
                }
                Ok(_) => {
                    self.record_witness_request("lease", "success");
                }
                Err(error) => {
                    self.record_witness_request("lease", "error");
                    let reason = error.reason_code();
                    self.set_phase(PromotionPhase::Unavailable, Some(reason));
                    return PromotionOutcome::ReadOnly {
                        reason: reason.to_string(),
                        retryable: error.is_retryable(),
                    };
                }
            }
            let max_age_ms = i64::try_from(self.heartbeat_timeout_secs.saturating_mul(1_000))
                .unwrap_or(i64::MAX);
            let now = self.clock.wall_unix_ms();
            match self.confirm.consume(now, max_age_ms) {
                Ok(_) => {
                    info!(
                        node_id = %self.node_id,
                        "manual promotion confirmation consumed"
                    );
                    self.audit(
                        MANUAL_CONFIRMATION_CONFIRMED,
                        "confirmed",
                        None,
                        self.lock().snapshot.term,
                        0,
                        Some(&self.holder),
                    );
                }
                Err(error) => {
                    self.set_phase(
                        PromotionPhase::ManualConfirmationRequired,
                        Some("manual_confirmation_required"),
                    );
                    self.audit(
                        MANUAL_CONFIRMATION_REQUIRED,
                        "waiting",
                        Some("manual_confirmation_required"),
                        self.lock().snapshot.term,
                        0,
                        Some(&self.holder),
                    );
                    let _ = error;
                    return PromotionOutcome::ManualConfirmationRequired;
                }
            }
        }

        match self.acquire(AcquisitionRole::Candidate, "automatic").await {
            AcquireOutcome::Acquired => self.finish_promotion().await,
            AcquireOutcome::Outcome(outcome) => outcome,
        }
    }

    async fn finish_promotion(&self) -> PromotionOutcome {
        if let Err(outcome) = self.quiesce().await {
            return outcome;
        }
        self.reconcile_and_publish().await
    }

    async fn quiesce(&self) -> Result<(), PromotionOutcome> {
        self.set_phase(PromotionPhase::Quiescing, None);
        let Ok(start) = self.clock.boot_millis() else {
            let _ = self.fence(FenceReason::ClockAnomaly, "boot clock unavailable");
            return Err(PromotionOutcome::Fenced);
        };
        let end = start.saturating_add(self.config.lease_ttl_secs.saturating_mul(1_000));
        loop {
            let Ok(now) = self.clock.boot_millis() else {
                let _ = self.fence(FenceReason::ClockAnomaly, "boot clock unavailable");
                return Err(PromotionOutcome::Fenced);
            };
            if now >= end {
                break;
            }
            let remaining = end - now;
            let step = remaining.min(self.config.renew_interval_secs.saturating_mul(1_000).max(1));
            {
                let mut inner = self.lock();
                inner.snapshot.quiesce_remaining_secs = remaining.div_ceil(1_000);
            }
            self.timers
                .sleep(std::time::Duration::from_millis(step))
                .await;
            self.renew_for_quiesce().await?;
            if self.check_self_fence().unwrap_or(false) {
                return Err(PromotionOutcome::Fenced);
            }
        }
        {
            self.lock().snapshot.quiesce_remaining_secs = 0;
        }
        let (term, version) = {
            let inner = self.lock();
            (inner.snapshot.term, inner.snapshot.published_version)
        };
        self.audit(
            QUIESCED,
            "quiesced",
            None,
            term,
            version,
            Some(&self.holder),
        );
        #[cfg(test)]
        self.run_quiesce_complete_hook();
        Ok(())
    }

    async fn renew_for_quiesce(&self) -> Result<(), PromotionOutcome> {
        match self.renew_once().await {
            Ok(_) => Ok(()),
            Err(_) if self.is_fenced() => Err(PromotionOutcome::Fenced),
            Err(error) => {
                // A transport failure is retried until the self-fence deadline.
                // Anything conclusive already fenced in `renew_once`.
                warn!(error = %error, "lease renewal during quiesce failed; continuing until the deadline");
                Ok(())
            }
        }
    }

    /// Single terminal read-only transition after acquisition/hello-only.
    ///
    /// It must end hello-only and deny replication admission/close sessions;
    /// merely blocking the API gate leaves the listener admitting peers.
    fn transition_read_only(
        &self,
        phase: PromotionPhase,
        reason: &str,
        retryable: bool,
    ) -> PromotionOutcome {
        self.host.set_writable(false, Some(reason.to_string()));
        self.set_phase(phase, Some(reason));
        if !retryable {
            // A terminal read-only/abort will not renew this term. Do not keep
            // advertising a grant/revision/expiry the node is no longer using.
            self.clear_lease_diagnostics();
        }
        self.record_refusal(reason);
        let (term, version) = {
            let inner = self.lock();
            (inner.snapshot.term, inner.snapshot.published_version)
        };
        self.audit(REFUSED, "read_only", Some(reason), term, version, None);
        PromotionOutcome::ReadOnly {
            reason: reason.to_string(),
            retryable,
        }
    }

    /// Clears the in-memory grant and its diagnostic lease fields.
    ///
    /// Callers use this only on a terminal path that will not renew the term.
    fn clear_lease_diagnostics(&self) {
        let mut inner = self.lock();
        inner.grant = None;
        inner.deadline = None;
        inner.snapshot.lease_revision = None;
        inner.snapshot.lease_expires_unix_ms = None;
        inner.snapshot.lease_expires_in_secs = None;
        inner.snapshot.lease_held = false;
    }

    async fn reconcile_and_publish(&self) -> PromotionOutcome {
        self.set_phase(PromotionPhase::Reconciling, None);
        let (grant, baseline, publish_version, publication_state, prepared) = {
            let inner = self.lock();
            let Some(grant) = inner.grant.clone() else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "lease_record_missing",
                    true,
                );
            };
            let Some(ref bookkeeping) = inner.bookkeeping else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            let Some(ref prepared) = inner.pending else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            (
                grant.clone(),
                bookkeeping.baseline(),
                prepared.bundle.version,
                bookkeeping.publication_state,
                prepared.clone(),
            )
        };

        if let Err(error) = self.host.begin_hello_only().await {
            let _ = self.fence(
                FenceReason::RoleSwitchFailed,
                &format!("hello-only listener failed: {error}"),
            );
            return PromotionOutcome::Fenced;
        }
        // Renew and check the self-fence throughout the reconcile window: a
        // valid `reconcile_window_secs` may be longer than the lease TTL, and a
        // silent holder would let another candidate acquire T+1 before our
        // first publish. An unavailable boot clock must fence, never skip the
        // window and proceed to the first publish.
        let window_start = match self.clock.boot_millis() {
            Ok(now) => now,
            Err(detail) => {
                let _ = self.fence(
                    FenceReason::ClockAnomaly,
                    &format!("reconciliation: boot clock unavailable: {detail}"),
                );
                return PromotionOutcome::Fenced;
            }
        };
        let window_end =
            window_start.saturating_add(self.config.reconcile_window_secs.saturating_mul(1_000));
        if let Err(outcome) = self.await_reconcile_window(window_end).await {
            return outcome;
        }
        let peers = match self.host.collect_reconcile_reports().await {
            Ok(peers) => peers,
            Err(error) => {
                warn!(error = %error, "reconciliation report collection failed");
                self.record_publish_abort("candidate_hash_unknown");
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "candidate_hash_unknown",
                    false,
                );
            }
        };
        self.lock().snapshot.reconcile_remaining_secs = 0;

        let witness = match self.backend.lease().await {
            Ok(Some(record)) => {
                self.record_witness_request("lease", "success");
                record
            }
            Ok(None) => {
                self.record_witness_request("lease", "success");
                let _ = self.fence(
                    FenceReason::LeaseRecordMissing,
                    "witness record disappeared",
                );
                return PromotionOutcome::Fenced;
            }
            Err(error) => {
                self.record_witness_request("lease", "error");
                return self.transition_read_only(
                    PromotionPhase::Unavailable,
                    error.reason_code(),
                    error.is_retryable(),
                );
            }
        };

        let proof_hash = self.lock().reconcile_proof_hash.clone();
        let live_now = if let Ok(info) = self.backend.info().await {
            self.record_witness_request("info", "success");
            self.lock().last_witness_now_unix_ms = Some(info.now_unix_ms);
            Some(info.now_unix_ms)
        } else {
            self.record_witness_request("info", "error");
            None
        };
        if !lease_is_live(&witness, &grant, live_now) {
            let _ = self.fence(
                FenceReason::LeaseLost,
                "the witness record is not a live grant held by this node at the first-publish boundary",
            );
            return PromotionOutcome::Fenced;
        }

        let decision = evaluate(&ReconcileInput {
            term: grant.term,
            witness,
            baseline,
            publish_version,
            publication_state,
            pending_hash: proof_hash,
            peers,
        });
        if !matches!(&decision, ReconcileDecision::Abort(_)) {
            let (term, version) = {
                let inner = self.lock();
                (inner.snapshot.term, inner.snapshot.published_version)
            };
            self.audit(
                RECONCILED,
                "reconciled",
                None,
                term,
                version,
                Some(&self.holder),
            );
        }

        match decision {
            ReconcileDecision::Abort(reason) => {
                self.host
                    .close_replication_sessions("reconciliation aborted");
                // Let the lease expire; the node never publishes or becomes
                // writable in this term.
                self.lock().grant = None;
                self.lock().deadline = None;
                self.record_publish_abort(reason.code());
                let (term, version) = {
                    let inner = self.lock();
                    (inner.snapshot.term, inner.snapshot.published_version)
                };
                self.audit(
                    PUBLISH_ABORTED,
                    "aborted",
                    Some(reason.code()),
                    term,
                    version,
                    Some(&self.holder),
                );
                self.transition_read_only(PromotionPhase::Aborted, reason.code(), false)
            }
            ReconcileDecision::AlreadyPublished => self.complete_already_published().await,
            ReconcileDecision::Publish => {
                if let Err(error) = self.renew_once().await {
                    warn!(error = %error, "renewal at the first-publish boundary failed");
                    if self.is_fenced() {
                        return PromotionOutcome::Fenced;
                    }
                    return self.transition_read_only(PromotionPhase::Aborted, "lease_lost", true);
                }
                self.complete_first_publish(&prepared, publish_version)
                    .await
            }
        }
    }

    /// Waits out the reconcile window while renewing the lease and checking
    /// the self-fence deadline. Returns the terminal outcome early on failure.
    async fn await_reconcile_window(&self, window_end: u64) -> Result<(), PromotionOutcome> {
        loop {
            let now = match self.clock.boot_millis() {
                Ok(now) => now,
                Err(detail) => {
                    let _ = self.fence(
                        FenceReason::ClockAnomaly,
                        &format!("reconciliation: boot clock unavailable: {detail}"),
                    );
                    return Err(PromotionOutcome::Fenced);
                }
            };
            if now >= window_end {
                break;
            }
            let remaining = window_end - now;
            self.lock().snapshot.reconcile_remaining_secs = remaining.div_ceil(1_000);
            let step = remaining.min(self.config.renew_interval_secs.saturating_mul(1_000).max(1));
            self.timers
                .sleep(std::time::Duration::from_millis(step))
                .await;
            self.renew_for_quiesce().await?;
            if self.check_self_fence().unwrap_or(false) {
                return Err(PromotionOutcome::Fenced);
            }
        }
        Ok(())
    }

    async fn complete_already_published(&self) -> PromotionOutcome {
        // A reachable slave proved the staged bundle at `publish_version` with
        // the pending hash was published by the interrupted (old-term)
        // promotion. That proof establishes `(publish_version, proof_hash)` as
        // the published baseline. It does **not** make the in-memory bundle at
        // that version publishable under the new term: the acquire path may
        // have re-prepared it with a fresh timestamp/term, so its signed hash
        // is different from the proof hash. Adopting it would (a) advertise a
        // same-version/different-hash baseline and self-fence on renewal, and
        // (b) persist over the recovered published state. Instead write one
        // pending state for the *next* version with the proven baseline and
        // publish that above the proof, exactly as the ADR requires.
        let (proven_version, proof_hash, term) = {
            let inner = self.lock();
            let Some(ref loaded) = inner.loaded else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            let Some(ref bookkeeping) = inner.bookkeeping else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            if !bookkeeping.has_pending_bundle() {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            }
            let Some(proof_hash) = inner.reconcile_proof_hash.clone() else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            (loaded.bundle.version, proof_hash, loaded.bundle.term)
        };
        if proven_version == 0 {
            return self.transition_read_only(
                PromotionPhase::Aborted,
                "promotion_interrupted",
                false,
            );
        }
        let Some(next_version) = proven_version.checked_add(1) else {
            let _ = self.fence(FenceReason::StateWriteFailed, "publish version overflow");
            return PromotionOutcome::Fenced;
        };
        info!(
            proven_version,
            next_version,
            "reconciliation proved the pending publish succeeded; publishing above the proven baseline"
        );
        let next = match self.host.prepare_bundle(term, next_version) {
            Ok(next) => next,
            Err(error) => {
                let _ = self.fence(
                    FenceReason::StateWriteFailed,
                    &format!("cannot prepare the post-recovery bundle: {error}"),
                );
                return PromotionOutcome::Fenced;
            }
        };
        let proven = match PublicationBaseline::new(proven_version, &proof_hash) {
            Ok(proven) => proven,
            Err(error) => {
                let _ = self.fence(
                    FenceReason::StateWriteFailed,
                    &format!("invalid recovered published baseline: {error}"),
                );
                return PromotionOutcome::Fenced;
            }
        };
        if let Err(error) = self.write_post_recovery_pending_state(&next, term, &proven) {
            let _ = self.fence(
                FenceReason::StateWriteFailed,
                &format!("cannot persist the post-recovery pending state: {error}"),
            );
            return PromotionOutcome::Fenced;
        }
        self.lock().reconcile_proof_hash = None;
        // Renew with the proven published baseline before the new-term
        // publish. The staged `next` version is never sent to the witness.
        {
            let mut inner = self.lock();
            if let Some(ref mut grant) = inner.grant {
                grant.baseline = proven.clone();
            }
        }
        if let Err(error) = self.renew_published().await {
            warn!(error = %error, "post-recovery renewal failed");
            if self.is_fenced() {
                return PromotionOutcome::Fenced;
            }
            return self.transition_read_only(PromotionPhase::Aborted, "lease_lost", true);
        }
        self.complete_first_publish(&next, next_version).await
    }

    async fn complete_first_publish(
        &self,
        prepared: &PreparedBundle,
        publish_version: u64,
    ) -> PromotionOutcome {
        // ADR: set `publishing` atomically *before* the first push.
        {
            let mut inner = self.lock();
            let Some(ref mut bookkeeping) = inner.bookkeeping else {
                drop(inner);
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    false,
                );
            };
            bookkeeping.publication_state = PublicationState::Publishing;
            bookkeeping.pending_hash = Some(prepared.hash.clone());
            inner.snapshot.publication_state = PublicationState::Publishing;
            inner.snapshot.version = publish_version;
            inner.snapshot.bundle_hash.clone_from(&prepared.hash);
        }
        if let Err(error) = self.persist_current_state() {
            let _ = self.fence(
                FenceReason::StateWriteFailed,
                &format!("cannot persist 'publishing' state: {error}"),
            );
            return PromotionOutcome::Fenced;
        }

        // The reconcile window is over: normal push-on-Hello may resume. The
        // first push itself is explicit (not a broadcast) so the exact staged
        // bundle is delivered.
        if let Err(error) = self.host.end_hello_only().await {
            let _ = self.fence(
                FenceReason::RoleSwitchFailed,
                &format!("cannot end hello-only mode: {error}"),
            );
            return PromotionOutcome::Fenced;
        }
        self.set_phase(PromotionPhase::Publishing, None);
        // One final live-lease check immediately before the first push. This
        // is deliberately after the 'publishing' state write: a lost lease
        // must fence, never push.
        if let Err(error) = self.renew_once().await {
            warn!(error = %error, "renewal immediately before the first push failed");
            if self.is_fenced() {
                return PromotionOutcome::Fenced;
            }
            return self.transition_read_only(PromotionPhase::Aborted, "lease_lost", true);
        }
        // The first publish includes a durable state write and an enqueue. A
        // slow fsync or broadcast must not push after the local deadline; the
        // host re-checks this handle immediately before the push and aborts
        // without enqueueing when it is no longer safe.
        let Some(deadline) = self.publish_deadline() else {
            let _ = self.fence(
                FenceReason::LeaseLost,
                "no self-fence deadline is armed before the first publish",
            );
            return PromotionOutcome::Fenced;
        };
        if !deadline.is_safe() {
            let _ = self.fence(
                FenceReason::LeaseLost,
                "the self-fence deadline passed before the first publish",
            );
            return PromotionOutcome::Fenced;
        }
        let published_hash = match self.host.publish_first(prepared, &deadline).await {
            Ok(hash) => hash,
            Err(error) => {
                warn!(error = %error, "first publish failed; state remains 'publishing' for reconciliation");
                // A slow pre-publish write may have consumed the lease budget;
                // fence instead of leaving an open gate for a later retry.
                if self.check_self_fence().unwrap_or(false) {
                    return PromotionOutcome::Fenced;
                }
                self.record_publish_abort("promotion_interrupted");
                return self.transition_read_only(
                    PromotionPhase::Aborted,
                    "promotion_interrupted",
                    true,
                );
            }
        };
        if !hashes_equal(&published_hash, &prepared.hash) {
            let _ = self.fence(
                FenceReason::StateWriteFailed,
                "the pushed bundle hash does not match the staged bundle",
            );
            return PromotionOutcome::Fenced;
        }

        if let Err(error) = self.write_published_state(prepared) {
            // The ADR is explicit: do not renew the witness with the new
            // version if the durable "published" state write failed.
            warn!(error = %error, "published state write failed after the first push");
            self.record_publish_abort("promotion_interrupted");
            return self.transition_read_only(
                PromotionPhase::Aborted,
                "promotion_interrupted",
                false,
            );
        }

        if let Err(error) = self.renew_published().await {
            warn!(error = %error, "post-publish renewal failed");
            return self.transition_read_only(PromotionPhase::Aborted, "lease_lost", false);
        }
        self.become_master().await
    }

    async fn become_master(&self) -> PromotionOutcome {
        if let Err(error) = self.host.switch_role(EffectiveRole::Master).await {
            let _ = self.fence(
                FenceReason::RoleSwitchFailed,
                &format!("cannot switch to the master role: {error}"),
            );
            return PromotionOutcome::Fenced;
        }
        self.host.set_writable(true, None);
        let (term, version) = {
            let inner = self.lock();
            (inner.snapshot.term, inner.snapshot.version)
        };
        self.set_phase(PromotionPhase::Master, None);
        info!(
            node_id = %self.node_id,
            term,
            version,
            "automatic promotion complete; node is the writable master"
        );
        self.audit(COMPLETED, "master", None, term, version, Some(&self.holder));
        PromotionOutcome::Master
    }

    async fn acquire(&self, role: AcquisitionRole, origin: &str) -> AcquireOutcome {
        self.set_phase(PromotionPhase::Acquiring, None);
        {
            let mut inner = self.lock();
            inner.snapshot.last_attempt_unix_ms = Some(self.clock.wall_unix_ms());
        }
        let record = match self.backend.lease().await {
            Ok(record) => {
                self.record_witness_request("lease", "success");
                self.lock().snapshot.witness_reachable = true;
                record
            }
            Err(error) => {
                self.record_witness_request("lease", "error");
                self.lock().snapshot.witness_reachable = false;
                let reason = error.reason_code();
                self.set_phase(PromotionPhase::Unavailable, Some(reason));
                self.record_attempt("witness_error");
                self.record_refusal(reason);
                self.audit(REFUSED, "witness_error", Some(reason), 0, 0, None);
                if self.role == ConfiguredRole::Master {
                    self.host.set_writable(false, Some(reason.to_string()));
                }
                return AcquireOutcome::Outcome(PromotionOutcome::ReadOnly {
                    reason: reason.to_string(),
                    retryable: error.is_retryable(),
                });
            }
        };

        let witness_now = if record
            .as_ref()
            .is_some_and(|record| record.holder == self.holder && record.term > 0)
        {
            // An own-holder record may have expired while this process was
            // paused. Expiry is judged with the witness clock; without it the
            // engine must not assume the grant is still live.
            if let Ok(info) = self.backend.info().await {
                self.record_witness_request("info", "success");
                self.lock().last_witness_now_unix_ms = Some(info.now_unix_ms);
                Some(info.now_unix_ms)
            } else {
                self.record_witness_request("info", "error");
                None
            }
        } else {
            None
        };

        let local = self.local_content(role);
        let decision = decide_acquisition(role, &local, record.as_ref(), &self.holder, witness_now);
        match decision {
            AcquisitionDecision::Refuse(refusal) => {
                let reason = match role {
                    AcquisitionRole::Candidate => refusal.code(),
                    AcquisitionRole::Master => refusal.master_code(),
                };
                self.set_phase(PromotionPhase::Aborted, Some(reason));
                self.clear_lease_diagnostics();
                self.record_attempt("refused");
                self.record_refusal(reason);
                self.audit(REFUSED, "refused", Some(reason), 0, 0, None);
                if role == AcquisitionRole::Master {
                    self.host.set_writable(false, Some(reason.to_string()));
                }
                AcquireOutcome::Outcome(PromotionOutcome::ReadOnly {
                    reason: reason.to_string(),
                    retryable: false,
                })
            }
            AcquisitionDecision::Acquire(plan) => {
                // Capture the local clock before any witness call and arm the
                // self-fence deadline from the *request start*: the witness
                // expiry is at or after `start + TTL`, so the local deadline
                // can never outlive the grant even when the response or the
                // following state write is slow. An unavailable boot clock
                // fences instead of arming from a guessed zero.
                let boot_before = match self.clock.boot_millis() {
                    Ok(now) => now,
                    Err(detail) => {
                        let _ = self.fence(
                            FenceReason::ClockAnomaly,
                            &format!("acquisition: boot clock unavailable: {detail}"),
                        );
                        return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                    }
                };
                let boot_id = match self.clock.boot_id() {
                    Ok(boot_id) => boot_id,
                    Err(detail) => {
                        let _ = self.fence(
                            FenceReason::ClockAnomaly,
                            &format!("acquisition: boot identity unavailable: {detail}"),
                        );
                        return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                    }
                };
                let wall = self.clock.wall_unix_ms();
                let record = if plan.existing_grant {
                    // The witness still holds this process' live grant (for
                    // example a retried attempt after a transient failure).
                    // Resume renewal/quiesce instead of trying to re-acquire.
                    let Some(record) = record.clone() else {
                        return AcquireOutcome::Outcome(PromotionOutcome::ReadOnly {
                            reason: "lease_record_missing".to_string(),
                            retryable: true,
                        });
                    };
                    record
                } else {
                    let request = AcquireRequest {
                        holder: self.holder.clone(),
                        node_id: self.node_id.clone(),
                        expected_term: plan.expected_term,
                        expected_revision: plan.expected_revision,
                        term: plan.term,
                        version: plan.baseline.version,
                        bundle_hash: plan.baseline.hash.clone(),
                        ttl_secs: self.config.lease_ttl_secs,
                    };
                    match self.backend.acquire(request).await {
                        Ok(record) => {
                            self.record_witness_request("acquire", "success");
                            record
                        }
                        Err(WitnessClientError::Conflict { .. }) => {
                            self.record_witness_request("acquire", "conflict");
                            self.lock().last_acquire_conflict = true;
                            self.set_phase(
                                PromotionPhase::WaitingForMasterLoss,
                                Some("lease_held_by_other"),
                            );
                            self.record_attempt("conflict");
                            self.audit(
                                REFUSED,
                                "conflict",
                                Some("lease_held_by_other"),
                                0,
                                0,
                                None,
                            );
                            return AcquireOutcome::Outcome(PromotionOutcome::ReadOnly {
                                reason: "lease_held_by_other".to_string(),
                                retryable: true,
                            });
                        }
                        Err(error) => {
                            self.record_witness_request("acquire", "error");
                            let reason = error.reason_code();
                            self.set_phase(PromotionPhase::Unavailable, Some(reason));
                            self.record_attempt("witness_error");
                            self.record_refusal(reason);
                            self.audit(REFUSED, "witness_error", Some(reason), 0, 0, None);
                            if role == AcquisitionRole::Master {
                                self.host.set_writable(false, Some(reason.to_string()));
                            }
                            return AcquireOutcome::Outcome(PromotionOutcome::ReadOnly {
                                reason: reason.to_string(),
                                retryable: error.is_retryable(),
                            });
                        }
                    }
                };
                if record.holder != self.holder
                    || record.term != plan.term
                    || (!plan.existing_grant && record.version != plan.baseline.version)
                {
                    self.set_phase(PromotionPhase::Aborted, Some("promotion_interrupted"));
                    let _ = self.fence(
                        FenceReason::StateWriteFailed,
                        "acquire returned a record that does not match the request",
                    );
                    return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                }
                let prepared = match self.host.prepare_bundle(record.term, plan.publish_version) {
                    Ok(prepared) => prepared,
                    Err(error) => {
                        let _ = self.fence(
                            FenceReason::StateWriteFailed,
                            &format!("cannot prepare the pending bundle: {error}"),
                        );
                        return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                    }
                };
                if let Err(error) =
                    self.write_pending_state(&record, &plan, &prepared, origin, role, &local)
                {
                    let _ = self.fence(
                        FenceReason::StateWriteFailed,
                        &format!("cannot persist the promotion state: {error}"),
                    );
                    return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                }
                let grant = LeaseGrant {
                    holder: record.holder.clone(),
                    term: record.term,
                    revision: record.revision,
                    baseline: plan.baseline.clone(),
                };
                let deadline = SelfFenceDeadline::arm(
                    boot_before,
                    boot_id.clone(),
                    wall,
                    self.config.lease_ttl_secs,
                    self.config.renew_interval_secs,
                );
                {
                    let mut inner = self.lock();
                    inner.grant = Some(grant);
                    inner.deadline = Some(deadline);
                    inner.boot_id = Some(boot_id);
                    inner.last_wall_unix_ms = Some(wall);
                    inner.pending = Some(prepared);
                    inner.snapshot.term = record.term;
                    inner.snapshot.version = plan.publish_version;
                    inner.snapshot.bundle_hash = inner
                        .pending
                        .as_ref()
                        .map_or("none", |p| p.hash.as_str())
                        .to_string();
                    inner.snapshot.publication_state = PublicationState::Pending;
                    inner.snapshot.published_version = plan.baseline.version;
                    inner
                        .snapshot
                        .published_hash
                        .clone_from(&plan.baseline.hash);
                    inner.snapshot.lease_revision = Some(record.revision);
                    inner.snapshot.lease_expires_unix_ms = Some(record.expires_unix_ms);
                    inner.snapshot.witness_reachable = true;
                    inner.snapshot.promoted_at_unix_ms = Some(self.clock.wall_unix_ms());
                }
                self.record_attempt("success");
                self.record_last_success();
                self.audit(
                    LEASE_ACQUIRED,
                    "acquired",
                    Some(origin),
                    record.term,
                    plan.publish_version,
                    Some(&record.holder),
                );
                // ADR-0010: stop the slave worker / start the master listener
                // immediately after acquisition, and keep the listener
                // hello-only through quiesce and reconciliation. The node must
                // never run both roles at once.
                if let Err(error) = self.host.switch_role(EffectiveRole::Master).await {
                    let _ = self.fence(
                        FenceReason::RoleSwitchFailed,
                        &format!("cannot switch to the master role after acquisition: {error}"),
                    );
                    return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                }
                if let Err(error) = self.host.begin_hello_only().await {
                    let _ = self.fence(
                        FenceReason::RoleSwitchFailed,
                        &format!("cannot enter hello-only mode after acquisition: {error}"),
                    );
                    return AcquireOutcome::Outcome(PromotionOutcome::Fenced);
                }
                AcquireOutcome::Acquired
            }
        }
    }

    fn local_content(&self, role: AcquisitionRole) -> LocalContent {
        let (pending_version, state_term, state_version, state_bundle, bookkeeping) = {
            let inner = self.lock();
            let state = inner.loaded.clone();
            (
                state.as_ref().map_or(0, |state| state.bundle.version),
                state.as_ref().map_or(0, |state| state.bundle.term),
                state.as_ref().map_or(0, |state| state.bundle.version),
                state.as_ref().map(|state| state.bundle.clone()),
                inner.bookkeeping.clone(),
            )
        };
        let state_hash = state_bundle
            .as_ref()
            .and_then(|bundle| self.host.hash_bundle(bundle).ok());

        match role {
            AcquisitionRole::Master => {
                let (last_version, last_hash) = bookkeeping.as_ref().map_or((0, None), |b| {
                    (
                        b.last_applied_version.unwrap_or(0),
                        b.last_applied_hash.clone(),
                    )
                });
                let mut local =
                    LocalContent::master(state_term, bookkeeping, last_version, last_hash);
                local.state_version = state_version;
                local.state_hash = state_hash;
                local.pending_version = pending_version;
                local
            }
            AcquisitionRole::Candidate => {
                let watermark = self.host.applied_watermark();
                let (applied_term, applied_version, applied_hash) =
                    watermark.map_or((0, 0, None), |watermark| {
                        (
                            watermark.term,
                            watermark.version,
                            Some(watermark.payload_hash.clone()),
                        )
                    });
                let mut local = LocalContent::candidate(
                    applied_term,
                    applied_version,
                    applied_hash,
                    bookkeeping,
                );
                local.state_term = state_term;
                local.state_version = state_version;
                local.state_hash = state_hash;
                local.pending_version = pending_version;
                local
            }
        }
    }
}
