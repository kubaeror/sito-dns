//! Lease renewal and durable promotion-state writers.

#[allow(clippy::wildcard_imports)]
use super::*;

impl PromotionEngine {
    /// Renews the current lease once.
    ///
    /// Safety rules enforced here:
    ///
    /// * the request always carries the **published** baseline, never the
    ///   staged/pending bundle version;
    /// * every witness call is bounded by the remaining self-fence deadline, so
    ///   a slow/hung witness cannot leave the write gate open past the lease
    ///   expiry;
    /// * a conflict that only advances a revision is retried; the deadline is
    ///   re-armed only by an actual successful renewal ACK;
    /// * a successful ACK observed after the deadline is not accepted.
    pub async fn renew_once(&self) -> Result<u64, HaError> {
        {
            let mut inner = self.lock();
            inner.snapshot.last_attempt_unix_ms = Some(self.clock.wall_unix_ms());
        }
        let grant = {
            let inner = self.lock();
            inner.grant.clone()
        };
        let Some(mut grant) = grant else {
            return Err(HaError::Validation {
                field: "ha.promotion".to_string(),
                reason: "cannot renew without a lease grant".to_string(),
            });
        };
        // Read only the durable published baseline from the host. During a
        // promotion the in-memory active bundle is staged at a higher version,
        // and a normal publish advances the coordinator's in-memory bookkeeping
        // before its second durable write; neither may become the witness
        // baseline.
        if let Some(latest) = self.host.current_published_baseline() {
            if latest.version > grant.baseline.version {
                if self.is_staged_baseline(latest.version) {
                    self.fence(
                        FenceReason::LeaseVersionRegression,
                        "the host returned a staged/pending version as the published renewal baseline",
                    )?;
                    return Err(HaError::Connection(
                        "host published baseline is a pending promotion version".to_string(),
                    ));
                }
                grant.baseline = latest;
                let mut inner = self.lock();
                if let Some(ref mut current) = inner.grant {
                    current.baseline = grant.baseline.clone();
                }
                inner.snapshot.published_version = grant.baseline.version;
                inner
                    .snapshot
                    .published_hash
                    .clone_from(&grant.baseline.hash);
            } else if latest.version == grant.baseline.version
                && !hashes_equal(&latest.hash, &grant.baseline.hash)
            {
                self.fence(
                    FenceReason::LeaseVersionRegression,
                    "local published baseline diverged from the renewal baseline",
                )?;
                return Err(HaError::Connection(
                    "local published baseline fork".to_string(),
                ));
            }
        }
        let mut witness_now = self.refresh_witness_now().await?;
        let mut higher_baseline_retries = 0u32;
        let mut adopted_revision_retries = 0u32;
        loop {
            let request = RenewRequest {
                holder: grant.holder.clone(),
                term: grant.term,
                expected_revision: grant.revision,
                version: grant.baseline.version,
                bundle_hash: grant.baseline.hash.clone(),
                ttl_secs: self.config.lease_ttl_secs,
            };
            // Arm from the request start: the witness expiry is at or after
            // `start + TTL`, so a local deadline derived from the start cannot
            // outlive the witness record even when the response is slow.
            let boot_before = self.current_boot_millis("lease renewal start")?;
            let result = match self
                .bounded_witness_call("lease renewal", self.backend.renew(request))
                .await
            {
                Ok(result) => result,
                Err(error) => {
                    self.record_witness_request("renew", "error");
                    if let Some(metrics) = self.metrics.as_ref() {
                        metrics.inc_ha_promotion_lease_renew_failure();
                    }
                    return Err(error);
                }
            };
            match result {
                Ok(record) => {
                    self.record_witness_request("renew", "success");
                    // Never accept an ACK that only arrives after the local
                    // deadline: a slow witness call must not extend the gate.
                    if self.check_self_fence()? {
                        return Err(HaError::Connection(
                            "the renewal ACK arrived after the self-fence deadline".to_string(),
                        ));
                    }
                    self.record_successful_renewal(record.revision, boot_before)?;
                    self.lock().snapshot.lease_expires_unix_ms = Some(record.expires_unix_ms);
                    self.record_last_success();
                    let (term, version) = {
                        let inner = self.lock();
                        (inner.snapshot.term, inner.snapshot.published_version)
                    };
                    self.audit(
                        LEASE_RENEWED,
                        "renewed",
                        None,
                        term,
                        version,
                        Some(&record.holder),
                    );
                    return Ok(record.revision);
                }
                Err(error) => {
                    self.record_witness_request("renew", "error");
                    if let Some(metrics) = self.metrics.as_ref() {
                        metrics.inc_ha_promotion_lease_renew_failure();
                    }
                    // Re-read the witness clock at classification time; a
                    // timestamp captured before the request can be stale by
                    // more than the TTL on a slow/retried renewal.
                    let fresh_now = self.refresh_witness_now().await?;
                    if fresh_now.is_none() && error.current_record().is_some() {
                        // A conflict that cannot be classified without the
                        // witness clock is uncertain lease state: fail closed
                        // rather than retrying with a record we cannot judge.
                        let detail = "cannot classify a renewal conflict without the witness clock";
                        self.fence(FenceReason::LeaseLost, detail)?;
                        return Err(HaError::Connection(detail.to_string()));
                    }
                    witness_now = fresh_now.or(witness_now);
                    let action = classify_renewal_error(
                        &error,
                        &grant.holder,
                        grant.term,
                        &grant.baseline,
                        witness_now,
                    );
                    match action {
                        RenewalAction::RetryHigherBaseline { revision } => {
                            higher_baseline_retries += 1;
                            if higher_baseline_retries > 2 {
                                self.fence(
                                    FenceReason::LeaseVersionRegression,
                                    "witness repeatedly refused the higher published baseline",
                                )?;
                                return Err(HaError::Connection(
                                    "witness baseline retry exhausted".to_string(),
                                ));
                            }
                            // Adopt the revision only; the deadline is re-armed
                            // by the successful renewal that must follow.
                            self.adopt_grant_revision(&mut grant, revision);
                        }
                        RenewalAction::AdoptRevision { revision } => {
                            adopted_revision_retries += 1;
                            if adopted_revision_retries > 2 {
                                self.fence(
                                    FenceReason::LeaseLost,
                                    "witness kept reporting a revision that could not be renewed",
                                )?;
                                return Err(HaError::Connection(
                                    "witness revision adoption retry exhausted".to_string(),
                                ));
                            }
                            // A lost ACK proves the witness still holds this
                            // grant, but it did not extend it now. Retry the
                            // renewal; do not re-arm the deadline on a 409.
                            self.adopt_grant_revision(&mut grant, revision);
                        }
                        other => return self.handle_renewal_action(other),
                    }
                }
            }
        }
    }

    /// Replaces the in-memory grant revision after a lost-ACK conflict.
    fn adopt_grant_revision(&self, grant: &mut LeaseGrant, revision: u64) {
        grant.revision = revision;
        if let Some(ref mut current) = self.lock().grant {
            current.revision = revision;
        }
        self.lock().snapshot.lease_revision = Some(revision);
    }

    /// Whether `version` is the staged (not yet published) bundle version of an
    /// in-progress promotion.
    fn is_staged_baseline(&self, version: u64) -> bool {
        let inner = self.lock();
        let staged = inner
            .bookkeeping
            .as_ref()
            .is_some_and(PromotionBookkeeping::has_pending_bundle);
        staged
            && inner
                .pending
                .as_ref()
                .is_some_and(|pending| version >= pending.bundle.version)
    }

    /// Fetches `GET /v1/info`, bounded by the self-fence deadline, and records
    /// the witness clock. A transport failure is returned as `None`; a missing
    /// deadline/timeout fences and returns an error.
    async fn refresh_witness_now(&self) -> Result<Option<i64>, HaError> {
        if let Ok(info) = self
            .bounded_witness_call("witness info", self.backend.info())
            .await?
        {
            self.record_witness_request("info", "success");
            self.lock().last_witness_now_unix_ms = Some(info.now_unix_ms);
            Ok(Some(info.now_unix_ms))
        } else {
            self.record_witness_request("info", "error");
            Ok(None)
        }
    }

    fn current_boot_millis(&self, label: &str) -> Result<u64, HaError> {
        self.clock.boot_millis().map_err(|detail| {
            let message = format!("{label}: boot clock unavailable: {detail}");
            let _ = self.fence(FenceReason::ClockAnomaly, &message);
            HaError::Connection(message)
        })
    }

    /// Checks the self-fence deadline and returns the remaining call budget.
    ///
    /// The budget is capped by the witness request timeout so one call cannot
    /// consume the whole lease window, and by the remaining deadline so the
    /// caller returns (and fences) before the witness record can expire.
    fn renewal_budget(&self, label: &str) -> Result<Duration, HaError> {
        let deadline = {
            let inner = self.lock();
            inner.deadline.clone()
        };
        let Some(deadline) = deadline else {
            let message = format!("{label}: no self-fence deadline is armed");
            let _ = self.fence(FenceReason::LeaseLost, &message);
            return Err(HaError::Connection(message));
        };
        if self.deadline_fenced(&deadline, label)? {
            return Err(HaError::Connection(format!(
                "{label}: the self-fence deadline passed before the witness call"
            )));
        }
        let now = self.current_boot_millis(label)?;
        let remaining = deadline.remaining(now);
        if remaining.is_zero() {
            let message =
                format!("{label}: the self-fence deadline passed before the witness call");
            let _ = self.fence(FenceReason::LeaseLost, &message);
            return Err(HaError::Connection(message));
        }
        Ok(remaining.min(WITNESS_REQUEST_TIMEOUT))
    }

    /// Applies the full deadline/clock integrity check and fences when it is
    /// unsafe. Returns `true` when the caller must stop.
    fn deadline_fenced(&self, deadline: &SelfFenceDeadline, label: &str) -> Result<bool, HaError> {
        match deadline.check(self.clock.as_ref()) {
            SelfFenceCheck::Safe => Ok(false),
            SelfFenceCheck::DeadlinePassed => {
                self.fence(
                    FenceReason::LeaseLost,
                    &format!("{label}: self-fence deadline passed"),
                )?;
                Ok(true)
            }
            SelfFenceCheck::ClockUnavailable(detail) => {
                self.fence(
                    FenceReason::ClockAnomaly,
                    &format!("{label}: boot clock unavailable: {detail}"),
                )?;
                Ok(true)
            }
            SelfFenceCheck::BootIdChanged => {
                self.fence(
                    FenceReason::ClockAnomaly,
                    &format!("{label}: boot identity changed"),
                )?;
                Ok(true)
            }
            SelfFenceCheck::WallStep => {
                self.fence(
                    FenceReason::ClockAnomaly,
                    &format!("{label}: wall clock stepped beyond the lease TTL"),
                )?;
                Ok(true)
            }
        }
    }

    /// Runs one witness call with the remaining self-fence budget.
    ///
    /// On timeout the node fences immediately: the API gate must never stay
    /// open while a renewal that could outlive the lease is in flight.
    async fn bounded_witness_call<T, F>(&self, label: &str, future: F) -> Result<T, HaError>
    where
        F: Future<Output = T>,
    {
        let budget = self.renewal_budget(label)?;
        if let Ok(output) = tokio::time::timeout(budget, future).await {
            Ok(output)
        } else {
            let message = format!("{label} did not complete before the self-fence deadline");
            let _ = self.fence(FenceReason::LeaseLost, &message);
            Err(HaError::Connection(message))
        }
    }

    pub(super) fn write_pending_state(
        &self,
        record: &LeaseRecord,
        plan: &crate::promotion::acquisition::AcquirePlan,
        prepared: &PreparedBundle,
        origin: &str,
        role: AcquisitionRole,
        local: &LocalContent,
    ) -> Result<(), HaError> {
        let mut state = self.current_state_with_bundle(prepared.bundle.clone());
        let previous_state = self.lock().bookkeeping.clone();
        let previous_bundle_version = self
            .lock()
            .loaded
            .as_ref()
            .map_or(0, |state| state.bundle.version);
        let proof_hash = previous_state.as_ref().and_then(|bookkeeping| {
            (bookkeeping.publication_state == PublicationState::Publishing
                && previous_bundle_version == plan.publish_version)
                .then(|| bookkeeping.pending_hash.clone())
                .flatten()
        });
        let publication_state = if plan.reusing_pending
            && previous_state
                .as_ref()
                .is_some_and(|b| b.publication_state == PublicationState::Publishing)
        {
            PublicationState::Publishing
        } else {
            PublicationState::Pending
        };
        // While a `publishing` bundle at this exact version is being re-tested,
        // keep the old pending hash durable: it is the hash a surviving slave
        // (or the witness record) can prove. The freshly prepared bundle is
        // not published yet and must not replace that crash-proof in the state
        // file. `complete_first_publish` replaces it immediately before the
        // first push.
        let durable_pending_hash = proof_hash.clone().or_else(|| Some(prepared.hash.clone()));
        let bookkeeping = PromotionBookkeeping {
            publication_state,
            published_version: plan.baseline.version,
            published_hash: plan.baseline.hash.clone(),
            pending_hash: durable_pending_hash,
            promotion_origin: Some(origin.to_string()),
            lease_holder: Some(record.holder.clone()),
            cluster_id: Some(self.cluster_id.clone()),
            node_id: Some(self.node_id.clone()),
            promoted_at_unix_ms: Some(self.clock.wall_unix_ms()),
            last_applied_version: Some(local.applied_version),
            last_applied_hash: local.applied_hash.clone(),
        };
        bookkeeping.apply_to(&mut state);
        #[cfg(test)]
        if self
            .fail_pending_state_write
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(HaError::Io(std::io::Error::other(
                "injected pending-state write failure",
            )));
        }
        state.bundle.term = record.term;
        state.bundle.version = plan.publish_version;
        // The bundle built by the host must already be at the publish version;
        // a mismatch is a programming error, not a reason to publish.
        if state.bundle.version != prepared.bundle.version || state.bundle.term != record.term {
            return Err(HaError::Validation {
                field: "ha_state".to_string(),
                reason: "prepared bundle term/version does not match the acquire plan".to_string(),
            });
        }
        self.state.save(&state)?;
        let mut inner = self.lock();
        inner.loaded = Some(state);
        inner.bookkeeping = Some(bookkeeping);
        inner.reconcile_proof_hash = proof_hash;
        inner.snapshot.term = record.term;
        inner.snapshot.publication_state = publication_state;
        let _ = role;
        Ok(())
    }

    /// Persists the post-recovery pending state.
    ///
    /// The recovered proof establishes `published` as the last actually
    /// published baseline; the new-term bundle at `prepared.bundle.version` is
    /// the staged version one above it. Both are written atomically so a crash
    /// can never lose the proven baseline or skip the staged version.
    pub(super) fn write_post_recovery_pending_state(
        &self,
        prepared: &PreparedBundle,
        term: u64,
        published: &PublicationBaseline,
    ) -> Result<(), HaError> {
        let mut state = self.current_state_with_bundle(prepared.bundle.clone());
        state.bundle.term = term;
        state.bundle.version = prepared.bundle.version;
        {
            let mut inner = self.lock();
            let Some(ref mut bookkeeping) = inner.bookkeeping else {
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: "no promotion bookkeeping for the post-recovery publish".to_string(),
                });
            };
            bookkeeping.publication_state = PublicationState::Pending;
            bookkeeping.published_version = published.version;
            bookkeeping.published_hash.clone_from(&published.hash);
            bookkeeping.pending_hash = Some(prepared.hash.clone());
            bookkeeping.promotion_origin = Some("restart".to_string());
            bookkeeping.promoted_at_unix_ms = Some(self.clock.wall_unix_ms());
            bookkeeping.apply_to(&mut state);
            inner.snapshot.version = prepared.bundle.version;
            inner.snapshot.bundle_hash.clone_from(&prepared.hash);
            inner.snapshot.publication_state = PublicationState::Pending;
            inner.snapshot.published_version = published.version;
            inner.snapshot.published_hash.clone_from(&published.hash);
        }
        self.state.save(&state)?;
        let mut inner = self.lock();
        inner.loaded = Some(state);
        inner.pending = Some(prepared.clone());
        Ok(())
    }

    pub(super) fn write_published_state(&self, prepared: &PreparedBundle) -> Result<(), HaError> {
        #[cfg(test)]
        if self
            .fail_published_state_write
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(HaError::Io(std::io::Error::other(
                "injected published-state write failure",
            )));
        }
        {
            let mut inner = self.lock();
            let Some(ref mut bookkeeping) = inner.bookkeeping else {
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: "no promotion bookkeeping to publish".to_string(),
                });
            };
            bookkeeping.publication_state = PublicationState::Published;
            bookkeeping.published_version = prepared.bundle.version;
            bookkeeping.published_hash.clone_from(&prepared.hash);
            bookkeeping.pending_hash = None;
            inner.snapshot.publication_state = PublicationState::Published;
            inner.snapshot.published_version = prepared.bundle.version;
            inner.snapshot.published_hash.clone_from(&prepared.hash);
            inner.snapshot.version = prepared.bundle.version;
            inner.snapshot.bundle_hash.clone_from(&prepared.hash);
        }
        self.persist_current_state()
    }

    pub(super) fn persist_current_state(&self) -> Result<(), HaError> {
        let (bookkeeping, bundle) = {
            let inner = self.lock();
            let Some(bookkeeping) = inner.bookkeeping.clone() else {
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: "no promotion bookkeeping to persist".to_string(),
                });
            };
            let bundle = inner
                .loaded
                .as_ref()
                .map(|state| state.bundle.clone())
                .or_else(|| inner.pending.as_ref().map(|p| p.bundle.clone()));
            let Some(bundle) = bundle else {
                return Err(HaError::Validation {
                    field: "ha_state".to_string(),
                    reason: "no bundle to persist".to_string(),
                });
            };
            (bookkeeping, bundle)
        };
        let mut state = self.current_state_with_bundle(bundle);
        bookkeeping.apply_to(&mut state);
        self.state.save(&state)?;
        self.lock().loaded = Some(state);
        Ok(())
    }

    fn current_state_with_bundle(&self, bundle: ConfigBundle) -> PersistedMasterState {
        let previous = self.lock().loaded.clone();
        PersistedMasterState {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            bundle,
            // A candidate may have no prior `ha_state.toml` (and a prior state
            // may predate the identity field). Preserve the durable value when
            // present and otherwise record the runtime's signing key so key
            // loss stays detectable after a promotion.
            signing_key_pubkey: previous
                .as_ref()
                .and_then(|state| state.signing_key_pubkey.clone())
                .or_else(|| self.host.signing_key_pubkey()),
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
        }
    }

    fn record_successful_renewal(
        &self,
        revision: u64,
        arm_boot_millis: u64,
    ) -> Result<(), HaError> {
        let boot_id = match self.clock.boot_id() {
            Ok(boot_id) => boot_id,
            Err(detail) => {
                let message = format!("renewal ACK: boot identity unavailable: {detail}");
                let _ = self.fence(FenceReason::ClockAnomaly, &message);
                return Err(HaError::Connection(message));
            }
        };
        let wall = self.clock.wall_unix_ms();
        let boot_now = match self.clock.boot_millis() {
            Ok(now) => now,
            Err(detail) => {
                let message = format!("renewal ACK: boot clock unavailable: {detail}");
                let _ = self.fence(FenceReason::ClockAnomaly, &message);
                return Err(HaError::Connection(message));
            }
        };
        // Arm from the request start, not the response time: the witness
        // expiry is at or after `request_start + TTL`, so the local deadline
        // stays before the record can be granted elsewhere even when the
        // response is slow. A request that consumed the whole budget leaves no
        // safe window: fence immediately instead of returning a lease that is
        // already past its local deadline.
        let deadline = SelfFenceDeadline::arm(
            arm_boot_millis,
            boot_id,
            wall,
            self.config.lease_ttl_secs,
            self.config.renew_interval_secs,
        );
        if deadline.remaining(boot_now).is_zero() {
            let message = "renewal ACK left no self-fence budget; fencing";
            let _ = self.fence(FenceReason::LeaseLost, message);
            return Err(HaError::Connection(message.to_string()));
        }
        let mut inner = self.lock();
        if let Some(ref mut grant) = inner.grant {
            grant.revision = revision;
        }
        inner.deadline = Some(deadline);
        inner.last_wall_unix_ms = Some(wall);
        inner.snapshot.lease_revision = Some(revision);
        inner.snapshot.witness_reachable = true;
        Ok(())
    }

    pub(super) async fn renew_published(&self) -> Result<(), HaError> {
        // The durable published baseline is the only value that may be sent to
        // the witness. `pending` is the active bundle and may be a staged
        // version; it is never a renewal baseline.
        let baseline = {
            let inner = self.lock();
            let Some(ref bookkeeping) = inner.bookkeeping else {
                return Err(HaError::Validation {
                    field: "ha.promotion".to_string(),
                    reason: "no promotion bookkeeping to renew".to_string(),
                });
            };
            bookkeeping.baseline()
        };
        {
            let mut inner = self.lock();
            let Some(ref mut grant) = inner.grant else {
                return Err(HaError::Validation {
                    field: "ha.promotion".to_string(),
                    reason: "cannot renew without a lease grant".to_string(),
                });
            };
            grant.baseline = baseline;
        }
        self.renew_once().await.map(|_| ())
    }

    fn handle_renewal_action(&self, action: RenewalAction) -> Result<u64, HaError> {
        match action {
            RenewalAction::AdoptRevision { .. } | RenewalAction::RetryHigherBaseline { .. } => {
                // These are handled as *retries* in `renew_once`; treating one
                // as a successful ACK would re-arm the deadline without the
                // witness extending the lease.
                Err(HaError::Connection(
                    "renewal revision adoption must be retried, not accepted".to_string(),
                ))
            }
            RenewalAction::RetryTransport => Err(HaError::Connection(
                "witness renewal failed; retry before the self-fence deadline".to_string(),
            )),
            RenewalAction::Fence { reason, detail } => {
                let fence_reason = fence_reason_from_code(reason);
                self.fence(fence_reason, &detail)?;
                Err(HaError::Connection(format!("fenced: {reason}: {detail}")))
            }
        }
    }
}
