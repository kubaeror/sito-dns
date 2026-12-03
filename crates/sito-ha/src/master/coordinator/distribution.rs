//! Master-side phase-1 public state/certificate distribution.

use super::state::hashes_equal;
#[allow(clippy::wildcard_imports)]
use super::*;

use base64::Engine as _;
use sito_ha_types::distribution::{
    DISTRIBUTION_PHASE_ENCRYPTED_KEY, DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA,
    StateDistributionManifest,
};
use sito_ha_types::status::PublicationState;

use crate::distribution::envelope::{EnvelopeBinding, seal_signing_key};
use crate::distribution::manifest::{build_payload, normalize_fingerprint, sign_manifest};

/// Minimum interval between offers to one session (best-effort, never blocks).
const DISTRIBUTION_RATE_LIMIT: Duration = Duration::from_secs(2);
/// Manifest validity. Short enough that a fenced sender's offer expires; long
/// enough for a reconnecting candidate to use a just-signed offer.
const DISTRIBUTION_TTL_MS: i64 = 5 * 60 * 1000;

impl MasterCoordinator {
    /// Handles a candidate distribution request.
    ///
    /// Sends only while serving (which, with promotion enabled, means the node
    /// holds a valid lease), never from hello-only or fenced state. A peer that
    /// did not advertise the capability gets no frame; the candidate falls back
    /// to the manual procedure.
    pub(crate) fn process_distribution_request(
        &self,
        instance: &str,
        connection_id: u64,
        node_id: &str,
        _have_term: u64,
        _have_version: u64,
    ) -> bool {
        let Some(distribution) = self.distribution() else {
            return true;
        };
        if !self.is_serving() || self.is_hello_only() || self.is_fenced() {
            debug!(
                instance = %instance,
                "Ignoring distribution request while not serving a live lease"
            );
            return true;
        }
        if self.is_late_peer_latched(instance) {
            debug!(
                instance = %instance,
                "Ignoring distribution request from a latched late-ahead peer"
            );
            return true;
        }

        let target = {
            let slaves = sito_core::sync::lock_or_recover(&self.slaves);
            slaves
                .get(instance)
                .filter(|slave| slave.connection_id == connection_id)
                .map(|slave| {
                    (
                        slave.sender.clone(),
                        slave.capabilities.clone(),
                        slave.connection_id,
                    )
                })
        };
        let Some((sender, capabilities, connection_id)) = target else {
            return true;
        };
        if !capabilities
            .iter()
            .any(|capability| capability == crate::distribution::CAPABILITY)
        {
            warn!(
                instance = %instance,
                "state_distribution_capability_missing: peer did not advertise '{}'; falling back to the manual procedure for this peer",
                crate::distribution::CAPABILITY
            );
            self.metrics.inc_ha_state_distribution_capability_missing();
            self.metrics
                .inc_ha_state_distribution_request("fallback_manual");
            return true;
        }
        if node_id != distribution.candidate_node_id {
            warn!(
                instance = %instance,
                requested_node_id = %node_id,
                authorized_node_id = %distribution.candidate_node_id,
                "state_distribution_unauthorized: refusing a distribution request from a peer that is not the configured candidate"
            );
            self.metrics
                .inc_ha_state_distribution_rejection("state_distribution_unauthorized");
            return true;
        }
        let session_fingerprint =
            sito_core::sync::lock_or_recover(&self.peer_certificate_fingerprints)
                .get(&(instance.to_string(), connection_id))
                .cloned();
        let fingerprint_matches = session_fingerprint
            .as_deref()
            .map(crate::distribution::manifest::normalize_fingerprint)
            .transpose()
            .ok()
            .flatten()
            .is_some_and(|fingerprint| fingerprint == distribution.candidate_fingerprint);
        if !fingerprint_matches {
            warn!(
                instance = %instance,
                "state_distribution_unauthorized: the authenticated session certificate does not match the configured candidate fingerprint"
            );
            self.metrics
                .inc_ha_state_distribution_rejection("state_distribution_unauthorized");
            return true;
        }

        {
            let mut last_sent = sito_core::sync::lock_or_recover(&self.distribution_last_sent);
            let key = (instance.to_string(), connection_id);
            let now = Instant::now();
            if last_sent
                .get(&key)
                .is_some_and(|previous| now.duration_since(*previous) < DISTRIBUTION_RATE_LIMIT)
            {
                debug!(
                    instance = %instance,
                    "Throttling a distribution request; returning no frame"
                );
                return true;
            }
            last_sent.insert(key, now);
        }

        match self.build_distribution_offer(instance, node_id, &distribution) {
            Ok(offer) => {
                let bytes = wire_size(&offer);
                if bytes == 0 || bytes > MAX_WS_MESSAGE_SIZE {
                    warn!(
                        instance = %instance,
                        bytes,
                        limit = MAX_WS_MESSAGE_SIZE,
                        "Distribution offer exceeds the WebSocket message cap; no frame sent"
                    );
                    self.metrics
                        .inc_ha_state_distribution_rejection("state_distribution_too_large");
                    return true;
                }
                if let Err(error) =
                    self.try_queue_accounted(instance, connection_id, &sender, bytes, offer)
                {
                    warn!(
                        instance = %instance,
                        error = %error,
                        "Distribution offer could not be queued; candidate will fall back to manual on reconnect"
                    );
                    self.metrics
                        .inc_ha_state_distribution_request("fallback_manual");
                    return true;
                }
                #[allow(clippy::cast_precision_loss)]
                self.metrics
                    .add_ha_state_distribution_bytes("sent", bytes as f64);
                self.metrics.inc_ha_state_distribution_request("sent");
                self.metrics.set_ha_state_distribution_last_success_seconds(
                    chrono::Utc::now().timestamp().max(0) as u64,
                );
                info!(
                    instance = %instance,
                    phase = distribution.phase(),
                    "ha.state_distribution.sent: queued a signed distribution (no plaintext private material)"
                );
            }
            Err(error) => {
                warn!(
                    instance = %instance,
                    error = %error,
                    "Distribution offer could not be built; no frame sent"
                );
                self.metrics
                    .inc_ha_state_distribution_rejection(error.code());
            }
        }
        true
    }

    fn build_distribution_offer(
        &self,
        instance: &str,
        target_node_id: &str,
        distribution: &crate::distribution::MasterDistribution,
    ) -> Result<HaMessage, crate::distribution::DistributionError> {
        let push = sito_core::sync::lock_or_recover(&self.active_push)
            .clone()
            .ok_or_else(|| {
                crate::distribution::DistributionError::new(
                    "state_distribution_no_active_bundle",
                    "the master has no active configuration bundle",
                )
            })?;
        let HaMessage::ConfigPush {
            version,
            term,
            payload_hash_blake3,
            ..
        } = &push
        else {
            return Err(crate::distribution::DistributionError::new(
                "state_distribution_no_active_bundle",
                "the active push is not a configuration bundle",
            ));
        };
        let bundle = sito_core::sync::lock_or_recover(&self.active_bundle)
            .clone()
            .ok_or_else(|| {
                crate::distribution::DistributionError::new(
                    "state_distribution_no_active_bundle",
                    "the master has no active configuration bundle",
                )
            })?;

        let bookkeeping = self.promotion_bookkeeping().ok_or_else(|| {
            crate::distribution::DistributionError::new(
                "state_distribution_no_baseline",
                "promotion bookkeeping is not available",
            )
        })?;
        if bookkeeping.publication_state != PublicationState::Published {
            return Err(crate::distribution::DistributionError::new(
                "state_distribution_pending_baseline",
                "the master has a pending/publishing baseline; waiting for the publish to complete",
            ));
        }
        let published_hash =
            normalize_fingerprint(&bookkeeping.published_hash).map_err(|error| {
                crate::distribution::DistributionError::new(
                    "state_distribution_invalid_baseline",
                    error.to_string(),
                )
            })?;
        let active_hash = normalize_fingerprint(payload_hash_blake3).map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_invalid_baseline",
                error.to_string(),
            )
        })?;
        if bookkeeping.published_version != *version
            || !hashes_equal(&published_hash, &active_hash)
            || bundle.version != *version
        {
            return Err(crate::distribution::DistributionError::new(
                "state_distribution_pending_baseline",
                "the active bundle is not the published baseline; refusing to distribute a pending version",
            ));
        }

        let state = PersistedMasterState {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            bundle,
            signing_key_pubkey: Some(self.signing_key.public_key_hex()),
            publication_state: Some(PublicationState::Published),
            published_version: Some(bookkeeping.published_version),
            published_hash: Some(published_hash.clone()),
            pending_hash: None,
            promotion_origin: None,
            lease_holder: None,
            cluster_id: Some(distribution.cluster_id.clone()),
            node_id: Some(target_node_id.to_string()),
            promoted_at_unix_ms: None,
            last_applied_version: None,
            last_applied_hash: None,
        };
        let state_json = serde_json::to_string_pretty(&state).map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_invalid_payload",
                format!("cannot serialize public state projection: {error}"),
            )
        })?;
        let state_hash = crate::distribution::manifest::blake3_prefixed(state_json.as_bytes());

        let (payload, payload_hash) = build_payload(state_json, &distribution.certificates)
            .map_err(|error| {
                crate::distribution::DistributionError::new(
                    "state_distribution_invalid_payload",
                    error.to_string(),
                )
            })?;
        let payload_bytes = payload.canonical_bytes().map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_invalid_payload",
                format!("cannot serialize payload: {error}"),
            )
        })?;
        let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload_bytes);

        let cert_fingerprint = normalize_fingerprint(&distribution.certificates.leaf_fingerprint)
            .map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_cert_mismatch",
                error.to_string(),
            )
        })?;
        let signing_key_fingerprint = normalize_fingerprint(
            &crate::bundle::signing_key_fingerprint(&self.signing_key.public_key()),
        )
        .map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_invalid_baseline",
                error.to_string(),
            )
        })?;
        let created_unix_ms = chrono::Utc::now().timestamp_millis();
        let distribution_id = new_distribution_id();
        let envelope = if distribution.mode == crate::distribution::DistributionMode::EncryptedKey {
            let recipient = distribution
                .distribution_recipient
                .as_deref()
                .ok_or_else(|| {
                    crate::distribution::DistributionError::new(
                        "state_distribution_key_unavailable",
                        "state_distribution = \"encrypted_key\" requires a configured distribution_recipient",
                    )
                })?;
            Some(
                seal_signing_key(
                    &self.signing_key,
                    recipient,
                    EnvelopeBinding {
                        distribution_id: &distribution_id,
                        cluster_id: &distribution.cluster_id,
                        node_id: target_node_id,
                        term: *term,
                        version: *version,
                        bundle_hash: &active_hash,
                        key_fingerprint: &signing_key_fingerprint,
                    },
                    new_distribution_id(),
                    created_unix_ms,
                    DISTRIBUTION_TTL_MS,
                )
                .map_err(|error| {
                    crate::distribution::DistributionError::new(error.code(), error.detail())
                })?,
            )
        } else {
            None
        };
        let envelope_id = envelope
            .as_ref()
            .map(|envelope| envelope.envelope_id.clone());
        let envelope_hash = envelope
            .as_ref()
            .map(|envelope| {
                envelope
                    .canonical_bytes()
                    .map(|bytes| crate::distribution::manifest::blake3_prefixed(&bytes))
                    .map_err(|error| {
                        crate::distribution::DistributionError::new(
                            "state_distribution_invalid_payload",
                            format!("cannot serialize the encrypted-key envelope: {error}"),
                        )
                    })
            })
            .transpose()?;
        let mut manifest = StateDistributionManifest {
            schema: DISTRIBUTION_SCHEMA,
            distribution_id,
            cluster_id: distribution.cluster_id.clone(),
            node_id: target_node_id.to_string(),
            term: *term,
            version: *version,
            bundle_hash: active_hash,
            state_hash,
            published_version: bookkeeping.published_version,
            published_hash,
            cert_fingerprint,
            signing_key_fingerprint,
            payload_hash,
            phase: if envelope.is_some() {
                DISTRIBUTION_PHASE_ENCRYPTED_KEY
            } else {
                DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS
            },
            envelope_id,
            envelope_hash,
            created_unix_ms,
            expires_unix_ms: created_unix_ms.saturating_add(DISTRIBUTION_TTL_MS),
            signature: String::new(),
        };
        sign_manifest(&mut manifest, &self.signing_key).map_err(|error| {
            crate::distribution::DistributionError::new(
                "state_distribution_signature_invalid",
                error.to_string(),
            )
        })?;
        info!(
            instance = %instance,
            distribution_id = %manifest.distribution_id,
            term = manifest.term,
            version = manifest.version,
            phase = manifest.phase,
            "ha.state_distribution.signed: prepared a distribution manifest"
        );
        Ok(HaMessage::StateDistribution {
            manifest,
            payload_b64,
            envelope: envelope.map(Box::new),
        })
    }
}

fn new_distribution_id() -> String {
    let now = chrono::Utc::now().timestamp_millis();
    format!("{now}-{:016x}", rand::random::<u64>())
}
