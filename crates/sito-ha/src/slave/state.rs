//! High Availability slave state machine representation.

use chrono::{DateTime, Utc};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::bundle::AppliedWatermark;
use crate::error::HaError;

pub use sito_ha_types::status::SlaveState;

/// Shared runtime state of the slave HA controller.
#[derive(Debug, Clone)]
pub struct SlaveStatusTracker {
    pub instance_name: String,
    pub current_version: Arc<AtomicU64>,
    /// Cluster epoch/term of the last applied configuration.
    pub current_term: Arc<AtomicU64>,
    pub state: Arc<Mutex<SlaveState>>,
    pub degraded_reason: Arc<Mutex<Option<String>>>,
    /// Last connection/handshake error. Kept separate from `degraded_reason`
    /// because a transport failure is not an apply failure.
    connection_error: Arc<Mutex<Option<String>>>,
    pub last_synced_at: Arc<Mutex<Option<DateTime<Utc>>>>,
    pub master_url: Option<String>,
    /// Last durably applied bundle watermark.
    watermark: Arc<Mutex<Option<AppliedWatermark>>>,
    /// Path of the on-disk watermark, when persistence is configured.
    watermark_path: Arc<Mutex<Option<PathBuf>>>,
    /// True when the on-disk configuration no longer matches the digest of the
    /// document that was last applied from the master.
    local_config_drift: Arc<std::sync::atomic::AtomicBool>,
    /// Startup DNS gate sender. A fresh slave signals this only after the first
    /// bundle is applied, persisted **and** watermarked, so a failed watermark
    /// write cannot ungated listeners.
    dns_starter: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<()>>>>,
    /// Ensures the gate is signalled at most once.
    dns_ready_signaled: Arc<std::sync::atomic::AtomicBool>,
    /// Last received master frame (liveness only, never a safety input).
    last_master_frame: Arc<Mutex<Option<std::time::Instant>>>,
    /// Phase-1 automatic public state/certificate distribution, if enabled.
    distribution: Arc<Mutex<Option<Arc<crate::distribution::SlaveDistribution>>>>,
}

impl SlaveStatusTracker {
    pub fn new(instance_name: String, initial_version: u64, master_url: Option<String>) -> Self {
        Self {
            instance_name,
            current_version: Arc::new(AtomicU64::new(initial_version)),
            current_term: Arc::new(AtomicU64::new(0)),
            state: Arc::new(Mutex::new(SlaveState::Connecting)),
            degraded_reason: Arc::new(Mutex::new(None)),
            connection_error: Arc::new(Mutex::new(None)),
            last_synced_at: Arc::new(Mutex::new(None)),
            master_url,
            watermark: Arc::new(Mutex::new(None)),
            watermark_path: Arc::new(Mutex::new(None)),
            local_config_drift: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dns_starter: Arc::new(Mutex::new(None)),
            dns_ready_signaled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            last_master_frame: Arc::new(Mutex::new(None)),
            distribution: Arc::new(Mutex::new(None)),
        }
    }

    /// Attaches the phase-1 distribution runtime.
    #[must_use]
    pub fn with_distribution(
        self,
        distribution: Arc<crate::distribution::SlaveDistribution>,
    ) -> Self {
        *sito_core::sync::lock_or_recover(&self.distribution) = Some(distribution);
        self
    }

    /// Returns the attached phase-1 distribution runtime, if enabled.
    #[must_use]
    pub fn distribution(&self) -> Option<Arc<crate::distribution::SlaveDistribution>> {
        sito_core::sync::lock_or_recover(&self.distribution).clone()
    }

    /// Restores the applied-version watermark from `path` and enables
    /// persistence there.
    ///
    /// A missing file is a fresh node. A corrupt or implausible file is a hard
    /// error: silently starting at version 0 would let a stale master replay an
    /// older signed bundle after a restart.
    pub fn with_watermark_path(self, path: PathBuf) -> Result<Self, HaError> {
        let watermark = Self::load_watermark(&path)?;
        if let Some(ref watermark) = watermark {
            if watermark.version == u64::MAX {
                return Err(HaError::Validation {
                    field: "ha_watermark".to_string(),
                    reason: format!(
                        "Watermark {} records version u64::MAX and can never advance; delete it only after accepting a full resync",
                        path.display()
                    ),
                });
            }
            if watermark.term == u64::MAX {
                return Err(HaError::Validation {
                    field: "ha_watermark".to_string(),
                    reason: format!(
                        "Watermark {} records term u64::MAX and can never advance; delete it only after accepting a full resync",
                        path.display()
                    ),
                });
            }
            self.current_version
                .store(watermark.version, Ordering::SeqCst);
            self.current_term.store(watermark.term, Ordering::SeqCst);
        }
        *sito_core::sync::lock_or_recover(&self.watermark) = watermark;
        *sito_core::sync::lock_or_recover(&self.watermark_path) = Some(path);
        Ok(self)
    }

    fn load_watermark(path: &std::path::Path) -> Result<Option<AppliedWatermark>, HaError> {
        let data = match std::fs::read_to_string(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(HaError::Validation {
                    field: "ha_watermark".to_string(),
                    reason: format!("Failed to read {}: {e}", path.display()),
                });
            }
        };
        serde_json::from_str(&data).map(Some).map_err(|e| HaError::Validation {
            field: "ha_watermark".to_string(),
            reason: format!(
                "Corrupt applied-version watermark {}: {e}. Refusing to start at version 0 because that would re-enable replay; restore the file from backup or delete it to force a full resync",
                path.display()
            ),
        })
    }

    /// Returns the last durably applied bundle watermark, if any.
    pub fn get_watermark(&self) -> Option<AppliedWatermark> {
        sito_core::sync::lock_or_recover(&self.watermark).clone()
    }

    /// Returns true when this slave has a durably applied bundle to serve from.
    ///
    /// ADR-0011: a fresh/headless slave with no watermark must not bind DNS
    /// listeners until the first valid bundle is applied. A restart with a
    /// watermark serves the persisted applied configuration, including its
    /// shared ACL.
    #[must_use]
    pub fn has_applied_bundle(&self) -> bool {
        self.get_watermark()
            .is_some_and(|watermark| watermark.version > 0)
    }

    /// Marks a fresh slave as not yet provisioned by the master.
    ///
    /// DNS listeners stay unbound until [`Self::has_applied_bundle`] is true.
    /// The reason is surfaced through `/ha/status` and `/health`; it is not a
    /// new ACL and never invents an allow policy. A later successful apply
    /// clears it via [`Self::mark_synced`].
    pub fn mark_acl_unprovisioned(&self) {
        self.set_connection_error(Some(
            "acl_unprovisioned: no applied configuration bundle/watermark yet; DNS listeners are not bound until the master pushes the first valid bundle"
                .to_string(),
        ));
    }

    /// Installs the startup DNS-gate sender. Safe to call more than once; the
    /// latest sender wins.
    pub fn set_dns_starter(&self, starter: tokio::sync::mpsc::UnboundedSender<()>) {
        *sito_core::sync::lock_or_recover(&self.dns_starter) = Some(starter);
    }

    /// Signals the startup DNS gate exactly once, after the first bundle has
    /// been applied, persisted and watermarked.
    ///
    /// A missing receiver (gate already opened) is not an error. This is a
    /// no-op for a slave that already served from a persisted watermark.
    pub fn signal_dns_ready(&self) {
        if self.dns_ready_signaled.swap(true, Ordering::SeqCst) {
            return;
        }
        let sender = sito_core::sync::lock_or_recover(&self.dns_starter).clone();
        if let Some(sender) = sender {
            let _ = sender.send(());
        }
    }

    /// Returns true when a same-version payload fork has been latched.
    pub fn is_forked(&self) -> bool {
        sito_core::sync::lock_or_recover(&self.watermark)
            .as_ref()
            .is_some_and(|watermark| watermark.forked)
    }

    /// Durably latches a same-version payload fork.
    ///
    /// The applied version/term/payload hash are preserved (they describe the
    /// configuration this node is still serving); only the fork marker is
    /// added. All same-term pushes are refused until a strictly higher-term
    /// promotion is applied.
    pub fn latch_fork(&self, version: u64, term: u64) -> Result<(), HaError> {
        #[allow(clippy::cast_sign_loss)]
        let timestamp = Utc::now().timestamp_millis() as u64;
        let mut watermark = self.get_watermark().unwrap_or(AppliedWatermark {
            signing_key_fingerprint: None,
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version,
            term,
            payload_hash: String::new(),
            timestamp,
            forked: false,
            forked_at_version: 0,
            applied_config_digest: None,
        });
        watermark.forked = true;
        watermark.forked_at_version = version;

        // Fail closed: latch in memory before the durable write so a failed
        // write cannot let the next same-term push through. The caller still
        // receives the error and must not treat replication as recovered.
        *sito_core::sync::lock_or_recover(&self.watermark) = Some(watermark.clone());

        if let Some(path) = sito_core::sync::lock_or_recover(&self.watermark_path).clone() {
            let payload = serde_json::to_vec_pretty(&watermark).map_err(|e| {
                HaError::Serialization(format!("Failed to serialize HA watermark: {e}"))
            })?;
            crate::private_file::write_private_atomic(&path, &payload, 0o600).map_err(|e| {
                HaError::Validation {
                    field: "ha_watermark".to_string(),
                    reason: format!(
                        "Failed to persist the fork latch at {}: {e}",
                        path.display()
                    ),
                }
            })?;
        }

        Ok(())
    }

    /// Atomically persists `{version, term, payload_hash, timestamp}` (0600)
    /// and updates the in-memory watermark only after the write succeeds.
    ///
    /// Must be called after the pushed configuration has been applied and
    /// persisted, before the ACK is sent.
    pub fn persist_watermark(
        &self,
        version: u64,
        term: u64,
        payload_hash: &str,
    ) -> Result<(), HaError> {
        self.persist_watermark_with_config_digest(version, term, payload_hash, None)
    }

    /// Persists the applied watermark together with a BLAKE3 digest of the
    /// shared projection of the configuration document persisted for this
    /// bundle.
    ///
    /// The digest is what makes restart-time drift detection possible: a local
    /// edit to a shared field (or a local revert) no longer matches and forces
    /// a re-apply instead of an early `Synced` ACK. Node-local fields are
    /// excluded by [`crate::bundle::shared_config_digest`]. Passing `None`
    /// preserves legacy callers and clears the drift flag because the caller
    /// explicitly says it has no document to verify.
    ///
    /// Prefer [`Self::persist_watermark_with_identity`] on apply paths. This
    /// wrapper preserves any existing signing-key fingerprint instead of
    /// clearing it: an unrelated watermark refresh must not erase the identity
    /// needed to detect a same-term key change.
    pub fn persist_watermark_with_config_digest(
        &self,
        version: u64,
        term: u64,
        payload_hash: &str,
        config_digest: Option<&str>,
    ) -> Result<(), HaError> {
        let existing_fingerprint = self
            .get_watermark()
            .and_then(|watermark| watermark.signing_key_fingerprint);
        self.persist_watermark_with_identity(
            version,
            term,
            payload_hash,
            config_digest,
            existing_fingerprint.as_deref(),
        )
    }

    /// Persists the applied watermark including the signing-key fingerprint of
    /// the master that produced the bundle.
    ///
    /// The fingerprint makes a same-term key change (lost/replaced signing key
    /// without an explicit promotion) detectable on the next push.
    pub fn persist_watermark_with_identity(
        &self,
        version: u64,
        term: u64,
        payload_hash: &str,
        config_digest: Option<&str>,
        signing_key_fingerprint: Option<&str>,
    ) -> Result<(), HaError> {
        if version == u64::MAX {
            return Err(HaError::Validation {
                field: "ha_watermark".to_string(),
                reason: "Refusing to persist an applied watermark at version u64::MAX".to_string(),
            });
        }
        if term == u64::MAX {
            return Err(HaError::Validation {
                field: "ha_watermark".to_string(),
                reason: "Refusing to persist an applied watermark at term u64::MAX".to_string(),
            });
        }
        #[allow(clippy::cast_sign_loss)]
        let timestamp = Utc::now().timestamp_millis() as u64;
        let watermark = AppliedWatermark {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version,
            term,
            payload_hash: payload_hash.trim_start_matches("blake3:").to_string(),
            signing_key_fingerprint: signing_key_fingerprint.map(str::to_string),
            timestamp,
            forked: false,
            forked_at_version: 0,
            applied_config_digest: config_digest.map(str::to_string),
        };

        if let Some(path) = sito_core::sync::lock_or_recover(&self.watermark_path).clone() {
            let payload = serde_json::to_vec_pretty(&watermark).map_err(|e| {
                HaError::Serialization(format!("Failed to serialize HA watermark: {e}"))
            })?;
            crate::private_file::write_private_atomic(&path, &payload, 0o600).map_err(|e| {
                HaError::Validation {
                    field: "ha_watermark".to_string(),
                    reason: format!(
                        "Failed to persist applied watermark {}: {e}",
                        path.display()
                    ),
                }
            })?;
        }

        *sito_core::sync::lock_or_recover(&self.watermark) = Some(watermark);
        if config_digest.is_some() {
            self.local_config_drift
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// Compares `document`'s shared projection with the digest persisted for
    /// the last applied bundle.
    ///
    /// Node-local fields (identity, `[ha]`, listener/TLS/ACME, web bind
    /// settings, MikroTik credentials and per-client secrets) are excluded:
    /// editing only those must not force a full re-apply. A shared-field edit
    /// (upstreams, filtering, shared runtime policy) changes the projection and
    /// forces a full apply.
    ///
    /// Returns `true` when drift was detected (and marks the tracker
    /// `Degraded`/not-ready). A node with no watermark, or a watermark written
    /// by a version that did not record a digest, cannot be verified and is
    /// left alone; the very next master push establishes the digest.
    pub fn verify_applied_config(&self, document: &str) -> Result<bool, HaError> {
        let Some(expected) = self
            .get_watermark()
            .and_then(|watermark| watermark.applied_config_digest)
        else {
            return Ok(false);
        };
        let actual = crate::bundle::shared_config_digest(document);
        if actual == expected {
            self.local_config_drift
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return Ok(false);
        }

        self.local_config_drift
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.mark_degraded(format!(
            "Local configuration drift: config.toml digest {actual} no longer matches the last applied shared bundle digest {expected}. Replication must re-apply the master configuration; if the master is unreachable this node stays Degraded"
        ));
        Ok(true)
    }

    /// Whether the local configuration is known to differ from the last
    /// applied shared bundle.
    #[must_use]
    pub fn has_local_config_drift(&self) -> bool {
        self.local_config_drift
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the next identical same-version push must be fully applied
    /// instead of early-ACKed.
    ///
    /// This is true for detected local drift **and** for a watermark written
    /// by 1.9.3 (or earlier) that has no applied-config digest. A legacy
    /// watermark cannot prove the on-disk configuration still matches what was
    /// applied, so the protection must not stay fail-open after an upgrade;
    /// the first full apply records the digest and clears this condition.
    #[must_use]
    pub fn requires_full_apply(&self) -> bool {
        self.has_local_config_drift()
            || self
                .get_watermark()
                .is_some_and(|watermark| watermark.applied_config_digest.is_none())
    }

    pub fn get_state(&self) -> SlaveState {
        *sito_core::sync::lock_or_recover(&self.state)
    }

    pub fn set_state(&self, new_state: SlaveState) {
        *sito_core::sync::lock_or_recover(&self.state) = new_state;
    }

    pub fn get_version(&self) -> u64 {
        self.current_version.load(Ordering::SeqCst)
    }

    /// Records or clears the last connection/handshake failure.
    pub fn set_connection_error(&self, reason: Option<String>) {
        *sito_core::sync::lock_or_recover(&self.connection_error) = reason;
    }

    /// Readiness of the slave's replication path.
    ///
    /// The node is ready only after a successful sync and while its last
    /// connection attempt did not fail. DNS keeps serving either way, so this
    /// signal is what the healthcheck and `/ha/status` use to avoid masking a
    /// dead replication link.
    #[must_use]
    pub fn readiness(&self) -> crate::readiness::HaReadiness {
        if let Some(error) = sito_core::sync::lock_or_recover(&self.connection_error).clone() {
            return crate::readiness::HaReadiness::not_ready(error);
        }
        let state = self.get_state();
        if state == SlaveState::Synced {
            return crate::readiness::HaReadiness::ready();
        }
        let reason = sito_core::sync::lock_or_recover(&self.degraded_reason)
            .clone()
            .unwrap_or_else(|| match state {
                SlaveState::Degraded => "slave is degraded".to_string(),
                SlaveState::HelloSent => {
                    "connected to master; waiting for the initial sync".to_string()
                }
                SlaveState::Applying => "applying a pushed configuration".to_string(),
                SlaveState::Connecting | SlaveState::Synced => {
                    "connecting to the master replication endpoint".to_string()
                }
            });
        crate::readiness::HaReadiness::not_ready(reason)
    }

    pub fn get_term(&self) -> u64 {
        self.current_term.load(Ordering::SeqCst)
    }

    /// Records a successful apply (or an early ACK for the already-running
    /// version) and clears any previous degraded reason.
    pub fn mark_synced(&self, version: u64) {
        self.mark_synced_with_term(version, self.get_term());
    }

    /// Records a successful apply together with the bundle's cluster term.
    pub fn mark_synced_with_term(&self, version: u64, term: u64) {
        self.current_version.store(version, Ordering::SeqCst);
        self.current_term.store(term, Ordering::SeqCst);
        *sito_core::sync::lock_or_recover(&self.state) = SlaveState::Synced;
        *sito_core::sync::lock_or_recover(&self.degraded_reason) = None;
        *sito_core::sync::lock_or_recover(&self.connection_error) = None;
        *sito_core::sync::lock_or_recover(&self.last_synced_at) = Some(Utc::now());
    }

    /// Records a frame received from the master.
    ///
    /// This is a liveness hint for the promotion engine only; the lease, not
    /// heartbeat delivery, is the safety decision.
    pub fn record_master_frame(&self) {
        *sito_core::sync::lock_or_recover(&self.last_master_frame) =
            Some(std::time::Instant::now());
    }

    /// Seconds since the last master frame, if one has ever arrived.
    #[must_use]
    pub fn seconds_since_master_frame(&self) -> Option<u64> {
        sito_core::sync::lock_or_recover(&self.last_master_frame)
            .map(|instant| instant.elapsed().as_secs())
    }

    /// Whether a master frame arrived within `timeout`.
    #[must_use]
    pub fn master_alive(&self, timeout: std::time::Duration) -> bool {
        sitio_frame_recent(self.seconds_since_master_frame(), timeout)
    }

    pub fn mark_degraded(&self, reason: String) {
        *sito_core::sync::lock_or_recover(&self.state) = SlaveState::Degraded;
        *sito_core::sync::lock_or_recover(&self.degraded_reason) = Some(reason);
        // A degraded node is connected (the failure is in the apply path), so
        // do not let an earlier transport error mask the actual reason.
        *sito_core::sync::lock_or_recover(&self.connection_error) = None;
    }
}

fn sitio_frame_recent(seconds: Option<u64>, timeout: std::time::Duration) -> bool {
    seconds.is_some_and(|seconds| u128::from(seconds) <= u128::from(timeout.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{ConfigBundle, build_and_sign_push, verify_and_unpack_push_with_watermark};
    use crate::crypto::Ed25519SigningKey;

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "sito_ha_watermark_{label}_{}_{}",
                std::process::id(),
                rand::random::<u64>()
            ))
            .join("ha_watermark.toml")
    }

    fn bundle(version: u64) -> ConfigBundle {
        ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version,
            term: 0,
            timestamp: 1,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            custom_rules: vec![],
            rewrites: None,
            clients: None,
            lists: vec![],
        }
    }

    #[test]
    fn test_slave_readiness_requires_synced_state() {
        let tracker = SlaveStatusTracker::new(
            "slave-1".to_string(),
            0,
            Some("wss://127.0.0.1:8953".to_string()),
        );
        let readiness = tracker.readiness();
        assert!(!readiness.ready, "a fresh slave is not ready before sync");
        assert!(
            readiness.reason.unwrap_or_default().contains("connect"),
            "a connecting slave must explain its state"
        );

        tracker.set_connection_error(Some(
            "mTLS handshake failed with master '127.0.0.1:8953'".to_string(),
        ));
        let readiness = tracker.readiness();
        assert!(!readiness.ready);
        assert!(
            readiness
                .reason
                .unwrap_or_default()
                .contains("mTLS handshake failed"),
            "the handshake failure must be visible, not just the generic state"
        );

        tracker.mark_degraded("apply failed".to_string());
        let readiness = tracker.readiness();
        assert!(!readiness.ready);
        assert_eq!(readiness.reason.as_deref(), Some("apply failed"));

        tracker.mark_synced_with_term(7, 1);
        let readiness = tracker.readiness();
        assert!(readiness.ready, "a synced slave is ready");
        assert!(readiness.reason.is_none());

        // A later connection error after sync must immediately make the node
        // unready again instead of leaving a stale green signal.
        tracker.set_connection_error(Some("TCP connect error".to_string()));
        let readiness = tracker.readiness();
        assert!(!readiness.ready);
        assert_eq!(readiness.reason.as_deref(), Some("TCP connect error"));
    }

    #[test]
    fn test_fresh_slave_is_acl_unprovisioned_until_first_bundle() {
        let tracker = SlaveStatusTracker::new(
            "fresh-slave".to_string(),
            0,
            Some("wss://127.0.0.1:8953".to_string()),
        );
        assert!(
            !tracker.has_applied_bundle(),
            "a fresh slave has no applied bundle to serve from"
        );
        tracker.mark_acl_unprovisioned();
        let readiness = tracker.readiness();
        assert!(!readiness.ready);
        assert!(
            readiness
                .reason
                .unwrap_or_default()
                .contains("acl_unprovisioned"),
            "a fresh slave must report acl_unprovisioned"
        );

        // The first applied bundle opens the DNS gate; it does not invent an
        // ACL, it uses whatever shared `[clients]` configuration was applied.
        tracker.persist_watermark(1, 0, &"ab".repeat(32)).unwrap();
        tracker.mark_synced(1);
        assert!(tracker.has_applied_bundle());
        assert!(tracker.readiness().ready);
        assert!(
            tracker
                .get_watermark()
                .is_some_and(|watermark| watermark.version == 1)
        );
    }

    #[test]
    fn test_restarted_slave_with_watermark_serves_persisted_config() {
        let path = temp_path("acl_restart_gate");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        assert!(!tracker.has_applied_bundle());
        tracker.persist_watermark(4, 2, &"cd".repeat(32)).unwrap();
        drop(tracker);

        // A restart with a watermark serves the persisted applied configuration
        // without waiting for a new push.
        let restarted = SlaveStatusTracker::new(
            "slave-1".to_string(),
            0,
            Some("wss://127.0.0.1:8953".to_string()),
        )
        .with_watermark_path(path)
        .unwrap();
        assert!(restarted.has_applied_bundle());
        assert_eq!(restarted.get_version(), 4);
        assert_eq!(restarted.get_term(), 2);
    }

    #[test]
    fn test_watermark_persists_0600_and_loads_on_restart() {
        let path = temp_path("restart");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        tracker.persist_watermark(5, 0, "abc123").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "watermark must be owner-only");
        }
        assert!(!path.with_extension("tmp").exists());

        // A restart must resume at the persisted watermark, not version 0.
        let restarted = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        assert_eq!(restarted.get_version(), 5);
        assert_eq!(restarted.get_term(), 0);
        let watermark = restarted.get_watermark().expect("watermark restored");
        assert_eq!(watermark.version, 5);
        assert_eq!(watermark.term, 0);
        assert_eq!(watermark.payload_hash, "abc123");
        assert!(watermark.timestamp > 0);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn test_watermark_write_refuses_symlink_and_preserves_victim() {
        let path = temp_path("symlink");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let parent = path.parent().unwrap();
        std::fs::create_dir_all(parent).unwrap();
        let victim = parent.join("victim.toml");
        std::fs::write(&victim, b"victim-bytes").unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();

        let error = tracker
            .persist_watermark(5, 0, "abc123")
            .expect_err("a symlink watermark target must be refused");
        assert!(
            matches!(error, HaError::Validation { ref field, .. } if field == "ha_watermark"),
            "unexpected error: {error:?}"
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim-bytes");
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_node_local_edits_do_not_force_full_apply_but_shared_edits_do() {
        let path = temp_path("shared-projection");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let applied = r#"config_version = 2
[server]
role = "slave"
instance_name = "slave-1"

[ha]
master_url = "wss://master:8953"

[upstream]
servers = ["9.9.9.9"]
"#;
        tracker
            .persist_watermark_with_config_digest(
                5,
                0,
                "payload",
                Some(&crate::bundle::shared_config_digest(applied)),
            )
            .unwrap();

        let node_local = applied
            .replace("slave-1", "slave-renamed")
            .replace("wss://master:8953", "wss://other:8953");
        assert!(
            !tracker
                .verify_applied_config(&node_local)
                .expect("digest check"),
            "node-local edits must not force a full apply"
        );
        assert!(!tracker.requires_full_apply());

        let shared = applied.replace("9.9.9.9", "1.1.1.1");
        assert!(
            tracker
                .verify_applied_config(&shared)
                .expect("digest check"),
            "a shared-field edit must be detected as drift"
        );
        assert!(tracker.requires_full_apply());

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_watermark_persists_signing_key_fingerprint() {
        let path = temp_path("fingerprint");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let fingerprint = "blake3:abc123";
        tracker
            .persist_watermark_with_identity(5, 0, "payload", Some("digest"), Some(fingerprint))
            .unwrap();

        let restarted = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        assert_eq!(
            restarted
                .get_watermark()
                .unwrap()
                .signing_key_fingerprint
                .as_deref(),
            Some(fingerprint)
        );

        // The compatibility wrapper must preserve the recorded identity rather
        // than clearing it.
        tracker
            .persist_watermark_with_config_digest(6, 0, "payload2", None)
            .unwrap();
        assert_eq!(
            tracker
                .get_watermark()
                .unwrap()
                .signing_key_fingerprint
                .as_deref(),
            Some(fingerprint),
            "a config-digest-only refresh must not erase the signing-key fingerprint"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_stale_master_term_is_rejected_and_new_term_wins() {
        let path = temp_path("term");
        let signing_key = Ed25519SigningKey::generate().unwrap();
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();

        // The slave is at epoch 2, version 10.
        let current = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            term: 2,
            ..bundle(10)
        };
        let current_push = build_and_sign_push(&current, &signing_key).unwrap();
        let hash = crate::bundle::push_payload_hash(&current_push).unwrap();
        tracker.persist_watermark(10, 2, &hash).unwrap();

        // A stale master from epoch 1 with a higher version must not overwrite
        // the newer configuration.
        let stale = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            term: 1,
            ..bundle(11)
        };
        let stale_push = build_and_sign_push(&stale, &signing_key).unwrap();
        let err = verify_and_unpack_push_with_watermark(
            &stale_push,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect_err("an older-term master must be rejected even with a higher version");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "term"));

        // A term bump alone is not permission to roll the version back: a
        // promoted master with a stale state file is rejected.
        let stale_promotion = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            term: 3,
            ..bundle(1)
        };
        let stale_promotion_push = build_and_sign_push(&stale_promotion, &signing_key).unwrap();
        let err = verify_and_unpack_push_with_watermark(
            &stale_promotion_push,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect_err("a higher term with a lower version must not roll the cluster back");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "version"));

        // An explicit promotion must raise both term and version above the
        // applied high-water mark.
        let promoted = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            term: 3,
            ..bundle(11)
        };
        let promoted_push = build_and_sign_push(&promoted, &signing_key).unwrap();
        let accepted = verify_and_unpack_push_with_watermark(
            &promoted_push,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect("a newer explicitly promoted epoch must be accepted");
        assert_eq!(accepted.term, 3);
        assert_eq!(accepted.version, 11);
        // The promotion is only complete once the new epoch is applied; record
        // its watermark before checking that the old epoch cannot come back.
        tracker
            .persist_watermark(
                11,
                3,
                &crate::bundle::push_payload_hash(&promoted_push).unwrap(),
            )
            .unwrap();

        // Old-epoch bundles can never be replayed after the promotion.
        let err = verify_and_unpack_push_with_watermark(
            &current_push,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect_err("the previous epoch must be rejected after the watermark is at a newer term");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "term"));

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_restart_rejects_replayed_bundle_below_watermark() {
        let path = temp_path("replay");
        let signing_key = Ed25519SigningKey::generate().unwrap();
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let old_push = build_and_sign_push(&bundle(4), &signing_key).unwrap();
        tracker.persist_watermark(5, 0, "abc123").unwrap();

        // Simulate a process restart: the in-memory counter is unknown, so the
        // persisted watermark is the only replay guard.
        let restarted = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let err = verify_and_unpack_push_with_watermark(
            &old_push,
            restarted.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect_err("an older signed bundle must be rejected after restart");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "version"));

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_same_version_with_different_hash_is_rejected() {
        let path = temp_path("hash");
        let signing_key = Ed25519SigningKey::generate().unwrap();
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        let push = build_and_sign_push(&bundle(5), &signing_key).unwrap();
        let hash = crate::bundle::push_payload_hash(&push).unwrap();
        tracker.persist_watermark(5, 0, &hash).unwrap();

        // Same version and identical payload: an idempotent re-delivery.
        verify_and_unpack_push_with_watermark(
            &push,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect("identical same-version delivery must be accepted as idempotent");

        // Same version, different signed content: a content replay.
        let other = build_and_sign_push(
            &ConfigBundle {
                config_digest: String::new(),
                signing_key_fingerprint: String::new(),
                custom_rules: vec!["||evil.example^".to_string()],
                ..bundle(5)
            },
            &signing_key,
        )
        .unwrap();
        let err = verify_and_unpack_push_with_watermark(
            &other,
            tracker.get_watermark().as_ref(),
            &signing_key.public_key(),
        )
        .expect_err("same-version content replay must be rejected");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "version"));

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_v1_watermark_is_rejected_by_protocol_v2() {
        let path = temp_path("legacy");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"version":5,"payload_hash":"abc123","timestamp":1}"#,
        )
        .unwrap();

        let err = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .expect_err("a v1 watermark must not be read by a v2 binary");
        assert!(
            matches!(err, HaError::Validation { ref field, ref reason } if field == "ha_watermark" && reason.contains("protocol_version")),
            "unexpected error: {err:?}"
        );

        // Documented recovery: move the v1 watermark aside after backup; the
        // next start begins at version 0 with no local replay guard and must
        // take a full resync.
        let backup = path.with_extension("v1.bak");
        std::fs::rename(&path, &backup).unwrap();
        assert!(backup.exists());
        let clean = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .expect("a missing watermark is a clean start");
        assert_eq!(clean.get_version(), 0);
        assert!(clean.get_watermark().is_none());

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_corrupt_watermark_fails_closed() {
        let path = temp_path("corrupt");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "not-json").unwrap();

        let err = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .expect_err("a corrupt watermark must not silently reset to version 0");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "ha_watermark"));

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn test_watermark_refuses_u64_max() {
        let path = temp_path("max");
        let tracker = SlaveStatusTracker::new("slave-1".to_string(), 0, None)
            .with_watermark_path(path.clone())
            .unwrap();
        assert_eq!(tracker.get_version(), 0);
        assert!(tracker.persist_watermark(u64::MAX, 0, "hash").is_err());
        assert_eq!(
            tracker.get_version(),
            0,
            "a rejected watermark must not advance the counter"
        );

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
