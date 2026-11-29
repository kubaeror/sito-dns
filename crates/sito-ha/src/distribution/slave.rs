//! Candidate-side verification and atomic install of a public distribution.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sito_ha_types::bundle::AppliedWatermark;
pub use sito_ha_types::distribution::{
    DISTRIBUTION_METADATA_FILE, DISTRIBUTION_PENDING_FILE, DISTRIBUTION_SCHEMA,
    EncryptedKeyEnvelope, StateDistributionManifest, StateDistributionPayload,
};
use sito_ha_types::status::PublicationState;

use crate::bundle::{build_and_sign_push, push_payload_hash, signing_key_fingerprint};
use crate::crypto::Ed25519SigningKey;
use crate::promotion::state::{HaStateStore, LoadedState, write_atomic_private};

use super::envelope::{UnwrappedSigningKey, unwrap_signing_key};
use super::manifest::{blake3_prefixed, normalize_fingerprint, pem_der, verify_manifest_signature};
use super::{CAPABILITY, DistributionMode, SlaveDistributionConfig};

/// Installed distribution metadata file name.
pub use sito_ha_types::distribution::DISTRIBUTION_BACKUP_FILE;
/// Directory receiving public certificate files.
pub use sito_ha_types::distribution::DISTRIBUTION_CERT_DIR;
/// Installed distribution metadata file name.
pub const DISTRIBUTION_METADATA: &str = DISTRIBUTION_METADATA_FILE;
/// Staged pending-install file name.
pub const DISTRIBUTION_PENDING: &str = DISTRIBUTION_PENDING_FILE;
/// Backup of the previous `ha_state.toml`.
pub const STATE_BACKUP_SUFFIX: &str = ".distribution.bak";

/// Stable failure category for a rejected distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionError {
    code: &'static str,
    detail: String,
}

impl DistributionError {
    pub(crate) fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// Stable low-cardinality reason code (`state_distribution_*`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.code
    }

    /// Human-readable detail. Never contains payload bytes or key material.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Full audit reason (`code: detail`).
    #[must_use]
    pub fn reason(&self) -> String {
        format!("{}: {}", self.code, self.detail)
    }
}

impl std::fmt::Display for DistributionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for DistributionError {}

/// Outcome of a verified distribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// The payload was verified and installed atomically.
    Installed {
        /// Distribution id.
        distribution_id: String,
        /// Distributed term.
        term: u64,
        /// Published/distributed version.
        version: u64,
    },
    /// The payload was verified and durably staged as `pending_install`.
    Pending {
        /// Distribution id.
        distribution_id: String,
        /// Distributed term.
        term: u64,
        /// Published/distributed version.
        version: u64,
    },
    /// The same distribution id was already installed; nothing changed.
    AlreadyInstalled {
        /// Distribution id.
        distribution_id: String,
        /// Installed term.
        term: u64,
        /// Installed version.
        version: u64,
    },
}

impl InstallOutcome {
    /// Distribution id of this outcome.
    #[must_use]
    pub fn distribution_id(&self) -> &str {
        match self {
            Self::Installed {
                distribution_id, ..
            }
            | Self::Pending {
                distribution_id, ..
            }
            | Self::AlreadyInstalled {
                distribution_id, ..
            } => distribution_id,
        }
    }

    /// Whether the payload is now pending install.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending { .. })
    }
}

/// Durable install state machine for one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPhase {
    /// No staged or in-flight distribution.
    Idle,
    /// A verified distribution is on disk waiting for the supervisor's
    /// pre-acquisition install barrier.
    Pending,
    /// An install is currently in progress.
    Installing,
}

/// Persisted staged distribution (pending install).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedDistribution {
    /// Signed manifest.
    pub manifest: StateDistributionManifest,
    /// Base64 payload exactly as received.
    pub payload_b64: String,
    /// Phase-2 encrypted envelope exactly as received (ciphertext only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EncryptedKeyEnvelope>,
    /// Unix milliseconds at which the offer was staged.
    pub staged_unix_ms: i64,
}

/// Persisted install metadata used for replay/fork protection.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DistributionMetadata {
    schema: u32,
    distribution_id: String,
    cluster_id: String,
    node_id: String,
    term: u64,
    version: u64,
    bundle_hash: String,
    #[serde(default)]
    published_hash: String,
    state_hash: String,
    payload_hash: String,
    cert_fingerprint: String,
    #[serde(default = "default_phase")]
    phase: u32,
    #[serde(default)]
    envelope_id: String,
    #[serde(default)]
    signing_key_fingerprint: String,
    installed_unix_ms: i64,
}

const fn default_phase() -> u32 {
    sito_ha_types::distribution::DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS
}

/// Candidate-side distribution runtime attached to the slave tracker.
#[derive(Debug)]
pub struct SlaveDistribution {
    mode: DistributionMode,
    cluster_id: String,
    node_id: String,
    data_dir: PathBuf,
    master_pubkey: [u8; 32],
    configured_key: Option<PathBuf>,
    witness_ca: Option<PathBuf>,
    distribution_identity_file: Option<PathBuf>,
    revoked_recipients: Vec<String>,
    server_name: Option<String>,
    phase: Mutex<InstallPhase>,
    install_lock: Mutex<()>,
    #[cfg(test)]
    fail_after_cert_write: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_after_key_write: std::sync::atomic::AtomicBool,
}

impl SlaveDistribution {
    /// Builds the candidate-side runtime.
    pub fn build(config: SlaveDistributionConfig) -> Result<Self, DistributionError> {
        if !config.mode.is_enabled() {
            return Err(DistributionError::new(
                "state_distribution_unsupported_mode",
                "manual distribution has no runtime",
            ));
        }
        let revoked_recipients = config
            .revoked_recipients
            .iter()
            .map(|recipient| {
                super::envelope::normalize_recipient(recipient)
                    .map_err(|error| DistributionError::new(error.code(), error.detail()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let runtime = Self {
            mode: config.mode,
            cluster_id: config.cluster_id,
            node_id: config.node_id,
            data_dir: config.data_dir,
            master_pubkey: config.master_pubkey,
            configured_key: config.configured_key,
            witness_ca: config.witness_ca,
            distribution_identity_file: config.distribution_identity_file,
            revoked_recipients,
            server_name: config.server_name,
            phase: Mutex::new(InstallPhase::Idle),
            install_lock: Mutex::new(()),
            #[cfg(test)]
            fail_after_cert_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_after_key_write: std::sync::atomic::AtomicBool::new(false),
        };
        // Resume a durable pending install after a cold restart. If backup
        // files exist with a pending offer, the previous process died in the
        // middle of an install: restore every backup before re-verifying and
        // retrying, so a partial write is never treated as installed.
        if runtime.pending_path().exists() {
            runtime.restore_incomplete_install();
            match runtime.load_pending() {
                Ok(Some(_)) => runtime.set_phase(InstallPhase::Pending),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(
                        reason = %error,
                        "Ignoring and removing a corrupt pending state distribution; the candidate stays read-only"
                    );
                    if let Err(cleanup) = std::fs::remove_file(runtime.pending_path())
                        && cleanup.kind() != std::io::ErrorKind::NotFound
                    {
                        tracing::warn!(error = %cleanup, "Failed to remove the corrupt pending distribution");
                    }
                }
            }
        }
        Ok(runtime)
    }

    fn install_artifact_paths(&self) -> Vec<PathBuf> {
        let paths = vec![
            self.state_path(),
            self.metadata_path(),
            self.signing_key_path(),
            self.cert_dir().join("master_leaf.pem"),
            self.cert_dir().join("ca.pem"),
            self.cert_dir().join("witness-ca.pem"),
            self.cert_dir().join("pinned-slave-fingerprints.json"),
        ];
        paths
    }

    fn restore_incomplete_install(&self) {
        for path in self.install_artifact_paths() {
            let backup = backup_path(&path);
            if !backup.exists() {
                continue;
            }
            if let Err(error) = restore_secure_backup(&path, &backup) {
                tracing::warn!(
                    path = %path.display(),
                    backup = %backup.display(),
                    error = %error,
                    "Refusing to restore an insecure or incomplete distribution backup; the pending offer will be re-verified"
                );
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fail_after_cert_write(&self) {
        self.fail_after_cert_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn clear_install_failure(&self) {
        self.fail_after_cert_write
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.fail_after_key_write
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn fail_after_key_write(&self) {
        self.fail_after_key_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Current durable install phase.
    #[must_use]
    pub fn phase(&self) -> InstallPhase {
        *sito_core::sync::lock_or_recover(&self.phase)
    }

    /// Whether a verified distribution is waiting at the install barrier.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        self.phase() == InstallPhase::Pending
    }

    fn set_phase(&self, phase: InstallPhase) {
        *sito_core::sync::lock_or_recover(&self.phase) = phase;
    }

    /// Capability to advertise in `Hello` so the master offers a distribution.
    #[must_use]
    pub fn capability(&self) -> &'static str {
        CAPABILITY
    }

    /// The node id sent in the distribution request.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Whether an install is currently in progress.
    #[must_use]
    pub fn is_installing(&self) -> bool {
        self.phase() == InstallPhase::Installing
    }

    fn state_path(&self) -> PathBuf {
        self.data_dir.join(crate::rotation::HA_STATE_FILE)
    }

    fn signing_key_path(&self) -> PathBuf {
        self.data_dir.join(crate::rotation::SIGNING_KEY_FILE)
    }

    fn metadata_path(&self) -> PathBuf {
        self.data_dir.join(DISTRIBUTION_METADATA)
    }

    fn pending_path(&self) -> PathBuf {
        self.data_dir.join(DISTRIBUTION_PENDING)
    }

    fn cert_dir(&self) -> PathBuf {
        self.data_dir.join(DISTRIBUTION_CERT_DIR)
    }

    /// Builds the catch-up request sent after Hello.
    #[must_use]
    pub fn request_message(
        &self,
        have_term: u64,
        have_version: u64,
        distribution_id: Option<String>,
    ) -> crate::protocol::HaMessage {
        crate::protocol::HaMessage::StateDistributionRequest {
            node_id: self.node_id.clone(),
            have_term,
            have_version,
            distribution_id,
        }
    }

    /// Verifies an offer and stages it as `pending_install`.
    ///
    /// Verification is complete before anything is written: signature, binding,
    /// expiry, monotonicity, replay/fork, public-only payload, certificate
    /// fingerprint and local signing-key identity. The staged file is written
    /// atomically with mode `0600`.
    pub fn stage_offer(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<Option<StagedDistribution>, DistributionError> {
        self.stage_offer_with_envelope(manifest, payload_b64, None, watermark)
    }

    /// Verifies an offer including an optional phase-2 envelope and stages it.
    pub fn stage_offer_with_envelope(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        envelope: Option<&EncryptedKeyEnvelope>,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<Option<StagedDistribution>, DistributionError> {
        let _install_guard = sito_core::sync::lock_or_recover(&self.install_lock);
        let verified = self.verify(manifest, payload_b64, envelope, watermark)?;
        if verified.already_installed {
            return Ok(None);
        }
        let staged = StagedDistribution {
            manifest: manifest.clone(),
            payload_b64: payload_b64.to_string(),
            envelope: envelope.cloned(),
            staged_unix_ms: now_unix_ms(),
        };
        let bytes = serde_json::to_vec_pretty(&staged).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("cannot serialize staged distribution: {error}"),
            )
        })?;
        std::fs::create_dir_all(&self.data_dir).map_err(Self::io)?;
        write_atomic_private(&self.pending_path(), &bytes).map_err(Self::io)?;
        self.set_phase(InstallPhase::Pending);
        Ok(Some(staged))
    }

    /// Loads and installs a durable pending distribution.
    ///
    /// The promotion supervisor calls this only at its pre-acquisition barrier
    /// (after master loss and before requesting the lease). The staged offer is
    /// re-verified against the current watermark/state, so a pending file that
    /// became stale, expired or forked while the process was down is rejected
    /// instead of installed.
    pub fn install_pending(
        &self,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<Option<InstallOutcome>, DistributionError> {
        let _install_guard = sito_core::sync::lock_or_recover(&self.install_lock);
        if self.phase() == InstallPhase::Installing {
            return Ok(None);
        }
        let Some(staged) = self.load_pending()? else {
            self.set_phase(InstallPhase::Idle);
            return Ok(None);
        };
        self.set_phase(InstallPhase::Installing);
        let result = (|| -> Result<InstallOutcome, DistributionError> {
            let verified = self.verify(
                &staged.manifest,
                &staged.payload_b64,
                staged.envelope.as_ref(),
                watermark,
            )?;
            if verified.already_installed {
                return Ok(InstallOutcome::AlreadyInstalled {
                    distribution_id: staged.manifest.distribution_id.clone(),
                    term: staged.manifest.term,
                    version: staged.manifest.version,
                });
            }
            self.install_staged_inner(&staged, verified.unwrapped.as_ref())
        })();

        match result {
            Ok(outcome) => {
                // `AlreadyInstalled` and a successful install both consume the
                // durable pending file.
                if let Err(cleanup) = std::fs::remove_file(self.pending_path())
                    && cleanup.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(error = %cleanup, "Failed to remove the consumed pending distribution");
                }
                self.set_phase(InstallPhase::Idle);
                Ok(Some(outcome))
            }
            Err(error)
                if matches!(
                    error.code(),
                    "state_distribution_stale" | "state_distribution_expired"
                ) =>
            {
                // The candidate has already applied newer content or the offer
                // expired. Discard it and continue with the applied baseline
                // instead of blocking every future acquisition until restart.
                if let Err(cleanup) = std::fs::remove_file(self.pending_path())
                    && cleanup.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(error = %cleanup, "Failed to discard a stale pending distribution");
                }
                tracing::warn!(
                    reason = %error,
                    "ha.state_distribution.discarded: pending offer is stale or expired; continuing with the applied baseline"
                );
                self.set_phase(InstallPhase::Idle);
                Ok(None)
            }
            Err(error) => {
                // A rejected install leaves the node read-only and does not
                // retry the same staged bytes forever.
                if let Err(cleanup) = std::fs::remove_file(self.pending_path())
                    && cleanup.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(error = %cleanup, "Failed to remove a rejected pending distribution");
                }
                self.set_phase(InstallPhase::Idle);
                Err(error)
            }
        }
    }

    /// Verifies and durably stages an offer. The normal session path never
    /// installs directly: the supervisor's barrier decides when it is safe.
    pub fn handle_offer(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<InstallOutcome, DistributionError> {
        self.handle_offer_with_envelope(manifest, payload_b64, None, watermark)
    }

    /// Verifies and durably stages an offer carrying an optional phase-2
    /// envelope. The normal session path never installs directly: the
    /// supervisor's barrier decides when it is safe.
    pub fn handle_offer_with_envelope(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        envelope: Option<&EncryptedKeyEnvelope>,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<InstallOutcome, DistributionError> {
        if let Some(_staged) =
            self.stage_offer_with_envelope(manifest, payload_b64, envelope, watermark)?
        {
            return Ok(InstallOutcome::Pending {
                distribution_id: manifest.distribution_id.clone(),
                term: manifest.term,
                version: manifest.version,
            });
        }
        Ok(InstallOutcome::AlreadyInstalled {
            distribution_id: manifest.distribution_id.clone(),
            term: manifest.term,
            version: manifest.version,
        })
    }

    /// Installs already-loaded staged bytes with backup/restore.
    fn install_staged_inner(
        &self,
        staged: &StagedDistribution,
        unwrapped: Option<&UnwrappedSigningKey>,
    ) -> Result<InstallOutcome, DistributionError> {
        let payload_bytes = BASE64_STANDARD
            .decode(&staged.payload_b64)
            .map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("payload is not valid base64: {error}"),
                )
            })?;
        let payload: StateDistributionPayload =
            serde_json::from_slice(&payload_bytes).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("payload is not valid JSON: {error}"),
                )
            })?;
        assert_public_payload(&payload)?;

        let state_path = self.state_path();
        let metadata_path = self.metadata_path();
        let key_path = self.signing_key_path();

        // Take every backup before the first live write. A backup failure must
        // not leave an already-written certificate behind. `copy_private` is
        // atomic, so a partial backup is never published as a restore source.
        let mut backups = vec![
            BackupEntry::new(state_path.clone()),
            BackupEntry::new(metadata_path.clone()),
            BackupEntry::new(key_path.clone()),
        ];
        for path in self.certificate_paths() {
            backups.push(BackupEntry::new(path));
        }
        for entry in &mut backups {
            if let Err(error) = entry.capture() {
                rollback_backups(&backups);
                return Err(Self::io(error));
            }
        }

        let result = (|| -> Result<(), DistributionError> {
            // All writes (certificates, state, key, metadata) run inside one
            // rollback guard; an early cert/copy failure restores every backup.
            self.write_certificates(&payload)?;
            write_atomic_private(&state_path, payload.state_json.as_bytes()).map_err(Self::io)?;
            #[cfg(test)]
            if self
                .fail_after_cert_write
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(DistributionError::new(
                    "state_distribution_install_failed",
                    "injected failure after certificate write",
                ));
            }
            if let Some(unwrapped) = unwrapped {
                // Phase 2: the plaintext key is written directly to its final
                // 0600 path (no named temp file), then fsynced. The pending
                // marker and the backups make a partial write recoverable.
                write_signing_key_private(&key_path, unwrapped.key.pkcs8_bytes())
                    .map_err(Self::io)?;
                #[cfg(test)]
                if self
                    .fail_after_key_write
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(DistributionError::new(
                        "state_distribution_install_failed",
                        "injected failure after key write",
                    ));
                }
            }
            let metadata = DistributionMetadata {
                schema: DISTRIBUTION_SCHEMA,
                distribution_id: staged.manifest.distribution_id.clone(),
                cluster_id: staged.manifest.cluster_id.clone(),
                node_id: staged.manifest.node_id.clone(),
                term: staged.manifest.term,
                version: staged.manifest.version,
                bundle_hash: staged.manifest.bundle_hash.clone(),
                published_hash: staged.manifest.published_hash.clone(),
                state_hash: staged.manifest.state_hash.clone(),
                payload_hash: staged.manifest.payload_hash.clone(),
                cert_fingerprint: staged.manifest.cert_fingerprint.clone(),
                phase: staged.manifest.phase,
                envelope_id: staged.manifest.envelope_id.clone().unwrap_or_default(),
                signing_key_fingerprint: staged.manifest.signing_key_fingerprint.clone(),
                installed_unix_ms: now_unix_ms(),
            };
            let bytes = serde_json::to_vec_pretty(&metadata).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("cannot serialize install metadata: {error}"),
                )
            })?;
            write_atomic_private(&metadata_path, &bytes).map_err(Self::io)?;
            Ok(())
        })();

        if let Err(error) = result {
            // Restore the previous state, metadata and certificate set; a
            // partial install must never leave the candidate claiming a
            // baseline or a certificate it did not fully verify and write.
            rollback_backups(&backups);
            if let Err(cleanup) = std::fs::remove_file(self.pending_path())
                && cleanup.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %cleanup, "Failed to remove a rejected pending distribution");
            }
            return Err(error);
        }

        self.retain_previous_backups(&backups);
        if let Err(cleanup) = std::fs::remove_file(self.pending_path())
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %cleanup, "Failed to remove the installed pending distribution");
        }
        Ok(InstallOutcome::Installed {
            distribution_id: staged.manifest.distribution_id.clone(),
            term: staged.manifest.term,
            version: staged.manifest.version,
        })
    }

    fn load_pending(&self) -> Result<Option<StagedDistribution>, DistributionError> {
        let path = self.pending_path();
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Self::io(error)),
        };
        serde_json::from_slice(&data).map(Some).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("pending distribution is corrupt: {error}"),
            )
        })
    }

    fn verify(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        envelope: Option<&EncryptedKeyEnvelope>,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<Verified, DistributionError> {
        if self.mode == DistributionMode::Manual {
            return Err(DistributionError::new(
                "state_distribution_unsupported_mode",
                "distribution is disabled (manual mode)",
            ));
        }
        verify_manifest_signature(manifest, &self.master_pubkey).map_err(|error| {
            DistributionError::new(
                "state_distribution_signature_invalid",
                format!("manifest signature did not verify: {error}"),
            )
        })?;

        let phase_two =
            manifest.phase == sito_ha_types::distribution::DISTRIBUTION_PHASE_ENCRYPTED_KEY;
        if let (DistributionMode::PublicArtifacts, true) = (self.mode, phase_two) {
            return Err(DistributionError::new(
                "state_distribution_phase_unsupported",
                "this candidate is configured for public artifacts only; refusing an encrypted signing-key envelope",
            ));
        }

        if manifest.cluster_id != self.cluster_id {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                format!(
                    "manifest cluster '{}' does not match this node's '{}'",
                    manifest.cluster_id, self.cluster_id
                ),
            ));
        }
        if manifest.node_id != self.node_id {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                format!(
                    "manifest target node '{}' does not match this node's '{}'",
                    manifest.node_id, self.node_id
                ),
            ));
        }

        let now = now_unix_ms();
        if manifest.expires_unix_ms <= now {
            return Err(DistributionError::new(
                "state_distribution_expired",
                format!(
                    "manifest expired at {} (now {now})",
                    manifest.expires_unix_ms
                ),
            ));
        }
        if manifest.expires_unix_ms <= manifest.created_unix_ms {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "manifest expires before it was created",
            ));
        }
        if manifest.created_unix_ms > now.saturating_add(300_000) {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "manifest was created more than five minutes in the future",
            ));
        }

        let unwrapped = if phase_two {
            let envelope = envelope.ok_or_else(|| {
                DistributionError::new(
                    "state_distribution_key_unavailable",
                    "phase-2 distribution is missing its encrypted signing-key envelope",
                )
            })?;
            self.verify_envelope_binding(manifest, envelope)?;
            let identity_file = self.distribution_identity_file.as_deref().ok_or_else(|| {
                DistributionError::new(
                    "state_distribution_key_unavailable",
                    "distribution_identity_file is not configured on this candidate",
                )
            })?;
            Some(unwrap_signing_key(
                envelope,
                identity_file,
                &self.revoked_recipients,
                now,
            )?)
        } else {
            if envelope.is_some() {
                return Err(DistributionError::new(
                    "state_distribution_phase_unsupported",
                    "phase-1 distribution must not carry an encrypted key envelope",
                ));
            }
            None
        };
        if let Some(unwrapped) = unwrapped.as_ref() {
            tracing::info!(
                distribution_id = %manifest.distribution_id,
                envelope_id = %envelope.map(|envelope| envelope.envelope_id.as_str()).unwrap_or_default(),
                signing_key_fingerprint = %unwrapped.fingerprint,
                "ha.state_distribution.key_unwrapped: verified the encrypted signing key (no key material logged)"
            );
        }

        let payload_bytes = BASE64_STANDARD.decode(payload_b64).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("payload is not valid base64: {error}"),
            )
        })?;
        let payload: StateDistributionPayload =
            serde_json::from_slice(&payload_bytes).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("payload is not valid JSON: {error}"),
                )
            })?;
        let canonical_payload = payload.canonical_bytes().map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("payload cannot be canonicalized: {error}"),
            )
        })?;
        let payload_hash = blake3_prefixed(&canonical_payload);
        if !fingerprints_equal(&manifest.payload_hash, &payload_hash).map_err(Self::binding)? {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "payload hash does not match the signed manifest",
            ));
        }
        assert_public_payload(&payload)?;

        let state_hash = blake3_prefixed(payload.state_json.as_bytes());
        if !fingerprints_equal(&manifest.state_hash, &state_hash).map_err(Self::binding)? {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "state hash does not match the signed manifest",
            ));
        }

        self.verify_certificates(manifest, &payload)?;
        self.verify_identity(manifest, &payload, unwrapped.as_ref())?;

        let state: crate::master::coordinator::PersistedMasterState =
            serde_json::from_str(&payload.state_json).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("public state projection is not valid: {error}"),
                )
            })?;
        self.verify_state(manifest, &state, unwrapped.as_ref())?;

        self.check_monotonicity(manifest, watermark)?;
        if self.metadata_matches(manifest)? {
            return Ok(Verified {
                already_installed: true,
                unwrapped,
            });
        }
        Ok(Verified {
            already_installed: false,
            unwrapped,
        })
    }

    /// Binds the envelope to the signed manifest and checks recipient policy.
    fn verify_envelope_binding(
        &self,
        manifest: &StateDistributionManifest,
        envelope: &EncryptedKeyEnvelope,
    ) -> Result<(), DistributionError> {
        let manifest_envelope_id = manifest.envelope_id.as_deref().unwrap_or_default();
        let manifest_envelope_hash = manifest.envelope_hash.as_deref().unwrap_or_default();
        if manifest_envelope_id.is_empty() || manifest_envelope_hash.is_empty() {
            return Err(DistributionError::new(
                "state_distribution_envelope_binding_mismatch",
                "phase-2 manifest does not bind an envelope id/hash",
            ));
        }
        if manifest_envelope_id != envelope.envelope_id {
            return Err(DistributionError::new(
                "state_distribution_envelope_binding_mismatch",
                "envelope id does not match the signed manifest",
            ));
        }
        let bytes = envelope.canonical_bytes().map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("envelope cannot be canonicalized: {error}"),
            )
        })?;
        let actual_hash = blake3_prefixed(&bytes);
        if !fingerprints_equal(manifest_envelope_hash, &actual_hash).map_err(Self::binding)? {
            return Err(DistributionError::new(
                "state_distribution_envelope_binding_mismatch",
                "envelope hash does not match the signed manifest",
            ));
        }
        if envelope.distribution_id != manifest.distribution_id
            || envelope.cluster_id != manifest.cluster_id
            || envelope.node_id != manifest.node_id
            || envelope.term != manifest.term
            || envelope.version != manifest.version
            || !fingerprints_equal(&envelope.bundle_hash, &manifest.bundle_hash)
                .map_err(Self::binding)?
        {
            return Err(DistributionError::new(
                "state_distribution_envelope_binding_mismatch",
                "envelope metadata does not match the signed manifest",
            ));
        }
        if !fingerprints_equal(&envelope.key_fingerprint, &manifest.signing_key_fingerprint)
            .map_err(Self::binding)?
        {
            return Err(DistributionError::new(
                "state_distribution_envelope_binding_mismatch",
                "envelope key fingerprint does not match the signed manifest",
            ));
        }
        if self
            .revoked_recipients
            .iter()
            .any(|revoked| revoked.trim() == envelope.recipient.trim())
        {
            return Err(DistributionError::new(
                "state_distribution_key_revoked",
                "the envelope recipient is revoked",
            ));
        }
        super::envelope::normalize_recipient(&envelope.recipient).map_err(|error| {
            DistributionError::new("state_distribution_key_unavailable", error.detail())
        })?;
        Ok(())
    }

    #[allow(clippy::needless_pass_by_value)]
    fn binding(error: crate::error::HaError) -> DistributionError {
        DistributionError::new("state_distribution_binding_mismatch", error.to_string())
    }

    fn verify_certificates(
        &self,
        manifest: &StateDistributionManifest,
        payload: &StateDistributionPayload,
    ) -> Result<(), DistributionError> {
        let bundle = &payload.certificates;
        let manifest_fp =
            normalize_fingerprint(&manifest.cert_fingerprint).map_err(Self::binding)?;
        if manifest_fp == "none" {
            if !bundle.master_leaf_pem.trim().is_empty() {
                return Err(DistributionError::new(
                    "state_distribution_cert_mismatch",
                    "manifest claims no certificate but the payload carries a leaf",
                ));
            }
        } else {
            let der = pem_der(&bundle.master_leaf_pem).map_err(|error| {
                DistributionError::new(
                    "state_distribution_cert_mismatch",
                    format!("distributed leaf certificate is malformed: {error}"),
                )
            })?;
            let actual = normalize_fingerprint(&blake3_prefixed(&der)).map_err(|error| {
                DistributionError::new("state_distribution_cert_mismatch", error.to_string())
            })?;
            if actual != manifest_fp {
                return Err(DistributionError::new(
                    "state_distribution_cert_mismatch",
                    "distributed leaf fingerprint does not match the signed manifest",
                ));
            }
        }

        if manifest_fp != "none" {
            // The distributed certificate is staged for the future server
            // role; the live client TLS identity is not replaced. If the local
            // key already pairs with the leaf, phase 1 can be used without a
            // later copy; otherwise the operator must provision the master TLS
            // private key before promotion.
            if let Some(key_path) = self.configured_key.as_ref()
                && let Err(error) = super::identity::verify_private_key_pairs_with_leaf(
                    key_path,
                    &bundle.master_leaf_pem,
                )
            {
                tracing::warn!(
                    error = %error,
                    "Distributed master certificate is staged under ha_distribution; the local TLS key does not pair with it yet"
                );
            }
            super::identity::verify_leaf_chain_and_san(
                &bundle.master_leaf_pem,
                bundle.ca_pem.as_deref(),
                self.server_name.as_deref(),
            )
            .map_err(|error| {
                DistributionError::new(
                    "state_distribution_cert_mismatch",
                    format!("distributed certificate chain/SAN check failed: {error}"),
                )
            })?;
            super::identity::verify_witness_ca(
                bundle.witness_ca_pem.as_deref(),
                self.witness_ca.as_deref(),
            )
            .map_err(|error| {
                DistributionError::new(
                    "state_distribution_cert_mismatch",
                    format!("distributed witness CA check failed: {error}"),
                )
            })?;
        }
        Ok(())
    }

    fn verify_identity(
        &self,
        manifest: &StateDistributionManifest,
        payload: &StateDistributionPayload,
        unwrapped: Option<&UnwrappedSigningKey>,
    ) -> Result<(), DistributionError> {
        if let Some(unwrapped) = unwrapped {
            let signed =
                normalize_fingerprint(&manifest.signing_key_fingerprint).map_err(Self::binding)?;
            if unwrapped.fingerprint != signed {
                return Err(DistributionError::new(
                    "state_distribution_identity_mismatch",
                    "encrypted signing key does not match the distributed signing key",
                ));
            }
            let state: crate::master::coordinator::PersistedMasterState =
                serde_json::from_str(&payload.state_json).map_err(|error| {
                    DistributionError::new(
                        "state_distribution_invalid_payload",
                        format!("public state projection is not valid: {error}"),
                    )
                })?;
            let Some(recorded) = state.signing_key_pubkey.as_deref() else {
                return Err(DistributionError::new(
                    "state_distribution_identity_mismatch",
                    "distributed state does not record a signing key",
                ));
            };
            let recorded = crate::crypto::parse_public_key(recorded).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!("distributed state records an invalid signing key: {error}"),
                )
            })?;
            if recorded != unwrapped.key.public_key() {
                return Err(DistributionError::new(
                    "state_distribution_identity_mismatch",
                    "distributed state signing key does not match the decrypted key",
                ));
            }
            return Ok(());
        }

        let key_bytes = std::fs::read(self.signing_key_path()).map_err(|error| {
            DistributionError::new(
                "state_distribution_identity_mismatch",
                format!(
                    "cannot read the local signing key '{}' (phase 1 does not distribute the private signing key): {error}",
                    self.signing_key_path().display()
                ),
            )
        })?;
        let key = Ed25519SigningKey::from_pkcs8(&key_bytes).map_err(|error| {
            DistributionError::new(
                "state_distribution_identity_mismatch",
                format!("cannot parse the local signing key: {error}"),
            )
        })?;
        let expected = normalize_fingerprint(&signing_key_fingerprint(&key.public_key()))
            .map_err(Self::binding)?;
        let signed =
            normalize_fingerprint(&manifest.signing_key_fingerprint).map_err(Self::binding)?;
        if expected != signed {
            return Err(DistributionError::new(
                "state_distribution_identity_mismatch",
                "local signing key does not match the distributed signing key",
            ));
        }

        let state: crate::master::coordinator::PersistedMasterState =
            serde_json::from_str(&payload.state_json).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("public state projection is not valid: {error}"),
                )
            })?;
        let Some(recorded) = state.signing_key_pubkey.as_deref() else {
            return Err(DistributionError::new(
                "state_distribution_identity_mismatch",
                "distributed state does not record a signing key",
            ));
        };
        let recorded = crate::crypto::parse_public_key(recorded).map_err(|error| {
            DistributionError::new(
                "state_distribution_identity_mismatch",
                format!("distributed state records an invalid signing key: {error}"),
            )
        })?;
        if recorded != key.public_key() {
            return Err(DistributionError::new(
                "state_distribution_identity_mismatch",
                "distributed state signing key does not match the local key",
            ));
        }
        Ok(())
    }

    fn verify_state(
        &self,
        manifest: &StateDistributionManifest,
        state: &crate::master::coordinator::PersistedMasterState,
        unwrapped: Option<&UnwrappedSigningKey>,
    ) -> Result<(), DistributionError> {
        if state.protocol_version != crate::protocol::PROTOCOL_VERSION
            || state.bundle.protocol_version != crate::protocol::PROTOCOL_VERSION
        {
            return Err(DistributionError::new(
                "state_distribution_invalid_payload",
                "distributed state is not HA protocol v2",
            ));
        }
        if state.cluster_id.as_deref() != Some(self.cluster_id.as_str()) {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed state names a different cluster",
            ));
        }
        if state.node_id.as_deref() != Some(self.node_id.as_str()) {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed state does not target this node",
            ));
        }
        if state.bundle.term != manifest.term || state.bundle.version != manifest.version {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed bundle term/version does not match the manifest",
            ));
        }
        if state.publication_state != Some(PublicationState::Published) {
            return Err(DistributionError::new(
                "state_distribution_pending_baseline",
                "the master distributed a pending baseline; only published state may be distributed",
            ));
        }
        if state.published_version != Some(manifest.published_version) {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed published version does not match the manifest",
            ));
        }
        let published_hash = state.published_hash.as_deref().unwrap_or("none");
        if !fingerprints_equal(&manifest.published_hash, published_hash).map_err(Self::binding)? {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed published hash does not match the manifest",
            ));
        }

        // The bundle hash is the signed-payload hash of the exact config
        // bundle. Recompute it with the distributed key (verified above)
        // rather than trusting the field. Phase 2 uses the decrypted key;
        // phase 1 uses the local operator-provisioned key.
        let key = if let Some(unwrapped) = unwrapped {
            Ed25519SigningKey::from_pkcs8(unwrapped.key.pkcs8_bytes()).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!("cannot parse the decrypted signing key: {error}"),
                )
            })?
        } else {
            let key_bytes = std::fs::read(self.signing_key_path()).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!("cannot re-read the local signing key: {error}"),
                )
            })?;
            Ed25519SigningKey::from_pkcs8(&key_bytes).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!("cannot parse the local signing key: {error}"),
                )
            })?
        };
        let push = build_and_sign_push(&state.bundle, &key).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("cannot rebuild the distributed bundle hash: {error}"),
            )
        })?;
        let hash = push_payload_hash(&push).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("cannot hash the distributed bundle: {error}"),
            )
        })?;
        if !fingerprints_equal(&manifest.bundle_hash, &hash).map_err(Self::binding)? {
            return Err(DistributionError::new(
                "state_distribution_binding_mismatch",
                "distributed bundle hash does not match the signed manifest",
            ));
        }
        Ok(())
    }

    fn check_monotonicity(
        &self,
        manifest: &StateDistributionManifest,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<(), DistributionError> {
        if let Some(watermark) = watermark {
            if watermark.forked {
                return Err(DistributionError::new(
                    "state_distribution_forked",
                    "this node has a latched same-version fork; distribution cannot clear it",
                ));
            }
            Self::compare_baseline(
                manifest,
                watermark.term,
                watermark.version,
                Some(&watermark.payload_hash),
                "applied watermark",
            )?;
        }
        if let Some(metadata) = self.load_metadata()? {
            Self::compare_baseline(
                manifest,
                metadata.term,
                metadata.version,
                Some(&metadata.bundle_hash),
                "installed distribution",
            )?;
            if metadata.term == manifest.term && metadata.version == manifest.version {
                Self::compare_install_identity(manifest, &metadata)?;
            }
        }
        if let Ok(LoadedState::Present {
            state,
            bookkeeping: Some(bookkeeping),
        }) = HaStateStore::new(self.state_path()).load()
        {
            Self::compare_baseline(
                manifest,
                state.bundle.term,
                bookkeeping.published_version,
                Some(&bookkeeping.published_hash),
                "local ha_state.toml",
            )?;
        }
        Ok(())
    }

    fn compare_baseline(
        manifest: &StateDistributionManifest,
        local_term: u64,
        local_version: u64,
        local_hash: Option<&str>,
        source: &str,
    ) -> Result<(), DistributionError> {
        if manifest.term < local_term {
            return Err(DistributionError::new(
                "state_distribution_stale",
                format!(
                    "manifest term {} is below the {source} term {local_term}",
                    manifest.term
                ),
            ));
        }
        if manifest.term == local_term && manifest.version < local_version {
            return Err(DistributionError::new(
                "state_distribution_stale",
                format!(
                    "manifest version {} is below the {source} version {local_version}",
                    manifest.version
                ),
            ));
        }
        // A higher term never permits a version rollback: the local node has
        // newer content and the distribution must not overwrite it.
        if manifest.term > local_term && manifest.version < local_version {
            return Err(DistributionError::new(
                "state_distribution_stale",
                format!(
                    "manifest term {} raised the term but version {} is below the {source} version {local_version}; a term bump cannot roll content back",
                    manifest.term, manifest.version
                ),
            ));
        }
        if manifest.term == local_term
            && manifest.version == local_version
            && let Some(local_hash) = local_hash
            && !fingerprints_equal(&manifest.bundle_hash, local_hash).map_err(Self::binding)?
        {
            return Err(DistributionError::new(
                "state_distribution_forked",
                format!(
                    "same term/version ({}, {}) has a different bundle hash than the {source}: fork",
                    manifest.term, manifest.version
                ),
            ));
        }
        Ok(())
    }

    fn compare_install_identity(
        manifest: &StateDistributionManifest,
        metadata: &DistributionMetadata,
    ) -> Result<(), DistributionError> {
        // A new signing key or an upgrade from phase 1 to phase 2 is a trust
        // change and requires a strictly higher term/version. Re-wrapping the
        // same key to a rotated recipient (same key fingerprint) is allowed at
        // the same term/version.
        if !metadata.signing_key_fingerprint.trim().is_empty()
            && !fingerprints_equal(
                &metadata.signing_key_fingerprint,
                &manifest.signing_key_fingerprint,
            )
            .map_err(Self::binding)?
        {
            return Err(DistributionError::new(
                "state_distribution_forked",
                format!(
                    "same term/version ({}, {}) carries a different signing-key fingerprint: a trust change requires a strictly higher term/version",
                    manifest.term, manifest.version
                ),
            ));
        }
        if manifest.phase == sito_ha_types::distribution::DISTRIBUTION_PHASE_ENCRYPTED_KEY
            && metadata.phase == sito_ha_types::distribution::DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS
        {
            return Err(DistributionError::new(
                "state_distribution_forked",
                format!(
                    "same term/version ({}, {}) upgrades from public artifacts to an encrypted key: a trust change requires a strictly higher term/version",
                    manifest.term, manifest.version
                ),
            ));
        }
        if manifest.phase == sito_ha_types::distribution::DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS
            && metadata.phase == sito_ha_types::distribution::DISTRIBUTION_PHASE_ENCRYPTED_KEY
        {
            return Err(DistributionError::new(
                "state_distribution_forked",
                format!(
                    "same term/version ({}, {}) downgrades from an encrypted key to public artifacts: a trust change requires a strictly higher term/version",
                    manifest.term, manifest.version
                ),
            ));
        }
        let pairs = [
            ("state hash", &metadata.state_hash, &manifest.state_hash),
            (
                "payload hash",
                &metadata.payload_hash,
                &manifest.payload_hash,
            ),
            (
                "certificate fingerprint",
                &metadata.cert_fingerprint,
                &manifest.cert_fingerprint,
            ),
            (
                "published hash",
                &metadata.published_hash,
                &manifest.published_hash,
            ),
        ];
        for (label, installed, incoming) in pairs {
            if installed.trim().is_empty() {
                // Metadata written before `published_hash` existed: unknown,
                // not a conflict. The offer re-verifies everything else.
                continue;
            }
            if !fingerprints_equal(installed, incoming).map_err(Self::binding)? {
                return Err(DistributionError::new(
                    "state_distribution_forked",
                    format!(
                        "same term/version ({}, {}) has a different {label}: trust or content change requires a strictly higher term/version",
                        manifest.term, manifest.version
                    ),
                ));
            }
        }
        Ok(())
    }

    fn load_metadata(&self) -> Result<Option<DistributionMetadata>, DistributionError> {
        let path = self.metadata_path();
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(Self::io(error)),
        };
        serde_json::from_slice(&data).map(Some).map_err(|error| {
            DistributionError::new(
                "state_distribution_invalid_payload",
                format!("installed distribution metadata is corrupt: {error}"),
            )
        })
    }

    fn metadata_matches(
        &self,
        manifest: &StateDistributionManifest,
    ) -> Result<bool, DistributionError> {
        let Some(metadata) = self.load_metadata()? else {
            return Ok(false);
        };
        Ok(metadata.distribution_id == manifest.distribution_id
            && metadata.term == manifest.term
            && metadata.version == manifest.version
            && metadata.phase == manifest.phase
            && optional_fingerprint_matches(
                &metadata.signing_key_fingerprint,
                &manifest.signing_key_fingerprint,
            )
            .map_err(Self::binding)?
            && fingerprints_equal(&metadata.bundle_hash, &manifest.bundle_hash)
                .map_err(Self::binding)?
            && fingerprints_equal(&metadata.state_hash, &manifest.state_hash)
                .map_err(Self::binding)?
            && fingerprints_equal(&metadata.payload_hash, &manifest.payload_hash)
                .map_err(Self::binding)?
            && optional_fingerprint_matches(&metadata.published_hash, &manifest.published_hash)
                .map_err(Self::binding)?
            && fingerprints_equal(&metadata.cert_fingerprint, &manifest.cert_fingerprint)
                .map_err(Self::binding)?)
    }

    fn write_certificates(
        &self,
        payload: &StateDistributionPayload,
    ) -> Result<(), DistributionError> {
        let dir = self.cert_dir();
        std::fs::create_dir_all(&dir).map_err(Self::io)?;
        let bundle = &payload.certificates;
        if !bundle.master_leaf_pem.trim().is_empty() {
            write_atomic_private(
                &dir.join("master_leaf.pem"),
                bundle.master_leaf_pem.as_bytes(),
            )
            .map_err(Self::io)?;
        }
        if let Some(ca) = &bundle.ca_pem {
            write_atomic_private(&dir.join("ca.pem"), ca.as_bytes()).map_err(Self::io)?;
        }
        if let Some(ca) = &bundle.witness_ca_pem {
            write_atomic_private(&dir.join("witness-ca.pem"), ca.as_bytes()).map_err(Self::io)?;
        }
        let pins =
            serde_json::to_vec_pretty(&bundle.pinned_slave_fingerprints).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("cannot serialize pinned fingerprints: {error}"),
                )
            })?;
        write_atomic_private(&dir.join("pinned-slave-fingerprints.json"), &pins)
            .map_err(Self::io)?;
        Ok(())
    }

    fn certificate_paths(&self) -> Vec<PathBuf> {
        vec![
            self.cert_dir().join("master_leaf.pem"),
            self.cert_dir().join("ca.pem"),
            self.cert_dir().join("witness-ca.pem"),
            self.cert_dir().join("pinned-slave-fingerprints.json"),
        ]
    }

    fn previous_dir(&self) -> PathBuf {
        self.data_dir.join("ha_distribution.previous")
    }

    /// Retains complete post-success backups under a timestamped `0700`
    /// directory. The live files are already installed; the previous state, key
    /// and certificate set stay available for the documented operator rollback.
    fn retain_previous_backups(&self, backups: &[BackupEntry]) {
        if !backups.iter().any(|backup| backup.created) {
            return;
        }
        let dir =
            self.previous_dir()
                .join(format!("{}-{:08x}", now_unix_ms(), rand::random::<u32>()));
        if let Err(error) = std::fs::create_dir_all(&dir) {
            tracing::warn!(
                path = %dir.display(),
                error = %error,
                "Failed to create the timestamped distribution backup directory; complete backups were left in place"
            );
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if let Err(error) =
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            {
                tracing::warn!(
                    path = %dir.display(),
                    error = %error,
                    "Failed to restrict the distribution backup directory to 0700"
                );
            }
        }
        for backup in backups.iter().filter(|backup| backup.created) {
            let Some(name) = backup.backup.file_name() else {
                continue;
            };
            let target = dir.join(name);
            if let Err(error) = std::fs::rename(&backup.backup, &target) {
                tracing::warn!(
                    from = %backup.backup.display(),
                    to = %target.display(),
                    error = %error,
                    "Failed to move a complete backup into the timestamped distribution backup directory"
                );
            }
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn io(error: std::io::Error) -> DistributionError {
        DistributionError::new(
            "state_distribution_install_failed",
            format!("atomic install failed: {error}"),
        )
    }
}

struct Verified {
    already_installed: bool,
    unwrapped: Option<UnwrappedSigningKey>,
}

/// One live artifact and its complete, atomically created backup.
struct BackupEntry {
    path: PathBuf,
    backup: PathBuf,
    existed: bool,
    created: bool,
}

impl BackupEntry {
    fn new(path: PathBuf) -> Self {
        let existed = path.exists();
        let backup = backup_path(&path);
        Self {
            path,
            backup,
            existed,
            created: false,
        }
    }

    /// Copies the live file to its backup atomically. A failure never exposes a
    /// partial `.bak` as a restore source.
    fn capture(&mut self) -> std::io::Result<()> {
        if !self.existed {
            return Ok(());
        }
        copy_private(&self.path, &self.backup)?;
        self.created = true;
        Ok(())
    }

    /// Restores a completed backup, or removes a newly written file that had no
    /// previous version. A live file whose backup failed is left untouched.
    fn restore(&self) {
        if self.created {
            if let Err(error) = restore_secure_backup(&self.path, &self.backup) {
                tracing::warn!(
                    path = %self.path.display(),
                    backup = %self.backup.display(),
                    error = %error,
                    "Refusing to restore an insecure or incomplete distribution backup"
                );
            }
        } else if !self.existed
            && let Err(error) = std::fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.path.display(),
                error = %error,
                "Failed to remove a partial distribution file"
            );
        }
    }
}

fn rollback_backups(backups: &[BackupEntry]) {
    for entry in backups {
        entry.restore();
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(STATE_BACKUP_SUFFIX);
    path.with_file_name(name)
}

/// Writes the decrypted signing key directly to its final `0600` path.
///
/// No named temporary file is used, so plaintext key bytes never exist under a
/// predictable temp name. A crash mid-write leaves the backup and the durable
/// pending offer, and the next startup restores the backup before retrying.
fn write_signing_key_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        // Reject a symlink and tighten an existing file *before* truncating or
        // writing: the key is never observable with wider permissions.
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            if metadata.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to write the signing key through a symlink",
                ));
            }
            if metadata.is_file() {
                let mut permissions = metadata.permissions();
                if permissions.mode() & 0o777 != 0o600 {
                    permissions.set_mode(0o600);
                    std::fs::set_permissions(path, permissions)?;
                }
            }
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let mut permissions = file.metadata()?.permissions();
        permissions.set_mode(0o600);
        file.set_permissions(permissions)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
    }
    Ok(())
}

/// Copies `from` to `to` through a unique same-directory `0600` temporary and
/// an atomic rename. The temporary is created with `O_EXCL|O_NOFOLLOW|0600`,
/// so a pre-planted file or symlink cannot be reused, followed or truncated. A
/// partial copy never becomes a restore source and a failed copy never
/// truncates an existing complete backup.
fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    let tmp = unique_temp_path(to);
    copy_private_via(from, to, &tmp)
}

/// Test seam allowing a caller to force the temporary path (for `O_EXCL` and
/// symlink-planting tests).
#[cfg(test)]
pub(crate) fn copy_private_with_temp(from: &Path, to: &Path, tmp: &Path) -> std::io::Result<()> {
    copy_private_via(from, to, tmp)
}

fn copy_private_via(from: &Path, to: &Path, tmp: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(from)?;
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut created = false;
    let write_result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            use std::os::unix::fs::PermissionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(tmp)?;
            created = true;
            // `mode` is subject to umask and an existing file is impossible
            // with `create_new`; verify and tighten the open handle anyway.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.permissions().mode() & 0o777 != 0o600 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "distribution backup temporary is not a 0600 regular file",
                ));
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(tmp)?;
            created = true;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(tmp, to)?;
        enforce_secure_backup(to)
    })();
    if write_result.is_err() && created {
        let _ = std::fs::remove_file(tmp);
    }
    write_result
}

/// Verifies a completed backup is a regular `0600` file that was not replaced
/// by a symlink, and tightens it to `0600` if needed. Returns `Ok(())` when the
/// file is secure and remains in place.
pub(crate) fn enforce_secure_backup(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::os::unix::fs::PermissionsExt as _;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "distribution backup is not a regular owner-only file",
            ));
        }
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        file.set_permissions(permissions)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "distribution backup is not a regular file",
            ));
        }
        Ok(())
    }
}

/// Restores a complete backup without following a planted symlink and ensures
/// the live file is a `0600` regular file.
pub(crate) fn restore_secure_backup(path: &Path, backup: &Path) -> std::io::Result<()> {
    enforce_secure_backup(backup)?;
    std::fs::rename(backup, path)?;
    enforce_secure_backup(path)
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    name.push(format!(
        ".tmp.{}.{nanos}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    path.with_file_name(name)
}

fn fingerprints_equal(left: &str, right: &str) -> Result<bool, crate::error::HaError> {
    Ok(normalize_fingerprint(left)? == normalize_fingerprint(right)?)
}

/// Treats an empty legacy metadata hash as unknown instead of a mismatch.
fn optional_fingerprint_matches(
    installed: &str,
    incoming: &str,
) -> Result<bool, crate::error::HaError> {
    if installed.trim().is_empty() {
        return Ok(true);
    }
    fingerprints_equal(installed, incoming)
}

fn now_unix_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Conservative check that a phase-1 payload contains no secret material.
///
/// The config bundle is already sanitized and secret-scanned on the master, but
/// this is a defense-in-depth check on the exact bytes the candidate will
/// install. A hit is a hard rejection, not a warning.
fn assert_public_payload(payload: &StateDistributionPayload) -> Result<(), DistributionError> {
    const FORBIDDEN_SECRET_MARKERS: &[&str] = &[
        "BEGIN PRIVATE KEY",
        "BEGIN RSA PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN OPENSSH PRIVATE KEY",
        "client_id_secrets",
        "slave_token",
        "token_file",
        "witness.token",
        "session_cookie",
        "password_hash",
    ];
    let mut haystacks = vec![payload.state_json.as_str()];
    if let Some(ca) = &payload.certificates.ca_pem {
        haystacks.push(ca);
    }
    if let Some(ca) = &payload.certificates.witness_ca_pem {
        haystacks.push(ca);
    }
    haystacks.push(&payload.certificates.master_leaf_pem);

    for text in haystacks {
        if let Some(marker) = FORBIDDEN_SECRET_MARKERS
            .iter()
            .find(|marker| text.contains(**marker))
        {
            return Err(DistributionError::new(
                "state_distribution_secret_present",
                format!("phase-1 payload contains forbidden secret marker '{marker}'"),
            ));
        }
    }
    Ok(())
}
