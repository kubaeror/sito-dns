//! Candidate-side verification and atomic install of a public distribution.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sito_ha_types::bundle::AppliedWatermark;
pub use sito_ha_types::distribution::{
    DISTRIBUTION_METADATA_FILE, DISTRIBUTION_PENDING_FILE, DISTRIBUTION_SCHEMA,
    StateDistributionManifest, StateDistributionPayload,
};
use sito_ha_types::status::PublicationState;

use crate::bundle::{build_and_sign_push, push_payload_hash, signing_key_fingerprint};
use crate::crypto::Ed25519SigningKey;
use crate::promotion::state::{HaStateStore, LoadedState, write_atomic_private};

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
            | Self::AlreadyInstalled {
                distribution_id, ..
            } => distribution_id,
        }
    }
}

/// Persisted staged distribution (pending install).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedDistribution {
    /// Signed manifest.
    pub manifest: StateDistributionManifest,
    /// Base64 payload exactly as received.
    pub payload_b64: String,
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
    state_hash: String,
    payload_hash: String,
    cert_fingerprint: String,
    installed_unix_ms: i64,
}

/// Candidate-side distribution runtime attached to the slave tracker.
#[derive(Debug)]
pub struct SlaveDistribution {
    mode: DistributionMode,
    cluster_id: String,
    node_id: String,
    data_dir: PathBuf,
    master_pubkey: [u8; 32],
    configured_cert: Option<PathBuf>,
    installing: AtomicBool,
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
        Ok(Self {
            mode: config.mode,
            cluster_id: config.cluster_id,
            node_id: config.node_id,
            data_dir: config.data_dir,
            master_pubkey: config.master_pubkey,
            configured_cert: config.configured_cert,
            installing: AtomicBool::new(false),
        })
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

    /// Whether an install is currently in progress. The promotion supervisor
    /// waits for this to clear before it attempts lease acquisition, so a
    /// distribution is installed **before** acquisition.
    #[must_use]
    pub fn is_installing(&self) -> bool {
        self.installing.load(Ordering::SeqCst)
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
        let verified = self.verify(manifest, payload_b64, watermark)?;
        if verified.already_installed {
            return Ok(None);
        }
        let staged = StagedDistribution {
            manifest: manifest.clone(),
            payload_b64: payload_b64.to_string(),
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
        Ok(Some(staged))
    }

    /// Installs a staged distribution atomically.
    ///
    /// The previous `ha_state.toml` and metadata are backed up first; any
    /// failure restores them and leaves the node read-only. On success the
    /// pending file is removed.
    pub fn install_staged(
        &self,
        staged: &StagedDistribution,
    ) -> Result<InstallOutcome, DistributionError> {
        let _guard = InstallGuard::new(&self.installing);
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

        let state_path = self.state_path();
        let metadata_path = self.metadata_path();
        let state_backup = backup_path(&state_path);
        let metadata_backup = backup_path(&metadata_path);

        // Certificate files first: they are public and the state file is only
        // switched after they are durable.
        self.write_certificates(&payload)?;

        let had_state = state_path.exists();
        if had_state {
            copy_private(&state_path, &state_backup).map_err(Self::io)?;
        }
        if metadata_path.exists() {
            copy_private(&metadata_path, &metadata_backup).map_err(Self::io)?;
        }

        let result = (|| -> Result<(), DistributionError> {
            write_atomic_private(&state_path, payload.state_json.as_bytes()).map_err(Self::io)?;
            let metadata = DistributionMetadata {
                schema: DISTRIBUTION_SCHEMA,
                distribution_id: staged.manifest.distribution_id.clone(),
                cluster_id: staged.manifest.cluster_id.clone(),
                node_id: staged.manifest.node_id.clone(),
                term: staged.manifest.term,
                version: staged.manifest.version,
                bundle_hash: staged.manifest.bundle_hash.clone(),
                state_hash: staged.manifest.state_hash.clone(),
                payload_hash: staged.manifest.payload_hash.clone(),
                cert_fingerprint: staged.manifest.cert_fingerprint.clone(),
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
            // Restore the previous state and metadata; a partial install must
            // never leave the candidate claiming a baseline it did not fully
            // verify and write.
            if had_state {
                let _ = std::fs::rename(&state_backup, &state_path);
            } else {
                let _ = std::fs::remove_file(&state_path);
            }
            if metadata_backup.exists() {
                let _ = std::fs::rename(&metadata_backup, &metadata_path);
            } else {
                let _ = std::fs::remove_file(&metadata_path);
            }
            let _ = std::fs::remove_file(self.pending_path());
            return Err(error);
        }

        let _ = std::fs::remove_file(self.pending_path());
        let _ = std::fs::remove_file(&state_backup);
        let _ = std::fs::remove_file(&metadata_backup);
        Ok(InstallOutcome::Installed {
            distribution_id: staged.manifest.distribution_id.clone(),
            term: staged.manifest.term,
            version: staged.manifest.version,
        })
    }

    /// Verifies, stages and installs one offer (the normal session path).
    pub fn handle_offer(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
        watermark: Option<&AppliedWatermark>,
    ) -> Result<InstallOutcome, DistributionError> {
        if let Some(staged) = self.stage_offer(manifest, payload_b64, watermark)? {
            return self.install_staged(&staged);
        }
        Ok(InstallOutcome::AlreadyInstalled {
            distribution_id: manifest.distribution_id.clone(),
            term: manifest.term,
            version: manifest.version,
        })
    }

    fn verify(
        &self,
        manifest: &StateDistributionManifest,
        payload_b64: &str,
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
        self.verify_identity(manifest, &payload)?;

        let state: crate::master::coordinator::PersistedMasterState =
            serde_json::from_str(&payload.state_json).map_err(|error| {
                DistributionError::new(
                    "state_distribution_invalid_payload",
                    format!("public state projection is not valid: {error}"),
                )
            })?;
        self.verify_state(manifest, &state)?;

        self.check_monotonicity(manifest, watermark)?;
        if self.metadata_matches(manifest)? {
            return Ok(Verified {
                already_installed: true,
            });
        }
        Ok(Verified {
            already_installed: false,
        })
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

        if let Some(path) = &self.configured_cert {
            let local = std::fs::read_to_string(path).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!(
                        "cannot read the configured certificate '{}': {error}",
                        path.display()
                    ),
                )
            })?;
            let local_der = pem_der(&local).map_err(|error| {
                DistributionError::new(
                    "state_distribution_identity_mismatch",
                    format!("configured certificate is malformed: {error}"),
                )
            })?;
            let local_fp =
                normalize_fingerprint(&blake3_prefixed(&local_der)).map_err(Self::binding)?;
            if manifest_fp == "none" || local_fp != manifest_fp {
                return Err(DistributionError::new(
                    "state_distribution_identity_mismatch",
                    "local certificate does not match the distributed master certificate; provision the matching TLS key/certificate (phase 1 keeps the private TLS key manual)",
                ));
            }
        }
        Ok(())
    }

    fn verify_identity(
        &self,
        manifest: &StateDistributionManifest,
        payload: &StateDistributionPayload,
    ) -> Result<(), DistributionError> {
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
        // bundle. Recompute it with the local key (which already matched the
        // distributed signing key above) rather than trusting the field.
        let key_bytes = std::fs::read(self.signing_key_path()).map_err(|error| {
            DistributionError::new(
                "state_distribution_identity_mismatch",
                format!("cannot re-read the local signing key: {error}"),
            )
        })?;
        let key = Ed25519SigningKey::from_pkcs8(&key_bytes).map_err(|error| {
            DistributionError::new(
                "state_distribution_identity_mismatch",
                format!("cannot parse the local signing key: {error}"),
            )
        })?;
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
            && fingerprints_equal(&metadata.bundle_hash, &manifest.bundle_hash)
                .map_err(Self::binding)?
            && fingerprints_equal(&metadata.state_hash, &manifest.state_hash)
                .map_err(Self::binding)?
            && fingerprints_equal(&metadata.payload_hash, &manifest.payload_hash)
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
}

struct InstallGuard<'a>(&'a AtomicBool);

impl<'a> InstallGuard<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for InstallGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(STATE_BACKUP_SUFFIX);
    path.with_file_name(name)
}

fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    let bytes = std::fs::read(from)?;
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(to)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::File::create(to)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    Ok(())
}

fn fingerprints_equal(left: &str, right: &str) -> Result<bool, crate::error::HaError> {
    Ok(normalize_fingerprint(left)? == normalize_fingerprint(right)?)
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
