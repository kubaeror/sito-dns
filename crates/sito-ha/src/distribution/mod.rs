//! Automatic HA public state/certificate distribution (ADR-0010 update).
//!
//! Phase 1 moves only public material over the existing authenticated HA
//! WebSocket: a signed manifest, a public `ha_state.toml` projection and public
//! certificate/CA files. The private signing key and TLS private key are never
//! part of a payload. Distribution never grants authority: the candidate still
//! acquires the lease, quiesces and reconciles before publishing.

pub mod envelope;
pub mod identity;
pub mod manifest;
pub mod slave;

#[cfg(test)]
mod tests;

use std::path::PathBuf;

use sito_ha_types::config::HaConfig;
use sito_ha_types::distribution::CAPABILITY_STATE_DISTRIBUTION;

use crate::error::HaError;

pub use envelope::{
    EnvelopeBinding, UnwrappedSigningKey, is_valid_recipient, normalize_recipient,
    read_identity_file, recipient_for_identity, seal_signing_key, unwrap_signing_key,
};
pub use identity::{
    certificate_ders, verify_leaf_chain_and_san, verify_private_key_pairs_with_leaf,
    verify_witness_ca,
};
pub use manifest::{
    CertificateMaterial, build_payload, leaf_fingerprint, normalize_fingerprint, pem_der,
    sign_manifest, verify_manifest_signature,
};
pub use slave::{
    DISTRIBUTION_CERT_DIR, DISTRIBUTION_METADATA_FILE, DISTRIBUTION_PENDING_FILE,
    DistributionError, InstallOutcome, InstallPhase, SlaveDistribution, StagedDistribution,
};

/// Distribution capability exchanged in `Hello.capabilities`.
pub const CAPABILITY: &str = CAPABILITY_STATE_DISTRIBUTION;

/// Distribution mode selected by `ha.promotion.state_distribution`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionMode {
    /// Operator copies state, key and certificates (2.0 default).
    Manual,
    /// Phase 1: public state/config bundle plus public certificates/CA.
    PublicArtifacts,
    /// Phase 1 plus the phase-2 encrypted signing-key envelope (T10b).
    EncryptedKey,
}

impl DistributionMode {
    /// Parses the documented enum value.
    pub fn parse(value: &str) -> Result<Self, HaError> {
        match value {
            "manual" => Ok(Self::Manual),
            "public_artifacts" => Ok(Self::PublicArtifacts),
            "encrypted_key" => Ok(Self::EncryptedKey),
            other => Err(HaError::Validation {
                field: "ha.promotion.state_distribution".to_string(),
                reason: format!(
                    "unsupported_state_distribution: '{other}' is not supported; use \"manual\", \"public_artifacts\" or \"encrypted_key\""
                ),
            }),
        }
    }

    /// Whether any automatic distribution is selected.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Manual)
    }

    /// Phase implemented by this build for the mode. `encrypted_key` implements
    /// phase 2 (phase 1 plus the encrypted signing-key envelope).
    #[must_use]
    pub const fn phase(self) -> u32 {
        match self {
            Self::Manual => 0,
            Self::PublicArtifacts => {
                sito_ha_types::distribution::DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS
            }
            Self::EncryptedKey => sito_ha_types::distribution::DISTRIBUTION_PHASE_ENCRYPTED_KEY,
        }
    }

    /// Stable status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::PublicArtifacts => "public_artifacts",
            Self::EncryptedKey => "encrypted_key",
        }
    }
}

/// Public certificate material read from the master's configured paths.
#[derive(Debug, Clone)]
pub struct MasterDistribution {
    /// Selected mode.
    pub mode: DistributionMode,
    /// Cluster id shared with the witness.
    pub cluster_id: String,
    /// Node id of the master (the sender).
    pub node_id: String,
    /// Authorized candidate node id (exactly one recipient).
    pub candidate_node_id: String,
    /// Authorized candidate client-certificate fingerprint (bare hex).
    pub candidate_fingerprint: String,
    /// Phase-2 age/X25519 recipient for the candidate.
    pub distribution_recipient: Option<String>,
    /// Revoked phase-2 recipients.
    pub revoked_recipients: Vec<String>,
    /// Public certificate bundle sent to a candidate.
    pub certificates: CertificateMaterial,
}

impl MasterDistribution {
    /// Builds the master-side distribution configuration.
    ///
    /// Distribution is inert unless promotion is enabled and the mode is not
    /// `manual`. A missing cluster/node id or an unreadable master certificate
    /// is a configuration error: the feature must not silently send unsigned or
    /// unidentified material.
    pub fn build(ha_config: &HaConfig) -> Result<Option<Self>, HaError> {
        let mode = DistributionMode::parse(&ha_config.promotion.state_distribution)?;
        if !ha_config.promotion.enabled || !mode.is_enabled() {
            return Ok(None);
        }
        let cluster_id =
            ha_config
                .promotion
                .cluster_id
                .clone()
                .ok_or_else(|| HaError::Validation {
                    field: "ha.promotion.cluster_id".to_string(),
                    reason: "cluster_id is required for automatic state distribution".to_string(),
                })?;
        let node_id = ha_config
            .promotion
            .node_id
            .clone()
            .ok_or_else(|| HaError::Validation {
                field: "ha.promotion.node_id".to_string(),
                reason: "node_id is required for automatic state distribution".to_string(),
            })?;
        let candidate_node_id = ha_config
            .promotion
            .candidate_node_id
            .clone()
            .ok_or_else(|| HaError::Validation {
                field: "ha.promotion.candidate_node_id".to_string(),
                reason:
                    "candidate_node_id is required on a master for automatic state distribution"
                        .to_string(),
            })?;
        let candidate_fingerprint = ha_config
            .promotion
            .candidate_fingerprint
            .as_deref()
            .ok_or_else(|| HaError::Validation {
                field: "ha.promotion.candidate_fingerprint".to_string(),
                reason: "candidate_fingerprint is required for automatic state distribution"
                    .to_string(),
            })
            .and_then(manifest::normalize_fingerprint)?;
        let certificates = CertificateMaterial::read(
            ha_config.cert.as_deref(),
            ha_config.ca.as_deref(),
            ha_config.promotion.witness.ca.as_deref(),
            &ha_config.pinned_slave_fingerprints,
        )?;

        let revoked_recipients = ha_config
            .promotion
            .revoked_distribution_recipients
            .iter()
            .map(|recipient| {
                envelope::normalize_recipient(recipient).map_err(|error| HaError::Validation {
                    field: "ha.promotion.revoked_distribution_recipients".to_string(),
                    reason: error.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let distribution_recipient = if mode == DistributionMode::EncryptedKey {
            // A promoted candidate may not be configured as a future master
            // distributor. Master-role startup validation still requires the
            // recipient when this node is a master; here a missing recipient
            // simply means "this node cannot distribute", not a promotion
            // failure.
            let Some(recipient) = ha_config.promotion.distribution_recipient.as_deref() else {
                return Ok(None);
            };
            let recipient =
                envelope::normalize_recipient(recipient).map_err(|error| HaError::Validation {
                    field: "ha.promotion.distribution_recipient".to_string(),
                    reason: error.to_string(),
                })?;
            if revoked_recipients
                .iter()
                .any(|revoked| revoked == &recipient)
            {
                return Err(HaError::Validation {
                    field: "ha.promotion.distribution_recipient".to_string(),
                    reason: "the configured candidate recipient is revoked".to_string(),
                });
            }
            Some(recipient)
        } else {
            None
        };
        Ok(Some(Self {
            mode,
            cluster_id,
            node_id,
            candidate_node_id,
            candidate_fingerprint,
            distribution_recipient,
            revoked_recipients,
            certificates,
        }))
    }

    /// Whether this node should advertise/handle distribution frames.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.mode.is_enabled()
    }

    /// Distribution phase implemented by this mode.
    #[must_use]
    pub const fn phase(&self) -> u32 {
        self.mode.phase()
    }
}

/// Extracts the stable endpoint host from an HA `master_url`.
///
/// Used to verify the distributed leaf's SAN against the endpoint remaining
/// slaves will use after promotion. Returns `None` for a malformed URL.
#[must_use]
pub fn stable_endpoint_name(master_url: &str) -> Option<String> {
    let (_, rest) = master_url.split_once("://")?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(stripped) = authority.strip_prefix('[') {
        let (host, _) = stripped.split_once(']')?;
        return Some(host.to_string());
    }
    Some(
        authority
            .rsplit_once(':')
            .filter(|(_, port)| port.bytes().all(|byte| byte.is_ascii_digit()))
            .map_or(authority, |(host, _)| host)
            .to_string(),
    )
    .filter(|host| !host.is_empty())
}

/// Candidate-side distribution settings.
#[derive(Debug, Clone)]
pub struct SlaveDistributionConfig {
    /// Selected mode.
    pub mode: DistributionMode,
    /// Cluster id this candidate belongs to.
    pub cluster_id: String,
    /// Stable node id of this candidate.
    pub node_id: String,
    /// Data directory (`ha_state.toml`, `ha_signing.key` and the cert dir).
    pub data_dir: PathBuf,
    /// Pinned master signing public key used to verify the manifest.
    pub master_pubkey: [u8; 32],
    /// Configured master/slave certificate used after promotion, if any.
    pub configured_cert: Option<PathBuf>,
    /// Configured TLS private key paired with the promoted certificate.
    pub configured_key: Option<PathBuf>,
    /// Configured CA bundle used for the replicated endpoint.
    pub configured_ca: Option<PathBuf>,
    /// Local witness CA file, for fingerprint comparison when enabled.
    pub witness_ca: Option<PathBuf>,
    /// Phase-2 age/X25519 identity file (absolute, mode `0600`).
    pub distribution_identity_file: Option<PathBuf>,
    /// Revoked phase-2 recipients; this candidate refuses its own if listed.
    pub revoked_recipients: Vec<String>,
    /// Stable replication endpoint name (SAN) derived from `ha.master_url`.
    pub server_name: Option<String>,
}
