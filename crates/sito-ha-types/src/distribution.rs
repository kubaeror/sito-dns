//! Portable public state/certificate distribution types (ADR-0010 update).
//!
//! Phase 1 distributes only public material: the public `ha_state.toml`
//! projection, public certificates/CA files and a manifest signed by the
//! current master signing key. No private key, bearer token, cookie or API
//! credential is part of these types, and the runtime crate rejects a payload
//! that contains one.
//!
//! The types live in this dependency-free crate so the wire protocol can carry
//! them without depending on the crypto/runtime implementation.

use serde::{Deserialize, Serialize};

/// Schema version of the distribution manifest/payload pair.
pub const DISTRIBUTION_SCHEMA: u32 = 1;

/// Phase 1: public state and certificate material only.
pub const DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS: u32 = 1;

/// Phase 2: phase 1 plus the encrypted signing-key envelope.
pub const DISTRIBUTION_PHASE_ENCRYPTED_KEY: u32 = 2;

/// Schema of an encrypted signing-key envelope.
pub const ENCRYPTED_KEY_ENVELOPE_SCHEMA: u32 = 1;

/// Capability advertised by a build that can exchange distribution frames.
pub const CAPABILITY_STATE_DISTRIBUTION: &str = "ha_state_distribution_v1";

/// Name of the installed distribution metadata inside `server.data_dir`.
pub const DISTRIBUTION_METADATA_FILE: &str = "ha_distribution.state.json";
/// Name of the staged (pending-install) distribution inside `server.data_dir`.
pub const DISTRIBUTION_PENDING_FILE: &str = "ha_distribution.pending.json";
/// Name of the previous distribution metadata backup.
pub const DISTRIBUTION_BACKUP_FILE: &str = "ha_distribution.state.json.bak";
/// Directory receiving the public certificate files.
pub const DISTRIBUTION_CERT_DIR: &str = "ha_distribution";

/// Signed manifest describing one distribution payload.
///
/// Every field except `signature` is covered by the Ed25519 signature. The
/// manifest binds the cluster/node, the active and published baselines, the
/// signed configuration hash, the state hash, the payload hash and the
/// certificate material so a peer cannot replay or splice parts of another
/// distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDistributionManifest {
    /// Manifest schema; [`DISTRIBUTION_SCHEMA`].
    pub schema: u32,
    /// Unique id of this distribution attempt (idempotency key).
    pub distribution_id: String,
    /// Cluster this distribution belongs to.
    pub cluster_id: String,
    /// Target node id (the candidate).
    pub node_id: String,
    /// Cluster term of the distributed state.
    pub term: u64,
    /// Active configuration version of the distributed state.
    pub version: u64,
    /// BLAKE3 hash of the signed configuration payload.
    pub bundle_hash: String,
    /// BLAKE3 hash of the serialized public `ha_state.toml` projection.
    pub state_hash: String,
    /// Last published configuration version (never a pending version).
    pub published_version: u64,
    /// Signed-payload hash of the last published bundle.
    pub published_hash: String,
    /// BLAKE3 fingerprint of the distributed master leaf certificate (DER).
    pub cert_fingerprint: String,
    /// BLAKE3 fingerprint of the current master signing public key.
    pub signing_key_fingerprint: String,
    /// BLAKE3 hash of the canonical serialized [`StateDistributionPayload`].
    pub payload_hash: String,
    /// Distribution phase: [`DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS`] or
    /// [`DISTRIBUTION_PHASE_ENCRYPTED_KEY`].
    pub phase: u32,
    /// Phase-2 encrypted envelope id; `None` in phase 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// BLAKE3 hash of the canonical [`EncryptedKeyEnvelope`]; `None` in phase 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_hash: Option<String>,
    /// Creation time in Unix milliseconds.
    pub created_unix_ms: i64,
    /// Expiry time in Unix milliseconds.
    pub expires_unix_ms: i64,
    /// Ed25519 signature over [`Self::signing_bytes`], as `ed25519:<hex>`.
    pub signature: String,
}

impl StateDistributionManifest {
    /// Canonical bytes covered by the Ed25519 signature.
    ///
    /// The signature field itself is excluded by clearing it before
    /// serialization. Serde serializes struct fields in declaration order, so
    /// both sides derive the same bytes from the same manifest.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        serde_json::to_vec(&unsigned)
    }
}

/// Encrypted, recipient-addressed payload carrying the master signing key.
///
/// Phase 2 only. Every field is public metadata except `ciphertext_b64`, which
/// is an age/X25519 file encrypted to the candidate's recipient key. The
/// plaintext key never appears here, on the wire in the clear, or in logs. The
/// signed manifest binds [`Self::envelope_id`] and its canonical hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedKeyEnvelope {
    /// Envelope schema; [`ENCRYPTED_KEY_ENVELOPE_SCHEMA`].
    pub schema: u32,
    /// Unique envelope id, also carried in the signed manifest.
    pub envelope_id: String,
    /// Distribution this envelope belongs to.
    pub distribution_id: String,
    /// Cluster this distribution belongs to.
    pub cluster_id: String,
    /// Target node id (the candidate).
    pub node_id: String,
    /// Cluster term of the distributed state.
    pub term: u64,
    /// Active configuration version of the distributed state.
    pub version: u64,
    /// Signed-payload hash of the distributed bundle.
    pub bundle_hash: String,
    /// BLAKE3 fingerprint of the signing key inside the ciphertext.
    pub key_fingerprint: String,
    /// The age/X25519 recipient the ciphertext is addressed to.
    pub recipient: String,
    /// Base64 of the age/X25519 encrypted envelope contents.
    pub ciphertext_b64: String,
    /// Creation time in Unix milliseconds.
    pub created_unix_ms: i64,
    /// Expiry time in Unix milliseconds.
    pub expires_unix_ms: i64,
}

impl EncryptedKeyEnvelope {
    /// Canonical bytes hashed into the manifest's `envelope_hash`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Stable idempotency/rotation key: envelope id plus recipient.
    #[must_use]
    pub fn identity(&self) -> String {
        format!("{}:{}", self.envelope_id, self.recipient)
    }
}

/// Public certificate material carried by a phase-1 distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateBundle {
    /// Master leaf certificate in PEM form.
    pub master_leaf_pem: String,
    /// Issuing CA bundle in PEM form, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Witness CA certificate in PEM form, when configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_ca_pem: Option<String>,
    /// Pinned slave certificate fingerprints configured on the master.
    #[serde(default)]
    pub pinned_slave_fingerprints: Vec<String>,
}

/// Phase-1 distribution payload: public state projection plus public certs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDistributionPayload {
    /// Serialized public `ha_state.toml` projection (no private key material).
    pub state_json: String,
    /// Public certificate/CA material.
    pub certificates: CertificateBundle,
}

impl StateDistributionPayload {
    /// Canonical bytes hashed into the manifest's `payload_hash`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> StateDistributionManifest {
        StateDistributionManifest {
            schema: DISTRIBUTION_SCHEMA,
            distribution_id: "d-1".to_string(),
            cluster_id: "home-dns".to_string(),
            node_id: "node-b".to_string(),
            term: 8,
            version: 128,
            bundle_hash: "ab".repeat(32),
            state_hash: "cd".repeat(32),
            published_version: 128,
            published_hash: "ab".repeat(32),
            cert_fingerprint: "ef".repeat(32),
            signing_key_fingerprint: "12".repeat(32),
            payload_hash: "34".repeat(32),
            phase: DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS,
            envelope_id: None,
            envelope_hash: None,
            created_unix_ms: 1,
            expires_unix_ms: 2,
            signature: "ed25519:00".to_string(),
        }
    }

    #[test]
    fn signing_bytes_exclude_the_signature() {
        let mut first = manifest();
        let bytes = first.signing_bytes().unwrap();
        first.signature = "ed25519:ff".to_string();
        assert_eq!(first.signing_bytes().unwrap(), bytes);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\"signature\":\"\""));
        assert!(!text.contains("ed25519:"));
    }

    #[test]
    fn payload_roundtrips() {
        let payload = StateDistributionPayload {
            state_json: "{}".to_string(),
            certificates: CertificateBundle {
                master_leaf_pem: "leaf".to_string(),
                ca_pem: None,
                witness_ca_pem: None,
                pinned_slave_fingerprints: vec!["ab".repeat(32)],
            },
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert_eq!(
            serde_json::from_str::<StateDistributionPayload>(&json).unwrap(),
            payload
        );
    }
}
