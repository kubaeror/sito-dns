//! Manifest signing/verification and public payload assembly.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use sito_ha_types::distribution::{
    CertificateBundle, DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA,
    StateDistributionManifest, StateDistributionPayload,
};
use std::path::Path;

use crate::crypto::{Ed25519SigningKey, verify_ed25519_signature};
use crate::error::HaError;

/// Public certificate material read from the master's configured paths.
///
/// The leaf fingerprint and certificate-set hash are computed once at startup;
/// they are public values and safe to log.
#[derive(Debug, Clone)]
pub struct CertificateMaterial {
    /// Master leaf certificate in PEM form (empty for a plaintext master).
    pub master_leaf_pem: String,
    /// Issuing CA bundle in PEM form.
    pub ca_pem: Option<String>,
    /// Witness CA certificate in PEM form.
    pub witness_ca_pem: Option<String>,
    /// Pinned slave certificate fingerprints.
    pub pinned_slave_fingerprints: Vec<String>,
    /// BLAKE3 fingerprint of the leaf DER, or `"none"` when no leaf is used.
    pub leaf_fingerprint: String,
    /// BLAKE3 hash of the canonical certificate bundle.
    pub bundle_hash: String,
}

impl CertificateMaterial {
    /// Reads and validates the configured public certificate files.
    pub fn read(
        cert_path: Option<&Path>,
        ca_path: Option<&Path>,
        witness_ca_path: Option<&Path>,
        pinned_slave_fingerprints: &[String],
    ) -> Result<Self, HaError> {
        let master_leaf_pem = match cert_path {
            Some(path) => read_public(path, "ha.cert")?,
            None => String::new(),
        };
        let leaf_fingerprint = if master_leaf_pem.trim().is_empty() {
            "none".to_string()
        } else {
            leaf_fingerprint(&master_leaf_pem)?
        };
        let ca_pem = match ca_path {
            Some(path) => Some(read_public(path, "ha.ca")?),
            None => None,
        };
        let witness_ca_pem = match witness_ca_path {
            Some(path) => Some(read_public(path, "ha.promotion.witness.ca")?),
            None => None,
        };
        let bundle = CertificateBundle {
            master_leaf_pem,
            ca_pem,
            witness_ca_pem,
            pinned_slave_fingerprints: pinned_slave_fingerprints.to_vec(),
        };
        let bundle_hash = blake3_prefixed(
            &serde_json::to_vec(&bundle)
                .map_err(|error| HaError::Serialization(format!("certificate bundle: {error}")))?,
        );
        Ok(Self {
            master_leaf_pem: bundle.master_leaf_pem,
            ca_pem: bundle.ca_pem,
            witness_ca_pem: bundle.witness_ca_pem,
            pinned_slave_fingerprints: bundle.pinned_slave_fingerprints,
            leaf_fingerprint,
            bundle_hash,
        })
    }

    /// The wire representation of the public certificate set.
    #[must_use]
    pub fn bundle(&self) -> CertificateBundle {
        CertificateBundle {
            master_leaf_pem: self.master_leaf_pem.clone(),
            ca_pem: self.ca_pem.clone(),
            witness_ca_pem: self.witness_ca_pem.clone(),
            pinned_slave_fingerprints: self.pinned_slave_fingerprints.clone(),
        }
    }
}

fn read_public(path: &Path, field: &str) -> Result<String, HaError> {
    std::fs::read_to_string(path).map_err(|error| HaError::Validation {
        field: field.to_string(),
        reason: format!(
            "cannot read public certificate material '{}': {error}",
            path.display()
        ),
    })
}

/// Computes the prefixed BLAKE3 fingerprint of a PEM certificate's DER body.
pub fn leaf_fingerprint(pem: &str) -> Result<String, HaError> {
    let der = pem_der(pem)?;
    Ok(blake3_prefixed(&der))
}

/// Extracts the DER body of the first certificate in a PEM document.
pub fn pem_der(pem: &str) -> Result<Vec<u8>, HaError> {
    let mut body = String::new();
    let mut in_certificate = false;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_certificate = true;
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            if !in_certificate {
                return Err(HaError::Crypto(
                    "malformed PEM certificate: END before BEGIN".to_string(),
                ));
            }
            break;
        }
        if in_certificate {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        return Err(HaError::Crypto(
            "no PEM certificate found in public certificate material".to_string(),
        ));
    }
    BASE64_STANDARD
        .decode(body)
        .map_err(|error| HaError::Crypto(format!("malformed PEM certificate body: {error}")))
}

/// Prefixes the BLAKE3 hex digest with `blake3:`.
#[must_use]
pub fn blake3_prefixed(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

/// Normalizes a fingerprint to bare 64-character lowercase hex.
pub fn normalize_fingerprint(value: &str) -> Result<String, HaError> {
    if value.trim().eq_ignore_ascii_case("none") {
        return Ok("none".to_string());
    }
    sito_ha_types::hash::normalize_blake3_hash(value).map_err(|error| HaError::Validation {
        field: "state_distribution.fingerprint".to_string(),
        reason: error.to_string(),
    })
}

/// Builds the canonical payload and its hashes.
///
/// Returns the payload, the prefixed payload hash and the certificate-set hash.
pub fn build_payload(
    state_json: String,
    certificates: &CertificateMaterial,
) -> Result<(StateDistributionPayload, String), HaError> {
    let payload = StateDistributionPayload {
        state_json,
        certificates: certificates.bundle(),
    };
    let bytes = payload
        .canonical_bytes()
        .map_err(|error| HaError::Serialization(format!("state distribution payload: {error}")))?;
    Ok((payload, blake3_prefixed(&bytes)))
}

/// Signs the manifest in place with the current master key.
pub fn sign_manifest(
    manifest: &mut StateDistributionManifest,
    key: &Ed25519SigningKey,
) -> Result<(), HaError> {
    manifest.signature.clear();
    let bytes = manifest
        .signing_bytes()
        .map_err(|error| HaError::Serialization(format!("distribution manifest: {error}")))?;
    manifest.signature = format!("ed25519:{}", hex::encode(key.sign(&bytes)));
    Ok(())
}

/// Verifies the manifest signature against the pinned master public key.
pub fn verify_manifest_signature(
    manifest: &StateDistributionManifest,
    master_pubkey: &[u8; 32],
) -> Result<(), HaError> {
    if manifest.schema != DISTRIBUTION_SCHEMA {
        return Err(HaError::Validation {
            field: "state_distribution.schema".to_string(),
            reason: format!("unsupported distribution schema {}", manifest.schema),
        });
    }
    if manifest.phase != DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS {
        return Err(HaError::Validation {
            field: "state_distribution.phase".to_string(),
            reason: format!(
                "unsupported distribution phase {}; this build implements phase {DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS}",
                manifest.phase
            ),
        });
    }
    if manifest.envelope_id.is_some() {
        return Err(HaError::Validation {
            field: "state_distribution.envelope_id".to_string(),
            reason: "phase 1 must not carry an encrypted-key envelope".to_string(),
        });
    }
    let signature = manifest.signature.strip_prefix("ed25519:").ok_or_else(|| {
        HaError::Crypto("distribution signature is not ed25519:<hex>".to_string())
    })?;
    let signature = hex::decode(signature)
        .map_err(|error| HaError::Crypto(format!("invalid distribution signature hex: {error}")))?;
    let bytes = manifest
        .signing_bytes()
        .map_err(|error| HaError::Serialization(format!("distribution manifest: {error}")))?;
    verify_ed25519_signature(master_pubkey, &bytes, &signature)
}

/// Builds the master-side state projection used inside a payload.
///
/// Kept in the runtime crate because it serializes `PersistedMasterState`.
pub fn distribute_state_payload(
    state_json: String,
    certificates: &CertificateMaterial,
) -> Result<(StateDistributionPayload, String), HaError> {
    build_payload(state_json, certificates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_ha_certs;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sito_dist_manifest_{name}_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn certificate_material_fingerprint_is_stable() {
        let dir = temp_dir("cert");
        let certs = generate_ha_certs(&dir, true, false).unwrap();
        let material = CertificateMaterial::read(
            Some(&certs.master_cert_path.clone().expect("master cert")),
            Some(&certs.ca_cert_path),
            None,
            &["ab".repeat(32)],
        )
        .unwrap();
        assert_eq!(
            normalize_fingerprint(&material.leaf_fingerprint).unwrap(),
            normalize_fingerprint(certs.master_fingerprint.as_deref().unwrap()).unwrap()
        );
        assert!(material.bundle_hash.starts_with("blake3:"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn manifest_signature_covers_every_unsigned_field() {
        let key = Ed25519SigningKey::generate().unwrap();
        let mut manifest = StateDistributionManifest {
            schema: DISTRIBUTION_SCHEMA,
            distribution_id: "d-1".to_string(),
            cluster_id: "c".to_string(),
            node_id: "n".to_string(),
            term: 1,
            version: 2,
            bundle_hash: "ab".repeat(32),
            state_hash: "cd".repeat(32),
            published_version: 2,
            published_hash: "ab".repeat(32),
            cert_fingerprint: "none".to_string(),
            signing_key_fingerprint: "ef".repeat(32),
            payload_hash: "12".repeat(32),
            phase: DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS,
            envelope_id: None,
            created_unix_ms: 1,
            expires_unix_ms: 2,
            signature: String::new(),
        };
        sign_manifest(&mut manifest, &key).unwrap();
        verify_manifest_signature(&manifest, &key.public_key()).unwrap();

        manifest.version += 1;
        assert!(verify_manifest_signature(&manifest, &key.public_key()).is_err());
    }
}
