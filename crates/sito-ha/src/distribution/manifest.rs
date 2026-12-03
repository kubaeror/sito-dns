//! Manifest signing/verification and public payload assembly.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use sito_ha_types::distribution::{
    CertificateBundle, DISTRIBUTION_PHASE_ENCRYPTED_KEY, DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS,
    DISTRIBUTION_SCHEMA, StateDistributionManifest, StateDistributionPayload,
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
    ///
    /// Only `CERTIFICATE` PEM blocks are retained. Any private-key block
    /// (`PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `RSA PRIVATE KEY`, ...) or any
    /// other unsupported PEM block is a hard error **before** anything can be
    /// queued for a peer. A combined cert+key file therefore cannot leak the
    /// key over the replication channel.
    pub fn read(
        cert_path: Option<&Path>,
        ca_path: Option<&Path>,
        witness_ca_path: Option<&Path>,
        pinned_slave_fingerprints: &[String],
    ) -> Result<Self, HaError> {
        let master_leaf_pem = match cert_path {
            Some(path) => read_public_certificates(path, "ha.cert")?,
            None => String::new(),
        };
        let leaf_fingerprint = if master_leaf_pem.trim().is_empty() {
            "none".to_string()
        } else {
            leaf_fingerprint(&master_leaf_pem)?
        };
        let ca_pem = match ca_path {
            Some(path) => Some(read_public_certificates(path, "ha.ca")?),
            None => None,
        };
        let witness_ca_pem = match witness_ca_path {
            Some(path) => Some(read_public_certificates(path, "ha.promotion.witness.ca")?),
            None => None,
        };
        let material = Self {
            master_leaf_pem,
            ca_pem,
            witness_ca_pem,
            pinned_slave_fingerprints: pinned_slave_fingerprints.to_vec(),
            leaf_fingerprint,
            bundle_hash: String::new(),
        };
        let mut material = material;
        material.bundle_hash = blake3_prefixed(
            &serde_json::to_vec(&material.bundle())
                .map_err(|error| HaError::Serialization(format!("certificate bundle: {error}")))?,
        );
        assert_public_certificate_material(&material)?;
        Ok(material)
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

/// Rejects any secret/private-key marker in the certificate material.
///
/// This is defense in depth on top of [`CertificateMaterial::read`] and is
/// also called before a master builds and queues a payload.
pub fn assert_public_certificate_material(material: &CertificateMaterial) -> Result<(), HaError> {
    let bundle = material.bundle();
    let mut haystacks = vec![bundle.master_leaf_pem.as_str()];
    if let Some(ca) = &bundle.ca_pem {
        haystacks.push(ca);
    }
    if let Some(ca) = &bundle.witness_ca_pem {
        haystacks.push(ca);
    }
    for text in haystacks {
        for marker in FORBIDDEN_SECRET_MARKERS {
            if text.contains(marker) {
                return Err(HaError::Validation {
                    field: "state_distribution.certificates".to_string(),
                    reason: format!(
                        "public certificate material contains forbidden secret marker '{marker}'; only CERTIFICATE PEM blocks may be distributed"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Secret markers that must never appear in a phase-1 public payload.
pub const FORBIDDEN_SECRET_MARKERS: &[&str] = &[
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "client_id_secrets",
    "slave_token",
    "token_file",
    "witness.token",
    "session_cookie",
    "password_hash",
];

/// Rejects forbidden secret markers in a public state projection.
pub fn assert_public_state_json(state_json: &str) -> Result<(), HaError> {
    for marker in FORBIDDEN_SECRET_MARKERS {
        if state_json.contains(marker) {
            return Err(HaError::Validation {
                field: "state_distribution.state_json".to_string(),
                reason: format!(
                    "public state projection contains forbidden secret marker '{marker}'"
                ),
            });
        }
    }
    Ok(())
}

/// Reads a PEM file and keeps only `CERTIFICATE` blocks.
///
/// The output is canonicalized (64-column base64, no surrounding prose) so a
/// cert+key file cannot smuggle a key block into the payload.
fn read_public_certificates(path: &Path, field: &str) -> Result<String, HaError> {
    let input = std::fs::read_to_string(path).map_err(|error| HaError::Validation {
        field: field.to_string(),
        reason: format!(
            "cannot read public certificate material '{}': {error}",
            path.display()
        ),
    })?;
    extract_certificates(&input).map_err(|error| HaError::Validation {
        field: field.to_string(),
        reason: format!(
            "refusing public certificate material '{}': {error}",
            path.display()
        ),
    })
}

/// Extracts canonical `CERTIFICATE` PEM blocks from `input`.
pub fn extract_certificates(input: &str) -> Result<String, HaError> {
    let mut output = String::new();
    let mut in_certificate = false;
    let mut body = String::new();
    let mut found = 0usize;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(label) = pem_begin_label(line) {
            if in_certificate {
                return Err(HaError::Crypto("nested PEM certificate block".to_string()));
            }
            if label != "CERTIFICATE" {
                if label.contains("PRIVATE KEY") {
                    return Err(HaError::Crypto(format!(
                        "private key PEM block '{label}' is not public material and must never be distributed"
                    )));
                }
                return Err(HaError::Crypto(format!(
                    "unsupported PEM block '{label}'; only CERTIFICATE blocks are public material"
                )));
            }
            in_certificate = true;
            body.clear();
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            if !in_certificate {
                return Err(HaError::Crypto(
                    "malformed PEM: END CERTIFICATE before BEGIN".to_string(),
                ));
            }
            let der = BASE64_STANDARD.decode(body.trim()).map_err(|error| {
                HaError::Crypto(format!("malformed certificate base64 body: {error}"))
            })?;
            if der.is_empty() {
                return Err(HaError::Crypto("empty certificate block".to_string()));
            }
            output.push_str("-----BEGIN CERTIFICATE-----\n");
            let encoded = BASE64_STANDARD.encode(&der);
            for chunk in encoded.as_bytes().chunks(64) {
                output.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                output.push('\n');
            }
            output.push_str("-----END CERTIFICATE-----\n");
            found += 1;
            in_certificate = false;
            body.clear();
            continue;
        }
        if in_certificate {
            body.push_str(line);
        }
    }

    if in_certificate {
        return Err(HaError::Crypto(
            "unterminated PEM certificate block".to_string(),
        ));
    }
    if found == 0 {
        return Err(HaError::Crypto(
            "no CERTIFICATE PEM block found".to_string(),
        ));
    }
    Ok(output)
}

fn pem_begin_label(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("-----BEGIN ")?;
    let label = rest.strip_suffix("-----")?;
    Some(label)
}

/// Computes the prefixed BLAKE3 fingerprint of a PEM certificate's DER body.
pub fn leaf_fingerprint(pem: &str) -> Result<String, HaError> {
    let der = pem_der(pem)?;
    Ok(blake3_prefixed(&der))
}

/// Extracts the DER body of the first certificate in a PEM document.
pub fn pem_der(pem: &str) -> Result<Vec<u8>, HaError> {
    // A private-key block must be rejected even if the caller bypassed
    // `CertificateMaterial::read`.
    for line in pem.lines() {
        if let Some(label) = pem_begin_label(line.trim())
            && label != "CERTIFICATE"
        {
            return Err(HaError::Crypto(format!(
                "refusing PEM block '{label}' in public certificate material"
            )));
        }
    }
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
    assert_public_certificate_material(certificates)?;
    assert_public_state_json(&state_json)?;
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
    if !matches!(
        manifest.phase,
        DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS | DISTRIBUTION_PHASE_ENCRYPTED_KEY
    ) {
        return Err(HaError::Validation {
            field: "state_distribution.phase".to_string(),
            reason: format!(
                "unsupported distribution phase {}; this build implements phases {DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS} and {DISTRIBUTION_PHASE_ENCRYPTED_KEY}",
                manifest.phase
            ),
        });
    }
    if manifest.phase == DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS {
        if manifest.envelope_id.is_some() || manifest.envelope_hash.is_some() {
            return Err(HaError::Validation {
                field: "state_distribution.envelope_id".to_string(),
                reason: "phase 1 must not carry an encrypted-key envelope".to_string(),
            });
        }
    } else if manifest
        .envelope_id
        .as_deref()
        .unwrap_or_default()
        .is_empty()
        || manifest
            .envelope_hash
            .as_deref()
            .unwrap_or_default()
            .is_empty()
    {
        return Err(HaError::Validation {
            field: "state_distribution.envelope_id".to_string(),
            reason: "phase 2 requires both envelope_id and envelope_hash".to_string(),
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
    fn combined_certificate_and_private_key_file_never_leaks_the_key() {
        let dir = temp_dir("combined");
        let certs = generate_ha_certs(&dir, true, false).unwrap();
        let cert_pem = certs.master_cert_pem.clone().expect("master cert PEM");
        let key_pem = certs.master_key_pem.clone().expect("master key PEM");
        assert!(key_pem.contains("PRIVATE KEY"));

        let combined = dir.join("combined.pem");
        std::fs::write(&combined, format!("{cert_pem}\n{key_pem}\n")).unwrap();
        let error = CertificateMaterial::read(Some(&combined), None, None, &[])
            .expect_err("a combined cert+key file must be refused before queueing");
        assert!(
            error.to_string().contains("private key"),
            "the error must name the private-key block: {error}"
        );

        // A certificate-only file still extracts exactly the public blocks.
        let cert_only = dir.join("cert-only.pem");
        std::fs::write(&cert_only, format!("prose before\n{cert_pem}\n")).unwrap();
        let material = CertificateMaterial::read(Some(&cert_only), None, None, &[]).unwrap();
        assert!(!material.master_leaf_pem.contains("PRIVATE KEY"));
        assert_eq!(
            normalize_fingerprint(&material.leaf_fingerprint).unwrap(),
            normalize_fingerprint(certs.master_fingerprint.as_deref().unwrap()).unwrap()
        );
        assert_public_certificate_material(&material).unwrap();

        let key_only = dir.join("key-only.pem");
        std::fs::write(&key_only, key_pem).unwrap();
        assert!(
            CertificateMaterial::read(Some(&key_only), None, None, &[]).is_err(),
            "a key-only file must be refused, not distributed"
        );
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
            envelope_hash: None,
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
