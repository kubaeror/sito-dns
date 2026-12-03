//! Certificate-chain, SAN and private-key pairing checks for phase 1.

use std::path::Path;

use base64::Engine as _;
use std::sync::Arc;

use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair, RsaKeyPair,
};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::manifest::{blake3_prefixed, extract_certificates, normalize_fingerprint};

/// Decodes every `CERTIFICATE` block in a canonical public PEM document.
pub fn certificate_ders(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    if pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    let canonical = extract_certificates(pem).map_err(|error| error.to_string())?;
    let mut ders = Vec::new();
    let mut body = String::new();
    let mut inside = false;
    for line in canonical.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
            body.clear();
        } else if line == "-----END CERTIFICATE-----" {
            let der = base64::prelude::BASE64_STANDARD
                .decode(body.as_bytes())
                .map_err(|error| format!("malformed certificate body: {error}"))?;
            ders.push(der);
            inside = false;
        } else if inside {
            body.push_str(line);
        }
    }
    Ok(ders)
}

/// Returns DER bytes for a PKCS#8 key stored as PEM or raw DER.
fn private_key_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| "TLS private key is not UTF-8 PEM".to_string())?;
    if !text.contains("-----BEGIN") {
        return Ok(bytes.to_vec());
    }
    let mut body = String::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            if inside {
                return Err("nested PEM block in TLS private key".to_string());
            }
            if !line.contains("PRIVATE KEY") {
                return Err("TLS key file does not contain a private key".to_string());
            }
            inside = true;
        } else if line.starts_with("-----END ") {
            inside = false;
        } else if inside {
            body.push_str(line);
        }
    }
    if body.is_empty() {
        return Err("TLS private key PEM has no body".to_string());
    }
    base64::prelude::BASE64_STANDARD
        .decode(body)
        .map_err(|error| format!("malformed TLS private key base64: {error}"))
}

/// Verifies that the local TLS private key belongs to the distributed leaf.
pub fn verify_private_key_pairs_with_leaf(key_path: &Path, leaf_pem: &str) -> Result<(), String> {
    let raw_key = std::fs::read(key_path).map_err(|error| {
        format!(
            "cannot read TLS private key '{}': {error}",
            key_path.display()
        )
    })?;
    let key_bytes = private_key_der(&raw_key)?;
    let ders = certificate_ders(leaf_pem)?;
    let leaf = ders
        .first()
        .ok_or_else(|| "distributed certificate set has no leaf".to_string())?;
    let (_, cert) = X509Certificate::from_der(leaf)
        .map_err(|error| format!("distributed leaf certificate cannot be parsed: {error}"))?;
    let expected = cert.public_key().subject_public_key.data.as_ref();

    let mut parsed = false;
    if let Ok(key) = Ed25519KeyPair::from_pkcs8(&key_bytes) {
        parsed = true;
        if key.public_key().as_ref() == expected {
            return Ok(());
        }
    }
    let rng = ring::rand::SystemRandom::new();
    for algorithm in [
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        &ECDSA_P384_SHA384_ASN1_SIGNING,
    ] {
        if let Ok(key) = EcdsaKeyPair::from_pkcs8(algorithm, &key_bytes, &rng) {
            parsed = true;
            if key.public_key().as_ref() == expected {
                return Ok(());
            }
        }
    }
    if let Ok(key) = RsaKeyPair::from_pkcs8(&key_bytes) {
        parsed = true;
        if key.public_key().as_ref() == expected {
            return Ok(());
        }
    }

    if parsed {
        Err("local TLS private key does not match the distributed leaf certificate".to_string())
    } else {
        Err("local TLS private key is not a supported Ed25519, ECDSA or RSA PKCS#8 key".to_string())
    }
}

/// Verifies the distributed leaf chain and SAN against the distributed CA.
pub fn verify_leaf_chain_and_san(
    leaf_pem: &str,
    ca_pem: Option<&str>,
    server_name: Option<&str>,
) -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ders = certificate_ders(leaf_pem)?;
    let Some((leaf, intermediates)) = ders.split_first() else {
        return Err("distributed certificate set has no leaf".to_string());
    };
    let server_name = server_name
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| {
            "a stable replication endpoint name is required to verify the leaf SAN".to_string()
        })?;
    let server_name = ServerName::try_from(server_name.to_string())
        .map_err(|error| format!("invalid stable endpoint name '{server_name}': {error}"))?;

    let mut roots = RootCertStore::empty();
    let ca_ders = ca_pem
        .map(certificate_ders)
        .transpose()?
        .unwrap_or_default();
    for der in &ca_ders {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|error| {
                format!("distributed CA certificate is not a trust anchor: {error}")
            })?;
    }
    if roots.is_empty() {
        // A self-signed leaf is the only trust anchor available.
        roots
            .add(CertificateDer::from(leaf.clone()))
            .map_err(|error| format!("leaf certificate is not a trust anchor: {error}"))?;
    }

    let verifier = WebPkiServerVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|error| format!("cannot build a certificate verifier: {error}"))?;
    let intermediates = intermediates
        .iter()
        .cloned()
        .map(CertificateDer::from)
        .collect::<Vec<_>>();
    verifier
        .verify_server_cert(
            &CertificateDer::from(leaf.clone()),
            &intermediates,
            &server_name,
            &[],
            UnixTime::now(),
        )
        .map_err(|error| {
            format!("distributed leaf certificate chain/SAN verification failed: {error}")
        })
        .map(|_| ())
}

/// Compares the distributed witness CA with the local configured witness CA.
pub fn verify_witness_ca(
    distributed: Option<&str>,
    local_path: Option<&Path>,
) -> Result<(), String> {
    let Some(distributed) = distributed else {
        return Ok(());
    };
    let Some(local_path) = local_path else {
        // The candidate has no witness CA configured; it is not using the
        // witness's trust material and cannot validate the distributed one.
        return Ok(());
    };
    let local = std::fs::read_to_string(local_path).map_err(|error| {
        format!(
            "cannot read the local witness CA '{}': {error}",
            local_path.display()
        )
    })?;
    let distributed_ders = certificate_ders(distributed)?;
    let local_ders = certificate_ders(&local)?;
    let distributed_fp = distributed_ders
        .first()
        .map(|der| blake3_prefixed(der))
        .ok_or_else(|| "distributed witness CA has no certificate".to_string())?;
    let local_fp = local_ders
        .first()
        .map(|der| blake3_prefixed(der))
        .ok_or_else(|| "local witness CA has no certificate".to_string())?;
    let distributed_fp =
        normalize_fingerprint(&distributed_fp).map_err(|error| error.to_string())?;
    let local_fp = normalize_fingerprint(&local_fp).map_err(|error| error.to_string())?;
    if distributed_fp != local_fp {
        return Err(
            "distributed witness CA does not match the local configured witness CA".to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_ha_certs;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sito_dist_identity_{name}_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn private_key_pairing_and_chain_san_are_enforced() {
        let dir = dir("certs");
        let certs = generate_ha_certs(&dir, true, true).unwrap();
        let leaf = std::fs::read_to_string(certs.master_cert_path.as_ref().unwrap()).unwrap();
        let key = certs.master_key_path.as_ref().unwrap();
        let ca = std::fs::read_to_string(&certs.ca_cert_path).unwrap();

        verify_private_key_pairs_with_leaf(key, &leaf).unwrap();
        verify_leaf_chain_and_san(&leaf, Some(&ca), Some("localhost")).unwrap();
        assert!(verify_leaf_chain_and_san(&leaf, Some(&ca), Some("wrong.example")).is_err());

        let other_key = certs.slave_key_path.as_ref().unwrap();
        assert!(verify_private_key_pairs_with_leaf(other_key, &leaf).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
