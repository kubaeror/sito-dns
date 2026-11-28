//! Phase-2 encrypted signing-key envelope (age/X25519).
//!
//! The master encrypts the PKCS#8 bytes of `ha_signing.key` to the candidate's
//! operator-provisioned age recipient. The ciphertext is the only form that is
//! staged, written to `ha_distribution.pending.json`, carried on the wire or
//! logged. The candidate decrypts in memory, zeroizes the plaintext buffer and
//! writes only the final `ha_signing.key` with mode `0600`.

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::str::FromStr as _;

use age::x25519::{Identity, Recipient};
use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use sito_ha_types::distribution::{ENCRYPTED_KEY_ENVELOPE_SCHEMA, EncryptedKeyEnvelope};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::Ed25519SigningKey;

use super::DistributionError;
use super::manifest::normalize_fingerprint;

/// Marker used in errors instead of any key material.
const REDACTED: &str = "<redacted>";

/// Binding fields copied into the encrypted contents.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopeBinding<'a> {
    /// Distribution id.
    pub distribution_id: &'a str,
    /// Cluster id.
    pub cluster_id: &'a str,
    /// Target node id.
    pub node_id: &'a str,
    /// Cluster term.
    pub term: u64,
    /// Active configuration version.
    pub version: u64,
    /// Signed-payload hash of the distributed bundle.
    pub bundle_hash: &'a str,
    /// Public fingerprint of the signing key.
    pub key_fingerprint: &'a str,
}

/// Plaintext carried inside the age ciphertext.
#[derive(Serialize, Deserialize)]
struct EnvelopeContents {
    schema: u32,
    envelope_id: String,
    distribution_id: String,
    cluster_id: String,
    node_id: String,
    term: u64,
    version: u64,
    bundle_hash: String,
    key_fingerprint: String,
    signing_key_pkcs8_b64: String,
}

impl Drop for EnvelopeContents {
    fn drop(&mut self) {
        self.signing_key_pkcs8_b64.zeroize();
    }
}

/// A decrypted, verified signing key.
pub struct UnwrappedSigningKey {
    /// Parsed key (owns its PKCS#8 bytes).
    pub key: Ed25519SigningKey,
    /// Bare lowercase hex fingerprint of the public key.
    pub fingerprint: String,
    /// The identity's public recipient.
    pub recipient: String,
}

impl std::fmt::Debug for UnwrappedSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrappedSigningKey")
            .field("fingerprint", &self.fingerprint)
            .field("recipient", &self.recipient)
            .field("key", &REDACTED)
            .finish()
    }
}

/// Returns the canonical string of a valid age recipient.
pub fn normalize_recipient(value: &str) -> Result<String, DistributionError> {
    let trimmed = value.trim();
    let recipient = Recipient::from_str(trimmed).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            "distribution_recipient is not a valid age/X25519 recipient",
        )
    })?;
    Ok(recipient.to_string())
}

/// Whether `value` parses as an age recipient.
#[must_use]
pub fn is_valid_recipient(value: &str) -> bool {
    Recipient::from_str(value.trim()).is_ok()
}

/// Parses an age identity file body, skipping `age-keygen` header comments and
/// blank lines. Returns the first identity.
fn parse_identity_text(text: &str) -> Result<Identity, DistributionError> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or_else(|| {
            DistributionError::new(
                "state_distribution_key_unavailable",
                "distribution identity file contains no identity",
            )
        })?;
    Identity::from_str(line).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            "distribution identity file does not contain a valid age/X25519 identity",
        )
    })
}

/// Returns the recipient derived from an age identity string.
pub fn recipient_for_identity(identity: &str) -> Result<String, DistributionError> {
    Ok(parse_identity_text(identity)?.to_public().to_string())
}

/// Reads a candidate identity file, enforcing an owner-only mode on Unix.
pub fn read_identity_file(path: &Path) -> Result<Zeroizing<String>, DistributionError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            format!(
                "cannot read the distribution identity file '{}': {error}",
                path.display()
            ),
        )
    })?;
    if !metadata.is_file() {
        return Err(DistributionError::new(
            "state_distribution_key_unavailable",
            format!(
                "distribution identity '{}' is not a regular file",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(DistributionError::new(
                "state_distribution_key_unavailable",
                format!(
                    "distribution identity '{}' has mode {mode:o}; it must be 0600 (or stricter)",
                    path.display()
                ),
            ));
        }
    }
    let bytes = std::fs::read(path).map_err(|error| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            format!(
                "cannot read the distribution identity file '{}': {error}",
                path.display()
            ),
        )
    })?;
    let text = String::from_utf8(bytes).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            "distribution identity file is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(text))
}

/// Encrypts `key` to `recipient` and returns the signed-manifest-bound envelope.
pub fn seal_signing_key(
    key: &Ed25519SigningKey,
    recipient: &str,
    binding: EnvelopeBinding<'_>,
    envelope_id: String,
    created_unix_ms: i64,
    ttl_ms: i64,
) -> Result<EncryptedKeyEnvelope, DistributionError> {
    let recipient = Recipient::from_str(recipient.trim()).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unavailable",
            "distribution_recipient is not a valid age/X25519 recipient",
        )
    })?;
    let envelope_id_for_contents = envelope_id.clone();
    let mut contents = EnvelopeContents {
        schema: ENCRYPTED_KEY_ENVELOPE_SCHEMA,
        envelope_id: envelope_id_for_contents,
        distribution_id: binding.distribution_id.to_string(),
        cluster_id: binding.cluster_id.to_string(),
        node_id: binding.node_id.to_string(),
        term: binding.term,
        version: binding.version,
        bundle_hash: binding.bundle_hash.to_string(),
        key_fingerprint: binding.key_fingerprint.to_string(),
        signing_key_pkcs8_b64: BASE64_STANDARD.encode(key.pkcs8_bytes()),
    };
    let plaintext = Zeroizing::new(serde_json::to_vec(&contents).map_err(|error| {
        DistributionError::new(
            "state_distribution_invalid_payload",
            format!("cannot serialize the encrypted key contents: {error}"),
        )
    })?);
    contents.signing_key_pkcs8_b64.zeroize();

    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|error| {
                DistributionError::new(
                    "state_distribution_key_unavailable",
                    format!("cannot initialize the age encryptor: {error}"),
                )
            })?;
    let mut ciphertext = Vec::new();
    {
        let mut writer = encryptor.wrap_output(&mut ciphertext).map_err(|error| {
            DistributionError::new(
                "state_distribution_key_unavailable",
                format!("cannot write the age envelope: {error}"),
            )
        })?;
        writer.write_all(&plaintext).map_err(|error| {
            DistributionError::new(
                "state_distribution_key_unavailable",
                format!("cannot encrypt the signing key: {error}"),
            )
        })?;
        writer.finish().map_err(|error| {
            DistributionError::new(
                "state_distribution_key_unavailable",
                format!("cannot finalize the age envelope: {error}"),
            )
        })?;
    }

    Ok(EncryptedKeyEnvelope {
        schema: ENCRYPTED_KEY_ENVELOPE_SCHEMA,
        envelope_id,
        distribution_id: binding.distribution_id.to_string(),
        cluster_id: binding.cluster_id.to_string(),
        node_id: binding.node_id.to_string(),
        term: binding.term,
        version: binding.version,
        bundle_hash: binding.bundle_hash.to_string(),
        key_fingerprint: binding.key_fingerprint.to_string(),
        recipient: recipient.to_string(),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
        created_unix_ms,
        expires_unix_ms: created_unix_ms.saturating_add(ttl_ms),
    })
}

/// Decrypts and verifies an envelope against this candidate's identity.
///
/// Fails closed for a missing/wrong/revoked key, tampering, or any binding
/// mismatch. Never returns or logs plaintext key material on error.
pub fn unwrap_signing_key(
    envelope: &EncryptedKeyEnvelope,
    identity_file: &Path,
    revoked_recipients: &[String],
    now_unix_ms: i64,
) -> Result<UnwrappedSigningKey, DistributionError> {
    if envelope.schema != ENCRYPTED_KEY_ENVELOPE_SCHEMA {
        return Err(DistributionError::new(
            "state_distribution_phase_unsupported",
            format!(
                "unsupported encrypted-key envelope schema {}",
                envelope.schema
            ),
        ));
    }
    if envelope.expires_unix_ms <= now_unix_ms {
        return Err(DistributionError::new(
            "state_distribution_expired",
            "encrypted-key envelope has expired",
        ));
    }
    if envelope.expires_unix_ms <= envelope.created_unix_ms {
        return Err(DistributionError::new(
            "state_distribution_envelope_binding_mismatch",
            "encrypted-key envelope expires before it was created",
        ));
    }

    let identity = read_identity_file(identity_file)?;
    let identity = parse_identity_text(identity.trim())?;
    let own_recipient = identity.to_public().to_string();
    if revoked_recipients
        .iter()
        .any(|revoked| revoked.trim() == own_recipient)
    {
        return Err(DistributionError::new(
            "state_distribution_key_revoked",
            "this candidate's distribution recipient is revoked; provision a new key pair",
        ));
    }
    let envelope_recipient = normalize_recipient(&envelope.recipient)?;
    if envelope_recipient != own_recipient {
        return Err(DistributionError::new(
            "state_distribution_key_recipient_mismatch",
            "the envelope is addressed to a different recipient than this candidate's identity",
        ));
    }

    let ciphertext = BASE64_STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|_| {
            DistributionError::new(
                "state_distribution_key_unwrap_failed",
                "encrypted-key envelope is not valid base64",
            )
        })?;
    let decryptor = age::Decryptor::new_buffered(ciphertext.as_slice()).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unwrap_failed",
            "encrypted-key envelope is not a valid age file",
        )
    })?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| {
            DistributionError::new(
                "state_distribution_key_unwrap_failed",
                "the envelope could not be decrypted with this candidate identity (wrong or revoked key)",
            )
        })?;
    let mut plaintext = Zeroizing::new(Vec::new());
    reader.read_to_end(&mut plaintext).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unwrap_failed",
            "the decrypted envelope is truncated or corrupt",
        )
    })?;
    let contents: EnvelopeContents = serde_json::from_slice(&plaintext).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_unwrap_failed",
            "the decrypted envelope contents are not valid",
        )
    })?;

    if contents.schema != ENCRYPTED_KEY_ENVELOPE_SCHEMA
        || contents.envelope_id != envelope.envelope_id
        || contents.distribution_id != envelope.distribution_id
        || contents.cluster_id != envelope.cluster_id
        || contents.node_id != envelope.node_id
        || contents.term != envelope.term
        || contents.version != envelope.version
        || !fingerprints_equal(&contents.bundle_hash, &envelope.bundle_hash)?
        || !fingerprints_equal(&contents.key_fingerprint, &envelope.key_fingerprint)?
    {
        return Err(DistributionError::new(
            "state_distribution_envelope_binding_mismatch",
            "the decrypted envelope does not match the signed envelope metadata",
        ));
    }

    let pkcs8 = Zeroizing::new(
        BASE64_STANDARD
            .decode(contents.signing_key_pkcs8_b64.trim())
            .map_err(|_| {
                DistributionError::new(
                    "state_distribution_key_invalid",
                    "the decrypted signing key is not valid base64",
                )
            })?,
    );
    let key = Ed25519SigningKey::from_pkcs8(&pkcs8).map_err(|_| {
        DistributionError::new(
            "state_distribution_key_invalid",
            "the decrypted bytes are not a valid Ed25519 PKCS#8 key",
        )
    })?;
    let fingerprint = normalize_fingerprint(&crate::bundle::signing_key_fingerprint(
        &key.public_key(),
    ))
    .map_err(|error| DistributionError::new("state_distribution_key_invalid", error.to_string()))?;
    if !fingerprints_equal(&fingerprint, &contents.key_fingerprint)? {
        return Err(DistributionError::new(
            "state_distribution_key_invalid",
            "the decrypted signing key does not match the envelope fingerprint",
        ));
    }
    Ok(UnwrappedSigningKey {
        key,
        fingerprint,
        recipient: own_recipient,
    })
}

fn fingerprints_equal(left: &str, right: &str) -> Result<bool, DistributionError> {
    let left = normalize_fingerprint(left).map_err(|error| {
        DistributionError::new(
            "state_distribution_envelope_binding_mismatch",
            error.to_string(),
        )
    })?;
    let right = normalize_fingerprint(right).map_err(|error| {
        DistributionError::new(
            "state_distribution_envelope_binding_mismatch",
            error.to_string(),
        )
    })?;
    Ok(left == right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_keygen_header_comments_are_ignored() {
        use age::secrecy::ExposeSecret as _;

        let identity = Identity::generate();
        let text = format!(
            "# created: 2026-11-28T12:00:00Z\n# public key: {}\n{}\n",
            identity.to_public(),
            identity.to_string().expose_secret()
        );
        let parsed = parse_identity_text(&text).unwrap();
        assert_eq!(
            parsed.to_public().to_string(),
            identity.to_public().to_string()
        );
    }

    #[test]
    fn seal_and_unwrap_roundtrip_never_exposes_the_key() {
        use age::secrecy::ExposeSecret as _;

        let key = Ed25519SigningKey::generate().unwrap();
        let identity = Identity::generate();
        let recipient = identity.to_public().to_string();
        let envelope = seal_signing_key(
            &key,
            &recipient,
            EnvelopeBinding {
                distribution_id: "d-1",
                cluster_id: "c",
                node_id: "n",
                term: 1,
                version: 2,
                bundle_hash: &"ab".repeat(32),
                key_fingerprint: &crate::bundle::signing_key_fingerprint(&key.public_key()),
            },
            "e-1".to_string(),
            chrono::Utc::now().timestamp_millis(),
            60_000,
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!(
            "sito_dist_envelope_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let identity_path = dir.join("identity");
        #[cfg(unix)]
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&identity_path)
                .unwrap();
            file.write_all(identity.to_string().expose_secret().as_bytes())
                .unwrap();
        }
        let unwrapped = unwrap_signing_key(
            &envelope,
            &identity_path,
            &[],
            chrono::Utc::now().timestamp_millis(),
        )
        .unwrap();
        assert_eq!(unwrapped.key.public_key(), key.public_key());
        assert!(!envelope.ciphertext_b64.contains("PRIVATE"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
