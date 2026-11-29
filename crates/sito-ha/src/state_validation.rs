//! Shared validation for the persisted `ha_state.toml` file.
//!
//! Both the normal master restore path and the promotion store must refuse the
//! same corrupt, foreign or incompatible files. Keeping the checks here avoids
//! one loader silently accepting a state file the other rejects.

use std::path::Path;

use crate::error::HaError;
use crate::master::coordinator::PersistedMasterState;

/// Parses a persisted state file and classifies the v1/corrupt failure modes.
///
/// The file-specific callers keep their own logging; this helper only makes the
/// protocol/v1/corrupt classification identical on both loaders.
pub(crate) fn parse_persisted_state(
    data: &str,
    path: &Path,
) -> Result<PersistedMasterState, HaError> {
    serde_json::from_str(data).map_err(|error| {
        if data.contains("\"bundle\"") {
            HaError::Validation {
                field: "ha_protocol_version".to_string(),
                reason: format!(
                    "protocol_mismatch: HA state at {} is missing the protocol v{} signed identity fields (config_digest/signing_key_fingerprint); restore a current state file/backup or re-enroll every slave after an explicit version promotion",
                    path.display(),
                    crate::protocol::PROTOCOL_VERSION
                ),
            }
        } else if data.contains("\"version\"") || data.contains("\"config_toml\"") {
            HaError::Validation {
                field: "ha_protocol_version".to_string(),
                reason: format!(
                    "protocol_mismatch: HA state at {} uses the v1 format (no protocol_version/bundle wrapper); this node requires HA protocol v{}. Restore a v2 state file/backup or re-enroll every slave after an explicit version promotion",
                    path.display(),
                    crate::protocol::PROTOCOL_VERSION
                ),
            }
        } else {
            HaError::Validation {
                field: "ha_state".to_string(),
                reason: format!(
                    "corrupt HA state at {}: {error}; the file was left in place and every start keeps failing closed until you restore a matching backup over it or explicitly move it aside to re-seed. Refusing to reset the configuration sequence.",
                    path.display()
                ),
            }
        }
    })
}

/// Validates a deserialized state file against the expected node identity.
///
/// `expected_cluster`/`expected_node` are only compared when the caller knows
/// its identity. Legacy files that do not record one are accepted, matching the
/// pre-existing promotion-store behavior. `expected_pubkey` is the runtime
/// Ed25519 key; a file without a recorded key is likewise accepted as legacy.
pub(crate) fn validate_loaded_state(
    state: &PersistedMasterState,
    expected_cluster: Option<&str>,
    expected_node: Option<&str>,
    expected_pubkey: Option<&[u8; 32]>,
    path: &Path,
) -> Result<(), HaError> {
    if state.protocol_version != crate::protocol::PROTOCOL_VERSION {
        return Err(HaError::Validation {
            field: "ha_protocol_version".to_string(),
            reason: format!(
                "protocol_mismatch: HA state at {} was written by protocol v{} but this node requires v{}; restore a matching state file/backup",
                path.display(),
                state.protocol_version,
                crate::protocol::PROTOCOL_VERSION
            ),
        });
    }
    if state.bundle.protocol_version != state.protocol_version {
        return Err(HaError::Validation {
            field: "ha_protocol_version".to_string(),
            reason: format!(
                "protocol_mismatch: HA state at {} declares protocol v{} but its bundle declares v{}",
                path.display(),
                state.protocol_version,
                state.bundle.protocol_version
            ),
        });
    }
    if let Some(expected) = expected_cluster
        && state
            .cluster_id
            .as_deref()
            .is_some_and(|actual| actual != expected)
    {
        return Err(HaError::Validation {
            field: "ha_state".to_string(),
            reason: format!(
                "HA state at {} belongs to cluster '{}' but this node is configured for '{expected}'",
                path.display(),
                state.cluster_id.as_deref().unwrap_or_default()
            ),
        });
    }
    if let Some(expected) = expected_node
        && state
            .node_id
            .as_deref()
            .is_some_and(|actual| actual != expected)
    {
        return Err(HaError::Validation {
            field: "ha_state".to_string(),
            reason: format!(
                "HA state at {} belongs to node '{}' but this node is '{}'",
                path.display(),
                state.node_id.as_deref().unwrap_or_default(),
                expected
            ),
        });
    }
    if state.bundle.version == u64::MAX {
        return Err(HaError::Validation {
            field: "version".to_string(),
            reason: format!(
                "Persisted HA state at {} has version u64::MAX and can never advance; restore the state file from backup or re-seed an explicit version",
                path.display()
            ),
        });
    }
    if state.bundle.term == u64::MAX {
        return Err(HaError::Validation {
            field: "term".to_string(),
            reason: format!(
                "Persisted HA state at {} has term u64::MAX and can never advance; restore the state file from backup or re-seed an explicit term",
                path.display()
            ),
        });
    }
    if let (Some(expected), Some(recorded)) = (expected_pubkey, state.signing_key_pubkey.as_deref())
    {
        let recorded =
            crate::crypto::parse_public_key(recorded).map_err(|error| HaError::Validation {
                field: "ha_signing_key".to_string(),
                reason: format!(
                    "HA state at {} records an invalid signing key '{recorded}': {error}",
                    path.display()
                ),
            })?;
        if recorded != *expected {
            return Err(HaError::Validation {
                field: "ha_signing_key".to_string(),
                reason: format!(
                    "HA state at {} was written by signing key {}, but the loaded key is {}. ha_signing.key was lost or replaced. Restore the original key from backup, or rotate/re-enroll explicitly after an offline signing-key rotation",
                    path.display(),
                    hex::encode(recorded),
                    hex::encode(expected)
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::ConfigBundle;

    fn state() -> PersistedMasterState {
        PersistedMasterState {
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            bundle: ConfigBundle {
                protocol_version: crate::protocol::PROTOCOL_VERSION,
                version: 2,
                ..ConfigBundle::default()
            },
            signing_key_pubkey: None,
            publication_state: None,
            published_version: None,
            published_hash: None,
            pending_hash: None,
            promotion_origin: None,
            lease_holder: None,
            cluster_id: None,
            node_id: None,
            promoted_at_unix_ms: None,
            last_applied_version: None,
            last_applied_hash: None,
        }
    }

    #[test]
    fn v1_and_corrupt_state_are_rejected_with_protocol_errors() {
        let path = Path::new("/tmp/ha_state.toml");
        let v1 = parse_persisted_state(r#"{"version":2,"config_toml":"x"}"#, path).unwrap_err();
        assert!(
            matches!(v1, HaError::Validation { ref field, ref reason } if field == "ha_protocol_version" && reason.contains("v1"))
        );

        let corrupt = parse_persisted_state("not-json", path).unwrap_err();
        assert!(matches!(corrupt, HaError::Validation { ref field, .. } if field == "ha_state"));
    }

    #[test]
    fn foreign_identity_and_max_values_are_rejected() {
        let path = Path::new("/tmp/ha_state.toml");
        let mut state = state();
        state.cluster_id = Some("other".to_string());
        assert!(
            validate_loaded_state(&state, Some("home-dns"), None, None, path)
                .unwrap_err()
                .to_string()
                .contains("belongs to cluster")
        );

        let mut state = self::state();
        state.node_id = Some("node-b".to_string());
        assert!(
            validate_loaded_state(&state, None, Some("node-a"), None, path)
                .unwrap_err()
                .to_string()
                .contains("belongs to node")
        );

        let mut state = self::state();
        state.bundle.version = u64::MAX;
        assert!(
            matches!(validate_loaded_state(&state, None, None, None, path), Err(HaError::Validation { ref field, .. }) if field == "version")
        );

        let mut state = self::state();
        state.bundle.term = u64::MAX;
        assert!(
            matches!(validate_loaded_state(&state, None, None, None, path), Err(HaError::Validation { ref field, .. }) if field == "term")
        );
    }
}
