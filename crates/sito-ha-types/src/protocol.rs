//! High Availability (HA) replication protocol message definitions.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashMap;

use crate::error::HaError;

pub use crate::distribution::{
    CAPABILITY_STATE_DISTRIBUTION, EncryptedKeyEnvelope, StateDistributionManifest,
    StateDistributionPayload,
};

/// Current HA wire/state protocol version.
///
/// Version 2 is intentionally incompatible with v1: peers must negotiate it in
/// `Hello`, every signed push carries it, and persisted state files are tagged
/// with it. A v1 peer (or a v1 state file) is rejected with an actionable
/// `protocol_mismatch` reason instead of being interpreted with v2 semantics.
pub const PROTOCOL_VERSION: u32 = 2;

/// True when an optional Hello hash should be omitted from the wire.
#[allow(clippy::ref_option)] // serde's skip_serializing_if always passes &T
fn is_absent_hash(value: &Option<String>) -> bool {
    value
        .as_deref()
        .is_none_or(|hash| hash.trim().eq_ignore_ascii_case("none"))
}

/// Deserializes `Hello.have_bundle_hash`, normalizing and validating it.
fn deserialize_have_bundle_hash<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    match value {
        None => Ok(None),
        Some(value) => {
            crate::hash::normalize_optional_hash(&value).map_err(serde::de::Error::custom)
        }
    }
}

/// Serializes `Hello.have_bundle_hash` in canonical form.
#[allow(clippy::ref_option)] // serde's serialize_with always passes &T
fn serialize_have_bundle_hash<S>(value: &Option<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        None => serializer.serialize_none(),
        Some(value) => serializer.serialize_str(
            &crate::hash::normalize_blake3_hash(value).map_err(serde::ser::Error::custom)?,
        ),
    }
}

/// Structured reason a slave rejected a pushed bundle.
///
/// A same-version payload-hash mismatch (`same_version_fork`) means the master
/// and slave disagree about the content of the same configuration version:
/// that is a fork, not a replay, and both sides must latch divergence until an
/// explicit higher-term promotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckConflict {
    /// The master's bundle term is older than the slave's applied term.
    StaleTerm,
    /// The master's bundle version is not above the slave's applied version.
    StaleVersion,
    /// Same term and version but different signed payload: the cluster forked.
    SameVersionFork,
}

/// High-level protocol messages exchanged over the WebSocket replication channel.
// Wire messages are short-lived and deserialized at the session boundary;
// boxing the distribution manifest would complicate every match site for no
// runtime benefit in this control plane.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum HaMessage {
    /// Slave announces presence and local synchronized version after TLS handshake.
    #[serde(rename = "hello")]
    Hello {
        instance: String,
        have_version: u64,
        /// Cluster epoch/term of the sender's last applied configuration.
        /// Missing on older peers, which are treated as term 0.
        #[serde(default)]
        have_term: u64,
        #[serde(default)]
        capabilities: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
        /// Node role ("slave" for replicas). Optional for backwards compatibility.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        /// HA protocol version of the sender. Missing on v1 peers, which are
        /// treated as protocol version 1 and rejected by a v2 master.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol_version: Option<u32>,
        /// BLAKE3 hash of the slave's applied signed configuration payload.
        ///
        /// Additive and optional (ADR-0010): older v2 peers omit it, which is
        /// treated as unknown. A present value is normalized to 64 lowercase
        /// hex characters (`blake3:` prefix accepted and stripped); `"none"`
        /// means "no published bundle" and normalizes to an absent field. A
        /// malformed present value is rejected instead of silently treated as
        /// unknown.
        #[serde(
            default,
            skip_serializing_if = "is_absent_hash",
            deserialize_with = "deserialize_have_bundle_hash",
            serialize_with = "serialize_have_bundle_hash"
        )]
        have_bundle_hash: Option<String>,
    },

    /// Master pushes a signed configuration state bundle to connected slave(s).
    #[serde(rename = "config_push")]
    ConfigPush {
        version: u64,
        /// HA protocol version of the pushing master.
        ///
        /// Missing on v1 masters, which deserialize as `0` and are rejected by
        /// a v2 slave with an actionable `protocol_mismatch` reason.
        #[serde(default)]
        protocol_version: u32,
        /// Cluster epoch/term bound to the signed bundle. Missing on older
        /// masters, which are treated as term 0.
        #[serde(default)]
        term: u64,
        hash_blake3: String,
        signature_ed25519: String,
        payload_b64: String,
        payload_hash_blake3: String,
    },

    /// Slave acknowledges success or failure of applying a received configuration push.
    #[serde(rename = "ack")]
    Ack {
        version: u64,
        /// Cluster epoch/term of the acknowledged configuration.
        #[serde(default)]
        term: u64,
        applied: bool,
        /// Structured rejection reason. Older peers omit it, in which case
        /// only `error` is available.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conflict: Option<AckConflict>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },

    /// Periodic health and traffic statistics report from slave to master
    /// (every `stats_interval_secs`).
    ///
    /// Every value is scoped to the reporting window: `window_s` is the actual
    /// length of that window and the counters are deltas since the previous
    /// report, never lifetime totals.
    #[serde(rename = "stats_report")]
    StatsReport {
        /// Actual length of the reporting window in seconds.
        window_s: u64,
        /// Queries observed in the window.
        queries: u64,
        /// Queries blocked in the window.
        blocked: u64,
        /// Per-upstream measurements observed in the window.
        #[serde(default)]
        upstreams: HashMap<String, UpstreamReport>,
    },

    /// Heartbeat ping sent every 15s.
    #[serde(rename = "ping")]
    Ping { ts: u64 },

    /// Heartbeat response to ping.
    #[serde(rename = "pong")]
    Pong { ts: u64 },

    /// Candidate requests the current public state/certificate distribution.
    ///
    /// Additive and optional (ADR-0010 update): a peer that does not advertise
    /// [`CAPABILITY_STATE_DISTRIBUTION`] never sends or answers this frame.
    #[serde(rename = "state_distribution_request")]
    StateDistributionRequest {
        /// Requesting node's stable `ha.promotion.node_id`.
        node_id: String,
        /// Term of the requester's applied/published baseline.
        have_term: u64,
        /// Version of the requester's applied/published baseline.
        have_version: u64,
        /// Last accepted distribution id, if any (idempotent catch-up).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        distribution_id: Option<String>,
    },

    /// Master sends a signed public state/certificate distribution.
    #[serde(rename = "state_distribution")]
    StateDistribution {
        /// Signed manifest binding every payload hash.
        manifest: StateDistributionManifest,
        /// Base64 of the canonical serialized [`StateDistributionPayload`].
        payload_b64: String,
        /// Phase-2 encrypted signing-key envelope; `None` in phase 1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope: Option<Box<EncryptedKeyEnvelope>>,
    },

    /// Candidate acknowledges verification/install of a distribution.
    #[serde(rename = "state_distribution_ack")]
    StateDistributionAck {
        distribution_id: String,
        /// True when the payload was verified and installed (or already
        /// installed idempotently).
        applied: bool,
        /// True when the payload was verified and staged for a later install.
        pending: bool,
        /// Stable rejection reason; never contains payload material.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl HaMessage {
    /// Serializes message to JSON string.
    pub fn to_json(&self) -> Result<String, HaError> {
        serde_json::to_string(self)
            .map_err(|e| HaError::Serialization(format!("Failed to serialize HA message: {e}")))
    }

    /// Deserializes message from JSON string.
    pub fn from_json(s: &str) -> Result<Self, HaError> {
        serde_json::from_str(s)
            .map_err(|e| HaError::Protocol(format!("Failed to parse HA message: {e}")))
    }
}

/// Upstream health metrics included in periodic stats reports.
///
/// Both values are scoped to the report window: `rtt_ms` is the mean RTT of
/// the samples observed in the window (`0.0` when the window had none) and
/// `errors` is the number of errors observed in the window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpstreamReport {
    pub rtt_ms: f64,
    pub errors: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_message_serialization_roundtrip() {
        let hello = HaMessage::Hello {
            instance: "slave-pi".to_string(),
            have_version: 41,
            have_term: 3,
            capabilities: vec!["stats-v1".to_string()],
            token: None,
            role: Some("slave".to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            have_bundle_hash: None,
        };
        let json = hello.to_json().unwrap();
        assert!(json.contains("\"type\":\"hello\""));
        assert!(json.contains("\"instance\":\"slave-pi\""));
        assert!(json.contains("\"have_version\":41"));
        assert!(json.contains("\"have_term\":3"));

        let deserialized = HaMessage::from_json(&json).unwrap();
        assert_eq!(hello, deserialized);

        // Older v1 peers omit the new fields: they must deserialize as term 0
        // and carry no protocol version, which a v2 master treats as v1.
        let legacy_hello =
            HaMessage::from_json(r#"{"type":"hello","instance":"legacy","have_version":7}"#)
                .unwrap();
        assert!(matches!(
            legacy_hello,
            HaMessage::Hello {
                have_term: 0,
                have_version: 7,
                protocol_version: None,
                ..
            }
        ));

        let push = HaMessage::ConfigPush {
            version: 42,
            protocol_version: PROTOCOL_VERSION,
            term: 3,
            hash_blake3: "hash1".to_string(),
            signature_ed25519: "sig1".to_string(),
            payload_b64: "payload1".to_string(),
            payload_hash_blake3: "hash1".to_string(),
        };
        let push_json = push.to_json().unwrap();
        assert!(push_json.contains("\"type\":\"config_push\""));
        assert!(push_json.contains("\"protocol_version\":2"));
        assert_eq!(push, HaMessage::from_json(&push_json).unwrap());

        // A v1 push has no protocol version: it deserializes as 0 so the
        // slave can name the version in its rejection instead of failing to
        // parse the frame.
        let legacy_push = HaMessage::from_json(
            r#"{"type":"config_push","version":42,"term":3,"hash_blake3":"h","signature_ed25519":"s","payload_b64":"p","payload_hash_blake3":"h"}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy_push,
            HaMessage::ConfigPush {
                protocol_version: 0,
                ..
            }
        ));

        let ack = HaMessage::Ack {
            version: 42,
            term: 3,
            applied: true,
            conflict: None,
            error: None,
        };
        let ack_json = ack.to_json().unwrap();
        assert!(ack_json.contains("\"type\":\"ack\""));
        assert_eq!(ack, HaMessage::from_json(&ack_json).unwrap());

        let mut upstreams = HashMap::new();
        upstreams.insert(
            "tls://a".to_string(),
            UpstreamReport {
                rtt_ms: 8.2,
                errors: 0,
            },
        );
        let stats = HaMessage::StatsReport {
            window_s: 30,
            queries: 81234,
            blocked: 12044,
            upstreams,
        };
        let stats_json = stats.to_json().unwrap();
        assert!(stats_json.contains("\"type\":\"stats_report\""));
        assert_eq!(stats, HaMessage::from_json(&stats_json).unwrap());

        let ping = HaMessage::Ping { ts: 1_690_000_000 };
        let pong = HaMessage::Pong { ts: 1_690_000_000 };
        assert_eq!(
            ping,
            HaMessage::from_json(&ping.to_json().unwrap()).unwrap()
        );
        assert_eq!(
            pong,
            HaMessage::from_json(&pong.to_json().unwrap()).unwrap()
        );

        let request = HaMessage::StateDistributionRequest {
            node_id: "node-b".to_string(),
            have_term: 3,
            have_version: 7,
            distribution_id: None,
        };
        assert_eq!(
            request,
            HaMessage::from_json(&request.to_json().unwrap()).unwrap()
        );
        let ack = HaMessage::StateDistributionAck {
            distribution_id: "d-1".to_string(),
            applied: true,
            pending: false,
            reason: None,
        };
        assert_eq!(ack, HaMessage::from_json(&ack.to_json().unwrap()).unwrap());
    }

    #[test]
    fn state_distribution_frame_roundtrips() {
        use crate::distribution::{
            DISTRIBUTION_PHASE_PUBLIC_ARTIFACTS, DISTRIBUTION_SCHEMA, StateDistributionManifest,
        };

        let manifest = StateDistributionManifest {
            schema: DISTRIBUTION_SCHEMA,
            distribution_id: "d-1".to_string(),
            cluster_id: "home-dns".to_string(),
            node_id: "node-b".to_string(),
            term: 3,
            version: 7,
            bundle_hash: "ab".repeat(32),
            state_hash: "cd".repeat(32),
            published_version: 7,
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
        };
        let frame = HaMessage::StateDistribution {
            manifest,
            payload_b64: "cGF5bG9hZA==".to_string(),
            envelope: None,
        };
        let json = frame.to_json().unwrap();
        assert!(json.contains("\"type\":\"state_distribution\""));
        assert_eq!(frame, HaMessage::from_json(&json).unwrap());
    }

    fn hello_json(have_bundle_hash: &str) -> String {
        format!(
            r#"{{"type":"hello","instance":"slave-pi","have_version":41,"have_term":3,"capabilities":[],"role":"slave","protocol_version":2,"have_bundle_hash":{have_bundle_hash}}}"#
        )
    }

    #[test]
    fn hello_bundle_hash_is_optional_and_normalized() {
        let bare = "ab".repeat(32);

        // Older v2 peers omit the field: unknown, not an error.
        let legacy =
            HaMessage::from_json(r#"{"type":"hello","instance":"old","have_version":7}"#).unwrap();
        assert!(matches!(
            legacy,
            HaMessage::Hello {
                have_bundle_hash: None,
                ..
            }
        ));

        // A prefixed/uppercase value normalizes to bare lowercase hex.
        let parsed =
            HaMessage::from_json(&hello_json(&format!("\"blake3:{}\"", bare.to_uppercase())))
                .unwrap();
        assert!(matches!(
            parsed,
            HaMessage::Hello {
                have_bundle_hash: Some(ref hash),
                ..
            } if hash == &bare
        ));

        // `"none"` means "no published bundle", represented as absent.
        let none = HaMessage::from_json(&hello_json("\"none\"")).unwrap();
        assert!(matches!(
            none,
            HaMessage::Hello {
                have_bundle_hash: None,
                ..
            }
        ));

        // A present malformed hash is rejected rather than treated as unknown.
        assert!(HaMessage::from_json(&hello_json("\"not-a-hash\"")).is_err());
        assert!(HaMessage::from_json(&hello_json("\"\"")).is_err());

        // Serialization normalizes and omits absent/`none` values.
        let hello = HaMessage::Hello {
            instance: "slave-pi".to_string(),
            have_version: 41,
            have_term: 3,
            capabilities: Vec::new(),
            token: None,
            role: Some("slave".to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            have_bundle_hash: Some(bare.clone()),
        };
        let json = hello.to_json().unwrap();
        assert!(json.contains(&format!("\"have_bundle_hash\":\"{bare}\"")));
        assert_eq!(hello, HaMessage::from_json(&json).unwrap());

        // A local prefixed/uppercase value is normalized before it reaches the
        // wire, even though the in-memory value keeps its original spelling.
        let prefixed = HaMessage::Hello {
            instance: "slave-pi".to_string(),
            have_version: 41,
            have_term: 3,
            capabilities: Vec::new(),
            token: None,
            role: Some("slave".to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            have_bundle_hash: Some(format!("blake3:{}", bare.to_uppercase())),
        };
        assert!(
            prefixed
                .to_json()
                .unwrap()
                .contains(&format!("\"have_bundle_hash\":\"{bare}\""))
        );

        let absent = HaMessage::Hello {
            instance: "slave-pi".to_string(),
            have_version: 41,
            have_term: 3,
            capabilities: Vec::new(),
            token: None,
            role: Some("slave".to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            have_bundle_hash: Some("none".to_string()),
        };
        assert!(!absent.to_json().unwrap().contains("have_bundle_hash"));

        let malformed = HaMessage::Hello {
            instance: "slave-pi".to_string(),
            have_version: 41,
            have_term: 3,
            capabilities: Vec::new(),
            token: None,
            role: Some("slave".to_string()),
            protocol_version: Some(PROTOCOL_VERSION),
            have_bundle_hash: Some("abc".to_string()),
        };
        assert!(
            malformed.to_json().is_err(),
            "a malformed local hash must not reach the wire"
        );
    }
}
