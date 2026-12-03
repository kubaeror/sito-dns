//! Configuration bundle construction, secret masking, signing, and unpack verification.

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use sito_core::config::Config;
use std::collections::HashMap;

use crate::crypto::{Ed25519SigningKey, verify_ed25519_signature};
use crate::error::HaError;
use crate::protocol::{HaMessage, PROTOCOL_VERSION};

pub use sito_ha_types::bundle::{AppliedWatermark, ConfigBundle, FilterListMetadata};

/// Builds a sanitized TOML string from a master configuration TOML string.
///
/// Strips out:
/// - The entire `[ha]` section
/// - `server.instance_name` (so slaves preserve their own local instance names)
/// - Secret material: legacy `[auth]` verifiers, RouterOS credentials and
///   per-client shared secrets (path-valued fields such as `tls.key` are kept;
///   they are node-local paths, not secret material)
/// - Sets `server.role = "slave"` in the replicable configuration.
pub fn sanitize_config_for_bundle(master_toml: &str) -> Result<String, HaError> {
    let mut table: toml::Table = toml::from_str(master_toml).map_err(|e| HaError::Validation {
        field: "config_toml".to_string(),
        reason: format!("Failed to parse master TOML for sanitization: {e}"),
    })?;

    // 1. Remove [ha] section
    table.remove("ha");

    // 2. In [server], set role to "slave" and remove instance_name
    if let Some(toml::Value::Table(server_table)) = table.get_mut("server") {
        server_table.remove("instance_name");
        server_table.insert("role".to_string(), toml::Value::String("slave".to_string()));
    }

    // 3. Mask genuine secret material only. Path-valued fields (`tls.key`,
    // `web.key`, `web.cert`) are NOT masked: replacing a path with
    // `${SECRET:...}` makes the slave fail substitution and permanently
    // rejects every push (slaves keep their own node-local TLS files).
    //
    // `[auth]` in the current schema only carries session/token policy
    // (optionally `users.toml`); legacy `admin_password_hash`/`tokens` values
    // are secret material and are stripped outright rather than replaced by a
    // placeholder the slave cannot resolve.
    if let Some(toml::Value::Table(auth_table)) = table.get_mut("auth") {
        auth_table.remove("admin_password_hash");
        auth_table.remove("tokens");
    }

    // 4. Strip integration secrets: these are provisioned per node (or
    // supplied via `${SECRET:...}` for the fields that support it) and must
    // never travel inside the replicated configuration.
    if let Some(toml::Value::Table(integrations_table)) = table.get_mut("integrations")
        && let Some(toml::Value::Table(mikrotik)) = integrations_table.get_mut("mikrotik")
    {
        mikrotik.remove("token");
        mikrotik.remove("password");
    }

    // 5. Strip per-client shared secrets (DoH path / DoT SNI identity). A
    // table cannot be replaced by a `${SECRET:...}` string placeholder without
    // breaking TOML, so slaves keep their local copy (see
    // `merge_local_replication_config`) and master-added secrets must be
    // provisioned per node.
    if let Some(toml::Value::Table(clients_table)) = table.get_mut("clients") {
        clients_table.remove("client_id_secrets");
    }

    toml::to_string_pretty(&table).map_err(|e| HaError::Serialization(e.to_string()))
}

/// Builds the replicable [`ConfigBundle`] for a master configuration.
///
/// This is the single construction path shared by master startup (initial
/// publish/reconciliation) and the REST publish path, so both produce the same
/// wire shape:
/// - the raw TOML is sanitized with [`sanitize_config_for_bundle`];
/// - an empty sanitized document is rejected rather than broadcast;
/// - structured `clients.client_id_secrets` are stripped;
/// - filter list metadata, custom rules, rewrites and clients are copied from
///   the effective configuration;
/// - the final bundle JSON is scanned for `known_secrets`, so material in
///   `custom_rules` or other structured fields is caught too.
pub fn build_config_bundle(
    config: &Config,
    raw_toml: &str,
    version: u64,
    term: u64,
    known_secrets: &[&str],
) -> Result<ConfigBundle, HaError> {
    if raw_toml.trim().is_empty() {
        return Err(HaError::Validation {
            field: "config_toml".to_string(),
            reason:
                "Refusing to publish an empty HA bundle; check the configuration before retrying"
                    .to_string(),
        });
    }
    // The bundle is assembled from the live structured configuration and the
    // document on disk. If those describe different configurations (a stale
    // file, a concurrent edit, or a caller pairing mismatched inputs), the
    // slave would receive structured fields that contradict its TOML. Fail
    // closed instead of publishing a self-inconsistent bundle.
    let parsed_toml = Config::from_toml_str(raw_toml).map_err(|e| HaError::Validation {
        field: "config_toml".to_string(),
        reason: format!("Failed to parse the configuration document for HA publication: {e}"),
    })?;
    if parsed_toml != *config {
        return Err(HaError::Validation {
            field: "config_toml".to_string(),
            reason: "The configuration document does not match the running configuration; \
                     refusing to publish a divergent HA bundle"
                .to_string(),
        });
    }

    let sanitized_toml = sanitize_config_for_bundle(raw_toml)?;
    if sanitized_toml.trim().is_empty() {
        return Err(HaError::Validation {
            field: "config_toml".to_string(),
            reason:
                "Refusing to publish an empty HA bundle; check the configuration before retrying"
                    .to_string(),
        });
    }

    let lists = config
        .filtering
        .lists
        .iter()
        .map(|list| FilterListMetadata {
            name: list.name.clone(),
            url: list.url.clone(),
            enabled: list.enabled,
            refresh_hours: list.refresh_hours,
        })
        .collect();

    #[allow(clippy::cast_sign_loss)]
    let mut bundle = ConfigBundle {
        config_digest: String::new(),
        signing_key_fingerprint: String::new(),
        protocol_version: PROTOCOL_VERSION,
        version,
        term,
        timestamp: chrono::Utc::now().timestamp_millis() as u64,
        config_toml: sanitized_toml,
        custom_rules: config.filtering.custom_rules.clone(),
        rewrites: config.rewrites.clone(),
        clients: config.clients.clone(),
        lists,
    };
    bundle.strip_structured_secrets();

    // Scan the serialized bundle, not only `config_toml`: custom rules and
    // other structured fields can carry secret material as well.
    let bundle_json = bundle.to_json()?;
    scan_for_secrets(&bundle_json, known_secrets)?;

    Ok(bundle)
}

/// Compares two sanitized bundle documents semantically, falling back to byte
/// comparison when either side is not valid TOML.
///
/// Master startup uses this to decide whether `config.toml` still matches the
/// persisted bundle, so a formatting-only rewrite does not churn the version
/// sequence.
#[must_use]
pub fn sanitized_configs_equal(a: &str, b: &str) -> bool {
    match (a.parse::<toml::Table>(), b.parse::<toml::Table>()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// Field paths reported when a document cannot be classified as shared or
/// node-local.
///
/// Returned by [`shared_config_diff`] instead of an empty (node-local-only)
/// result so an unparseable candidate can never be accepted as a local edit.
pub const SHARED_DIFF_UNPARSEABLE: &str = "<unparseable-config>";

/// Computes the semantic difference between the *shared* projections of two
/// configuration documents.
///
/// This is the edit-time counterpart of [`shared_config_digest`]. Both
/// documents are passed through [`sanitize_config_for_bundle`] (the HA
/// shared-document source of truth) and then stripped of the fields the slave
/// merge preserves node-locally (`[ha]`, identity/logging, `[dns] bind`/TLS,
/// `[tls]`, `[acme]`, the `[web]` node-local keys, `[integrations.mikrotik]`
/// and `clients.client_id_secrets`). The remaining tables are compared
/// recursively; every differing leaf is reported as a dotted TOML path
/// (arrays are reported at the array key rather than per index).
///
/// An empty result means the edit is node-local-only (or formatting-only) and
/// may be applied locally on a slave. A non-empty result lists the shared
/// fields a slave must not change locally.
///
/// An unparseable document fails closed with [`SHARED_DIFF_UNPARSEABLE`]:
/// a slave never treats a document it cannot classify as node-local.
#[must_use]
pub fn shared_config_diff(current: &str, candidate: &str) -> Vec<String> {
    let Ok(current) = shared_config_projection(current) else {
        return vec![SHARED_DIFF_UNPARSEABLE.to_string()];
    };
    let Ok(candidate) = shared_config_projection(candidate) else {
        return vec![SHARED_DIFF_UNPARSEABLE.to_string()];
    };

    let mut paths = Vec::new();
    diff_toml_tables(&current, &candidate, &mut Vec::new(), &mut paths);
    paths.sort();
    paths.dedup();
    paths
}

/// Builds the shared projection used by [`shared_config_diff`].
///
/// Sanitization alone is not enough: the sanitizer keeps node-local values
/// that are harmless in a bundle because the slave merge overwrites them
/// before persisting (`dns.bind`, `[web] bind/TLS`, `server.data_dir`, ...).
/// Removing them here keeps the edit-time decision aligned with the merge,
/// while identity and logging are node-local because the merge restores the
/// local values (and the sanitizer rewrites the role for every replica).
fn shared_config_projection(document: &str) -> Result<toml::Table, HaError> {
    let sanitized = sanitize_config_for_bundle(document)?;
    let mut table: toml::Table = toml::from_str(&sanitized).map_err(|e| HaError::Validation {
        field: "config_toml".to_string(),
        reason: format!("Failed to parse the sanitized configuration for comparison: {e}"),
    })?;
    remove_node_local_fields(&mut table);
    Ok(table)
}

/// Removes every field the slave merge preserves from the local node.
///
/// Keep in sync with `slave/worker/config_merge.rs` and
/// [`NODE_LOCAL_WEB_KEYS`]; this is the edit-time node-local boundary.
fn remove_node_local_fields(table: &mut toml::Table) {
    table.remove("ha");
    table.remove("tls");
    table.remove("acme");

    if let Some(server) = table.get_mut("server").and_then(toml::Value::as_table_mut) {
        // Role is rewritten by the sanitizer and is restart-only; logging and
        // identity describe this node, not the cluster.
        for key in [
            "role",
            "instance_name",
            "data_dir",
            "log_level",
            "log_format",
        ] {
            server.remove(key);
        }
    }
    if let Some(dns) = table.get_mut("dns").and_then(toml::Value::as_table_mut) {
        dns.remove("bind");
        dns.remove("tls");
    }
    if let Some(web) = table.get_mut("web").and_then(toml::Value::as_table_mut) {
        for key in NODE_LOCAL_WEB_KEYS {
            web.remove(key);
        }
    }
    let empty_integrations = table
        .get_mut("integrations")
        .and_then(toml::Value::as_table_mut)
        .is_some_and(|integrations| {
            integrations.remove("mikrotik");
            integrations.is_empty()
        });
    if empty_integrations {
        table.remove("integrations");
    }
    if let Some(clients) = table.get_mut("clients").and_then(toml::Value::as_table_mut) {
        clients.remove("client_id_secrets");
    }

    // Removing node-local values can leave a section empty (for example a
    // `[web]` that only set `bind`, or `[clients]` that only held
    // `client_id_secrets`). An empty table carries no shared value, so treat
    // "empty" and "absent" as equal instead of reporting the section itself as
    // a shared change.
    prune_empty_tables(table);
}

/// Recursively drops tables that have no keys left.
fn prune_empty_tables(table: &mut toml::Table) {
    table.retain(|_, value| match value {
        toml::Value::Table(child) => {
            prune_empty_tables(child);
            !child.is_empty()
        }
        _ => true,
    });
}

/// Recursively appends the dotted paths that differ between two tables.
fn diff_toml_tables(
    current: &toml::Table,
    candidate: &toml::Table,
    path: &mut Vec<String>,
    out: &mut Vec<String>,
) {
    for (key, value) in current {
        path.push(key.clone());
        match candidate.get(key) {
            Some(other) => diff_toml_values(value, other, path, out),
            None => out.push(path.join(".")),
        }
        path.pop();
    }
    for key in candidate.keys() {
        if !current.contains_key(key) {
            path.push(key.clone());
            out.push(path.join("."));
            path.pop();
        }
    }
}

/// Recursively compares two values, reporting leaves and whole arrays.
fn diff_toml_values(
    current: &toml::Value,
    candidate: &toml::Value,
    path: &mut Vec<String>,
    out: &mut Vec<String>,
) {
    match (current, candidate) {
        (toml::Value::Table(current), toml::Value::Table(candidate)) => {
            diff_toml_tables(current, candidate, path, out);
        }
        _ => {
            if current != candidate {
                out.push(path.join("."));
            }
        }
    }
}

/// Scans a serialized bundle or string for accidental plaintext secret leakage.
///
/// Asserts that none of `known_secrets` appear as substrings, and checks for PEM private key headers.
pub fn scan_for_secrets(bundle_str: &str, known_secrets: &[&str]) -> Result<(), HaError> {
    for secret in known_secrets {
        let trimmed = secret.trim();
        if trimmed.len() >= 4 && !trimmed.starts_with("${SECRET:") && bundle_str.contains(trimmed) {
            return Err(HaError::SecretLeak {
                secret_name: format!(
                    "detected secret content (length {}) in bundle payload",
                    trimmed.len()
                ),
            });
        }
    }

    // Check for raw private key PEM markers
    if bundle_str.contains("BEGIN PRIVATE KEY")
        || bundle_str.contains("BEGIN RSA PRIVATE KEY")
        || bundle_str.contains("BEGIN EC PRIVATE KEY")
        || bundle_str.contains("BEGIN OPENSSH PRIVATE KEY")
    {
        return Err(HaError::SecretLeak {
            secret_name: "detected raw PEM private key marker in bundle payload".to_string(),
        });
    }

    Ok(())
}

/// Substitutes `${SECRET:name}` placeholders in `template` using `local_secrets`.
///
/// If a placeholder has no matching secret in `local_secrets`, checks environment variables (`DNSD_SECRET_<NAME>` or `<NAME>`).
/// If still missing, leaves a warning or returns an error depending on `allow_missing`.
pub fn substitute_secrets<S: ::std::hash::BuildHasher>(
    template: &str,
    local_secrets: &HashMap<String, String, S>,
    allow_missing: bool,
) -> Result<String, HaError> {
    let mut result = template.to_string();
    let prefix = "${SECRET:";
    let suffix = "}";
    let mut search_from = 0;

    while let Some(rel_start) = result[search_from..].find(prefix) {
        let start = search_from + rel_start;
        let after_prefix = &result[start + prefix.len()..];
        if let Some(end) = after_prefix.find(suffix) {
            let secret_name = &after_prefix[..end];
            let full_placeholder_len = prefix.len() + end + suffix.len();

            let replacement = if let Some(val) = local_secrets.get(secret_name) {
                Some(val.clone())
            } else if let Ok(val) = std::env::var(format!("DNSD_SECRET_{secret_name}")) {
                Some(val)
            } else {
                std::env::var(secret_name).ok()
            };

            match replacement {
                Some(val) => {
                    let val_len = val.len();
                    result.replace_range(start..start + full_placeholder_len, &val);
                    search_from = start + val_len;
                }
                None => {
                    if allow_missing {
                        // Replace with empty to allow parse attempt
                        result.replace_range(start..start + full_placeholder_len, "");
                        search_from = start;
                    } else {
                        return Err(HaError::Validation {
                            field: secret_name.to_string(),
                            reason: format!(
                                "Missing required local secret substitution for '{secret_name}'"
                            ),
                        });
                    }
                }
            }
        } else {
            break;
        }
    }

    Ok(result)
}

/// Computes the BLAKE3 digest of a configuration document as normalized hex.
///
/// The digest is over the exact persisted document, so any local edit
/// (including whitespace) is detected. Node-local edits are also flagged until
/// the next successful replication apply re-establishes a matching digest;
/// this is deliberately fail-safe because the local file and the applied
/// bundle can otherwise diverge silently.
#[must_use]
pub fn config_digest(document: &str) -> String {
    blake3::hash(document.as_bytes()).to_hex().to_string()
}

/// Computes the BLAKE3 fingerprint of an Ed25519 public key.
///
/// Stored as `blake3:<hex>` in bundles and watermarks (the same shape used for
/// certificate pins). Comparison helpers normalize the prefix away.
#[must_use]
pub fn signing_key_fingerprint(pubkey: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(pubkey).to_hex())
}

fn strip_blake3_prefix(value: &str) -> &str {
    value.trim().trim_start_matches("blake3:")
}

/// Fills the signed identity fields from the content and the master key.
///
/// The digest binds `config_toml`; the fingerprint binds the Ed25519 key that
/// signed the payload, so a slave can prove the configured `master_pubkey` is
/// the one that produced the bundle rather than only trusting a detached
/// signature.
pub fn seal_bundle_identity(bundle: &mut ConfigBundle, master_pubkey: &[u8]) {
    bundle.protocol_version = PROTOCOL_VERSION;
    bundle.config_digest = config_digest(&bundle.config_toml);
    bundle.signing_key_fingerprint = signing_key_fingerprint(master_pubkey);
}

/// `[web]` keys that describe this node rather than cluster-shared state.
///
/// Kept here (next to the shared-projection digest) and reused by the merge
/// code so the digest and the merge cannot disagree about which fields are
/// node-local.
pub(crate) const NODE_LOCAL_WEB_KEYS: [&str; 7] = [
    "enabled",
    "bind",
    "port",
    "trusted_proxies",
    "metrics_auth",
    "public_url",
    "tls_terminated_by_proxy",
];

/// Computes the digest of the *shared* projection of a persisted document.
///
/// The applied document contains node-local settings merged back from this
/// node (`[ha]`, identity/data_dir/logging, listener/TLS/ACME identity, web
/// bind settings, MikroTik credentials and per-client secrets). A local edit to
/// those fields must not force a full re-apply; a change to shared state
/// (upstreams, filtering, shared runtime policy) must. The watermark stores
/// this projection digest instead of the raw document digest.
///
/// The projection is built by [`shared_config_projection`], the same function
/// [`shared_config_diff`] uses, so the drift detector and the edit-time
/// read-only gate cannot disagree about the shared/node-local boundary.
///
/// An unparseable document falls back to the raw digest so a corrupt file still
/// compares as drifted (and then fails validation on re-apply rather than being
/// silently accepted).
#[must_use]
pub fn shared_config_digest(document: &str) -> String {
    match shared_config_projection(document) {
        Ok(table) => {
            toml::to_string(&table).map_or_else(|_| config_digest(document), |s| config_digest(&s))
        }
        Err(_) => config_digest(document),
    }
}

/// Extracts the signed payload hash from a `ConfigPush` envelope.
pub fn push_payload_hash(push: &HaMessage) -> Result<String, HaError> {
    match push {
        HaMessage::ConfigPush {
            payload_hash_blake3,
            ..
        } => Ok(payload_hash_blake3
            .trim_start_matches("blake3:")
            .to_string()),
        other => Err(HaError::Protocol(format!(
            "Expected ConfigPush message, got: {other:?}"
        ))),
    }
}

/// Packages a `ConfigBundle` into a signed `HaMessage::ConfigPush`.
///
/// The bundle is sanitized before serialization (structured
/// `clients.client_id_secrets` stripped) so secret material can never reach
/// the wire, even when a caller built the bundle from a raw configuration.
pub fn build_and_sign_push(
    bundle: &ConfigBundle,
    signing_key: &Ed25519SigningKey,
) -> Result<HaMessage, HaError> {
    let mut bundle = bundle.sanitized();
    // The identity is derived from the master key and payload; never trust a
    // caller-supplied value for a bundle this node signs.
    seal_bundle_identity(&mut bundle, &signing_key.public_key());
    let bundle_json = bundle.to_json()?;
    let payload_bytes = bundle_json.as_bytes();

    let hash = blake3::hash(payload_bytes);
    let hash_hex = hash.to_hex().to_string();

    let sig = signing_key.sign(hash.as_bytes());
    let sig_hex = hex::encode(sig);

    let payload_b64 = BASE64_STANDARD.encode(payload_bytes);

    Ok(HaMessage::ConfigPush {
        version: bundle.version,
        protocol_version: bundle.protocol_version,
        term: bundle.term,
        hash_blake3: hash_hex.clone(),
        signature_ed25519: sig_hex,
        payload_b64,
        payload_hash_blake3: hash_hex,
    })
}

/// Verifies the envelope and returns the signed bundle plus the computed
/// normalized payload hash.
fn verify_and_unpack_push_inner(
    push: &HaMessage,
    master_pubkey: &[u8],
) -> Result<(ConfigBundle, String), HaError> {
    let (
        version,
        protocol_version,
        term,
        signature_ed25519,
        payload_b64,
        payload_hash_blake3,
        envelope_hash,
    ) = match push {
        HaMessage::ConfigPush {
            version,
            protocol_version,
            term,
            signature_ed25519,
            payload_b64,
            payload_hash_blake3,
            hash_blake3,
        } => (
            *version,
            *protocol_version,
            *term,
            signature_ed25519,
            payload_b64,
            payload_hash_blake3,
            hash_blake3,
        ),
        other => {
            return Err(HaError::Protocol(format!(
                "Expected ConfigPush message, got: {other:?}"
            )));
        }
    };

    // Refuse to interpret a v1 (or future) envelope with v2 semantics before
    // decoding its payload or touching local state.
    if protocol_version != PROTOCOL_VERSION {
        let peer_version = if protocol_version == 0 {
            1
        } else {
            protocol_version
        };
        return Err(HaError::Protocol(format!(
            "protocol_mismatch: config push speaks HA protocol v{peer_version} but this node requires v{PROTOCOL_VERSION}; upgrade the master or this slave"
        )));
    }

    if version == u64::MAX {
        return Err(HaError::Validation {
            field: "version".to_string(),
            reason: "Push version u64::MAX is implausible; the sequence could never advance again"
                .to_string(),
        });
    }
    if term == u64::MAX {
        return Err(HaError::Validation {
            field: "term".to_string(),
            reason: "Push term u64::MAX is implausible; the epoch could never advance again"
                .to_string(),
        });
    }

    // 1. Base64 payload decoding
    let payload_bytes = BASE64_STANDARD
        .decode(payload_b64)
        .map_err(|e| HaError::Protocol(format!("Invalid base64 payload in config push: {e}")))?;

    // 2. BLAKE3 payload checksum verification
    let computed_hash = blake3::hash(&payload_bytes);
    let computed_hash_hex = computed_hash.to_hex().to_string();

    let expected_hash = payload_hash_blake3.trim_start_matches("blake3:");
    if computed_hash_hex != expected_hash {
        return Err(HaError::Protocol(format!(
            "Payload BLAKE3 checksum mismatch: computed {computed_hash_hex}, expected {expected_hash}"
        )));
    }
    // The envelope hash must agree with the signed payload hash; a mismatch
    // indicates tampering with the outer message.
    if envelope_hash.trim_start_matches("blake3:") != computed_hash_hex {
        return Err(HaError::Protocol(
            "Envelope BLAKE3 hash does not match the signed payload hash".to_string(),
        ));
    }

    // 3. Ed25519 signature verification
    let sig_bytes = hex::decode(signature_ed25519)
        .or_else(|_| BASE64_STANDARD.decode(signature_ed25519))
        .map_err(|e| HaError::Crypto(format!("Invalid signature encoding: {e}")))?;

    // Verify over hash bytes
    verify_ed25519_signature(master_pubkey, computed_hash.as_bytes(), &sig_bytes)?;

    // 4. Deserialization
    let bundle_str = std::str::from_utf8(&payload_bytes)
        .map_err(|e| HaError::Serialization(format!("Bundle payload is not valid UTF-8: {e}")))?;

    let bundle = ConfigBundle::from_json(bundle_str)?;

    // A v1 signed payload has no `protocol_version` and fails above; this also
    // catches a payload that explicitly claims another protocol version.
    if bundle.protocol_version != PROTOCOL_VERSION {
        return Err(HaError::Protocol(format!(
            "protocol_mismatch: signed bundle carries HA protocol v{} but this node requires v{PROTOCOL_VERSION}",
            bundle.protocol_version
        )));
    }
    if bundle.protocol_version != protocol_version {
        return Err(HaError::Protocol(format!(
            "protocol_mismatch: envelope protocol v{protocol_version} does not match signed bundle protocol v{} (tampering rejected)",
            bundle.protocol_version
        )));
    }

    // Signed identity binding: the key that produced the signature must be the
    // one named in the payload, and the digest must describe the payload's
    // config_toml. A signed payload from a v2 peer that predates identity
    // binding has empty fields and is refused rather than treated as trusted.
    let expected_fingerprint = signing_key_fingerprint(master_pubkey);
    if strip_blake3_prefix(&bundle.signing_key_fingerprint)
        != strip_blake3_prefix(&expected_fingerprint)
    {
        return Err(HaError::Validation {
            field: "signing_key_fingerprint".to_string(),
            reason: format!(
                "Signed bundle fingerprint '{}' does not match the configured master_pubkey fingerprint '{expected_fingerprint}'; a different signing key produced this push",
                bundle.signing_key_fingerprint
            ),
        });
    }
    let expected_config_digest = config_digest(&bundle.config_toml);
    if strip_blake3_prefix(&bundle.config_digest) != expected_config_digest {
        return Err(HaError::Validation {
            field: "config_digest".to_string(),
            reason: format!(
                "Signed bundle config_digest '{}' does not match BLAKE3(config_toml) {expected_config_digest}",
                bundle.config_digest
            ),
        });
    }

    // 5. Envelope/payload version binding: the version the monotonicity guard
    // checked must be the same one actually carried inside the signed payload,
    // otherwise an attacker can replay an old signed bundle with a bumped
    // envelope version and roll the slave's configuration backward.
    if bundle.version != version {
        return Err(HaError::Validation {
            field: "version".to_string(),
            reason: format!(
                "Envelope version {version} does not match signed bundle version {} (replay/downgrade rejected)",
                bundle.version
            ),
        });
    }
    if bundle.term != term {
        return Err(HaError::Validation {
            field: "term".to_string(),
            reason: format!(
                "Envelope term {term} does not match signed bundle term {} (epoch tampering rejected)",
                bundle.term
            ),
        });
    }

    Ok((bundle, computed_hash_hex))
}

/// Verifies and unpacks a received `HaMessage::ConfigPush`.
///
/// Performs:
/// 1. Monotonicity check: `version > have_version`.
/// 2. Base64 payload decoding.
/// 3. BLAKE3 payload checksum verification.
/// 4. Ed25519 cryptographic signature verification using `master_pubkey`.
/// 5. Deserialization into `ConfigBundle`.
pub fn verify_and_unpack_push(
    push: &HaMessage,
    have_version: u64,
    master_pubkey: &[u8],
) -> Result<ConfigBundle, HaError> {
    let (bundle, _hash) = verify_and_unpack_push_inner(push, master_pubkey)?;

    // Monotonicity guard: strictly greater than current version
    if bundle.version <= have_version {
        return Err(HaError::Validation {
            field: "version".to_string(),
            reason: format!(
                "Push version {} is not greater than currently synced version {have_version} (monotonicity violation/replay rejected)",
                bundle.version
            ),
        });
    }

    Ok(bundle)
}

/// Verifies and unpacks a push against the persisted applied watermark.
///
/// A stale master from an older term is rejected even when its version counter
/// is higher, because a term increase is the explicit promotion signal. Within
/// the same term the version must advance; an equal version is accepted only
/// when it is the same signed payload (idempotent re-delivery). A higher term
/// is a new epoch, but it does **not** reset the sequence: the promoted version
/// must also be above the applied watermark, so an explicit promotion raises
/// both term and version.
pub fn verify_and_unpack_push_with_watermark(
    push: &HaMessage,
    watermark: Option<&AppliedWatermark>,
    master_pubkey: &[u8],
) -> Result<ConfigBundle, HaError> {
    let (bundle, payload_hash) = verify_and_unpack_push_inner(push, master_pubkey)?;

    if let Some(watermark) = watermark {
        if watermark.forked && bundle.term <= watermark.term {
            return Err(HaError::Validation {
                field: "term".to_string(),
                reason: format!(
                    "A same-version payload fork was latched at term {} version {}; refusing term {} version {} until a strictly higher-term promotion arrives",
                    watermark.term, watermark.forked_at_version, bundle.term, bundle.version
                ),
            });
        }
        if bundle.term < watermark.term {
            return Err(HaError::Validation {
                field: "term".to_string(),
                reason: format!(
                    "Push term {} is below the persisted applied term {} (stale master/epoch rejected)",
                    bundle.term, watermark.term
                ),
            });
        }
        if bundle.term > watermark.term {
            // A term increase is an explicit promotion, but it is not
            // permission to roll the version back: the promoted master must
            // continue above the cluster's applied high-water mark.
            if bundle.version <= watermark.version {
                return Err(HaError::Validation {
                    field: "version".to_string(),
                    reason: format!(
                        "Higher-term push (term {} version {}) must continue above the applied version {}; a term bump does not permit a version rollback (restore the promoted state or raise the version)",
                        bundle.term, bundle.version, watermark.version
                    ),
                });
            }
        }
        if bundle.term == watermark.term {
            // A key change mid-term is a re-enrollment, not a normal publish:
            // require the explicit higher-term promotion path instead of
            // silently trusting a new master identity.
            if let Some(ref applied_fingerprint) = watermark.signing_key_fingerprint
                && strip_blake3_prefix(applied_fingerprint)
                    != strip_blake3_prefix(&bundle.signing_key_fingerprint)
            {
                return Err(HaError::Validation {
                    field: "signing_key_fingerprint".to_string(),
                    reason: format!(
                        "Push is signed by key '{}' but the applied watermark for term {} records '{}'; a same-term signing-key change requires an explicit higher-term promotion",
                        bundle.signing_key_fingerprint, watermark.term, applied_fingerprint
                    ),
                });
            }
            if bundle.version < watermark.version {
                return Err(HaError::Validation {
                    field: "version".to_string(),
                    reason: format!(
                        "Push version {} is below the persisted applied watermark {} (restart/replay rejected)",
                        bundle.version, watermark.version
                    ),
                });
            }
            if bundle.version == watermark.version && payload_hash != watermark.normalized_hash() {
                return Err(HaError::Validation {
                    field: "version".to_string(),
                    reason: format!(
                        "Push version {} has payload hash {payload_hash} but the applied watermark records {} (same-version content replay rejected)",
                        bundle.version,
                        watermark.normalized_hash()
                    ),
                });
            }
        }
    }

    Ok(bundle)
}

/// Returns true when `watermark` already covers a push with `term`, `version`
/// and `payload_hash` (same epoch, same version, identical signed payload).
#[must_use]
pub fn watermark_covers(
    watermark: &AppliedWatermark,
    term: u64,
    version: u64,
    payload_hash: &str,
) -> bool {
    term == watermark.term
        && version == watermark.version
        && payload_hash.trim_start_matches("blake3:") == watermark.normalized_hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v1_bundle_is_rejected_by_protocol_v2() {
        let signing_key = Ed25519SigningKey::generate().unwrap();
        // A payload produced by a v1 master: no `protocol_version` field.
        let payload = r#"{"version":7,"timestamp":1,"config_toml":"config_version = 2\n[server]\nrole = \"slave\"\n","custom_rules":[],"lists":[]}"#;
        let hash = blake3::hash(payload.as_bytes());
        let hash_hex = hash.to_hex().to_string();
        let sig = signing_key.sign(hash.as_bytes());
        let push = HaMessage::ConfigPush {
            version: 7,
            protocol_version: 1,
            term: 0,
            hash_blake3: hash_hex.clone(),
            signature_ed25519: hex::encode(sig),
            payload_b64: BASE64_STANDARD.encode(payload.as_bytes()),
            payload_hash_blake3: hash_hex,
        };

        let err = verify_and_unpack_push(&push, 6, &signing_key.public_key())
            .expect_err("a v1 signed bundle must not be interpreted with v2 semantics");
        assert!(
            matches!(err, HaError::Protocol(ref reason) if reason.contains("protocol_mismatch")),
            "unexpected error: {err:?}"
        );

        let err = verify_and_unpack_push_with_watermark(&push, None, &signing_key.public_key())
            .expect_err("v1 bundles are rejected with or without a watermark");
        assert!(
            matches!(err, HaError::Protocol(ref reason) if reason.contains("protocol_mismatch"))
        );
    }

    #[test]
    fn test_bundle_sanitization_and_secret_redaction() {
        let master_toml = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"
data_dir = "/var/lib/sito"

[ha]
replication_port = 8953

[tls]
cert = "/etc/sito/cert.pem"
key = "/etc/sito/tls.key"

[web]
bind = "0.0.0.0"

[auth]
session_ttl_hours = 12
admin_password_hash = "$argon2id$v=19$m=65536,t=3,p=4$secret_hash"

[clients]
client_id_secrets = { "kids-tablet" = "client_shared_secret_9876" }

[integrations.mikrotik]
token = "mikrotik_secret_token_12345"
password = "mikrotik_secret_password"
"#;

        let sanitized = sanitize_config_for_bundle(master_toml).unwrap();

        // Check removals
        assert!(!sanitized.contains("[ha]"));
        assert!(!sanitized.contains("master-prod"));
        assert!(sanitized.contains("role = \"slave\""));
        assert!(sanitized.contains("session_ttl_hours = 12"));

        // Check secret stripping
        assert!(!sanitized.contains("super_secret_private_key_content"));
        assert!(!sanitized.contains("secret_hash"));
        assert!(!sanitized.contains("admin_password_hash"));
        assert!(!sanitized.contains("mikrotik_secret_token_12345"));
        assert!(!sanitized.contains("mikrotik_secret_password"));
        assert!(!sanitized.contains("client_shared_secret_9876"));
        assert!(!sanitized.contains("client_id_secrets"));

        // Path-valued fields must survive verbatim: they are node-local file
        // paths, not secrets, and a `${SECRET:tls_key}` placeholder would make
        // the slave reject every push.
        assert!(sanitized.contains("key = \"/etc/sito/tls.key\""));
        assert!(!sanitized.contains("${SECRET:tls_key}"));
        assert!(!sanitized.contains("${SECRET:"));

        // Security scanner test
        let secrets = [
            "super_secret_private_key_content",
            "secret_hash",
            "mikrotik_secret_token_12345",
            "mikrotik_secret_password",
            "client_shared_secret_9876",
        ];
        assert!(scan_for_secrets(&sanitized, &secrets).is_ok());

        // Test scanner detects leaks
        let leaky = format!("{sanitized}\nleak = \"secret_hash\"");
        assert!(scan_for_secrets(&leaky, &secrets).is_err());
    }

    #[test]
    fn test_serialized_bundle_strips_structured_client_secrets() {
        let signing_key = Ed25519SigningKey::generate().unwrap();

        let mut secrets = toml::Table::new();
        secrets.insert(
            "kids-tablet".to_string(),
            toml::Value::String("client_shared_secret_9876".to_string()),
        );
        let mut clients = toml::Table::new();
        clients.insert("client_id_secrets".to_string(), toml::Value::Table(secrets));
        clients.insert(
            "entries".to_string(),
            toml::Value::Array(vec![toml::Value::String("kids-tablet".to_string())]),
        );

        let bundle = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version: 7,
            term: 0,
            timestamp: 123,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            custom_rules: vec![],
            rewrites: None,
            clients: Some(toml::Value::Table(clients)),
            lists: vec![],
        };

        let push = build_and_sign_push(&bundle, &signing_key).unwrap();
        let payload_b64 = match &push {
            HaMessage::ConfigPush { payload_b64, .. } => payload_b64.clone(),
            other => panic!("expected ConfigPush, got {other:?}"),
        };
        let payload = String::from_utf8(BASE64_STANDARD.decode(payload_b64).unwrap()).unwrap();
        assert!(
            !payload.contains("client_shared_secret_9876"),
            "serialized push payload must not contain the client secret: {payload}"
        );
        assert!(!payload.contains("client_id_secrets"));
        assert!(
            payload.contains("kids-tablet"),
            "non-secret client entries must be replicated"
        );

        // The unpacked bundle seen by the slave is sanitized as well.
        let unpacked = verify_and_unpack_push(&push, 6, &signing_key.public_key()).unwrap();
        let clients = unpacked
            .clients
            .expect("structured clients must be replicated");
        assert!(clients.get("client_id_secrets").is_none());
    }

    #[test]
    fn test_build_and_verify_push_roundtrip() {
        let signing_key = Ed25519SigningKey::generate().unwrap();

        let bundle = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version: 10,
            term: 0,
            timestamp: 123_456_789,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            custom_rules: vec!["||example.org^".to_string()],
            rewrites: None,
            clients: None,
            lists: vec![FilterListMetadata {
                name: "TestList".to_string(),
                url: "https://example.com/hosts.txt".to_string(),
                enabled: true,
                refresh_hours: Some(24),
            }],
        };

        let push_msg = build_and_sign_push(&bundle, &signing_key).unwrap();

        // Successful unpack
        let unpacked = verify_and_unpack_push(&push_msg, 9, &signing_key.public_key()).unwrap();
        let mut expected = bundle.clone();
        seal_bundle_identity(&mut expected, &signing_key.public_key());
        assert_eq!(unpacked, expected);

        // Monotonicity rejection: version 10 <= 10
        let mono_err = verify_and_unpack_push(&push_msg, 10, &signing_key.public_key());
        assert!(mono_err.is_err());

        // Signature rejection with different key
        let wrong_key = Ed25519SigningKey::generate().unwrap();
        let sig_err = verify_and_unpack_push(&push_msg, 9, &wrong_key.public_key());
        assert!(sig_err.is_err());
    }

    #[test]
    fn test_shared_config_digest_ignores_node_local_edits() {
        let base = r#"config_version = 2
[server]
role = "slave"
instance_name = "slave-a"
data_dir = "/var/lib/sito"
log_level = "info"

[ha]
master_url = "wss://master:8953"

[upstream]
servers = ["9.9.9.9"]

[dns]
bind = ["0.0.0.0:53"]

[dns.tls]
cert = "/node/local.crt"

[web]
bind = "127.0.0.1"
port = 8080

[clients.client_id_secrets]
laptop = "node-secret"

[integrations.mikrotik]
host = "192.168.88.1"
token = "node-token"
"#;
        let digest = shared_config_digest(base);

        // Node-local edits: identity, role, logging, [ha], listener/TLS, web
        // bind, MikroTik credentials and per-client secrets.
        let node_local = base
            .replace("slave-a", "slave-renamed")
            .replace("role = \"slave\"", "role = \"master\"")
            .replace("log_level = \"info\"", "log_level = \"debug\"")
            .replace("/var/lib/sito", "/srv/sito")
            .replace("wss://master:8953", "wss://other-master:8953")
            .replace("0.0.0.0:53", "127.0.0.1:5353")
            .replace("/node/local.crt", "/etc/other.crt")
            .replace("127.0.0.1", "0.0.0.0")
            .replace("8080", "9090")
            .replace("node-secret", "rotated-secret")
            .replace("node-token", "rotated-token");
        assert_eq!(
            shared_config_digest(&node_local),
            digest,
            "node-local edits must not force a full apply"
        );

        // Shared-field edits must change the projection digest.
        for shared_edit in [
            base.replace("9.9.9.9", "1.1.1.1"),
            format!("{base}\n[filtering]\ncustom_rules = [\"||blocked.example^\"]\n"),
        ] {
            assert_ne!(
                shared_config_digest(&shared_edit),
                digest,
                "a shared-field edit must be detected as drift"
            );
        }
    }

    const SHARED_DIFF_BASE: &str = r#"config_version = 2
[server]
role = "slave"
instance_name = "slave-a"
data_dir = "/var/lib/sito"
log_level = "info"

[ha]
master_url = "wss://master:8953"

[upstream]
servers = ["9.9.9.9"]

[dns]
bind = ["0.0.0.0:53"]

[dns.tls]
cert = "/node/local.crt"

[web]
bind = "127.0.0.1"
port = 8080
public_url = "https://dns-a.example"

[tls]
cert = "/node/cert.pem"
key = "/node/key.pem"

[acme]
enabled = true
email = "admin@example.com"

[filtering]
enabled = true
custom_rules = ["||ads.example^"]

[clients.client_id_secrets]
laptop = "node-secret"

[integrations.mikrotik]
host = "192.168.88.1"
token = "node-token"
"#;

    /// Formatting-only rewrites and node-local edits are not shared changes.
    #[test]
    fn test_shared_config_diff_is_empty_for_formatting_and_node_local_edits() {
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, SHARED_DIFF_BASE).is_empty(),
            "an identical document has no shared changes"
        );

        // Re-serialize with different whitespace/comments: still semantic.
        let reformatted = SHARED_DIFF_BASE
            .replace("role = \"slave\"", "role    =    \"slave\"")
            .replace("[upstream]", "# a comment\n[upstream]");
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, &reformatted).is_empty(),
            "formatting-only differences must not count as shared changes"
        );

        let node_local = SHARED_DIFF_BASE
            .replace("slave-a", "slave-renamed")
            .replace("/var/lib/sito", "/srv/sito")
            .replace("log_level = \"info\"", "log_level = \"debug\"")
            .replace("wss://master:8953", "wss://other-master:8953")
            .replace("0.0.0.0:53", "127.0.0.1:5353")
            .replace("/node/local.crt", "/etc/other.crt")
            .replace("127.0.0.1", "0.0.0.0")
            .replace("8080", "9090")
            .replace("https://dns-a.example", "https://dns-b.example")
            .replace("/node/cert.pem", "/etc/other-cert.pem")
            .replace("/node/key.pem", "/etc/other-key.pem")
            .replace("admin@example.com", "other@example.com")
            .replace("node-secret", "rotated-secret")
            .replace("node-token", "rotated-token");
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, &node_local).is_empty(),
            "node-local edits must be allowed on a slave: {:?}",
            shared_config_diff(SHARED_DIFF_BASE, &node_local)
        );

        // Removing a section that only contains node-local values must also be
        // node-local (an emptied section is not a shared change).
        let removed_sections = SHARED_DIFF_BASE
            .replace("[dns.tls]\ncert = \"/node/local.crt\"\n\n", "")
            .replace("[tls]\ncert = \"/node/cert.pem\"\nkey = \"/node/key.pem\"\n\n", "")
            .replace("[acme]\nenabled = true\nemail = \"admin@example.com\"\n\n", "")
            .replace(
                "[web]\nbind = \"127.0.0.1\"\nport = 8080\npublic_url = \"https://dns-a.example\"\n\n",
                "",
            )
            .replace(
                "[clients.client_id_secrets]\nlaptop = \"node-secret\"\n\n",
                "",
            );
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, &removed_sections).is_empty(),
            "removing node-local-only sections must be allowed: {:?}",
            shared_config_diff(SHARED_DIFF_BASE, &removed_sections)
        );
    }

    /// Shared policy changes are reported by their dotted path, and a mixed
    /// edit reports only the shared part.
    #[test]
    fn test_shared_config_diff_reports_shared_paths() {
        let shared = SHARED_DIFF_BASE.replace("9.9.9.9", "1.1.1.1");
        assert_eq!(
            shared_config_diff(SHARED_DIFF_BASE, &shared),
            vec!["upstream.servers".to_string()]
        );

        let filtering = SHARED_DIFF_BASE.replace(
            "custom_rules = [\"||ads.example^\"]",
            "custom_rules = [\"||ads.example^\", \"||tracker.example^\"]",
        );
        assert_eq!(
            shared_config_diff(SHARED_DIFF_BASE, &filtering),
            vec!["filtering.custom_rules".to_string()]
        );

        let mixed = shared
            .replace("log_level = \"info\"", "log_level = \"trace\"")
            .replace("9.9.9.9", "1.1.1.1");
        assert_eq!(
            shared_config_diff(SHARED_DIFF_BASE, &mixed),
            vec!["upstream.servers".to_string()],
            "mixed edits must name the shared paths only"
        );

        // A removed and an added shared table are both detected.
        let removed = SHARED_DIFF_BASE
            .lines()
            .filter(|line| !line.starts_with("custom_rules"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, &removed)
                .contains(&"filtering.custom_rules".to_string())
        );

        let added = SHARED_DIFF_BASE.replace(
            "enabled = true\ncustom_rules = [\"||ads.example^\"]",
            "enabled = true\ncustom_rules = [\"||ads.example^\"]\n\n[privacy]\nanonymize_querylog = true",
        );
        assert!(
            shared_config_diff(SHARED_DIFF_BASE, &added).contains(&"privacy".to_string()),
            "an added shared table must be reported: {:?}",
            shared_config_diff(SHARED_DIFF_BASE, &added)
        );
    }

    /// The diff is fail-closed: a document the sanitizer cannot parse is never
    /// classified as node-local-only.
    #[test]
    fn test_shared_config_diff_fails_closed_on_unparseable_documents() {
        assert_eq!(
            shared_config_diff("not = [valid", SHARED_DIFF_BASE),
            vec![SHARED_DIFF_UNPARSEABLE.to_string()]
        );
        assert_eq!(
            shared_config_diff(SHARED_DIFF_BASE, "not = [valid"),
            vec![SHARED_DIFF_UNPARSEABLE.to_string()]
        );
    }

    #[test]
    fn test_signed_identity_must_match_key_and_config() {
        use serde_json::json;

        fn base_bundle(version: u64) -> ConfigBundle {
            ConfigBundle {
                version,
                timestamp: 1,
                config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
                ..ConfigBundle::default()
            }
        }

        fn sign_value(value: &serde_json::Value, key: &Ed25519SigningKey) -> HaMessage {
            let payload = serde_json::to_vec(value).unwrap();
            let hash = blake3::hash(&payload);
            let hash_hex = hash.to_hex().to_string();
            let sig = key.sign(hash.as_bytes());
            HaMessage::ConfigPush {
                version: value["version"].as_u64().unwrap(),
                protocol_version: value["protocol_version"].as_u64().unwrap() as u32,
                term: value["term"].as_u64().unwrap(),
                hash_blake3: hash_hex.clone(),
                signature_ed25519: hex::encode(sig),
                payload_b64: BASE64_STANDARD.encode(&payload),
                payload_hash_blake3: hash_hex,
            }
        }

        let key = Ed25519SigningKey::generate().unwrap();
        let other = Ed25519SigningKey::generate().unwrap();

        // A payload signed by `key` that claims another key's fingerprint must
        // be refused even though the Ed25519 signature itself is valid.
        let mut bundle = base_bundle(10);
        seal_bundle_identity(&mut bundle, &key.public_key());
        bundle.signing_key_fingerprint = signing_key_fingerprint(&other.public_key());
        let mut value = serde_json::to_value(&bundle).unwrap();
        let push = sign_value(&value, &key);
        let err = verify_and_unpack_push(&push, 9, &key.public_key())
            .expect_err("a fingerprint that names another key must be rejected");
        assert!(
            matches!(err, HaError::Validation { ref field, .. } if field == "signing_key_fingerprint")
        );

        // A config_digest that does not describe config_toml is refused.
        value["signing_key_fingerprint"] = json!(signing_key_fingerprint(&key.public_key()));
        value["config_digest"] = json!("00".repeat(32));
        let push = sign_value(&value, &key);
        let err = verify_and_unpack_push(&push, 9, &key.public_key())
            .expect_err("a mismatched config_digest must be rejected");
        assert!(matches!(err, HaError::Validation { ref field, .. } if field == "config_digest"));

        // A v2 payload that predates identity binding (fields absent) is
        // refused at deserialization instead of being treated as trusted.
        let mut value = serde_json::to_value(base_bundle(10)).unwrap();
        value.as_object_mut().unwrap().remove("config_digest");
        value
            .as_object_mut()
            .unwrap()
            .remove("signing_key_fingerprint");
        let push = sign_value(&value, &key);
        let err = verify_and_unpack_push(&push, 9, &key.public_key())
            .expect_err("an identity-less v2 payload must not verify");
        assert!(
            matches!(err, HaError::Serialization(ref reason) if reason.contains("config_digest")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn test_same_term_key_rotation_requires_promotion() {
        let key_a = Ed25519SigningKey::generate().unwrap();
        let key_b = Ed25519SigningKey::generate().unwrap();
        let mut applied = ConfigBundle {
            version: 5,
            timestamp: 1,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            ..ConfigBundle::default()
        };
        seal_bundle_identity(&mut applied, &key_a.public_key());
        let push_a = build_and_sign_push(&applied, &key_a).unwrap();
        let payload_hash = push_payload_hash(&push_a).unwrap();
        let watermark = AppliedWatermark {
            protocol_version: PROTOCOL_VERSION,
            version: 5,
            term: 0,
            payload_hash,
            signing_key_fingerprint: Some(signing_key_fingerprint(&key_a.public_key())),
            timestamp: 1,
            forked: false,
            forked_at_version: 0,
            applied_config_digest: None,
        };

        let mut rotated = ConfigBundle {
            version: 6,
            timestamp: 2,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            ..ConfigBundle::default()
        };
        seal_bundle_identity(&mut rotated, &key_b.public_key());
        let push_b = build_and_sign_push(&rotated, &key_b).unwrap();
        let err =
            verify_and_unpack_push_with_watermark(&push_b, Some(&watermark), &key_b.public_key())
                .expect_err("a same-term signing-key change must require promotion");
        assert!(
            matches!(err, HaError::Validation { ref field, .. } if field == "signing_key_fingerprint")
        );
    }

    #[test]
    fn test_envelope_version_must_match_signed_payload() {
        let signing_key = Ed25519SigningKey::generate().unwrap();

        let bundle = ConfigBundle {
            config_digest: String::new(),
            signing_key_fingerprint: String::new(),
            protocol_version: crate::protocol::PROTOCOL_VERSION,
            version: 10,
            term: 0,
            timestamp: 123_456_789,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            custom_rules: vec![],
            rewrites: None,
            clients: None,
            lists: vec![],
        };

        let push_msg = build_and_sign_push(&bundle, &signing_key).unwrap();

        // Tamper with the unsigned envelope version (replay/downgrade attempt):
        // bumping it must not bypass the signed-payload version check.
        let tampered = match push_msg {
            HaMessage::ConfigPush {
                hash_blake3,
                signature_ed25519,
                payload_b64,
                payload_hash_blake3,
                ..
            } => HaMessage::ConfigPush {
                protocol_version: crate::protocol::PROTOCOL_VERSION,
                version: 11,
                term: 0,
                hash_blake3,
                signature_ed25519,
                payload_b64,
                payload_hash_blake3,
            },
            other => panic!("expected ConfigPush, got {other:?}"),
        };

        let err = verify_and_unpack_push(&tampered, 9, &signing_key.public_key());
        assert!(
            err.is_err(),
            "envelope version not bound to the signed payload must be rejected"
        );
    }

    #[test]
    fn test_substitute_secrets_recursive_safety() {
        let mut secrets = HashMap::new();
        // Secret value itself contains placeholder syntax
        secrets.insert(
            "nested".to_string(),
            "val_${SECRET:nested}_safe".to_string(),
        );
        let template = "key = \"${SECRET:nested}\"";
        let res = substitute_secrets(template, &secrets, false).unwrap();
        assert_eq!(res, "key = \"val_${SECRET:nested}_safe\"");
    }

    #[test]
    fn test_substitute_secrets_from_environment_and_missing_failure() {
        // There is no on-disk local secret store: placeholders resolve from
        // `DNSD_SECRET_<name>` (and then a bare `<name>`) environment
        // variables. Use a unique name so parallel tests cannot observe it.
        let suffix = format!("ha_test_{}", rand::random::<u64>());
        let var = format!("DNSD_SECRET_{suffix}");
        // SAFETY: the variable name is unique to this test; no other test or
        // thread reads it.
        unsafe { std::env::set_var(&var, "env-secret-value") };

        let template = format!("token = \"${{SECRET:{suffix}}}\"");
        let resolved = substitute_secrets(&template, &HashMap::new(), false).unwrap();
        assert_eq!(resolved, "token = \"env-secret-value\"");
        // SAFETY: see above.
        unsafe { std::env::remove_var(&var) };

        // A missing secret fails closed instead of silently substituting empty.
        let err = substitute_secrets(
            "token = \"${SECRET:definitely_missing_ha_secret}\"",
            &HashMap::new(),
            false,
        )
        .unwrap_err();
        assert!(matches!(err, HaError::Validation { .. }));
    }

    #[test]
    fn build_config_bundle_sanitizes_ha_and_marks_the_replica_slave() {
        let raw = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"

[ha]
replication_port = 8953
slave_token = "cluster-token-value"
"#;
        let config = sito_core::config::Config::from_toml_str(raw).expect("valid master config");

        let bundle = build_config_bundle(&config, raw, 7, 3, &["cluster-token-value"])
            .expect("build the bundle");

        assert_eq!(bundle.version, 7);
        assert_eq!(bundle.term, 3);
        assert!(bundle.timestamp > 0, "timestamp must be populated");
        assert!(!bundle.config_toml.contains("[ha]"));
        assert!(!bundle.config_toml.contains("replication_port"));
        assert!(!bundle.config_toml.contains("master-prod"));
        assert!(bundle.config_toml.contains("role = \"slave\""));

        let parsed = sito_core::config::Config::from_toml_str(&bundle.config_toml)
            .expect("sanitized bundle must parse as config v2");
        assert_eq!(parsed.server.role, "slave");
        assert!(parsed.ha.is_none());
    }

    #[test]
    fn build_config_bundle_maps_filter_lists_and_custom_rules() {
        let mut config = sito_core::config::Config::default();
        config.filtering.lists = vec![sito_core::config::FilterListConfig {
            name: "Ads".to_string(),
            url: "https://example.com/ads.txt".to_string(),
            enabled: true,
            refresh_hours: Some(12),
        }];
        config.filtering.custom_rules = vec!["||custom.example^".to_string()];
        config.rewrites = Some(toml::Value::Table(
            toml::from_str("auto_ptr = true\nttl = 60\nentries = []\n").expect("rewrites table"),
        ));
        let raw = toml::to_string_pretty(&config).expect("serialize config");

        let bundle = build_config_bundle(&config, &raw, 1, 0, &[]).expect("build the bundle");

        assert_eq!(
            bundle.rewrites, config.rewrites,
            "the builder must copy the rewrites table verbatim"
        );

        assert_eq!(
            bundle.lists,
            vec![FilterListMetadata {
                name: "Ads".to_string(),
                url: "https://example.com/ads.txt".to_string(),
                enabled: true,
                refresh_hours: Some(12),
            }]
        );
        assert_eq!(bundle.custom_rules, vec!["||custom.example^".to_string()]);
    }

    #[test]
    fn build_config_bundle_strips_structured_client_secrets() {
        let clients = toml::from_str::<toml::Value>(
            r#"
[client_id_secrets]
phone = "super-secret-client-value"

[[entries]]
name = "phone"
ids = ["10.0.0.5"]
"#,
        )
        .expect("structured clients");
        let config = sito_core::config::Config {
            clients: Some(clients),
            ..Default::default()
        };
        let raw = toml::to_string_pretty(&config).expect("serialize config");

        let bundle = build_config_bundle(&config, &raw, 1, 0, &[]).expect("build the bundle");

        let clients = bundle
            .clients
            .as_ref()
            .expect("structured clients are replicated");
        assert!(
            clients.get("client_id_secrets").is_none(),
            "structured clients must not carry shared secrets: {clients}"
        );
        assert!(
            clients.get("entries").is_some(),
            "non-secret client fields must survive"
        );
        assert!(
            !bundle
                .to_json()
                .expect("json")
                .contains("super-secret-client-value")
        );
    }

    #[test]
    fn test_bundle_rejects_raw_toml_that_differs_from_live_config() {
        let mut config_a = sito_core::config::Config::default();
        config_a.server.role = "master".to_string();
        config_a.filtering.custom_rules = vec!["||ads.example^".to_string()];
        let toml_a = toml::to_string_pretty(&config_a).expect("serialize config A");

        // The live config moved on but the document on disk did not: the bundle
        // must not pair the new structured fields with the old TOML.
        let mut live_b = config_a.clone();
        live_b
            .filtering
            .custom_rules
            .push("||tracker.example^".to_string());

        let err = build_config_bundle(&live_b, &toml_a, 1, 0, &[])
            .expect_err("a stale document must not be published");

        match err {
            HaError::Validation { field, reason } => {
                assert_eq!(field, "config_toml");
                assert!(
                    reason.contains("does not match"),
                    "reason must explain the mismatch: {reason}"
                );
            }
            other => panic!("expected a config_toml validation error, got {other:?}"),
        }
    }

    #[test]
    fn build_config_bundle_rejects_an_empty_document() {
        let config = sito_core::config::Config::default();

        let err = build_config_bundle(&config, "   \n", 1, 0, &[])
            .expect_err("an empty sanitized document must be rejected");

        match err {
            HaError::Validation { field, reason } => {
                assert_eq!(field, "config_toml");
                assert!(
                    reason.contains("empty"),
                    "reason must be explicit: {reason}"
                );
            }
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    #[test]
    fn build_config_bundle_scans_the_final_bundle_json_for_secrets() {
        // The secret is carried in the structured `custom_rules` field. The
        // document and the live config agree (required by the consistency
        // guard); the final bundle JSON scan must still catch the material.
        let mut config = sito_core::config::Config::default();
        config.server.role = "master".to_string();
        config.filtering.custom_rules = vec!["secret-in-custom-rules-1234".to_string()];
        let raw = toml::to_string_pretty(&config).expect("serialize the master config");

        let err = build_config_bundle(&config, &raw, 1, 0, &["secret-in-custom-rules-1234"])
            .expect_err("a known secret in the final bundle must fail the build");

        assert!(
            matches!(err, HaError::SecretLeak { .. }),
            "expected a secret-leak error, got {err:?}"
        );
    }

    #[test]
    fn test_ha_sanitizer_preserves_acl_and_strips_only_client_secrets() {
        let master_toml = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"

[clients]
default_policy = "deny"

[clients.acl]
allow = ["192.168.1.0/24", "::1/128"]
deny = ["192.168.1.128/25"]
allow_entry_ids = false
deny_response = "drop"

[clients.client_id_secrets]
tablet = "client_shared_secret_9876"
"#;
        let sanitized = sanitize_config_for_bundle(master_toml).unwrap();
        for expected in [
            "default_policy = \"deny\"",
            "192.168.1.0/24",
            "::1/128",
            "192.168.1.128/25",
            "allow_entry_ids = false",
            "deny_response = \"drop\"",
        ] {
            assert!(
                sanitized.contains(expected),
                "shared ACL value {expected} must survive sanitization: {sanitized}"
            );
        }
        assert!(!sanitized.contains("client_id_secrets"));
        assert!(!sanitized.contains("client_shared_secret_9876"));

        let parsed = sito_core::config::Config::from_toml_str(&sanitized)
            .expect("sanitized ACL document must load as v2");
        let clients = parsed
            .clients
            .as_ref()
            .and_then(toml::Value::as_table)
            .expect("clients table");
        assert_eq!(
            clients.get("default_policy").and_then(toml::Value::as_str),
            Some("deny")
        );
        let acl = clients
            .get("acl")
            .and_then(toml::Value::as_table)
            .expect("acl table");
        assert_eq!(
            acl.get("deny_response").and_then(toml::Value::as_str),
            Some("drop")
        );
    }

    /// F1: upstream weights are shared configuration and must travel in the
    /// bundle, while node-local client secrets are still stripped.
    #[test]
    fn test_ha_sanitizer_replicates_upstream_weights_and_strips_client_secrets() {
        let master_toml = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"

[upstream]
servers = ["tls://dns.quad9.net", "1.1.1.1"]
weights = [3, 1]

[[upstream.per_domain]]
domains = ["lan"]
servers = ["192.168.1.1", "192.168.1.2"]
weights = [4, 1]

[clients.client_id_secrets]
tablet = "client_shared_secret_9876"
"#;
        let config = sito_core::config::Config::from_toml_str(master_toml)
            .expect("weighted master config is valid");
        let bundle =
            build_config_bundle(&config, master_toml, 4, 1, &[]).expect("weighted bundle builds");

        assert!(
            bundle.config_toml.contains("weights") && bundle.config_toml.contains('3'),
            "shared upstream weights must be in the bundle: {}",
            bundle.config_toml
        );
        assert!(
            !bundle.config_toml.contains("client_id_secrets")
                && !bundle.config_toml.contains("client_shared_secret_9876"),
            "node-local client secrets must never travel: {}",
            bundle.config_toml
        );
        let parsed = sito_core::config::Config::from_toml_str(&bundle.config_toml)
            .expect("sanitized weighted bundle parses as config v2");
        assert_eq!(parsed.server.role, "slave");
        assert_eq!(parsed.upstream.weights, vec![3, 1]);
        assert_eq!(
            parsed.upstream.servers,
            vec!["tls://dns.quad9.net", "1.1.1.1"]
        );
        assert_eq!(parsed.upstream.per_domain.len(), 1);
        assert_eq!(parsed.upstream.per_domain[0].domains, vec!["lan"]);
        assert_eq!(parsed.upstream.per_domain[0].weights, vec![4, 1]);
        assert!(
            bundle.config_toml.contains("per_domain"),
            "shared per-domain rules must be in the bundle: {}",
            bundle.config_toml
        );
    }

    /// F1: per-client scoped upstream weights are shared configuration and
    /// must travel in the bundle, while node-local client secrets remain
    /// stripped.
    #[test]
    fn test_ha_sanitizer_replicates_per_client_weights_and_strips_secrets() {
        let master_toml = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"

[upstream]
servers = ["1.1.1.1", "1.0.0.1"]
weights = [3, 1]

[clients]
[[clients.entries]]
name = "phone"
use_global_upstreams = false
upstreams = ["1.1.1.1", "9.9.9.9"]

[clients.entries.upstream_weights]
"9.9.9.9" = 20

[clients.client_id_secrets]
phone = "client_shared_secret_9876"
"#;
        let config = sito_core::config::Config::from_toml_str(master_toml)
            .expect("weighted per-client config is valid");
        let bundle = build_config_bundle(&config, master_toml, 4, 1, &[])
            .expect("per-client weighted bundle builds");

        assert!(
            bundle.config_toml.contains("upstream_weights")
                && bundle.config_toml.contains("9.9.9.9"),
            "per-client weights must be in the bundle: {}",
            bundle.config_toml
        );
        assert!(
            !bundle.config_toml.contains("client_id_secrets")
                && !bundle.config_toml.contains("client_shared_secret_9876"),
            "node-local client secrets must never travel: {}",
            bundle.config_toml
        );
        let parsed = sito_core::config::Config::from_toml_str(&bundle.config_toml)
            .expect("sanitized per-client weighted bundle parses as config v2");
        let clients = parsed
            .clients
            .as_ref()
            .and_then(toml::Value::as_table)
            .expect("structured clients are replicated");
        assert!(clients.get("client_id_secrets").is_none());
        let entries = clients
            .get("entries")
            .and_then(toml::Value::as_array)
            .expect("client entries");
        let weights = entries[0]
            .get("upstream_weights")
            .and_then(toml::Value::as_table)
            .expect("per-client weights survive the bundle");
        assert_eq!(
            weights.get("9.9.9.9").and_then(toml::Value::as_integer),
            Some(20)
        );
    }

    #[test]
    fn sanitized_configs_equal_ignores_formatting_but_detects_value_changes() {
        let a = "config_version = 2\n[server]\nrole = \"slave\"\n";
        let b =
            "# a reformatted document\nconfig_version = 2\n\n[server]\nrole    =    \"slave\"\n";

        assert!(
            sanitized_configs_equal(a, b),
            "formatting-only differences must compare equal"
        );
        assert!(
            !sanitized_configs_equal(a, "config_version = 2\n[server]\nrole = \"master\"\n"),
            "a value change must be detected"
        );

        // Byte fallback when either side is not valid TOML.
        assert!(sanitized_configs_equal("not toml", "not toml"));
        assert!(!sanitized_configs_equal("not toml", "other"));
    }

    /// WP-1.3/D11: the sanitizer output is a valid config v2 document. A v2
    /// parser rejects removed legacy keys, so the sanitizer must strip them
    /// before the slave ever parses the bundle.
    #[test]
    fn test_sanitized_bundle_parses_as_config_v2() {
        let master_toml = r#"
config_version = 2

[server]
role = "master"
instance_name = "master-prod"
data_dir = "/var/lib/sito"

[upstream]
servers = ["1.1.1.1"]

[ha]
replication_port = 8953

[auth]
session_ttl_hours = 12
admin_password_hash = "$argon2id$legacy"
tokens = ["legacy"]

[clients]
client_id_secrets = { "kids-tablet" = "client_shared_secret_9876" }

[integrations.mikrotik]
url = "https://192.168.1.1"
token = "legacy-token"
password = "legacy-password"
"#;
        let sanitized = sanitize_config_for_bundle(master_toml).expect("sanitize");
        let parsed = sito_core::config::Config::from_toml_str(&sanitized)
            .expect("sanitized HA bundle must parse as config v2");
        assert_eq!(parsed.server.role, "slave");
        assert_eq!(parsed.config_version, 2);
        assert!(parsed.ha.is_none());
        assert!(
            parsed.clients.is_none()
                || parsed
                    .clients
                    .as_ref()
                    .unwrap()
                    .get("client_id_secrets")
                    .is_none()
        );
    }
}
