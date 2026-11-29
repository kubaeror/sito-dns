//! Application of a master configuration push to the local server.

use std::collections::HashMap;

use tracing::{error, info};

use sito_clients::ClientsConfig;
use sito_core::config::Config;
use sito_rewrites::RewritesConfig;

use crate::bundle::{
    push_payload_hash, shared_config_digest, substitute_secrets,
    verify_and_unpack_push_with_watermark,
};
use crate::error::HaError;
use crate::protocol::HaMessage;
use crate::slave::state::SlaveStatusTracker;

use super::SlaveAppHandles;
use super::config_merge::{build_persisted_config, local_client_id_secrets};
use super::{MergedPushConfig, PushApplyError, PushMerge};

/// Applies a configuration push to the local server handles.
///
/// Implements rollback safety: if staging verification, validation or the
/// atomic persist fails, the previous configuration stays live, the state
/// transitions to `Degraded`, and an error is returned (the caller then ACKs
/// `applied: false`). Persisting happens before the push is acknowledged, so a
/// push is never reported as applied when it is not durable.
pub async fn apply_config_push(
    push: &HaMessage,
    tracker: &SlaveStatusTracker,
    handles: &SlaveAppHandles,
    master_pubkey: &[u8],
) -> Result<u64, HaError> {
    let watermark = tracker.get_watermark();

    // 1. Verify cryptographic signature, checksum, term and monotonicity
    //    against the persisted watermark (not only the in-memory counter, so a
    //    process restart cannot lose the replay guard).
    let bundle =
        match verify_and_unpack_push_with_watermark(push, watermark.as_ref(), master_pubkey) {
            Ok(b) => b,
            Err(e) => {
                tracker.mark_degraded(format!("Validation/Signature verification failed: {e}"));
                return Err(e);
            }
        };
    let payload_hash = match push_payload_hash(push) {
        Ok(hash) => hash,
        Err(e) => {
            tracker.mark_degraded(format!("Validation/Signature verification failed: {e}"));
            return Err(e);
        }
    };

    // Before the first watermark exists (fresh node or a test harness), fall
    // back to the in-memory applied version so the monotonicity guard is not
    // weakened by the watermark refactor.
    if watermark.is_none() && bundle.version <= tracker.get_version() {
        let err = HaError::Validation {
            field: "version".to_string(),
            reason: format!(
                "Push version {} is not greater than the current applied version {} (monotonicity violation/replay rejected)",
                bundle.version,
                tracker.get_version()
            ),
        };
        tracker.mark_degraded(format!("Validation/Signature verification failed: {err}"));
        return Err(err);
    }

    // An identical re-delivery of the already-applied bundle needs no work and
    // must not rewrite local configuration; acknowledge it as synced. A newer
    // term with the same payload only records the promoted epoch. A locally
    // drifted configuration (or a legacy watermark without a digest) must not
    // take this shortcut: it has to apply the bundle so the on-disk document
    // matches the shared state and a digest is recorded.
    if let Some(ref applied) = watermark
        && bundle.version == applied.version
        && payload_hash == applied.normalized_hash()
        && !tracker.requires_full_apply()
    {
        if bundle.term > applied.term {
            tracker.persist_watermark_with_identity(
                bundle.version,
                bundle.term,
                &payload_hash,
                applied.applied_config_digest.as_deref(),
                Some(&bundle.signing_key_fingerprint),
            )?;
        }
        tracker.mark_synced_with_term(bundle.version, bundle.term);
        return Ok(bundle.version);
    }

    // 2. Secret substitution. Placeholders resolve from the process
    // environment only (`DNSD_SECRET_<NAME>`, then `<NAME>`); there is no
    // on-disk local secret store. Fail closed: a push referencing a secret
    // this slave does not have must be rejected rather than silently replacing
    // credentials with empty strings.
    let substituted_toml = match substitute_secrets(&bundle.config_toml, &HashMap::new(), false) {
        Ok(s) => s,
        Err(e) => {
            tracker.mark_degraded(format!("Secret substitution failed: {e}"));
            return Err(e);
        }
    };

    // 3. Staging configuration validation: the pushed document must parse
    //    before node-local state is merged into it.
    let _staging_config = match Config::from_toml_str(&substituted_toml) {
        Ok(cfg) => cfg,
        Err(e) => {
            let reason = format!("Staging configuration validation failed: {e}");
            tracker.mark_degraded(reason.clone());
            return Err(HaError::Validation {
                field: "config".to_string(),
                reason,
            });
        }
    };
    // The structured bundle fields are authoritative: a `null` `rewrites`
    // value means "remove the local rewrites", not "keep the previous ones".
    // Validate the typed rewrites here; the raw value is copied verbatim into
    // the applied/persisted configuration below so a restart observes exactly
    // what was applied.
    let _staging_rewrites: Option<RewritesConfig> = match bundle.rewrites {
        Some(ref r_val) => match r_val.clone().try_into() {
            Ok(rc) => Some(rc),
            Err(e) => {
                let reason = format!("Staging rewrites parsing failed: {e}");
                tracker.mark_degraded(reason.clone());
                return Err(HaError::Validation {
                    field: "rewrites".to_string(),
                    reason,
                });
            }
        },
        None => None,
    };

    // Staging clients validation if present. Per-client shared secrets are
    // stripped from replicated configuration; keep the node-local values.
    let mut staging_clients: Option<ClientsConfig> = match bundle.clients {
        Some(ref c_val) => match c_val.clone().try_into() {
            Ok(cc) => Some(cc),
            Err(e) => {
                let reason = format!("Staging clients parsing failed: {e}");
                tracker.mark_degraded(reason.clone());
                return Err(HaError::Validation {
                    field: "clients".to_string(),
                    reason,
                });
            }
        },
        None => None,
    };
    // 4/5. Merge and apply under the configuration apply lock. Node-local
    // state (identity, listener/TLS, secrets, logging) is read from the live
    // snapshot *inside* the applier while it holds the apply lock, and that
    // lock is held through the persist. A node-local edit therefore serializes
    // entirely before this merge (and is preserved) or entirely after it (and
    // reads the pushed configuration), so it can never be silently reverted.
    // The lock is not held across network I/O: the callback only reads the
    // node-local file and builds the document.
    let config_path = handles.config_path.clone();
    let tracker_for_merge = tracker.clone();
    let bundle_for_merge = bundle.clone();
    let merge: PushMerge<'_> = Box::new(move |live_config: &Config| {
        Box::pin(async move {
            if let Some(ref mut clients) = staging_clients {
                for (name, secret) in local_client_id_secrets(live_config) {
                    clients.client_id_secrets.entry(name).or_insert(secret);
                }
            }
            // The authoritative typed clients table (including the preserved
            // node-local secrets) replaces the raw pushed value.
            let clients_value = match staging_clients {
                Some(ref clients) => match toml::Value::try_from(clients) {
                    Ok(value) => Some(value),
                    Err(e) => {
                        let reason =
                            format!("Failed to serialize staged clients configuration: {e}");
                        tracker_for_merge.mark_degraded(reason.clone());
                        return Err(HaError::Validation {
                            field: "clients".to_string(),
                            reason,
                        });
                    }
                },
                None => None,
            };

            let document = match build_persisted_config(
                &substituted_toml,
                &bundle_for_merge,
                config_path.as_deref(),
                live_config,
                clients_value,
            )
            .await
            {
                Ok(document) => document,
                Err(e) => {
                    let reason = format!(
                        "Refusing to persist pushed configuration without the node-local configuration: {e}"
                    );
                    error!(error = %e, "Refusing to apply pushed configuration");
                    tracker_for_merge.mark_degraded(reason.clone());
                    return Err(HaError::Rollback(reason));
                }
            };
            let apply_config = match Config::from_toml_str(&document) {
                Ok(cfg) => cfg,
                Err(e) => {
                    let reason = format!("Merged pushed configuration is invalid: {e}");
                    tracker_for_merge.mark_degraded(reason.clone());
                    return Err(HaError::Validation {
                        field: "config".to_string(),
                        reason,
                    });
                }
            };
            Ok(MergedPushConfig {
                config: apply_config,
                document,
            })
        })
    });

    // Single apply/persist path. The applier applies every component
    // (including the hook-owned DNSSEC/listener/scoped-upstream pieces) and
    // persists the document atomically under the apply lock. It rolls the
    // in-memory apply back when the persist fails, so on `Err` nothing has
    // changed durably or live, the version does not advance, and the caller
    // ACKs `applied: false`.
    let applied = match handles.applier.apply_and_persist(merge).await {
        Ok(applied) => applied,
        Err(PushApplyError::Merge(error)) => {
            // The merge callback already recorded the degraded reason.
            return Err(error);
        }
        Err(PushApplyError::Apply(detail)) => {
            let reason = format!("Failed to apply pushed configuration: {detail}");
            error!(
                error = %detail,
                "Failed to apply pushed configuration; refusing to acknowledge the push"
            );
            tracker.mark_degraded(reason.clone());
            return Err(HaError::Rollback(reason));
        }
    };
    let document = applied.document;
    let previous = applied.previous;

    // Persist the applied-version watermark and the digest of the shared
    // projection of the document that was applied before acknowledging: a
    // crash between apply and ACK must still leave a restart able to reject
    // replays and detect a shared-field edit, while node-local edits (identity,
    // listener/TLS, secrets) do not force a spurious full apply.
    let applied_config_digest = shared_config_digest(&document);
    if let Err(e) = tracker.persist_watermark_with_identity(
        bundle.version,
        bundle.term,
        &payload_hash,
        Some(&applied_config_digest),
        Some(&bundle.signing_key_fingerprint),
    ) {
        let reason = format!("Failed to persist the applied-version watermark: {e}");
        error!(
            error = %e,
            version = bundle.version,
            "Configuration was applied but the watermark could not be persisted; rolling back instead of acknowledging"
        );
        // The push is applied and persisted but cannot be recorded durably as
        // applied. Leaving it live would serve (and silently keep) a
        // configuration the master was told was not applied. Restore the exact
        // previous live configuration and document before refusing the ACK.
        match handles.applier.restore_previous(previous).await {
            Ok(()) => {
                tracker.mark_degraded(reason.clone());
                Err(HaError::Rollback(reason))
            }
            Err(restore_error) => {
                let detail = format!(
                    "ha_watermark_diverged: the pushed configuration was applied but its applied-version watermark could not be persisted ({e}) and rolling the push back failed ({restore_error}); the live configuration and config.toml may not match the last acknowledged bundle"
                );
                error!(
                    error = %restore_error,
                    "Failed to restore the previous configuration after a watermark failure; the slave is diverged"
                );
                tracker.mark_degraded(detail.clone());
                Err(HaError::Rollback(detail))
            }
        }
    } else {
        // Mark tracker as synced (a successful apply is the only path that
        // clears a `Degraded` state).
        tracker.mark_synced_with_term(bundle.version, bundle.term);
        // Only now, after the apply, the durable persist and the watermark
        // write, may a fresh slave start its DNS listeners. A rejected bundle,
        // a failed watermark write or a failed rollback never reaches this
        // point.
        tracker.signal_dns_ready();
        #[allow(clippy::cast_precision_loss)]
        handles
            .metrics
            .set_ha_config_version(&tracker.instance_name, bundle.version as f64);

        info!(
            instance = %tracker.instance_name,
            version = bundle.version,
            "Successfully applied and synchronized configuration bundle from master"
        );

        Ok(bundle.version)
    }
}
