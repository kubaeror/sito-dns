//! HA certificate, witness-lease and promotion operator commands.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use sito_core::config::Config;

/// Executes the `ha gen-certs` subcommand.
///
/// `uid`/`gid` transfer every generated certificate and private key to the
/// unprivileged HA runtime user. They must be provided together; clap enforces
/// this for the CLI and the check below covers programmatic callers.
#[cfg(feature = "ha")]
pub fn run_ha_gen_certs(
    dir: &Path,
    master: bool,
    slave: bool,
    san: &[String],
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), anyhow::Error> {
    run_ha_gen_certs_extended(dir, master, slave, false, san, uid, gid)
}

/// Executes `sito ha gen-certs`, optionally including the witness certificate.
///
/// When `witness` is set and neither `master` nor `slave` is requested, only
/// the witness certificate (plus the shared CA) is generated. The witness
/// certificate reuses an existing CA so every HA node keeps one trust anchor.
#[cfg(feature = "ha")]
pub fn run_ha_gen_certs_extended(
    dir: &Path,
    master: bool,
    slave: bool,
    witness: bool,
    san: &[String],
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), anyhow::Error> {
    let ownership = match (uid, gid) {
        (Some(uid), Some(gid)) => Some(sito_ha::CertOwnership { uid, gid }),
        (None, None) => None,
        _ => {
            return Err(anyhow::anyhow!(
                "--uid and --gid must be provided together so the generated keys are usable by exactly one runtime identity"
            ));
        }
    };

    let mut printed = false;
    if master || slave || !witness {
        let certs = sito_ha::generate_ha_certs_with_options(dir, master, slave, san, ownership)
            .map_err(|e| anyhow::anyhow!("Failed to generate HA certificates: {e}"))?;
        print!("{}", certs.summary());
        printed = true;
    }
    if witness {
        let cert = sito_ha::generate_witness_cert(dir, san, ownership)
            .map_err(|e| anyhow::anyhow!("Failed to generate witness certificate: {e}"))?;
        print!("{}", cert.summary());
        printed = true;
    }
    if printed && let Some(owner) = ownership {
        println!(
            "Certificate files are owned by {}:{}; private keys remain mode 0600.",
            owner.uid, owner.gid
        );
    }
    Ok(())
}

/// Runs the built-in witness lease server until the process receives a signal.
#[cfg(feature = "ha")]
pub async fn run_ha_lease_server(
    listen: SocketAddr,
    cluster_id: String,
    cert: PathBuf,
    key: PathBuf,
    token_file: PathBuf,
    state_dir: PathBuf,
) -> Result<(), anyhow::Error> {
    let config = sito_ha::WitnessConfig {
        listen,
        cluster_id,
        cert,
        key,
        token_file,
        state_dir,
    };
    let handle = sito_ha::start_witness_server(config, std::sync::Arc::new(sito_ha::SystemClock))
        .await
        .map_err(|e| anyhow::anyhow!("Failed to start witness lease server: {e}"))?;
    println!(
        "Witness lease server listening on https://{} (state: {})",
        handle.local_addr(),
        handle.state_dir().display()
    );
    println!("Press Ctrl-C to stop. A clean stop does not release an active lease; it expires.");
    if let Err(e) = tokio::signal::ctrl_c().await {
        eprintln!("Failed to wait for shutdown signal: {e}");
    }
    handle.shutdown().await;
    Ok(())
}

/// Executes `sito ha lease-admin set`.
#[cfg(feature = "ha")]
pub fn run_ha_lease_admin_set(
    state_dir: &Path,
    term: u64,
    version: u64,
    bundle_hash: &str,
    allow_equal_version: bool,
    confirm: bool,
) -> Result<(), anyhow::Error> {
    if !confirm {
        return Err(anyhow::anyhow!(
            "Refusing to modify witness state without --confirm. Stop the witness, back up '{}', then re-run with --confirm.",
            state_dir.display()
        ));
    }
    let outcome = if allow_equal_version {
        sito_ha::lease_admin_set_term_only(state_dir, term, version, bundle_hash)
    } else {
        sito_ha::lease_admin_set(state_dir, term, version, bundle_hash)
    }
    .map_err(|e| anyhow::anyhow!("Failed to raise witness lease record: {e}"))?;
    if let Some(backup) = &outcome.backup_path {
        println!("Previous lease record backed up to '{}'.", backup.display());
    }
    println!(
        "Witness record set to term {}, revision {}, version {}, bundle_hash {}. The record is expired; the next acquire takes over at term {}.",
        outcome.record.term,
        outcome.record.revision,
        outcome.record.version,
        outcome.record.bundle_hash,
        outcome.record.term.saturating_add(1)
    );
    Ok(())
}

/// Loads the `[ha.promotion]` identity and data directory for the local CLI.
#[cfg(feature = "ha")]
fn promotion_cli_context(
    config_path: &Path,
    require_enabled: bool,
) -> Result<(PathBuf, sito_ha::config::HaConfig), anyhow::Error> {
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {}",
            config_path.display(),
            e
        )
    })?;
    let config = Config::from_toml_str(&content).map_err(|e| {
        anyhow::anyhow!(
            "Configuration validation failed for '{}': {}",
            config_path.display(),
            e
        )
    })?;
    let ha = sito_ha::config_from_unvalidated(&config)
        .map_err(|e| anyhow::anyhow!("HA configuration validation failed: {e}"))?;
    if require_enabled && !ha.promotion.enabled {
        return Err(anyhow::anyhow!(
            "ha.promotion.enabled is false in '{}'; automatic promotion is not active on this node",
            config_path.display()
        ));
    }
    Ok((config.server.data_dir.clone(), ha))
}

/// Executes `sito ha confirm-promotion`.
///
/// Writes the ADR-0010 one-shot local confirmation for this node. The running
/// candidate consumes it only after master loss, verifies cluster/node identity
/// and age, and removes it. This never bypasses the witness lease.
#[cfg(feature = "ha")]
pub fn run_ha_confirm_promotion(config_path: &Path, confirm: bool) -> Result<(), anyhow::Error> {
    if !confirm {
        return Err(anyhow::anyhow!(
            "Refusing to write a promotion confirmation without --confirm. Run `sito ha confirm-promotion --confirm` on the candidate after verifying master loss."
        ));
    }
    let (data_dir, ha) = promotion_cli_context(config_path, true)?;
    if !ha.promotion.candidate {
        return Err(anyhow::anyhow!(
            "ha.promotion.candidate is false in '{}'; only the designated candidate can use a promotion confirmation",
            config_path.display()
        ));
    }
    if !ha.promotion.require_manual_confirmation {
        return Err(anyhow::anyhow!(
            "ha.promotion.require_manual_confirmation is false in '{}'; the confirmation file would be inert",
            config_path.display()
        ));
    }
    let cluster_id = ha.promotion.cluster_id.clone().ok_or_else(|| {
        anyhow::anyhow!("ha.promotion.cluster_id is required to write a confirmation")
    })?;
    let node_id = ha.promotion.node_id.clone().ok_or_else(|| {
        anyhow::anyhow!("ha.promotion.node_id is required to write a confirmation")
    })?;
    let store = sito_ha::promotion::ConfirmationStore::new(data_dir, cluster_id, node_id);
    let now = chrono::Utc::now().timestamp_millis();
    let confirmation = store
        .confirm(now)
        .map_err(|e| anyhow::anyhow!("Failed to write promotion confirmation: {e}"))?;
    println!(
        "Wrote one-shot promotion confirmation for cluster '{}', node '{}' at '{}' (mode 0600).\nIt authorizes one acquisition after master loss and expires with the heartbeat timeout.",
        confirmation.cluster_id,
        confirmation.node_id,
        store.path().display()
    );
    Ok(())
}

/// Executes `sito ha clear-fence`.
///
/// Removes both durable fence markers after the operator has verified the
/// current master/term. It is a local action and does not grant a lease.
#[cfg(feature = "ha")]
pub fn run_ha_clear_fence(config_path: &Path, confirm: bool) -> Result<(), anyhow::Error> {
    if !confirm {
        return Err(anyhow::anyhow!(
            "Refusing to clear the HA fence without --confirm. Verify the current master/term first, then re-run with --confirm."
        ));
    }
    let (data_dir, ha) = promotion_cli_context(config_path, false)?;
    let cluster_id = ha.promotion.cluster_id.clone().ok_or_else(|| {
        anyhow::anyhow!("ha.promotion.cluster_id is required to validate the fence marker identity")
    })?;
    let node_id = ha.promotion.node_id.clone().ok_or_else(|| {
        anyhow::anyhow!("ha.promotion.node_id is required to validate the fence marker identity")
    })?;
    let store = sito_ha::promotion::FenceStore::new(data_dir.clone(), cluster_id, node_id);
    if let Some(marker) = store
        .load()
        .map_err(|e| anyhow::anyhow!("Failed to read the fence marker: {e}"))?
    {
        println!(
            "Clearing fence for cluster '{}', node '{}', fenced term {}, reason '{}'.",
            marker.cluster_id, marker.node_id, marker.fenced_term, marker.reason
        );
    }
    store
        .clear()
        .map_err(|e| anyhow::anyhow!("Failed to clear the fence marker: {e}"))?;
    println!(
        "Removed '{}' and '{}'. This does not grant a lease; the node must acquire a new term from the witness. If the server is running, restart it so the in-memory fence state is re-read.",
        store.marker_path().display(),
        store.pending_path().display()
    );
    Ok(())
}

/// Executes `sito ha rotate-signing-key`.
///
/// This is an offline operator action: it refuses while the service lease is
/// held, backs up the current key and state, generates a new Ed25519 key,
/// re-seals `ha_state.toml` with a strictly higher term/version, and prints the
/// new `master_pubkey` that every slave must configure before the master is
/// restarted. It never contacts the witness, acquires a witness lease or
/// publishes a bundle.
#[cfg(feature = "ha")]
pub fn run_ha_rotate_signing_key(
    config_path: &Path,
    confirm: bool,
    term: Option<u64>,
    version: Option<u64>,
) -> Result<sito_ha::SigningKeyRotation, anyhow::Error> {
    if !confirm {
        return Err(anyhow::anyhow!(
            "Refusing to rotate the HA signing key without --confirm. Stop the service, verify a backup exists, then re-run `sito ha rotate-signing-key --confirm`."
        ));
    }

    let content = std::fs::read_to_string(config_path).map_err(|error| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {error}. Refusing to guess a data directory for key rotation.",
            config_path.display()
        )
    })?;
    let config = Config::from_toml_str(&content).map_err(|error| {
        anyhow::anyhow!(
            "Configuration validation failed for '{}': {error}",
            config_path.display()
        )
    })?;
    if config.server.role != "master" {
        return Err(anyhow::anyhow!(
            "Refusing to rotate the HA signing key: '{}' sets server.role = \"{}\"; only an HA master owns ha_signing.key",
            config_path.display(),
            config.server.role
        ));
    }
    let data_dir = config.server.data_dir.clone();
    if !data_dir.is_absolute() {
        return Err(anyhow::anyhow!(
            "Refusing to rotate the HA signing key: server.data_dir '{}' is relative. The running server resolves it against its own working directory, so the CLI could rotate a different directory.",
            data_dir.display()
        ));
    }
    if !data_dir.is_dir() {
        return Err(anyhow::anyhow!(
            "Refusing to rotate the HA signing key: data directory '{}' does not exist",
            data_dir.display()
        ));
    }

    match crate::service_lock::status(&data_dir).map_err(|error| {
        anyhow::anyhow!(
            "Refusing to rotate the HA signing key: cannot inspect the service lease in '{}': {error}",
            data_dir.display()
        )
    })? {
        crate::service_lock::ServiceStatus::Stopped => {}
        crate::service_lock::ServiceStatus::Running { pid } => {
            return Err(service_running_error(&data_dir, pid));
        }
    }
    // Hold the same lease the server uses for the whole mutation so a server
    // cannot start between the status check and the key replacement.
    let lease = crate::service_lock::ServiceLease::acquire(&data_dir).map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            service_running_error(&data_dir, None)
        } else {
            anyhow::anyhow!(
                "Refusing to rotate the HA signing key: cannot acquire the service lease in '{}': {error}",
                data_dir.display()
            )
        }
    })?;

    let rotation = sito_ha::rotate_master_signing_key(&data_dir, term, version)
        .map_err(|error| anyhow::anyhow!("HA signing-key rotation failed: {error}"))?;

    println!(
        "Rotated the HA master signing key in '{}'.",
        data_dir.display()
    );
    println!(
        "Previous key backed up to '{}' (mode 0600).",
        rotation.key_backup.display()
    );
    println!(
        "Previous state backed up to '{}' (mode 0600).",
        rotation.state_backup.display()
    );
    println!(
        "Re-sealed state at term {} version {} (was term {} version {}); the new key file is mode 0600.",
        rotation.term, rotation.version, rotation.previous_term, rotation.previous_version
    );
    println!();
    println!("New master_pubkey (configure this on every slave):");
    println!("  {}", rotation.master_pubkey);
    println!("  (Base64 form: {})", rotation.master_pubkey_b64);
    println!();
    println!("Next steps:");
    println!(
        "1. On EVERY slave, edit [ha] master_pubkey in its config.toml:\n     master_pubkey = \"{}\"",
        rotation.master_pubkey
    );
    println!(
        "   Leave master_fingerprint unchanged: it pins the TLS certificate, not the signing key."
    );
    println!(
        "2. Restart the master:\n     systemctl restart sito\n     # Docker: docker compose restart sito"
    );
    println!(
        "3. Restart each slave (or let it reconnect). A slave still configured with the old key rejects the new signed bundle with a signature-verification failure; it keeps its last applied configuration."
    );
    println!(
        "4. Verify on the master: GET /api/v2/ha/status must report master_pubkey {} and a version >= {}. If config.toml changed while the service was stopped, the master republishes once more and the reported version will be higher; GET /api/v2/ha/slaves must show every slave synced at the master's reported version.",
        rotation.master_pubkey, rotation.version
    );
    if let Ok(ha) = sito_ha::config_from_unvalidated(&config) {
        if let Some(configured) = ha.master_pubkey.as_deref() {
            let matches = sito_ha::parse_public_key(configured)
                .ok()
                .zip(sito_ha::parse_public_key(&rotation.master_pubkey).ok())
                .is_some_and(|(configured, new)| configured == new);
            if !matches {
                println!(
                    "WARNING: this master's own [ha] master_pubkey still names '{configured}'. It is inert for role = \"master\", but update or remove it so a future role change cannot trust the old signing key."
                );
            }
        }
        if ha.promotion.enabled {
            println!(
                "5. [ha.promotion] is enabled: this command did not contact the witness. Its record term must be at least {} (the re-sealed state term); acquisition refuses a record below max(applied_term, state_term).",
                rotation.term
            );
            match rotation.published_baseline.as_ref() {
                Some(baseline) => println!(
                    "   Use the preserved published baseline, never the staged pending version {}. `--allow-equal-version` raises only the term and keeps the same published version/hash; the strict lease-admin path refuses that equal version. With the witness stopped:\n     sito ha lease-admin set --state-dir <WITNESS_STATE_DIR> --term <TERM >= {}> --version {} --bundle-hash {} --allow-equal-version --confirm\n   Then restart the master. See docs/runbook-witness.md.",
                    rotation.version, rotation.term, baseline.version, baseline.hash
                ),
                None => println!(
                    "   This legacy state has no stored published baseline. Reconcile it before restarting, or set the witness record manually (term >= {}, with the true last published version and hash) while the witness is stopped. See docs/runbook-witness.md.",
                    rotation.term
                ),
            }
        }
    }
    println!();
    println!(
        "No witness request, witness lease or bundle publish was performed by this command. Keep '{}' and '{}' until every node reports synced.",
        rotation.key_backup.display(),
        rotation.state_backup.display()
    );

    drop(lease);
    Ok(rotation)
}

/// Shared live-service refusal wording for `rotate-signing-key`.
#[cfg(feature = "ha")]
fn service_running_error(data_dir: &Path, pid: Option<u32>) -> anyhow::Error {
    let holder = pid.map_or_else(
        || "a live server".to_string(),
        |pid| format!("a live server (pid {pid})"),
    );
    anyhow::anyhow!(
        "Refusing to rotate the HA signing key: {holder} holds the service lease in '{}'. Stop the service first (systemctl stop sito, or docker compose stop sito), then re-run with --confirm.",
        data_dir.display()
    )
}
