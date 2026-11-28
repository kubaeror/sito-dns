//! CLI arguments and subcommand execution for sito.

use crate::db_maintenance::{
    DB_MIGRATE_LOCK_FILE, OwnershipGuard, acquire_db_migration_lock, file_owner,
    inspect_db_without_writes, migration_created_paths, restore_ownership, stats_backup_path,
};
use clap::{Parser, Subcommand};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use rand::RngExt;
use sito_core::config::Config;
use sito_stats::{MigrationMode, StatsDb, StatsOpenOptions};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

pub use crate::db_anonymize::{DbAnonymizeOptions, DbAnonymizeOutcome, run_db_anonymize};

/// Conventional system-wide configuration path used by packages and the
/// systemd unit.
pub const SYSTEM_CONFIG_PATH: &str = "/etc/sito/config.toml";

/// Resolves the configuration path for server-side commands.
///
/// `--config` always wins. Otherwise an existing `./config.toml` (development
/// and manual installs) is preferred, then the system path. When neither
/// exists the relative default is returned so first-boot setup can create it;
/// commands that must fail closed use [`resolve_update_config_path`] instead.
pub fn resolve_config_path(explicit: Option<&Path>) -> PathBuf {
    resolve_config_path_from(
        explicit,
        Path::new("config.toml"),
        Path::new(SYSTEM_CONFIG_PATH),
    )
}

fn resolve_config_path_from(explicit: Option<&Path>, local: &Path, system: &Path) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if local.is_file() {
        return local.to_path_buf();
    }
    if system.is_file() {
        return system.to_path_buf();
    }
    local.to_path_buf()
}

/// Resolves the configuration path for `sito update`, which cannot run without
/// knowing the persisted signature policy.
///
/// An existing `/etc/sito/config.toml` is preferred over `./config.toml`
/// because updates are usually run as root from an arbitrary cwd. If both
/// exist the choice is ambiguous and `--config` is required, so the CLI cannot
/// lock a different data directory than the server.
pub fn resolve_update_config_path(explicit: Option<&Path>) -> Result<PathBuf, anyhow::Error> {
    resolve_update_config_path_from(
        explicit,
        Path::new("config.toml"),
        Path::new(SYSTEM_CONFIG_PATH),
    )
}

fn resolve_update_config_path_from(
    explicit: Option<&Path>,
    local: &Path,
    system: &Path,
) -> Result<PathBuf, anyhow::Error> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    // A system configuration wins over a relative file for updates: the
    // operator may run the command from any cwd after stopping the service,
    // and a stray ./config.toml must not silently change the signature policy.
    //
    // When both exist the choice is ambiguous, and choosing either one could
    // make the CLI lock a different data directory than a server started with
    // an explicit --config. Require the operator to pass the same --config
    // instead of guessing.
    if system.is_file() && local.is_file() {
        return Err(anyhow::anyhow!(
            "Refusing to update: both '{}' and '{}' exist, so the configuration (and its update lock data_dir) is ambiguous. Pass 'sito update --config <path>' with the same configuration the server runs with.",
            system.display(),
            local.display()
        ));
    }
    if system.is_file() {
        return Ok(system.to_path_buf());
    }
    if local.is_file() {
        return Ok(local.to_path_buf());
    }
    Err(anyhow::anyhow!(
        "Refusing to update: no configuration file found at '{}' or '{}'. Pass 'sito update --config <path>' (or place --config before the subcommand) to choose the configuration explicitly (system installs use {}).",
        system.display(),
        local.display(),
        SYSTEM_CONFIG_PATH
    ))
}

#[derive(Parser, Debug)]
#[command(
    name = "sito",
    author,
    version,
    about = "High-performance, self-hosted, filtering DNS server"
)]
pub struct Cli {
    /// Path to configuration file (default: ./config.toml when present, then
    /// /etc/sito/config.toml)
    #[arg(short, long)]
    pub config: Option<PathBuf>,

    /// Skip web-based setup wizard gating and start with defaults immediately
    #[arg(long)]
    pub no_setup: bool,

    /// Internal image entrypoint mode: migrate the stats database before the
    /// server starts. The distroless image has no shell, so the published
    /// `ENTRYPOINT` selects this mode instead of running a wrapper script.
    /// Not part of the supported host CLI.
    #[arg(long, hide = true)]
    pub container_entrypoint: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

impl Cli {
    /// Configuration path after applying an explicit `--config` or
    /// auto-detection (see [`resolve_config_path`]).
    pub fn config_path(&self) -> PathBuf {
        resolve_config_path(self.config.as_deref())
    }
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Validate configuration file syntax and constraints without starting server
    CheckConfig {
        /// Optional path to configuration file to check (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Check server health via local DNS probe
    Healthcheck {
        /// Target server address to probe (default 127.0.0.1:53 or port from config)
        #[arg(short, long)]
        address: Option<SocketAddr>,
        /// Probe timeout in milliseconds
        #[arg(short, long, default_value = "2000")]
        timeout_ms: u64,
        /// Accept the admin web interface as healthy only while the server
        /// reports first-boot setup pending (DNS listeners are not bound yet).
        /// Disabled by default: without a confirmed setup-pending status a
        /// failed DNS probe stays a failure.
        #[arg(long)]
        setup_fallback: bool,
    },
    /// Create a tar.gz backup archive of configuration and metadata
    Backup {
        /// Optional path to configuration file to back up (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Destination archive file path (.tar.gz)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Restore configuration from a backup archive (.tar.gz)
    Restore {
        /// Path to backup archive (.tar.gz) to restore
        #[arg(short, long)]
        input: PathBuf,
        /// Destination configuration file path (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Overwrite destination configuration file if it already exists
        #[arg(short, long)]
        force: bool,
    },
    /// High Availability clustering management
    #[cfg(feature = "ha")]
    Ha {
        #[command(subcommand)]
        command: HaCommands,
    },
    /// Configuration schema management
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    /// Statistics database maintenance
    Db {
        #[command(subcommand)]
        command: DbCommands,
    },
    /// Check for and install software updates
    Update {
        /// Optional path to configuration file (defaults to main --config; the
        /// long form is required because -c selects --check)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Only check for available updates without installing
        #[arg(short, long)]
        check: bool,
        /// Force update even if already running the latest version
        #[arg(short, long)]
        force: bool,
        /// Optional custom GitHub repository (e.g. kubaeror/sito-dns)
        #[arg(long)]
        repo: Option<String>,
    },
    /// Reset administrative credentials (re-bootstrap admin user)
    ResetAdmin {
        /// Optional path to configuration file (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// New admin password (a random one is generated and printed once when omitted)
        #[arg(short, long)]
        password: Option<String>,
        /// Also delete every non-admin account (full account-store replacement)
        #[arg(long = "reset-all", alias = "reset-users")]
        reset_all: bool,
        /// Allow the reset while sito is running. The running server keeps its
        /// in-memory credentials/sessions until it is restarted.
        #[arg(long)]
        force: bool,
    },
    /// Invalidate all persisted web sessions and API tokens (users are kept)
    ResetSessions {
        /// Optional path to configuration file (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Allow the reset while sito is running. Live sessions and API tokens
        /// stay valid until the running server is restarted.
        #[arg(long)]
        force: bool,
    },
    /// Clear the persisted query log
    ClearQueryLog {
        /// Optional path to configuration file (defaults to main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Preserve hourly rollups (aggregate totals, top domains, hashed
        /// client identifiers). By default both query_log and stats_hourly are
        /// erased.
        #[arg(long)]
        keep_aggregates: bool,
        /// Allow clearing while the server is running. The running process
        /// keeps its SQLite connections; stop the service when possible.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommands {
    /// Migrate a v1 configuration document to config v2
    Migrate {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Source schema version (only `v1` is supported)
        #[arg(long)]
        from: String,
        /// Destination schema version (only `v2` is supported)
        #[arg(long)]
        to: String,
        /// Write a 0600 backup of the original document next to it
        /// (`<config>.v1.bak`) before replacing the file
        #[arg(long)]
        backup: bool,
        /// Replace the safe 2.0 defaults instead of preserving v1 behavior
        #[arg(long = "adopt-safe-defaults")]
        adopt_safe_defaults: bool,
        /// Drop unknown keys (reported in the migration report) instead of
        /// failing. Only this explicit flag accepts unknown keys.
        #[arg(long = "ignore-unknown-keys")]
        ignore_unknown_keys: bool,
        /// Print the machine-readable migration report as JSON
        #[arg(long)]
        json: bool,
    },
    /// Internal: migrate a v1 document only when it is still v1
    ///
    /// Used by `contrib/install.sh` before the statistics-database migration so
    /// the installer and the container entrypoint share one migration path.
    #[command(hide = true)]
    AutoMigrate {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

/// Statistics database subcommands.
#[derive(Subcommand, Debug)]
pub enum DbCommands {
    /// Migrate the stats database to the schema version supported by this binary
    Migrate {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Inspect and print the planned migration without modifying the
        /// database or creating a backup
        #[arg(long)]
        dry_run: bool,
        /// Skip the 0600 pre-migration backup. Rolling back then requires your
        /// own copy of the database.
        #[arg(long)]
        no_backup: bool,
    },
    /// Retroactively mask client IPs and remove client names from query_log
    Anonymize {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Anonymize every query_log row. Required in 2.0: there is no
        /// per-client or date-range selection yet.
        #[arg(long, required = true)]
        all: bool,
        /// Report how many rows would change without creating or modifying
        /// anything in the live data directory
        #[arg(long)]
        dry_run: bool,
    },
}

#[cfg(feature = "ha")]
#[derive(Subcommand, Debug)]
pub enum HaCommands {
    /// Generate self-signed CA and mTLS certificate/key pairs with BLAKE3 fingerprint pinning
    GenCerts {
        /// Destination directory to save generated certificates and private keys
        #[arg(short, long, default_value = "certs")]
        dir: PathBuf,
        /// Generate master server certificate
        #[arg(long)]
        master: bool,
        /// Generate slave client certificate
        #[arg(long)]
        slave: bool,
        /// Generate the witness lease-server certificate (server auth) using the
        /// same CA as the master/slave certificates
        #[arg(long)]
        witness: bool,
        /// Additional subject alternative name for the generated certificates
        /// (hostname or IP address). Repeatable.
        #[arg(long = "san", value_name = "HOST_OR_IP", action = clap::ArgAction::Append)]
        san: Vec<String>,
        /// Transfer the generated certificates and private keys to this uid.
        /// Requires --gid. Use the runtime user (for example 65532 in the
        /// container image) so an unprivileged daemon can read its key.
        #[arg(long, requires = "gid", value_name = "UID")]
        uid: Option<u32>,
        /// Transfer the generated certificates and private keys to this gid.
        /// Requires --uid.
        #[arg(long, requires = "uid", value_name = "GID")]
        gid: Option<u32>,
    },
    /// Run the built-in TLS witness lease server (a separate host, not an HA node)
    LeaseServer {
        /// TCP listen address
        #[arg(long, default_value = "0.0.0.0:8954")]
        listen: SocketAddr,
        /// Cluster identifier; every client request must match it
        #[arg(long)]
        cluster_id: String,
        /// PEM server certificate (server-auth)
        #[arg(long)]
        cert: PathBuf,
        /// PEM private key for --cert (mode 0600)
        #[arg(long)]
        key: PathBuf,
        /// Shared bearer token file (mode 0600)
        #[arg(long)]
        token_file: PathBuf,
        /// Durable state directory (created mode 0700)
        #[arg(long)]
        state_dir: PathBuf,
    },
    /// Offline witness lease maintenance (stop the witness first)
    LeaseAdmin {
        #[command(subcommand)]
        command: LeaseAdminCommands,
    },
    /// Write a one-shot local confirmation so the candidate may acquire the lease
    ConfirmPromotion {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Required confirmation; writes `<data_dir>/ha_promote.confirm` (0600)
        #[arg(long)]
        confirm: bool,
    },
    /// Remove the durable fence markers after operator verification
    ClearFence {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Required confirmation; removes `ha_fence.json` and `ha_fence.pending`
        #[arg(long)]
        confirm: bool,
    },
    /// Offline rotation of the HA master Ed25519 signing key
    ///
    /// Refuses while the service lease is held. Backs up the key and
    /// `ha_state.toml` (mode 0600), writes a new key, re-seals the state with a
    /// strictly higher term/version, and prints the new `master_pubkey` for
    /// every slave. It does not contact the witness or publish a bundle.
    RotateSigningKey {
        /// Optional path to configuration file (defaults to the main --config)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Required confirmation; the old key and state are backed up first
        #[arg(long)]
        confirm: bool,
        /// New cluster term; must be strictly greater than the current state
        /// (default: current + 1)
        #[arg(long)]
        term: Option<u64>,
        /// New configuration version; must be strictly greater than the
        /// current state (default: max(bundle version, published baseline
        /// version) + 1)
        #[arg(long)]
        version: Option<u64>,
    },
}

/// Offline witness lease administration.
#[cfg(feature = "ha")]
#[derive(Subcommand, Debug)]
pub enum LeaseAdminCommands {
    /// Raise the witness record above the cluster high-water mark
    Set {
        /// Witness state directory (the running witness must be stopped)
        #[arg(long)]
        state_dir: PathBuf,
        /// New term; must be greater than the current record term
        #[arg(long)]
        term: u64,
        /// New published version; the default strict mode requires it to be
        /// greater than the current record version
        #[arg(long)]
        version: u64,
        /// Published bundle hash (64 hex characters, with or without blake3:)
        #[arg(long)]
        bundle_hash: String,
        /// Allow an equal version when the bundle hash exactly matches the
        /// current record (required after an offline signing-key rotation). A
        /// higher version still follows the normal strict-rise rule.
        #[arg(long, alias = "term-only")]
        allow_equal_version: bool,
        /// Required confirmation; the previous record is backed up first
        #[arg(long)]
        confirm: bool,
    },
}

/// Executes the `check-config` subcommand.
pub fn run_check_config(path: &Path) -> Result<(), anyhow::Error> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {}",
            path.display(),
            e
        )
    })?;

    let config = Config::from_toml_str(&content).map_err(|e| {
        anyhow::anyhow!(
            "Configuration validation failed for '{}': {}",
            path.display(),
            e
        )
    })?;

    if let Some(ref clients_val) = config.clients {
        let _: sito_clients::ClientsConfig = clients_val.clone().try_into().map_err(|e| {
            anyhow::anyhow!(
                "Clients configuration validation failed for '{}': {}",
                path.display(),
                e
            )
        })?;
    }

    if let Some(ref rewrites_val) = config.rewrites {
        let _: sito_rewrites::RewritesConfig = rewrites_val.clone().try_into().map_err(|e| {
            anyhow::anyhow!(
                "Rewrites configuration validation failed for '{}': {}",
                path.display(),
                e
            )
        })?;
    }

    // Validate every remaining TOML-valued section (web/auth/stats/ha/
    // integrations) so check-config catches what startup would reject.
    crate::server::validate_typed_sections(&config).map_err(|e| {
        anyhow::anyhow!(
            "Configuration validation failed for '{}': {}",
            path.display(),
            e
        )
    })?;

    // `ha.allow_insecure_ws = true` is a valid explicit opt-in, but one that
    // removes transport encryption. Report the risk (and inert/contradictory
    // uses that validation tolerates) instead of remaining silent.
    #[cfg(feature = "ha")]
    {
        let warnings = ha_plaintext_warnings(&config).map_err(|e| {
            anyhow::anyhow!(
                "Configuration validation failed for '{}': {}",
                path.display(),
                e
            )
        })?;
        for warning in warnings {
            eprintln!("Warning: {warning}");
        }
    }

    if let Some(tls) = config.get_tls_config() {
        if let (Some(cert_path), Some(key_path)) = (&tls.cert, &tls.key) {
            sito_transport::load_certificates(cert_path).map_err(|e| {
                anyhow::anyhow!(
                    "TLS certificate verification failed for '{}': {}",
                    cert_path.display(),
                    e
                )
            })?;
            sito_transport::load_private_key(key_path).map_err(|e| {
                anyhow::anyhow!(
                    "TLS private key verification failed for '{}': {}",
                    key_path.display(),
                    e
                )
            })?;
        }
        for sni in &tls.sni_certs {
            sito_transport::load_certificates(&sni.cert).map_err(|e| {
                anyhow::anyhow!(
                    "SNI TLS certificate verification failed for '{}' (domain '{}'): {}",
                    sni.cert.display(),
                    sni.domain,
                    e
                )
            })?;
            sito_transport::load_private_key(&sni.key).map_err(|e| {
                anyhow::anyhow!(
                    "SNI TLS private key verification failed for '{}' (domain '{}'): {}",
                    sni.key.display(),
                    sni.domain,
                    e
                )
            })?;
        }
    }

    println!(
        "Configuration file '{}' is valid (listening on port {}, {} upstreams, {} blocklists configured).",
        path.display(),
        config.dns.port,
        config.upstream.servers.len(),
        config.filtering.lists.len()
    );

    Ok(())
}

/// Returns the HA plaintext-policy warnings that `check-config` prints.
///
/// Kept separate from [`run_check_config`] so the exact operator-facing text
/// is testable without capturing process stderr.
#[cfg(feature = "ha")]
fn ha_plaintext_warnings(config: &sito_core::config::Config) -> anyhow::Result<Vec<String>> {
    if config.ha.is_none() {
        return Ok(Vec::new());
    }
    let ha_config = sito_ha::config_from(config)
        .map_err(|e| anyhow::anyhow!("HA configuration validation failed: {e}"))?;
    Ok(ha_config.insecure_ws_warnings(&config.server.role))
}

/// Options for `sito config migrate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ConfigMigrateOptions {
    /// Write `<config>.v1.bak` (mode 0600) before replacing the file.
    pub backup: bool,
    /// Adopt the documented 2.0 safe defaults.
    pub adopt_safe_defaults: bool,
    /// Drop unknown keys (reported) instead of failing.
    pub ignore_unknown_keys: bool,
    /// Print the machine-readable report as JSON.
    pub json: bool,
}

/// Result of a `sito config migrate` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigMigrateOutcome {
    /// The private v1 backup written when `--backup` was passed.
    pub backup_path: Option<PathBuf>,
}

/// Picks a `0600` backup path that never overwrites an existing document.
///
/// The first migration in a directory uses `<config>.v1.bak`; a later
/// migration (for example after a manual rollback) gets `.v1.bak.1`,
/// `.v1.bak.2`, ... so an operator's earlier rollback copy is preserved.
fn unique_config_backup_path(config_path: &Path) -> PathBuf {
    let base = format!("{}.v1.bak", config_path.display());
    let mut candidate = PathBuf::from(&base);
    let mut suffix = 0u32;
    while candidate.exists() {
        suffix += 1;
        candidate = PathBuf::from(format!("{base}.{suffix}"));
    }
    candidate
}

/// Executes the `config migrate` subcommand (D4).
///
/// Behavior-preserving by default: every known v1 value is copied. The
/// original document is backed up with mode 0600 when `--backup` is passed,
/// and the migrated document is written atomically (0600, fsync, rename).
pub fn run_config_migrate(
    config_path: &Path,
    from: &str,
    to: &str,
    options: ConfigMigrateOptions,
) -> Result<ConfigMigrateOutcome, anyhow::Error> {
    if from != "v1" || to != "v2" {
        anyhow::bail!(
            "Unsupported migration '{from}' -> '{to}'; this build supports `sito config migrate --from v1 --to v2 --backup`"
        );
    }

    let source = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {e}",
            config_path.display()
        )
    })?;

    let migration_options = sito_core::config::MigrationOptions {
        adopt_safe_defaults: options.adopt_safe_defaults,
        ignore_unknown_keys: options.ignore_unknown_keys,
    };
    let outcome = Config::migrate_v1_to_v2(&source, &migration_options)
        .map_err(|e| anyhow::anyhow!("Migration of '{}' failed: {e}", config_path.display()))?;

    // Capture the original identity before writing anything: both the backup
    // and the replacement must keep the owner/mode the running service can
    // read, not the uid/gid of whoever invoked the migration.
    let identity = capture_file_identity(config_path)?;

    let backup_path = if options.backup {
        let backup_path = unique_config_backup_path(config_path);
        write_file_atomic_preserving(
            &backup_path,
            source.as_bytes(),
            Some(&identity),
            Some(0o600),
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed to write the 0600 backup '{}': {e}",
                backup_path.display()
            )
        })?;
        Some(backup_path)
    } else {
        None
    };

    // Atomic replace: private sibling, fsync, rename, fsync the directory. The
    // original owner, mode and xattrs are applied to the temp before rename.
    write_file_atomic_preserving(
        config_path,
        outcome.document.as_bytes(),
        Some(&identity),
        None,
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "Failed to replace '{}' with the migrated document: {e}",
            config_path.display()
        )
    })?;

    if options.json {
        let rendered = serde_json::to_string_pretty(&outcome.report)
            .map_err(|e| anyhow::anyhow!("Failed to render the migration report: {e}"))?;
        println!("{rendered}");
        return Ok(ConfigMigrateOutcome { backup_path });
    }

    println!(
        "Migrated '{}' from config v{} to v{} ({} moved, {} removed, {} unknown dropped, {} v1 defaults materialized, {} safe defaults adopted).",
        config_path.display(),
        outcome.report.from_version,
        outcome.report.to_version,
        outcome.report.moved.len(),
        outcome.report.removed.len(),
        outcome.report.unknown_dropped.len(),
        outcome.report.defaults_materialized.len(),
        outcome.report.safe_defaults_applied.len()
    );
    for change in &outcome.report.moved {
        match &change.to {
            Some(to) => println!("  moved   {} -> {to}", change.from),
            None => println!("  moved   {}", change.from),
        }
    }
    for change in &outcome.report.removed {
        println!("  removed {}", change.from);
    }
    for key in &outcome.report.unknown_dropped {
        println!("  dropped {key} (--ignore-unknown-keys)");
    }
    for field in &outcome.report.defaults_materialized {
        println!("  kept    {field} = v1 default (config v2 default differs)");
    }
    for field in &outcome.report.safe_defaults_applied {
        println!("  default {field} = 2.0 safe default (--adopt-safe-defaults)");
    }
    for warning in &outcome.report.warnings {
        println!("  warning {warning}");
    }
    match backup_path {
        Some(ref path) => println!(
            "Backup written to '{}' (mode 0600). Restore it and the binary to roll back.",
            path.display()
        ),
        None => println!("No backup written; pass --backup to keep the v1 document."),
    }
    Ok(ConfigMigrateOutcome { backup_path })
}

/// Options for `sito db migrate`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DbMigrateOptions {
    /// Inspect and report only; never creates a backup or writes to the DB.
    pub dry_run: bool,
    /// Skip the 0600 `<stats.db>.v<found>.bak` snapshot.
    pub no_backup: bool,
}

/// Result of a successful `sito db migrate` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbMigrateOutcome {
    /// The database already records the supported schema version.
    AlreadyCurrent { found: i64, supported: i64 },
    /// `--dry-run`: nothing was created or modified.
    DryRun {
        found: i64,
        supported: i64,
        db_path: PathBuf,
        /// `None` when `--no-backup` was passed.
        backup_path: Option<PathBuf>,
    },
    /// The database was upgraded. `backup_path` is `None` with `--no-backup`.
    Migrated {
        found: i64,
        supported: i64,
        backup_path: Option<PathBuf>,
    },
}

/// Executes the `db migrate` subcommand (B2).
///
/// Explicit and forward-only: the database is inspected read-only, a newer
/// schema is refused, a current schema is a no-op, and a real migration takes
/// a consistent 0600 backup first. The service lease is held from the
/// inspection through the migration so a supervisor cannot start a second
/// writer mid-run, and there is deliberately no `--force` override.
pub async fn run_db_migrate(
    config_path: &Path,
    options: DbMigrateOptions,
) -> Result<DbMigrateOutcome, anyhow::Error> {
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {}",
            config_path.display(),
            e
        )
    })?;
    let config = Config::from_toml_str(&content)
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;

    let data_dir = &config.server.data_dir;
    let db_path = data_dir.join("stats.db");
    if !db_path.is_file() {
        anyhow::bail!(
            "Stats database '{}' does not exist, so there is nothing to migrate. \
             A first install creates it when the server starts; this command never creates an empty database.",
            db_path.display()
        );
    }

    // Capture the owner before anything is created: a `sudo` migration must
    // not leave root-owned files behind for the unprivileged service.
    let owner = file_owner(&db_path).or_else(|| file_owner(data_dir));

    // Held through inspect, backup and migrate. No `--force`: the running
    // server holds SQLite connections and must be stopped.
    let _access = begin_reset(
        data_dir,
        "migrate the stats database",
        false,
        DB_MIGRATE_FORCE_HINT,
    )?;

    // Best effort at this point: the lease file is removed on a clean exit,
    // but a crash must not leave a root-owned `sito.pid` that blocks the
    // service user from starting the server.
    restore_ownership(
        &[data_dir.join(crate::service_lock::SERVICE_LOCK_FILE)],
        owner,
    )?;

    // Server startup uses the same cross-process lock. Holding it through
    // inspection, backup and migration prevents two processes from migrating
    // the same data directory at once even if their service leases are in
    // different containers/namespaces.
    let _migration_lock = acquire_db_migration_lock(data_dir)?;
    restore_ownership(&[data_dir.join(DB_MIGRATE_LOCK_FILE)], owner)?;

    // Inspect a private copy for every path, not just `--dry-run`:
    // `StatsDb::inspect_schema_version` opens the database in place and SQLite
    // creates `-wal`/`-shm` sidecars even through a read-only connection.
    // Refusals and the already-current no-op therefore must not touch the real
    // files at all. Corrupt markers fail closed with `InvalidSchemaVersion`.
    let inspection = inspect_db_without_writes(&db_path).await?;

    if inspection.is_too_new() {
        anyhow::bail!(
            "Refusing to migrate '{}': it records schema version {} but this binary supports \
             at most {}. Downgrading is not supported; upgrade the sito binary instead. \
             No database files were changed.",
            db_path.display(),
            inspection.found,
            inspection.supported
        );
    }

    if inspection.is_current() {
        println!(
            "Stats database '{}' is already at schema version {} (the version supported by this binary); nothing to do. No database files were changed.",
            db_path.display(),
            inspection.found
        );
        return Ok(DbMigrateOutcome::AlreadyCurrent {
            found: inspection.found,
            supported: inspection.supported,
        });
    }

    let backup_path = stats_backup_path(&db_path, inspection.found);

    if options.dry_run {
        println!(
            "Stats database '{}': schema version {} found, {} supported.",
            db_path.display(),
            inspection.found,
            inspection.supported
        );
        println!("Would migrate to schema version {}.", inspection.supported);
        println!("Target database: '{}'", db_path.display());
        if options.no_backup {
            println!("Backup: none (--no-backup).");
        } else {
            println!(
                "Backup would be written to '{}' (mode 0600).",
                backup_path.display()
            );
        }
        println!("Dry run: the database, WAL/SHM and backup were not created or modified.");
        return Ok(DbMigrateOutcome::DryRun {
            found: inspection.found,
            supported: inspection.supported,
            db_path,
            backup_path: (!options.no_backup).then_some(backup_path),
        });
    }

    let backup_path = if options.no_backup {
        println!(
            "Skipping the backup (--no-backup); rolling back after a failure requires your own copy."
        );
        None
    } else {
        if backup_path.exists() {
            anyhow::bail!(
                "Refusing to overwrite the existing backup '{}'. Move or remove it, then run this command again.",
                backup_path.display()
            );
        }
        StatsDb::snapshot_to(&db_path, &backup_path)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to write the 0600 backup '{}': {e}",
                    backup_path.display()
                )
            })?;
        // The snapshot is created by this (possibly root) process. Give it the
        // same owner as the database so a later operator/service operation
        // does not trip over a root-owned file.
        restore_ownership(std::slice::from_ref(&backup_path), owner)?;
        println!("Backup written to '{}' (mode 0600).", backup_path.display());
        Some(backup_path)
    };

    let owned_paths = migration_created_paths(&db_path, data_dir, backup_path.as_deref());
    let _owner_guard = OwnershipGuard::new(owned_paths.clone(), owner);

    let open_result = StatsDb::open_with_options(
        &db_path,
        StatsOpenOptions {
            migration_mode: MigrationMode::Auto,
            ..StatsOpenOptions::default()
        },
    )
    .await;
    // The live database, its WAL/SHM sidecars and a newly created stats-salt
    // may all have been created as root while the service runs as `sito`.
    let ownership = restore_ownership(&owned_paths, owner);

    let db = match open_result {
        Ok(db) => {
            ownership?;
            db
        }
        Err(e) => {
            let ownership_note = match ownership {
                Ok(()) => String::new(),
                Err(ownership_error) => {
                    format!(" Restoring file ownership also failed: {ownership_error}")
                }
            };
            let rollback = match &backup_path {
                Some(path) => format!(
                    " The pre-migration database is at '{}'; restore it if the failed migration changed anything.",
                    path.display()
                ),
                None => String::from(" No backup was requested (--no-backup)."),
            };
            anyhow::bail!(
                "Failed to migrate stats database '{}': {e}.{rollback}{ownership_note} \
                 The database file was not deleted.",
                db_path.display()
            );
        }
    };

    let resulting = db.schema_version().await.map_err(|e| {
        anyhow::anyhow!(
            "Migrated '{}', but could not verify its schema version: {e}",
            db_path.display()
        )
    })?;
    db.pool().close().await;

    if resulting != inspection.supported {
        anyhow::bail!(
            "Migrated '{}' but it now reports schema version {} instead of {}",
            db_path.display(),
            resulting,
            inspection.supported
        );
    }

    println!(
        "Migrated stats database '{}' from schema version {} to {}.",
        db_path.display(),
        inspection.found,
        resulting
    );

    Ok(DbMigrateOutcome::Migrated {
        found: inspection.found,
        supported: inspection.supported,
        backup_path,
    })
}

/// Executes the `clear-query-log` subcommand.
///
/// Takes the service lease and refuses a live server unless `--force` is
/// given. When stopped, the lease is held for the whole database operation so
/// a supervisor cannot start the server mid-clear.
pub async fn run_clear_query_log(
    config_path: &Path,
    keep_aggregates: bool,
    force: bool,
) -> Result<u64, anyhow::Error> {
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {}",
            config_path.display(),
            e
        )
    })?;
    let config = Config::from_toml_str(&content)
        .map_err(|e| anyhow::anyhow!("Configuration validation failed: {e}"))?;
    let data_dir = &config.server.data_dir;
    let db_path = data_dir.join("stats.db");
    if !db_path.is_file() {
        anyhow::bail!(
            "Stats database '{}' does not exist (nothing to clear)",
            db_path.display()
        );
    }

    // Capture the owner before anything is created: a `sudo` run must not
    // leave root-owned WAL/SHM sidecars, salt or cursor key for the service.
    let owner = file_owner(&db_path).or_else(|| file_owner(data_dir));

    let access = begin_reset(
        data_dir,
        "clear the query log",
        force,
        CLEAR_QUERY_LOG_FORCE_HINT,
    )?;
    // The lease may have been created by this (possibly root) process.
    restore_ownership(
        &[data_dir.join(crate::service_lock::SERVICE_LOCK_FILE)],
        owner,
    )?;

    let stats = config.get_stats_config();
    let owned_paths = migration_created_paths(&db_path, data_dir, None);
    let _owner_guard = OwnershipGuard::new(owned_paths.clone(), owner);
    let open_result =
        StatsDb::open_with_rollup_client_names(&db_path, stats.rollup_client_names).await;
    let ownership = restore_ownership(&owned_paths, owner);
    let db = match open_result {
        Ok(db) => {
            ownership?;
            db
        }
        Err(e) => {
            let ownership_note = match ownership {
                Ok(()) => String::new(),
                Err(ownership_error) => {
                    format!(" Restoring file ownership also failed: {ownership_error}")
                }
            };
            anyhow::bail!(
                "Failed to open stats database '{}' for clearing: {e}.{ownership_note}",
                db_path.display()
            );
        }
    };
    let deleted = db
        .delete_query_logs_with_policy(keep_aggregates, stats.rollup_client_names)
        .await?;
    if keep_aggregates {
        println!("Deleted {deleted} query log entries; hourly rollups were preserved.");
    } else {
        println!("Deleted {deleted} query log entries and all hourly rollups.");
    }
    if let ResetAccess::Running { pid } = &access {
        println!(
            "{}",
            running_service_warning(*pid, CLEAR_QUERY_LOG_LIVE_STATE)
        );
    }
    Ok(deleted)
}

/// Whether the configuration makes HA replication part of this node's role.
///
/// Mirrors the server's readiness gate so the healthcheck fails closed only
/// when `[ha]` is actually part of the deployment. A build without the `ha`
/// feature never gates on replication: it cannot run HA at all and rejects
/// `[ha]`/`role = "slave"` during validation.
#[must_use]
pub fn ha_readiness_required(config: &Config) -> bool {
    sito_api::state::ha_readiness_required(config)
}

/// Healthcheck that may accept the admin web interface while the server is
/// still in first-boot setup-pending mode.
///
/// The web fallback is only considered when `setup_fallback` is enabled and
/// the admin API explicitly reports that setup is pending. Once setup has
/// completed (or when the API cannot confirm setup-pending), a failing DNS
/// probe stays a healthcheck failure so a broken DNS listener is never masked.
///
/// When the admin web listener is available, a successful DNS probe is not
/// sufficient: the generic `/health` endpoint must also return `200
/// {"status":"ok"}`. This keeps a failed mTLS listener, an unready TLS/ACME
/// listener, a broken filter engine or a slave that never completed its
/// handshake from looking healthy just because DNS still answers. When HA is
/// configured (`ha_required`), an unreachable web listener is itself a failure;
/// on a DNS-only node an unreachable admin listener is ignored.
pub async fn run_healthcheck_or_web(
    dns_addr: Option<SocketAddr>,
    web_addr: SocketAddr,
    timeout_ms: u64,
    setup_fallback: bool,
    ha_required: bool,
) -> Result<(), anyhow::Error> {
    let dns_error = if let Some(addr) = dns_addr {
        probe_dns(addr, timeout_ms).await.err()
    } else {
        Some(anyhow::anyhow!(
            "Healthcheck failed: no DNS target is configured and the setup web fallback is disabled"
        ))
    };

    let mut setup_pending_note = None;
    if let Some(dns_error) = dns_error {
        if !setup_fallback {
            return Err(dns_error);
        }

        match probe_setup_pending(web_addr, timeout_ms).await {
            Ok(true) => {
                setup_pending_note = Some(format!(
                    "Healthcheck OK: DNS probe failed ({dns_error}), but admin web interface {web_addr} reports setup pending"
                ));
            }
            Ok(false) => return Err(dns_error),
            Err(status_error) => {
                return Err(dns_error.context(format!(
                    "setup status check against {web_addr} failed: {status_error}"
                )));
            }
        }
    }

    if let Some(note) = setup_pending_note {
        // During setup-pending the DNS listeners are intentionally not bound
        // and `/health` is expected to be unavailable; the setup fallback is
        // the operator's explicit opt-in for that window.
        println!("{note}");
        return Ok(());
    }

    // Probe `/health` whenever the admin listener answers. On a DNS-only node
    // an unreachable web listener is not a failure; with HA configured it is.
    probe_readiness(web_addr, timeout_ms, ha_required).await
}

/// Verifies the readiness reported by the public `/health` endpoint.
///
/// `/health` is intentionally generic (P2-89): it returns `200 {"status":"ok"}`
/// only when every blocking component is ready, and `503
/// {"status":"unavailable"}` otherwise. A reachable endpoint that returns
/// anything else, or a 200 body without `status: ok`, fails closed. When
/// `required` is false (a DNS-only node) an unreachable admin listener is
/// ignored; when HA is configured it is an error.
async fn probe_readiness(
    web_addr: SocketAddr,
    timeout_ms: u64,
    required: bool,
) -> Result<(), anyhow::Error> {
    match http_get(web_addr, "/health", timeout_ms).await {
        Ok((200, body)) => {
            let value: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
                anyhow::anyhow!("invalid readiness response from {web_addr}/health: {e}")
            })?;
            if value.get("status").and_then(serde_json::Value::as_str) == Some("ok") {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "cannot verify readiness: {web_addr}/health did not report `status: ok`"
                ))
            }
        }
        Ok((503, _)) => Err(anyhow::anyhow!(
            "Healthcheck failed: the server reports it is not ready (see /api/v2/status or the server logs for the reason)"
        )),
        Ok((other, _)) => Err(anyhow::anyhow!(
            "cannot verify readiness: {web_addr}/health returned HTTP {other}"
        )),
        Err(e) if required => Err(anyhow::anyhow!(
            "cannot verify readiness from {web_addr}/health: {e}"
        )),
        Err(_) => Ok(()),
    }
}

/// Reports whether the admin API is in first-boot setup-pending mode.
///
/// `/health` is generic and no longer carries a `setup_pending` field. While
/// setup is pending, the setup-gating middleware short-circuits `/api/v2/*`
/// with `503 Setup not completed`; once an admin account exists the normal auth
/// layer answers instead (typically `401`).
async fn probe_setup_pending(web_addr: SocketAddr, timeout_ms: u64) -> Result<bool, anyhow::Error> {
    match http_get(web_addr, "/api/v2/status", timeout_ms).await {
        Ok((503, body)) if body.contains("Setup not completed") => Ok(true),
        Ok(_) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Minimal HTTP/1.1 `GET` helper used only for setup-pending detection.
///
/// Uses a raw TCP stream to avoid adding a full HTTP client dependency to the
/// server binary. Responses are capped and parsed loosely; the caller only
/// relies on the status code and a substring of the body.
async fn http_get(
    addr: SocketAddr,
    path: &str,
    timeout_ms: u64,
) -> Result<(u16, String), anyhow::Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let timeout = Duration::from_millis(timeout_ms);
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to {addr}"))??;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(timeout, stream.write_all(request.as_bytes()))
        .await
        .map_err(|_| anyhow::anyhow!("timed out sending request to {addr}"))??;

    let mut response = Vec::with_capacity(1024);
    let mut buf = [0u8; 1024];
    loop {
        let read = tokio::time::timeout(timeout, stream.read(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("timed out reading response from {addr}"))??;
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buf[..read]);
        if response.len() > 64 * 1024 {
            break;
        }
    }

    let text = String::from_utf8_lossy(&response);
    let status_line = text
        .split("\r\n")
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty HTTP response from {addr}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP status line from {addr}: {status_line}"))?;
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    Ok((status, body))
}

async fn probe_dns(addr: SocketAddr, timeout_ms: u64) -> Result<(), anyhow::Error> {
    let bind_addr = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };

    let socket = tokio::net::UdpSocket::bind(bind_addr).await?;
    socket.connect(addr).await?;

    let mut query = Message::new(0x4242, MessageType::Query, OpCode::Query);
    query.metadata.recursion_desired = true;
    let qname = Name::from_str("localhost.")?;
    query.queries.push(Query::query(qname, RecordType::A));

    let wire = sito_proto::encode_message(&query)?;
    let start = std::time::Instant::now();
    socket.send(&wire).await?;

    let mut buf = [0u8; 512];
    let len = tokio::time::timeout(Duration::from_millis(timeout_ms), socket.recv(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("Healthcheck timed out after {timeout_ms}ms"))??;

    let resp = sito_proto::decode_message(&buf[..len])?;
    let elapsed = start.elapsed();

    if resp.metadata.id != 0x4242 {
        anyhow::bail!(
            "Healthcheck failed: response ID mismatch (expected 0x4242, got {:#06x})",
            resp.metadata.id
        );
    }
    if resp.metadata.message_type != MessageType::Response {
        anyhow::bail!("Healthcheck failed: received a non-response DNS message");
    }
    if resp.metadata.response_code != ResponseCode::NoError {
        anyhow::bail!(
            "Healthcheck failed: resolver returned {:?} (expected NOERROR)",
            resp.metadata.response_code
        );
    }

    println!(
        "Healthcheck OK: received response (id: {}, rcode: {:?}) in {:?}",
        resp.metadata.id, resp.metadata.response_code, elapsed
    );

    Ok(())
}

/// Ownership and metadata captured before an atomic replacement.
///
/// The installer and container entrypoint run unprivileged services against a
/// root-created config. Replacing the file with a fresh `0600` temp must not
/// silently transfer ownership to the writer (root) or drop SELinux/xattr
/// labels, or the service can no longer read its own configuration.
#[derive(Debug, Clone)]
pub(crate) struct FileIdentity {
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Captures owner, mode and extended attributes from `path`.
pub(crate) fn capture_file_identity(path: &Path) -> Result<FileIdentity, anyhow::Error> {
    let metadata = std::fs::metadata(path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read metadata for '{}' before replacing it: {e}",
            path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(FileIdentity {
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode() & 0o7777,
            xattrs: capture_xattrs(path),
        })
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(FileIdentity {
            uid: 0,
            gid: 0,
            mode: 0o600,
            xattrs: Vec::new(),
        })
    }
}

/// Applies a captured identity to `path` before it is renamed into place.
///
/// Ownership is mandatory: if the writer cannot preserve a different owner,
/// the replacement fails instead of handing the service a config it cannot
/// read. Extended attributes are best effort (some are not readable or
/// settable unprivileged); a failure is logged, not fatal.
pub(crate) fn apply_file_identity(
    path: &Path,
    identity: &FileIdentity,
    mode_override: Option<u32>,
) -> Result<(), anyhow::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        // Compare with the temp file itself, not the process ids: a setgid
        // directory or a default ACL can give the temp a different group than
        // the writer's egid even when the owner matches.
        let temp = std::fs::metadata(path).map_err(|e| {
            anyhow::anyhow!(
                "Failed to read metadata for temporary config '{}': {e}",
                path.display()
            )
        })?;
        if identity.uid != temp.uid() || identity.gid != temp.gid() {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let c_path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| anyhow::anyhow!("Path '{}' contains a NUL byte", path.display()))?;
            let rc = unsafe { libc::chown(c_path.as_ptr(), identity.uid, identity.gid) };
            if rc != 0 {
                return Err(anyhow::anyhow!(
                    "Failed to preserve the owner {}:{} of '{}': {}. Run the migration as root \
                     (or as the file owner) instead of leaving the service unable to read it.",
                    identity.uid,
                    identity.gid,
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }

        let mode = mode_override.unwrap_or(identity.mode) & 0o7777;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| {
            anyhow::anyhow!(
                "Failed to preserve mode {:04o} on '{}': {e}",
                mode,
                path.display()
            )
        })?;
        apply_xattrs(path, &identity.xattrs);
    }
    #[cfg(not(unix))]
    {
        let _ = (identity, mode_override);
    }
    Ok(())
}

/// Lists all extended attributes on `path` (Linux). Other targets return an
/// empty set; ownership and mode are still preserved.
#[cfg(target_os = "linux")]
fn capture_xattrs(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return Vec::new();
    };
    // SAFETY: `c_path` is a valid NUL-terminated path; a null buffer with a
    // zero size asks only for the required length.
    let size = unsafe { libc::listxattr(c_path.as_ptr(), std::ptr::null_mut(), 0) };
    if size <= 0 {
        return Vec::new();
    }
    let mut names = vec![0u8; usize::try_from(size).unwrap_or(0)];
    let written = unsafe {
        libc::listxattr(
            c_path.as_ptr(),
            names.as_mut_ptr().cast::<libc::c_char>(),
            names.len(),
        )
    };
    if written <= 0 {
        return Vec::new();
    }
    names.truncate(usize::try_from(written).unwrap_or(0));

    let mut out = Vec::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        let Ok(c_name) = CString::new(name) else {
            continue;
        };
        // SAFETY: `c_name` is NUL-terminated; a null value buffer asks for the
        // attribute length.
        let value_size =
            unsafe { libc::getxattr(c_path.as_ptr(), c_name.as_ptr(), std::ptr::null_mut(), 0) };
        if value_size < 0 {
            continue;
        }
        let mut value = vec![0u8; usize::try_from(value_size).unwrap_or(0)];
        if value_size > 0 {
            // SAFETY: `value` is at least `value_size` bytes.
            let read = unsafe {
                libc::getxattr(
                    c_path.as_ptr(),
                    c_name.as_ptr(),
                    value.as_mut_ptr().cast::<libc::c_void>(),
                    value.len(),
                )
            };
            if read < 0 {
                continue;
            }
            value.truncate(usize::try_from(read).unwrap_or(0));
        }
        out.push((name.to_vec(), value));
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn capture_xattrs(_path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    Vec::new()
}

/// Copies captured extended attributes onto `path`, warning on attributes the
/// current writer cannot set (for example a SELinux label without privileges).
#[cfg(target_os = "linux")]
fn apply_xattrs(path: &Path, xattrs: &[(Vec<u8>, Vec<u8>)]) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    for (name, value) in xattrs {
        let Ok(c_name) = CString::new(name.as_slice()) else {
            continue;
        };
        // SAFETY: both buffers are valid for their advertised lengths.
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                value.as_ptr().cast::<libc::c_void>(),
                value.len(),
                0,
            )
        };
        if rc != 0 {
            eprintln!(
                "warning: could not preserve extended attribute '{}' on '{}': {}",
                String::from_utf8_lossy(name),
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_xattrs(_path: &Path, _xattrs: &[(Vec<u8>, Vec<u8>)]) {}

/// Creates or replaces a file with owner-only (0600) permissions and fsyncs it.
fn write_private_file(path: &Path, contents: &[u8]) -> Result<(), anyhow::Error> {
    use std::io::Write;

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // `mode` only applies on creation: repair the permissions of a
    // pre-existing world-readable file we are overwriting.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Writes `contents` to a unique 0600 sibling, fsyncs it, optionally applies a
/// captured owner/mode/xattrs, atomically renames it over `path`, and fsyncs
/// the parent directory (best effort, matching the other atomic writers).
pub(crate) fn write_file_atomic_preserving(
    path: &Path,
    contents: &[u8],
    identity: Option<&FileIdentity>,
    mode_override: Option<u32>,
) -> Result<(), anyhow::Error> {
    let file_name = path.file_name().map_or_else(
        || "config.toml".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let tmp_path = path.with_file_name(format!(
        "{file_name}.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    write_private_file(&tmp_path, contents)?;
    if let Some(identity) = identity
        && let Err(e) = apply_file_identity(&tmp_path, identity, mode_override)
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        if let Err(cleanup) = std::fs::remove_file(&tmp_path)
            && cleanup.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!(
                "warning: failed to remove temporary file '{}': {cleanup}",
                tmp_path.display()
            );
        }
        return Err(anyhow::anyhow!(
            "Failed to replace '{}': {e}",
            path.display()
        ));
    }
    fsync_parent_dir(path);
    Ok(())
}

/// fsyncs the parent directory so a rename is durable.
fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// Executes the `backup` subcommand.
pub fn run_backup(config_path: &Path, output: Option<&Path>) -> Result<PathBuf, anyhow::Error> {
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {}",
            config_path.display(),
            e
        )
    })?;

    // Pre-validate before backing up
    Config::from_toml_str(&content).map_err(|e| {
        anyhow::anyhow!(
            "Configuration validation failed for '{}': {}",
            config_path.display(),
            e
        )
    })?;

    let archive_bytes = sito_api::handlers::config::create_backup_archive(&content)?;

    let out_path = if let Some(p) = output {
        p.to_path_buf()
    } else {
        PathBuf::from(format!(
            "sito-backup-{}.tar.gz",
            chrono::Utc::now().format("%Y%m%d%H%M%S")
        ))
    };

    // Backups contain configuration secrets (HA tokens, client secrets): the
    // file must never be group/world readable.
    write_private_file(&out_path, &archive_bytes)
        .map_err(|e| anyhow::anyhow!("Failed to write backup '{}': {e}", out_path.display()))?;
    fsync_parent_dir(&out_path);
    println!(
        "Backup successfully created at '{}' from '{}' (mode 0600)",
        out_path.display(),
        config_path.display()
    );
    Ok(out_path)
}

/// Executes the `restore` subcommand.
pub fn run_restore(
    archive_path: &Path,
    target_config_path: &Path,
    force: bool,
) -> Result<(), anyhow::Error> {
    if target_config_path.exists() && !force {
        anyhow::bail!(
            "Target config file '{}' already exists. Use --force to overwrite.",
            target_config_path.display()
        );
    }

    let archive_bytes = std::fs::read(archive_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read backup archive '{}': {}",
            archive_path.display(),
            e
        )
    })?;

    let (config_toml, metadata) =
        sito_api::handlers::config::extract_backup_archive(&archive_bytes)?;

    // Write a 0600 temporary sibling, fsync it, then atomically rename it into
    // place and fsync the directory.
    let tmp_path = target_config_path.with_extension("tmp");
    write_private_file(&tmp_path, config_toml.as_bytes()).map_err(|e| {
        anyhow::anyhow!(
            "Failed to write temporary restore file '{}': {e}",
            tmp_path.display()
        )
    })?;
    std::fs::rename(&tmp_path, target_config_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(target_config_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                anyhow::anyhow!(
                    "Restored '{}' but failed to set mode 0600: {e}. Fix the permissions before starting the server.",
                    target_config_path.display()
                )
            })?;
    }
    fsync_parent_dir(target_config_path);

    println!(
        "Successfully restored configuration (sito version: {}, backup timestamp: {}) to '{}' (mode 0600)",
        metadata.sito_version,
        metadata.timestamp,
        target_config_path.display()
    );
    Ok(())
}

/// Resolves the healthcheck DNS and web targets from a configuration.
///
/// A wildcard listener bind cannot be probed directly, so the target falls back
/// to loopback: `127.0.0.1` is preferred because it is the first loopback
/// address available on every dual-stack host, while `::1` is only used when
/// the configuration binds IPv6 addresses exclusively.
#[must_use]
pub fn healthcheck_targets_from_config(config: &Config) -> (SocketAddr, SocketAddr) {
    let bind_ip = config
        .dns
        .bind
        .iter()
        .find(|ip| !ip.is_unspecified())
        .copied()
        .unwrap_or_else(|| {
            if config.dns.bind.iter().any(std::net::IpAddr::is_ipv4) {
                "127.0.0.1".parse().expect("valid loopback")
            } else {
                "::1".parse().expect("valid ipv6 loopback")
            }
        });
    let web_cfg = config.get_web_config();
    let web_ip = if web_cfg.bind.is_unspecified() {
        "127.0.0.1".parse().expect("valid loopback")
    } else {
        web_cfg.bind
    };
    (
        SocketAddr::new(bind_ip, config.dns.port),
        SocketAddr::new(web_ip, web_cfg.port),
    )
}

/// Outcome of preparing the `--no-setup` first boot with no configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoSetupBootstrap {
    /// A configuration file exists; nothing to prepare.
    NotNeeded,
    /// A random admin password was generated and must be shown exactly once.
    GeneratedPassword(String),
    /// Node-local credentials already exist and were deliberately kept; the
    /// admin UI is loopback-bound but no password was generated.
    KeptExistingUsers,
}

/// Prepares the insecure `--no-setup` first boot with no configuration file.
///
/// Without a config the built-in defaults would bootstrap `admin/adminadmin`
/// on `0.0.0.0`. Instead the admin UI is bound to loopback. When no users
/// exist, a random admin password is generated and written to `users.toml`
/// (0600) for the caller to print once. When `users.toml` already exists the
/// stored credentials are kept untouched (use `sito reset-admin` to rotate
/// them deliberately).
pub fn prepare_no_setup_bootstrap(
    config_path: &Path,
    config: &mut Config,
) -> Result<NoSetupBootstrap, anyhow::Error> {
    if config_path.exists() {
        return Ok(NoSetupBootstrap::NotNeeded);
    }

    // Bind the admin UI to loopback: the random password protects against
    // credential guessing, loopback binding against network exposure.
    let mut web = config.get_web_config();
    if web.bind.is_unspecified() {
        web.bind = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    }
    config.set_web_config(web);

    // Built-in defaults enable filtering with zero sources. Since P2-95 that
    // fails closed and would SERVFAIL every query until the operator adds a
    // list, which contradicts `--no-setup`'s "boot immediately" contract.
    // Disable filtering explicitly (instead of inventing a benign block rule)
    // and say so, so resolution works and the operator knows to configure a
    // source before it protects anything.
    if config.filtering.enabled
        && !config.filtering.lists.iter().any(|list| list.enabled)
        && !config
            .filtering
            .custom_rules
            .iter()
            .any(|rule| !rule.trim().is_empty())
    {
        config.filtering.enabled = false;
        eprintln!(
            "WARNING: --no-setup has no filter list or custom rule configured; \
             filtering is disabled so DNS resolution works. Configure filtering \
             in the web UI before relying on blocking."
        );
    }

    // Never silently rotate credentials that already exist on this node.
    if config.server.data_dir.join("users.toml").exists() {
        return Ok(NoSetupBootstrap::KeptExistingUsers);
    }

    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    let mut password = String::with_capacity(48);
    for byte in &bytes {
        std::fmt::Write::write_fmt(&mut password, format_args!("{byte:02x}"))
            .expect("writing a hex digit into a String cannot fail");
    }
    sito_api::AuthManager::reset_admin_credentials(&config.server.data_dir, &password).map_err(
        |e| {
            anyhow::anyhow!(
                "Refusing to start with built-in defaults: failed to write the random admin \
                 credentials to '{}': {e}",
                config.server.data_dir.display()
            )
        },
    )?;
    Ok(NoSetupBootstrap::GeneratedPassword(password))
}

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

/// Reads and validates the configuration `sito update` needs to run.
///
/// Fails closed: an unreadable or invalid configuration is an error, because
/// falling back to `checksum-only` would silently disable signature
/// enforcement on a host that had it enabled.
fn load_update_config(config_path: &Path) -> Result<Config, anyhow::Error> {
    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Refusing to update: cannot read configuration '{}' to determine the update policy: {e}",
            config_path.display()
        )
    })?;
    Config::from_toml_str(&content).map_err(|e| {
        anyhow::anyhow!(
            "Refusing to update: configuration '{}' is invalid: {e}",
            config_path.display()
        )
    })
}

/// Reads the update signature policy from `config_path`.
fn update_signature_policy(config_path: &Path) -> Result<bool, anyhow::Error> {
    Ok(load_update_config(config_path)?
        .server
        .update_require_signature)
}

/// Returns the configured data directory that owns the shared update lock.
///
/// The path must be absolute: a relative `server.data_dir` is resolved against
/// each process's working directory, so the CLI and the server would lock
/// different files. Refusing is safer than silently diverging.
fn update_data_dir(config_path: &Path) -> Result<PathBuf, anyhow::Error> {
    let data_dir = load_update_config(config_path)?.server.data_dir;
    if !data_dir.is_absolute() {
        return Err(anyhow::anyhow!(
            "Refusing to update: server.data_dir '{}' in '{}' is relative, so the cross-process update lock would depend on the current working directory. Set an absolute server.data_dir.",
            data_dir.display(),
            config_path.display()
        ));
    }
    Ok(data_dir)
}

/// Refuses to start an update when the persisted policy requires signatures
/// but no verifier can enforce it.
///
/// The check runs before the release is downloaded so a missing `cosign`
/// binary is reported as an actionable configuration problem instead of a
/// verification failure halfway through an update.
fn update_preflight(config_path: &Path, cosign_available: bool) -> Result<bool, anyhow::Error> {
    let require_signature = update_signature_policy(config_path)?;
    if require_signature && !cosign_available {
        return Err(anyhow::anyhow!(
            "Refusing to update: configuration '{}' sets server.update_require_signature = true, \
             but the 'cosign' binary was not found in /usr/bin, /usr/local/bin or PATH. Install \
             cosign (re-run contrib/install.sh or see docs/installation.md \"Updating sito\") or \
             set server.update_require_signature = false only if you accept SHA-256-only integrity.",
            config_path.display()
        ));
    }
    Ok(require_signature)
}

/// Message shown when the release tag and the running version cannot be
/// ordered. It must never claim the server is up to date.
fn unknown_version_message(info: &sito_api::updater::UpdateInfo) -> String {
    format!(
        "\nVersion comparison unknown: current v{} and latest tag v{} cannot be ordered because a \
         version is not strict semver.\nCannot determine whether this server is current. \
         Re-run 'sito update --force' to reinstall.",
        info.current_version, info.latest_version
    )
}

/// Executes the `update` subcommand.
pub async fn run_update(
    check: bool,
    force: bool,
    repo: Option<&str>,
    config_path: Option<&Path>,
) -> Result<(), anyhow::Error> {
    // Report Docker/systemd restrictions before resolving the config or taking
    // the shared lock: those environments may not be able to write the server's
    // data directory, and the operator needs the actionable notice rather than
    // a lock permission error. `--check` deliberately still runs below because
    // it is read-only and remains available for these deployments.
    let environment = sito_api::updater::update_environment();
    if environment.in_app_update_disabled && !check {
        println!("Current version : v{}", env!("CARGO_PKG_VERSION"));
        println!("\nIn-app binary updates are disabled in this environment.");
        if let Some(instructions) = &environment.instructions {
            println!("{instructions}");
        }
        return Ok(());
    }

    // Resolve the configuration first: the data directory it names owns the
    // cross-process update lock shared with a running server/API. Failing
    // closed here also means `--check` can never race a server apply.
    let config_path = resolve_update_config_path(config_path)?;
    let data_dir = update_data_dir(&config_path)?;

    println!("Checking for updates...");
    let info = sito_api::updater::check_for_update(repo, &data_dir)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to check for updates: {e}"))?;

    println!("Current version : v{}", info.current_version);
    println!("Latest version  : v{}", info.latest_version);

    if info.is_docker {
        println!("\nNotice: Running inside a Docker container.");
        if let Some(instructions) = &info.instructions {
            println!("{instructions}");
        }
        return Ok(());
    }

    // Fail closed: if the configuration cannot be found/read or parsed we
    // cannot know whether signatures are required, so refuse instead of
    // silently downgrading to checksum-only verification. Resolving here also
    // means `sudo sito update` works from any cwd after the service is stopped.
    let require_signature = update_preflight(&config_path, sito_api::updater::cosign_available())?;

    if info.version_comparison_unknown && !force {
        println!("{}", unknown_version_message(&info));
        return Ok(());
    }

    if !info.update_available && !force {
        println!("\nsito is up to date.");
        return Ok(());
    }

    if check {
        if info.update_available {
            println!("\nA new version is available! Run 'sito update' to install.");
            println!("Release URL: {}", info.release_url);
            println!("\nRelease Notes:\n{}", info.release_notes);
        }
        return Ok(());
    }

    println!("\nApplying update to v{}...", info.latest_version);
    if require_signature {
        println!("Signature verification is required by configuration.");
    }
    let msg = sito_api::updater::apply_update(repo, force, require_signature, &data_dir)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to apply update: {e}"))?;

    println!("{msg}");
    Ok(())
}

/// Formats the PID of the process currently holding the service lease.
fn lease_holder(pid: Option<u32>) -> String {
    pid.map_or_else(|| "a live process".to_string(), |pid| format!("pid {pid}"))
}

/// Data-directory access held for the whole duration of a reset.
///
/// When the service is stopped the CLI owns the service lease until this value
/// is dropped. That closes the check-then-write race: a server started by a
/// supervisor or by `systemctl start` cannot acquire the lease and start serving
/// stale in-memory state between the run check and the disk writes. When the
/// operator forced a reset on a live server, no exclusive lease is possible and
/// callers must print the persisted-only warning.
#[derive(Debug)]
pub(crate) enum ResetAccess {
    Stopped {
        _lease: crate::service_lock::ServiceLease,
    },
    Running {
        pid: Option<u32>,
    },
}

impl ResetAccess {
    fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }
}

/// Acquires reset access, refusing a live service unless `--force` was given.
///
/// Acquisition *is* the run check. If the lease was free we hold it through the
/// reset; if it was held we know a server is live. `force_hint` is the
/// command-specific consequence of using `--force`, so the refusals do not
/// mention unrelated credentials.
pub(crate) fn begin_reset(
    data_dir: &Path,
    action: &str,
    force: bool,
    force_hint: &str,
) -> Result<ResetAccess, anyhow::Error> {
    match crate::service_lock::ServiceLease::acquire(data_dir) {
        Ok(lease) => Ok(ResetAccess::Stopped { _lease: lease }),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            // The lease is held, so a server was live. Read the PID only to
            // make the message useful; it cannot change the verdict.
            let pid = match crate::service_lock::status(data_dir) {
                Ok(crate::service_lock::ServiceStatus::Running { pid }) => pid,
                _ => None,
            };
            if force {
                Ok(ResetAccess::Running { pid })
            } else {
                Err(anyhow::anyhow!(
                    "Refusing to {action} while sito is running ({}).\n\
                     Stop the service first:\n  sudo systemctl stop sito\n\
                     Then run this command again and start it:\n  sudo systemctl start sito\n\
                     {force_hint}",
                    lease_holder(pid)
                ))
            }
        }
        Err(e) => Err(anyhow::anyhow!(
            "Refusing to {action}: cannot acquire the service lease in '{}': {e}",
            data_dir.display()
        )),
    }
}

const ADMIN_FORCE_HINT: &str = "Use --force only if you understand that existing web sessions and API \
     tokens remain valid until the service is restarted and that the new admin password is not \
     accepted until then.";
const SESSIONS_FORCE_HINT: &str = "Use --force only if you understand that existing web sessions and \
     API tokens remain valid until the service is restarted.";
const CLEAR_QUERY_LOG_FORCE_HINT: &str = "Use --force only if you understand that the running server \
     keeps its open SQLite connections; stop the service when possible.";
const CLEAR_QUERY_LOG_LIVE_STATE: &str = "The running server keeps its open SQLite connections and \
     may have cached dashboard aggregates until they expire";
const DB_MIGRATE_FORCE_HINT: &str = "Database migration needs exclusive access to the stats \
     database, so this command has no --force override; stop the service and run it again.";

const ADMIN_LIVE_STATE: &str = "Existing web sessions and API tokens remain valid, and the running \
     server still accepts the old admin password and rejects the new one";
const SESSIONS_LIVE_STATE: &str = "Existing web sessions and API tokens remain valid";

/// Warning printed by `--force` when the server is still running.
fn running_service_warning(pid: Option<u32>, live_state: &str) -> String {
    format!(
        "WARNING: sito is still running ({}). This command changed persisted files only; \
         the running server keeps its in-memory state. {live_state} until the service is \
         restarted. Restart it now:\n  sudo systemctl stop sito\n  sudo systemctl start sito",
        lease_holder(pid)
    )
}

/// Outcome of `reset-admin`, including a generated password so callers can
/// print it exactly once without persisting it anywhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetAdminOutcome {
    pub users_path: PathBuf,
    /// `Some` when the password was generated because none was supplied.
    pub generated_password: Option<String>,
    pub reset_all_users: bool,
}

/// Generates a 192-bit random hex password for `reset-admin`.
fn generate_reset_admin_password() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    let mut password = String::with_capacity(48);
    for byte in &bytes {
        std::fmt::Write::write_fmt(&mut password, format_args!("{byte:02x}"))
            .expect("writing a hex digit into a String cannot fail");
    }
    password
}

/// Applies the shared API/wizard password policy to an operator-supplied
/// `reset-admin` password.
fn validate_reset_admin_password(password: &str) -> Result<(), anyhow::Error> {
    sito_api::handlers::auth_handlers::validate_password_policy(password)
        .map_err(|problem| anyhow::anyhow!("Invalid admin password: {}", problem.detail))
}

/// Executes the `reset-admin` subcommand, preserving non-admin accounts.
pub fn run_reset_admin(
    config_path: &Path,
    password: Option<&str>,
) -> Result<ResetAdminOutcome, anyhow::Error> {
    run_reset_admin_with_options(config_path, password, false, false)
}

/// Executes the `reset-admin` subcommand.
pub fn run_reset_admin_with_options(
    config_path: &Path,
    password: Option<&str>,
    reset_all_users: bool,
    force: bool,
) -> Result<ResetAdminOutcome, anyhow::Error> {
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

    // Keep the returned guard alive through the writes below.
    let access = begin_reset(
        &config.server.data_dir,
        "reset administrative credentials",
        force,
        ADMIN_FORCE_HINT,
    )?;

    let (pass, generated_password) = if let Some(password) = password {
        validate_reset_admin_password(password)?;
        (password.to_string(), None)
    } else {
        let generated = generate_reset_admin_password();
        (generated.clone(), Some(generated))
    };

    let users_path = if reset_all_users {
        sito_api::AuthManager::reset_admin_credentials_full(&config.server.data_dir, &pass)
    } else {
        sito_api::AuthManager::reset_admin_credentials(&config.server.data_dir, &pass)
    }
    .map_err(|e| anyhow::anyhow!("Failed to reset admin credentials: {e}"))?;

    if let ResetAccess::Running { pid } = &access {
        println!(
            "Administrative credentials were written to '{}'.\nUsername: admin",
            users_path.display()
        );
        println!("{}", running_service_warning(*pid, ADMIN_LIVE_STATE));
    } else {
        println!(
            "Administrative credentials successfully reset in '{}'.\nUsername: admin",
            users_path.display()
        );
    }
    if let Some(generated) = generated_password.as_deref() {
        println!("Password: {generated}");
        println!("Store this password now; it is not written anywhere else.");
    } else {
        println!("Password: (custom password set)");
    }
    if reset_all_users {
        println!("All non-admin accounts were removed (--reset-all).");
    } else {
        println!("Other user accounts were preserved.");
    }

    Ok(ResetAdminOutcome {
        users_path,
        generated_password,
        reset_all_users,
    })
}

/// Executes the `reset-sessions` subcommand: removes persisted sessions and API tokens.
pub fn run_reset_sessions(config_path: &Path) -> Result<(), anyhow::Error> {
    run_reset_sessions_with_options(config_path, false)
}

/// Executes `reset-sessions` with an explicit live-service override.
pub fn run_reset_sessions_with_options(
    config_path: &Path,
    force: bool,
) -> Result<(), anyhow::Error> {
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

    let data_dir = &config.server.data_dir;
    // Keep the returned guard alive through the writes below.
    let access = begin_reset(
        data_dir,
        "reset sessions and API tokens",
        force,
        SESSIONS_FORCE_HINT,
    )?;

    let mut removed = 0;
    for name in ["sessions.toml", "tokens.toml"] {
        let path = data_dir.join(name);
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| anyhow::anyhow!("Failed to remove '{}': {e}", path.display()))?;
            removed += 1;
            println!("Removed {}", path.display());
        }
    }

    // Rotate the user-secret generation so a session/token copied out of the
    // deleted store can never be replayed, even if the files are restored.
    let generation = sito_api::auth::manager::rotate_auth_generation(data_dir)
        .map_err(|e| anyhow::anyhow!("Failed to rotate the auth generation: {e}"))?;
    println!("Auth generation rotated to {generation}.");

    if removed == 0 {
        println!(
            "No persisted sessions or tokens found in '{}'.",
            data_dir.display()
        );
    } else if access.is_running() {
        println!("Persisted web sessions and API tokens were removed.");
    } else {
        println!("All web sessions and API tokens have been invalidated.");
    }

    if let ResetAccess::Running { pid } = &access {
        println!("{}", running_service_warning(*pid, SESSIONS_LIVE_STATE));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_cli_no_setup_flag() {
        let args_no_setup = vec!["sito", "--no-setup"];
        let cli = Cli::try_parse_from(args_no_setup).expect("parse args");
        assert!(cli.no_setup);
        assert_eq!(cli.config, None);

        let args_default = vec!["sito"];
        let cli_default = Cli::try_parse_from(args_default).expect("parse args");
        assert!(!cli_default.no_setup);

        let args_custom = vec!["sito", "--config", "/etc/sito/custom.toml", "--no-setup"];
        let cli_custom = Cli::try_parse_from(args_custom).expect("parse args");
        assert!(cli_custom.no_setup);
        assert_eq!(
            cli_custom.config,
            Some(PathBuf::from("/etc/sito/custom.toml"))
        );
    }

    #[test]
    fn test_cli_clear_query_log_keep_aggregates_flag() {
        let cli = Cli::try_parse_from(["sito", "clear-query-log", "--keep-aggregates"])
            .expect("parse clear-query-log");
        match cli.command {
            Some(Commands::ClearQueryLog {
                keep_aggregates, ..
            }) => assert!(keep_aggregates),
            other => panic!("expected clear-query-log, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["sito", "clear-query-log"])
            .expect("parse clear-query-log default");
        match cli.command {
            Some(Commands::ClearQueryLog {
                keep_aggregates, ..
            }) => assert!(!keep_aggregates),
            other => panic!("expected clear-query-log, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_clear_query_log_restores_cursor_key_ownership() {
        use std::os::unix::fs::{MetadataExt, chown};

        let (dir, config_path) = reset_admin_fixture();
        let db_path = dir.join("stats.db");
        {
            let db = StatsDb::open(&db_path).await.unwrap();
            db.pool().close().await;
        }

        // Remove the key so this command has to create it, and hand the
        // fixture to an unprivileged uid/gid when running as root. A `sudo`
        // clear-query-log must not leave a root-owned cursor key behind.
        let key_path = dir.join("querylog_cursor.key");
        std::fs::remove_file(&key_path).unwrap();
        let chowned = chown(&dir, Some(65534), Some(65534)).is_ok();
        if chowned {
            for name in ["stats.db", "stats-salt", "config.toml"] {
                chown(dir.join(name), Some(65534), Some(65534)).unwrap();
            }
        }
        let before = std::fs::metadata(&db_path).unwrap();
        let expected = if chowned {
            (65534, 65534)
        } else {
            (before.uid(), before.gid())
        };

        let deleted = run_clear_query_log(&config_path, false, false)
            .await
            .expect("clearing an empty log must succeed");
        assert_eq!(deleted, 0);
        assert!(
            key_path.exists(),
            "opening the stats database must recreate the cursor key"
        );
        let meta = std::fs::metadata(&key_path).unwrap();
        assert_eq!(
            (meta.uid(), meta.gid()),
            expected,
            "clear-query-log must restore the cursor key to the database owner"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_config_migrate_flags() {
        let cli = Cli::try_parse_from([
            "sito",
            "config",
            "migrate",
            "--from",
            "v1",
            "--to",
            "v2",
            "--backup",
            "--adopt-safe-defaults",
            "--ignore-unknown-keys",
            "--json",
        ])
        .expect("parse config migrate");
        match cli.command {
            Some(Commands::Config {
                command:
                    ConfigCommands::Migrate {
                        from,
                        to,
                        backup,
                        adopt_safe_defaults,
                        ignore_unknown_keys,
                        json,
                        ..
                    },
            }) => {
                assert_eq!(from, "v1");
                assert_eq!(to, "v2");
                assert!(backup);
                assert!(adopt_safe_defaults);
                assert!(ignore_unknown_keys);
                assert!(json);
            }
            other => panic!("expected config migrate, got {other:?}"),
        }
    }

    #[test]
    fn test_cli_db_migrate_flags() {
        let cli = Cli::try_parse_from([
            "sito",
            "db",
            "migrate",
            "--dry-run",
            "--no-backup",
            "--config",
            "/tmp/config.toml",
        ])
        .expect("parse db migrate");
        match cli.command {
            Some(Commands::Db {
                command:
                    DbCommands::Migrate {
                        config,
                        dry_run,
                        no_backup,
                    },
            }) => {
                assert_eq!(config, Some(PathBuf::from("/tmp/config.toml")));
                assert!(dry_run);
                assert!(no_backup);
            }
            other => panic!("expected db migrate, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["sito", "db", "migrate"]).expect("parse bare db migrate");
        match cli.command {
            Some(Commands::Db {
                command:
                    DbCommands::Migrate {
                        config,
                        dry_run,
                        no_backup,
                    },
            }) => {
                assert_eq!(config, None);
                assert!(!dry_run);
                assert!(!no_backup);
            }
            other => panic!("expected db migrate, got {other:?}"),
        }
    }

    #[test]
    fn test_cli_db_anonymize_requires_all_and_parses_dry_run() {
        let err = Cli::try_parse_from(["sito", "db", "anonymize"])
            .expect_err("`db anonymize` must require --all");
        let message = err.to_string();
        assert!(
            message.contains("--all"),
            "the parse error must name the required flag: {message}"
        );

        let cli = Cli::try_parse_from([
            "sito",
            "db",
            "anonymize",
            "--all",
            "--dry-run",
            "--config",
            "/tmp/config.toml",
        ])
        .expect("parse db anonymize");
        match cli.command {
            Some(Commands::Db {
                command:
                    DbCommands::Anonymize {
                        config,
                        all,
                        dry_run,
                    },
            }) => {
                assert_eq!(config, Some(PathBuf::from("/tmp/config.toml")));
                assert!(all);
                assert!(dry_run);
            }
            other => panic!("expected db anonymize, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["sito", "db", "anonymize", "--all"])
            .expect("parse bare db anonymize --all");
        assert!(matches!(
            cli.command,
            Some(Commands::Db {
                command: DbCommands::Anonymize {
                    all: true,
                    dry_run: false,
                    ..
                },
            })
        ));
    }

    #[tokio::test]
    async fn test_run_db_anonymize_rejects_a_missing_all_flag() {
        let (dir, config_path) = reset_admin_fixture();
        let err = run_db_anonymize(&config_path, DbAnonymizeOptions::default())
            .await
            .expect_err("the function must also reject a missing --all");
        assert!(err.to_string().contains("--all"), "got: {err}");
        assert!(!dir.join("stats.db").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_container_entrypoint_flag() {
        let cli = Cli::try_parse_from([
            "sito",
            "--config",
            "/etc/sito/config.toml",
            "--container-entrypoint",
        ])
        .expect("parse container entrypoint");
        assert!(cli.container_entrypoint);
        assert!(cli.command.is_none());
        assert_eq!(cli.config, Some(PathBuf::from("/etc/sito/config.toml")));

        let cli = Cli::try_parse_from(["sito"]).expect("parse bare server start");
        assert!(!cli.container_entrypoint);
    }

    #[cfg(unix)]
    #[test]
    fn test_cli_db_migrate_restore_ownership_skips_matching_and_missing_files() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_config_dir("db_owner");
        let db_path = dir.join("stats.db");
        std::fs::write(&db_path, b"owner probe").unwrap();
        let owner = file_owner(&db_path).expect("the probe file has an owner");

        // Files that already carry the owner are left alone (no privileged
        // chown), and missing candidates are skipped.
        restore_ownership(&[db_path.clone(), dir.join("stats.db-wal")], Some(owner))
            .expect("restoring the current owner must succeed");
        let meta = std::fs::metadata(&db_path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), (owner.uid, owner.gid));

        assert_eq!(file_owner(&dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_config_uses_the_single_v2_validator() {
        let dir = temp_config_dir("check_config_v2");
        let path = dir.join("config.toml");

        std::fs::write(
            &path,
            "config_version = 1\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("check-config must reject v1");
        assert!(
            err.to_string()
                .contains("sito config migrate --from v1 --to v2 --backup"),
            "got: {err}"
        );

        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\nbogus = 1\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("check-config must reject unknown keys");
        assert!(err.to_string().contains("bogus"), "got: {err}");

        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();
        run_check_config(&path).expect("a valid v2 document passes check-config");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_config_accepts_clients_trust_arp() {
        let dir = temp_config_dir("check_config_trust_arp");
        let path = dir.join("config.toml");
        // The key is in the v1→v2 map and the typed `[clients]` conversion,
        // so the real loader used by startup/`check-config` accepts it.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\ntrust_arp = true\n",
        )
        .unwrap();
        run_check_config(&path).expect("clients.trust_arp = true must pass check-config");

        // Absent keeps the opt-in off and stays valid.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\n",
        )
        .unwrap();
        run_check_config(&path).expect("an absent clients.trust_arp must stay valid");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_config_accepts_reserved_optional_fields() {
        let dir = temp_config_dir("check_config_reserved_fields");
        let path = dir.join("config.toml");

        // Explicit values for the reserved [web] idempotency fields, the
        // [stats] watermark flag and per-client upstream weights.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [web]\n\
             idempotency_enabled = false\n\
             idempotency_ttl_hours = 12\n\
             idempotency_max_entries = 500\n\
             [stats]\n\
             watermark_skip = true\n\
             [clients]\n\
             [[clients.entries]]\n\
             name = \"phone\"\n\
             upstreams = [\"1.1.1.1\", \"dns.quad9.net\"]\n\
             [clients.entries.upstream_weights]\n\
             \"1.1.1.1\" = 50\n\
             \"dns.quad9.net\" = 100\n",
        )
        .unwrap();
        run_check_config(&path).expect("reserved optional fields must pass check-config");

        // Defaults and an empty weights table stay valid.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [web]\n\
             [stats]\n\
             [clients]\n\
             [[clients.entries]]\n\
             name = \"phone\"\n\
             [clients.entries.upstream_weights]\n",
        )
        .unwrap();
        run_check_config(&path).expect("empty/default reserved fields must pass check-config");

        // Field-level ranges are enforced by the real loader.
        for (label, body, expected) in [
            (
                "ttl below the range",
                "[web]\nidempotency_ttl_hours = 0\n",
                "idempotency_ttl_hours",
            ),
            (
                "ttl above the range",
                "[web]\nidempotency_ttl_hours = 169\n",
                "idempotency_ttl_hours",
            ),
            (
                "entries below the range",
                "[web]\nidempotency_max_entries = 99\n",
                "idempotency_max_entries",
            ),
            (
                "entries above the range",
                "[web]\nidempotency_max_entries = 100001\n",
                "idempotency_max_entries",
            ),
            (
                "weight zero",
                "[clients]\n[[clients.entries]]\nname = \"phone\"\nupstreams = [\"1.1.1.1\"]\n\
                 [clients.entries.upstream_weights]\n\"1.1.1.1\" = 0\n",
                "upstream_weights",
            ),
            (
                "weight above the bound",
                "[clients]\n[[clients.entries]]\nname = \"phone\"\nupstreams = [\"1.1.1.1\"]\n\
                 [clients.entries.upstream_weights]\n\"1.1.1.1\" = 101\n",
                "upstream_weights",
            ),
            (
                "invalid target",
                "[clients]\n[[clients.entries]]\nname = \"phone\"\nupstreams = [\"1.1.1.1\"]\n\
                 [clients.entries.upstream_weights]\n\"not a target!\" = 10\n",
                "upstream_weights",
            ),
            (
                "target outside the client scope",
                "[clients]\n[[clients.entries]]\nname = \"phone\"\nupstreams = [\"1.1.1.1\"]\n\
                 [clients.entries.upstream_weights]\n\"9.9.9.9\" = 10\n",
                "upstream_weights",
            ),
        ] {
            std::fs::write(
                &path,
                format!("config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n{body}"),
            )
            .unwrap();
            let err = run_check_config(&path)
                .expect_err(&format!("{label} must be rejected by check-config"));
            assert!(
                err.to_string().contains(expected),
                "{label}: expected '{expected}' in {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_config_accepts_and_rejects_upstream_weights() {
        let dir = temp_config_dir("check_config_upstream_weights");
        let path = dir.join("config.toml");

        // Positive: the real loader accepts an aligned, bounded weight list.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\", \"1.0.0.1\"]\n\
             weights = [3, 1]\n",
        )
        .unwrap();
        run_check_config(&path).expect("valid weights must pass check-config");

        // Omitting weights keeps the byte-compatible default.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();
        run_check_config(&path).expect("an absent weights list must stay valid");

        // Negative: zero is rejected instead of silently disabling a server.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\nweights = [0]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("zero weight must fail");
        assert!(
            err.to_string().contains("upstream.weights[0]"),
            "got: {err}"
        );

        // Negative: the upper bound is enforced.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\nweights = [101]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("weight above the bound must fail");
        assert!(
            err.to_string().contains("upstream.weights[0]") && err.to_string().contains("101"),
            "got: {err}"
        );

        // Negative: the list must align with the server list.
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\", \"1.0.0.1\"]\nweights = [2]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("misaligned weights must fail");
        assert!(
            err.to_string().contains("upstream.weights") && err.to_string().contains('2'),
            "got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_check_config_accepts_and_rejects_dns_client_acl() {
        let dir = temp_config_dir("check_config_acl");
        let path = dir.join("config.toml");

        // Positive: every ACL key through the real `sito check-config` path.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [clients]\n\
             default_policy = \"deny\"\n\
             [clients.acl]\n\
             allow = [\"127.0.0.1/32\", \"::1/128\", \"192.168.1.0/24\"]\n\
             deny = [\"192.168.1.128/25\"]\n\
             allow_entry_ids = false\n\
             deny_response = \"refused\"\n",
        )
        .unwrap();
        run_check_config(&path).expect("valid ACL must pass check-config");

        // Negative: duplicate canonical prefix names the exact key/value.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [clients.acl]\n\
             allow = [\"192.168.1.7/24\", \"192.168.1.0/24\"]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("duplicate prefix must fail");
        assert!(
            err.to_string().contains("clients.acl.allow")
                && err.to_string().contains("192.168.1.0/24"),
            "got: {err}"
        );

        // Negative: invalid enum names the key.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [clients]\n\
             default_policy = \"deny-all\"\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("invalid enum must fail");
        assert!(
            err.to_string().contains("clients.default_policy")
                && err.to_string().contains("deny-all"),
            "got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    fn ha_promotion_document(promotion: &str) -> String {
        format!(
            "config_version = 2\n\
             [server]\n\
             role = \"master\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 0\n\
             ping_interval_secs = 30\n\
             \n\
             {promotion}"
        )
    }

    #[cfg(feature = "ha")]
    fn valid_promotion_table() -> &'static str {
        "[ha.promotion]\n\
         enabled = true\n\
         candidate = false\n\
         cluster_id = \"home-dns\"\n\
         node_id = \"sito-node-a\"\n\
         backend = \"witness\"\n\
         state_distribution = \"manual\"\n\
         lease_ttl_secs = 30\n\
         renew_interval_secs = 10\n\
         heartbeat_timeout_secs = 90\n\
         require_manual_confirmation = false\n\
         reconcile_window_secs = 10\n\
         \n\
         [ha.promotion.witness]\n\
         url = \"https://witness.lan:8954\"\n\
         ca = \"/etc/sito/certs/witness-ca.crt\"\n\
         server_name = \"witness.lan\"\n\
         fingerprint = \"blake3:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\"\n\
         token_file = \"/etc/sito/witness.token\"\n"
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_accepts_ha_promotion() {
        let dir = temp_config_dir("check_config_promotion");
        let path = dir.join("config.toml");

        // Disabled: all keys are accepted and the section stays inert.
        std::fs::write(
            &path,
            ha_promotion_document(
                "[ha.promotion]\nenabled = false\ncandidate = true\nbackend = \"witness\"\n",
            ),
        )
        .unwrap();
        run_check_config(&path).expect("a disabled promotion section must load");

        // Enabled with the full ADR table and the derived-default upgrade case
        // (ping = 30, heartbeat = 90).
        std::fs::write(&path, ha_promotion_document(valid_promotion_table())).unwrap();
        run_check_config(&path).expect("a full promotion section must load");

        // Enabled with no heartbeat key derives max(45, 3 * 30) = 90.
        std::fs::write(
            &path,
            ha_promotion_document(
                &valid_promotion_table().replace("heartbeat_timeout_secs = 90\n", ""),
            ),
        )
        .unwrap();
        run_check_config(&path).expect("the derived heartbeat must load with ping = 30");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_validates_promotion_state_distribution() {
        let dir = temp_config_dir("check_config_promotion_state_distribution");
        let path = dir.join("config.toml");

        // The default ("manual") is accepted when the key is absent.
        std::fs::write(
            &path,
            ha_promotion_document("[ha.promotion]\nenabled = false\n"),
        )
        .unwrap();
        run_check_config(&path).expect("an absent state_distribution defaults to manual");

        // Every documented value is accepted, including while disabled.
        for value in ["manual", "public_artifacts", "encrypted_key"] {
            std::fs::write(
                &path,
                ha_promotion_document(&format!(
                    "[ha.promotion]\nenabled = false\nstate_distribution = \"{value}\"\n"
                )),
            )
            .unwrap();
            run_check_config(&path).expect("a documented promotion state_distribution must load");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_plaintext_policy_and_contradictions() {
        let dir = temp_config_dir("check_config_plaintext_ws");
        let path = dir.join("config.toml");

        // An explicit plaintext master with a token is valid; check-config
        // prints the risk warning on stderr but still succeeds.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [server]\n\
             role = \"master\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 8953\n\
             allow_insecure_ws = true\n\
             slave_token = \"secret\"\n",
        )
        .unwrap();
        run_check_config(&path).expect("an explicit plaintext opt-in with a token must pass");

        // TLS-only material cannot be enforced over plaintext: a pin on a
        // ws:// slave is rejected rather than silently ignored.
        std::fs::write(
            &path,
            format!(
                "config_version = 2\n\
                 [server]\n\
                 role = \"slave\"\n\
                 [upstream]\n\
                 servers = [\"1.1.1.1\"]\n\
                 [ha]\n\
                 replication_port = 8953\n\
                 master_url = \"ws://127.0.0.1:8953\"\n\
                 master_pubkey = \"{}\"\n\
                 master_fingerprint = \"blake3:abcdef0123456789\"\n\
                 allow_insecure_ws = true\n\
                 slave_token = \"secret\"\n",
                "00".repeat(32)
            ),
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("ws:// with a pin must be rejected");
        assert!(err.to_string().contains("master_fingerprint"), "{err}");

        // A tokenless ws:// slave is rejected as well.
        std::fs::write(
            &path,
            format!(
                "config_version = 2\n\
                 [server]\n\
                 role = \"slave\"\n\
                 [upstream]\n\
                 servers = [\"1.1.1.1\"]\n\
                 [ha]\n\
                 replication_port = 8953\n\
                 master_url = \"ws://127.0.0.1:8953\"\n\
                 master_pubkey = \"{}\"\n\
                 allow_insecure_ws = true\n",
                "00".repeat(32)
            ),
        )
        .unwrap();
        let err =
            run_check_config(&path).expect_err("a tokenless plaintext slave must be rejected");
        assert!(err.to_string().contains("slave_token"), "{err}");

        // Same rule on the master: pins plus plaintext are refused.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [server]\n\
             role = \"master\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 8953\n\
             allow_insecure_ws = true\n\
             slave_token = \"secret\"\n\
             pinned_slave_fingerprints = [\"blake3:abcdef0123456789\"]\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("plaintext with pins must be rejected");
        assert!(
            err.to_string().contains("pinned_slave_fingerprints"),
            "{err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_plaintext_warning_text() {
        let dir = temp_config_dir("check_config_plaintext_warning");
        let path = dir.join("config.toml");

        std::fs::write(
            &path,
            "config_version = 2\n\
             [server]\n\
             role = \"master\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 8953\n\
             allow_insecure_ws = true\n\
             slave_token = \"secret\"\n",
        )
        .unwrap();
        let config = Config::from_toml_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let warnings =
            ha_plaintext_warnings(&config).expect("a valid plaintext master has warnings");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("plaintext ws://"),
            "the warning must name the plaintext transport: {warnings:?}"
        );
        assert!(
            !warnings[0].contains("secret"),
            "the warning must not leak the token: {warnings:?}"
        );

        // A leftover flag on a TLS master is reported as inert, not as an
        // active downgrade.
        std::fs::write(
            &path,
            "config_version = 2\n\
             [server]\n\
             role = \"master\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 8953\n\
             allow_insecure_ws = true\n\
             cert = \"/etc/sito/master.crt\"\n\
             key = \"/etc/sito/master.key\"\n\
             pinned_slave_fingerprints = [\"blake3:abcdef0123456789\"]\n",
        )
        .unwrap();
        let config = Config::from_toml_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let warnings = ha_plaintext_warnings(&config).expect("a TLS master has a warning");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("inert"),
            "the flag must be described as inert: {warnings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_check_config_rejects_invalid_ha_promotion() {
        let dir = temp_config_dir("check_config_promotion_bad");
        let path = dir.join("config.toml");

        let cases = [
            (
                "heartbeat_timeout_secs = 45",
                valid_promotion_table()
                    .replace("heartbeat_timeout_secs = 90", "heartbeat_timeout_secs = 45"),
                "heartbeat_timeout_secs",
            ),
            (
                "unsupported backend",
                "[ha.promotion]\nenabled = false\nbackend = \"etcd\"\n".to_string(),
                "unsupported_lease_backend",
            ),
            (
                "unsupported state distribution",
                "[ha.promotion]\nenabled = false\nstate_distribution = \"cloud\"\n".to_string(),
                "state_distribution",
            ),
            (
                "plaintext url",
                valid_promotion_table()
                    .replace("https://witness.lan:8954", "http://witness.lan:8954"),
                "witness.url",
            ),
            (
                "candidate on master",
                valid_promotion_table().replace("candidate = false", "candidate = true"),
                "candidate",
            ),
            (
                "missing cluster id",
                valid_promotion_table().replace("cluster_id = \"home-dns\"\n", ""),
                "cluster_id",
            ),
            (
                "bad fingerprint",
                valid_promotion_table().replace(
                    "blake3:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    "blake3:abc",
                ),
                "fingerprint",
            ),
        ];

        for (label, promotion, expected) in cases {
            std::fs::write(&path, ha_promotion_document(&promotion)).unwrap();
            let err = run_check_config(&path)
                .expect_err(&format!("{label} must be rejected by check-config"));
            assert!(
                err.to_string().contains(expected),
                "{label}: expected '{expected}' in {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(feature = "ha"))]
    #[test]
    fn test_check_config_rejects_promotion_without_ha_feature() {
        let dir = temp_config_dir("check_config_promotion_no_feature");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[ha.promotion]\nenabled = false\n",
        )
        .unwrap();
        let err = run_check_config(&path).expect_err("a no-HA build must reject [ha.promotion]");
        assert!(
            err.to_string()
                .contains("compiled without high-availability"),
            "expected the HA-feature error, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_migrate_writes_v2_and_0600_backup() {
        let dir = temp_config_dir("migrate");
        let path = dir.join("config.toml");
        let v1 = "config_version = 1\n[server]\nrole = \"master\"\n[upstream]\nservers = [\"1.1.1.1\"]\n[web]\nbind = \"0.0.0.0\"\nport = 8080\n";
        std::fs::write(&path, v1).unwrap();

        run_config_migrate(
            &path,
            "v1",
            "v2",
            ConfigMigrateOptions {
                backup: true,
                ..ConfigMigrateOptions::default()
            },
        )
        .expect("migration succeeds");

        let migrated = std::fs::read_to_string(&path).expect("migrated file exists");
        let parsed = Config::from_toml_str(&migrated).expect("migrated document is v2");
        assert_eq!(parsed.config_version, 2);
        assert_eq!(
            parsed.get_web_config().bind.to_string(),
            "0.0.0.0",
            "migration preserves the v1 effective behavior by default"
        );

        let backup = PathBuf::from(format!("{}.v1.bak", path.display()));
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), v1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the backup must be mode 0600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_migrate_requires_unknown_key_flag() {
        let dir = temp_config_dir("migrate_unknown");
        let path = dir.join("config.toml");
        let v1 = "config_version = 1\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\nbogus = 1\n";
        std::fs::write(&path, v1).unwrap();

        let err = run_config_migrate(
            &path,
            "v1",
            "v2",
            ConfigMigrateOptions {
                json: true,
                ..ConfigMigrateOptions::default()
            },
        )
        .expect_err("unknown keys fail closed by default");
        assert!(err.to_string().contains("bogus"), "got: {err}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            v1,
            "a failed migration must not overwrite the source"
        );

        run_config_migrate(
            &path,
            "v1",
            "v2",
            ConfigMigrateOptions {
                ignore_unknown_keys: true,
                ..ConfigMigrateOptions::default()
            },
        )
        .expect("--ignore-unknown-keys drops the key");
        let migrated = std::fs::read_to_string(&path).unwrap();
        assert!(!migrated.contains("bogus"));
        Config::from_toml_str(&migrated).expect("migrated document is valid");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_update_accepts_config_before_and_after_subcommand() {
        // The documented/error text says `--config <path>`; it must work after
        // the subcommand as well as in the historical global position.
        let cli = Cli::try_parse_from(["sito", "update", "--config", "/etc/sito/config.toml"])
            .expect("parse update --config");
        match cli.command {
            Some(Commands::Update { config, .. }) => {
                assert_eq!(config, Some(PathBuf::from("/etc/sito/config.toml")));
            }
            other => panic!("expected update command, got {other:?}"),
        }

        let cli = Cli::try_parse_from(["sito", "--config", "/etc/sito/config.toml", "update"])
            .expect("parse global --config update");
        assert_eq!(cli.config, Some(PathBuf::from("/etc/sito/config.toml")));
        match cli.command {
            Some(Commands::Update { config, .. }) => assert_eq!(config, None),
            other => panic!("expected update command, got {other:?}"),
        }
    }

    fn temp_config_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sito_config_path_{label}_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_server_config_path_resolution() {
        let dir = temp_config_dir("server");
        let local = dir.join("config.toml");
        let system = dir.join("etc/sito/config.toml");
        std::fs::create_dir_all(system.parent().unwrap()).unwrap();
        let explicit = dir.join("explicit.toml");

        // An explicit --config always wins, even when the file does not exist
        // yet (the setup wizard may create it).
        assert_eq!(
            resolve_config_path_from(Some(&explicit), &local, &system),
            explicit
        );

        // Neither location exists: keep the historical relative default so
        // first-boot setup can create ./config.toml.
        assert_eq!(resolve_config_path_from(None, &local, &system), local);

        // A local config takes precedence over the system path.
        std::fs::write(&local, "config_version = 2\n").unwrap();
        assert_eq!(resolve_config_path_from(None, &local, &system), local);

        // Without a local config, the system path is used.
        std::fs::remove_file(&local).unwrap();
        std::fs::write(&system, "config_version = 2\n").unwrap();
        assert_eq!(resolve_config_path_from(None, &local, &system), system);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_update_config_path_resolution_fails_closed() {
        let dir = temp_config_dir("update");
        let local = dir.join("config.toml");
        let system = dir.join("etc/sito/config.toml");
        std::fs::create_dir_all(system.parent().unwrap()).unwrap();
        let explicit = dir.join("explicit.toml");

        // Explicit path wins even if missing; the read error is reported when
        // the signature policy is loaded.
        assert_eq!(
            resolve_update_config_path_from(Some(&explicit), &local, &system).unwrap(),
            explicit
        );

        // Missing local and system config: refuse with actionable guidance.
        let err = resolve_update_config_path_from(None, &local, &system)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("no configuration file found"),
            "unexpected error: {err}"
        );
        assert!(err.contains("--config"), "unexpected error: {err}");

        // A local config is used when the system path does not exist.
        std::fs::write(&local, "config_version = 2\n").unwrap();
        assert_eq!(
            resolve_update_config_path_from(None, &local, &system).unwrap(),
            local
        );

        // Both configs present is ambiguous: the CLI cannot know which one a
        // server was started with, so refuse instead of locking a different
        // data directory.
        std::fs::write(&system, "config_version = 2\n").unwrap();
        let err = resolve_update_config_path_from(None, &local, &system)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ambiguous"), "unexpected error: {err}");
        assert!(err.contains("--config"), "unexpected error: {err}");
        assert!(
            err.contains("same configuration"),
            "unexpected error: {err}"
        );

        // --config still overrides the ambiguous pair.
        assert_eq!(
            resolve_update_config_path_from(Some(&explicit), &local, &system).unwrap(),
            explicit
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_update_preflight_requires_cosign_when_signatures_required() {
        let dir = temp_config_dir("preflight");
        let cfg = dir.join("config.toml");
        std::fs::write(&cfg, "config_version = 2\n").unwrap();

        // Default policy requires signatures; without cosign the update must
        // be refused before downloading anything.
        let err = update_preflight(&cfg, false).unwrap_err().to_string();
        assert!(err.contains("cosign"), "unexpected error: {err}");
        assert!(
            err.contains("update_require_signature"),
            "unexpected error: {err}"
        );
        assert!(update_preflight(&cfg, true).unwrap());

        // Explicit opt-out allows checksum-only verification without cosign.
        std::fs::write(
            &cfg,
            "config_version = 2\n[server]\nupdate_require_signature = false\n",
        )
        .unwrap();
        assert!(!update_preflight(&cfg, false).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unknown_version_message_never_claims_up_to_date() {
        let info = sito_api::updater::UpdateInfo {
            current_version: "2.0.0-alpha.1".to_string(),
            latest_version: "nightly".to_string(),
            update_available: false,
            release_url: "https://github.com/kubaeror/sito-dns/releases".to_string(),
            release_notes: String::new(),
            published_at: None,
            is_docker: false,
            is_systemd: false,
            in_app_update_disabled: false,
            instructions: None,
            version_comparison_unknown: true,
        };
        let message = unknown_version_message(&info);
        assert!(
            !message.to_ascii_lowercase().contains("up to date"),
            "unknown comparison must not claim up to date: {message}"
        );
        assert!(message.contains("--force"), "{message}");
        assert!(message.contains("Cannot determine"), "{message}");
    }

    #[test]
    fn test_update_signature_policy_fails_closed() {
        let dir = std::env::temp_dir().join(format!("sito_update_policy_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Missing config: refuse instead of silently disabling signatures.
        let missing = dir.join("missing.toml");
        assert!(update_signature_policy(&missing).is_err());

        // Invalid config: refuse.
        let invalid = dir.join("invalid.toml");
        std::fs::write(&invalid, "not = [valid").unwrap();
        assert!(update_signature_policy(&invalid).is_err());

        // Default config enables the requirement.
        let default_cfg = dir.join("default.toml");
        std::fs::write(&default_cfg, "config_version = 2\n").unwrap();
        assert!(update_signature_policy(&default_cfg).unwrap());

        // Explicit opt-out is honored.
        let opt_out = dir.join("opt_out.toml");
        std::fs::write(
            &opt_out,
            "config_version = 2\n[server]\nupdate_require_signature = false\n",
        )
        .unwrap();
        assert!(!update_signature_policy(&opt_out).unwrap());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_update_lock_path_is_derived_from_configured_data_dir() {
        let dir = temp_config_dir("update_lock_path");
        let data_dir = dir.join("state");
        let cfg = dir.join("config.toml");
        let data_dir_toml = data_dir.to_string_lossy().replace('\\', "\\\\");
        std::fs::write(
            &cfg,
            format!("config_version = 2\n[server]\ndata_dir = \"{data_dir_toml}\"\n"),
        )
        .unwrap();

        // Server-side resolution uses Config::from_toml_str on the same file.
        let server_config = Config::from_toml_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        let resolved = update_data_dir(&cfg).unwrap();
        assert_eq!(resolved, data_dir);
        assert_eq!(resolved, server_config.server.data_dir);
        assert_eq!(
            sito_api::updater::update_lock_path(&resolved),
            sito_api::updater::update_lock_path(&server_config.server.data_dir),
            "CLI and server must derive the same lock path from the same config"
        );

        // A missing/invalid config must not guess a different lock directory.
        assert!(update_data_dir(&dir.join("missing.toml")).is_err());

        // A relative data_dir is cwd-sensitive and must be refused rather than
        // silently locking a different file in the CLI process.
        let relative_cfg = dir.join("relative.toml");
        std::fs::write(
            &relative_cfg,
            "config_version = 2\n[server]\ndata_dir = \"relative-state\"\n",
        )
        .unwrap();
        let err = update_data_dir(&relative_cfg).unwrap_err().to_string();
        assert!(err.contains("absolute"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cli_healthcheck_setup_fallback_defaults_off() {
        let cli = Cli::try_parse_from(["sito", "healthcheck"]).expect("parse args");
        match cli.command {
            Some(Commands::Healthcheck { setup_fallback, .. }) => assert!(!setup_fallback),
            other => panic!("expected healthcheck command, got {other:?}"),
        }

        let cli =
            Cli::try_parse_from(["sito", "healthcheck", "--setup-fallback"]).expect("parse args");
        match cli.command {
            Some(Commands::Healthcheck { setup_fallback, .. }) => assert!(setup_fallback),
            other => panic!("expected healthcheck command, got {other:?}"),
        }
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_cli_ha_lease_server_and_lease_admin_flags() {
        let cli = Cli::try_parse_from([
            "sito",
            "ha",
            "lease-server",
            "--cluster-id",
            "home-dns",
            "--cert",
            "/etc/sito/lease/witness.crt",
            "--key",
            "/etc/sito/lease/witness.key",
            "--token-file",
            "/etc/sito/lease/witness.token",
            "--state-dir",
            "/var/lib/sito-lease",
        ])
        .expect("parse lease-server");
        match cli.command {
            Some(Commands::Ha {
                command:
                    HaCommands::LeaseServer {
                        listen,
                        cluster_id,
                        state_dir,
                        ..
                    },
            }) => {
                assert_eq!(listen.port(), 8954);
                assert_eq!(listen.ip().to_string(), "0.0.0.0");
                assert_eq!(cluster_id, "home-dns");
                assert_eq!(state_dir, std::path::PathBuf::from("/var/lib/sito-lease"));
            }
            other => panic!("expected ha lease-server command, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "sito",
            "ha",
            "lease-admin",
            "set",
            "--state-dir",
            "/var/lib/sito-lease",
            "--term",
            "9",
            "--version",
            "128",
            "--bundle-hash",
            &"ab".repeat(32),
            "--allow-equal-version",
            "--confirm",
        ])
        .expect("parse lease-admin set");
        match cli.command {
            Some(Commands::Ha {
                command:
                    HaCommands::LeaseAdmin {
                        command:
                            LeaseAdminCommands::Set {
                                term,
                                version,
                                allow_equal_version,
                                confirm,
                                ..
                            },
                    },
            }) => {
                assert_eq!(term, 9);
                assert_eq!(version, 128);
                assert!(allow_equal_version);
                assert!(confirm);
            }
            other => panic!("expected ha lease-admin set command, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "sito",
            "ha",
            "lease-admin",
            "set",
            "--state-dir",
            "/var/lib/sito-lease",
            "--term",
            "9",
            "--version",
            "128",
            "--bundle-hash",
            &"ab".repeat(32),
            "--term-only",
            "--confirm",
        ])
        .expect("parse lease-admin set --term-only alias");
        match cli.command {
            Some(Commands::Ha {
                command:
                    HaCommands::LeaseAdmin {
                        command:
                            LeaseAdminCommands::Set {
                                allow_equal_version,
                                ..
                            },
                    },
            }) => assert!(allow_equal_version),
            other => panic!("expected ha lease-admin set alias, got {other:?}"),
        }

        let error = run_ha_lease_admin_set(Path::new("/nonexistent"), 9, 128, "none", false, false)
            .expect_err("without --confirm the tool must refuse before touching disk");
        assert!(error.to_string().contains("--confirm"));
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_cli_confirm_promotion_and_clear_fence() {
        use sito_ha::promotion::{
            ConfirmationFile, ConfirmationStore, FenceMarker, FenceReason, FenceStore,
        };

        let dir = temp_config_dir("promotion_cli");
        let data_dir = dir.join("state");
        std::fs::create_dir_all(&data_dir).unwrap();
        let config_path = dir.join("config.toml");
        let document = format!(
            "config_version = 2\n\
             [server]\n\
             role = \"slave\"\n\
             data_dir = \"{}\"\n\
             [upstream]\n\
             servers = [\"1.1.1.1\"]\n\
             [ha]\n\
             replication_port = 0\n\
             [ha.promotion]\n\
             enabled = true\n\
             candidate = true\n\
             cluster_id = \"home-dns\"\n\
             node_id = \"node-a\"\n\
             backend = \"witness\"\n\
             require_manual_confirmation = true\n\
             [ha.promotion.witness]\n\
             url = \"https://witness.lan:8954\"\n\
             ca = \"/etc/sito/witness-ca.crt\"\n\
             token_file = \"/etc/sito/witness.token\"\n",
            data_dir.display()
        );
        std::fs::write(&config_path, &document).unwrap();

        // Both CLIs refuse to act without the explicit confirmation flag.
        let error = run_ha_confirm_promotion(&config_path, false)
            .expect_err("confirm-promotion without --confirm must refuse");
        assert!(error.to_string().contains("--confirm"));
        let error = run_ha_clear_fence(&config_path, false)
            .expect_err("clear-fence without --confirm must refuse");
        assert!(error.to_string().contains("--confirm"));

        let no_candidate = dir.join("no_candidate.toml");
        std::fs::write(
            &no_candidate,
            document.replace("candidate = true", "candidate = false"),
        )
        .unwrap();
        let error = run_ha_confirm_promotion(&no_candidate, true)
            .expect_err("a non-candidate confirmation is inert and must be refused");
        assert!(error.to_string().contains("candidate"));
        let no_confirmation = dir.join("no_confirmation.toml");
        std::fs::write(
            &no_confirmation,
            document.replace(
                "require_manual_confirmation = true",
                "require_manual_confirmation = false",
            ),
        )
        .unwrap();
        let error = run_ha_confirm_promotion(&no_confirmation, true)
            .expect_err("without require_manual_confirmation the file is inert");
        assert!(error.to_string().contains("require_manual_confirmation"));

        // confirm-promotion writes the exact identity and one-shot file.
        run_ha_confirm_promotion(&config_path, true).expect("write confirmation");
        let store = ConfirmationStore::new(data_dir.clone(), "home-dns", "node-a");
        let written = store.peek().unwrap().expect("confirmation file");
        assert_eq!(written.cluster_id, "home-dns");
        assert_eq!(written.node_id, "node-a");
        let consumed = store
            .consume(written.requested_at_unix_ms, 60_000)
            .expect("consume");
        assert_eq!(consumed.nonce, written.nonce);
        assert_eq!(
            store.consume(consumed.requested_at_unix_ms, 60_000),
            Err(sito_ha::promotion::ConfirmationError::Missing),
            "the confirmation is one-shot"
        );

        // A stale file is discarded; a foreign identity is rejected.
        let stale = ConfirmationFile::with_nonce("home-dns", "node-a", 1_000, "aa");
        store.write(&stale).unwrap();
        assert_eq!(
            store.consume(10_000, 1_000),
            Err(sito_ha::promotion::ConfirmationError::Expired)
        );
        store.confirm(written.requested_at_unix_ms).unwrap();
        let foreign = ConfirmationStore::new(data_dir.clone(), "other", "node-a");
        assert_eq!(
            foreign.consume(written.requested_at_unix_ms, 60_000),
            Err(sito_ha::promotion::ConfirmationError::WrongIdentity)
        );

        // clear-fence removes both markers and leaves no durable fence.
        let fence = FenceStore::new(data_dir.clone(), "home-dns", "node-a");
        let marker = FenceMarker::new("home-dns", "node-a", 8, FenceReason::LeaseLost, 42);
        assert_eq!(
            fence.persist(&marker),
            sito_ha::promotion::FencePersistOutcome::Durable
        );
        assert!(fence.load().unwrap().is_some());
        run_ha_clear_fence(&config_path, true).expect("clear fence");
        assert!(fence.load().unwrap().is_none());
        assert!(!fence.marker_path().exists());
        assert!(!fence.pending_path().exists());

        // Parsing accepts both commands and keeps --confirm visible.
        let cli = Cli::try_parse_from(["sito", "ha", "confirm-promotion"]).expect("parse");
        match cli.command {
            Some(Commands::Ha {
                command: HaCommands::ConfirmPromotion { confirm, .. },
            }) => assert!(!confirm),
            other => panic!("expected confirm-promotion, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["sito", "ha", "clear-fence", "--confirm"]).expect("parse");
        match cli.command {
            Some(Commands::Ha {
                command: HaCommands::ClearFence { confirm, .. },
            }) => assert!(confirm),
            other => panic!("expected clear-fence, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Creates a stopped master data dir with a v2 `ha_state.toml` signed by a
    /// fresh key, plus a matching config file.
    #[cfg(feature = "ha")]
    fn ha_rotation_fixture(label: &str) -> (PathBuf, PathBuf, PathBuf, String) {
        let dir = temp_config_dir(label);
        let data_dir = dir.join("state");
        std::fs::create_dir_all(&data_dir).unwrap();
        let key_path = data_dir.join("ha_signing.key");
        let key = sito_ha::Ed25519SigningKey::load_or_create(&key_path).unwrap();
        let mut bundle = sito_ha::ConfigBundle {
            version: 4,
            term: 2,
            timestamp: 1,
            config_toml: "config_version = 2\n[server]\nrole = \"slave\"\n".to_string(),
            ..sito_ha::ConfigBundle::default()
        };
        sito_ha::seal_bundle_identity(&mut bundle, &key.public_key());
        let push = sito_ha::build_and_sign_push(&bundle, &key).unwrap();
        let hash = sito_ha::push_payload_hash(&push).unwrap();
        let state = serde_json::json!({
            "protocol_version": sito_ha::PROTOCOL_VERSION,
            "bundle": bundle,
            "signing_key_pubkey": key.public_key_hex(),
            "publication_state": "published",
            "published_version": 4,
            "published_hash": hash,
            "last_applied_version": 4,
            "last_applied_hash": hash,
        });
        std::fs::write(
            data_dir.join("ha_state.toml"),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();

        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "config_version = 2\n\
                 [server]\n\
                 role = \"master\"\n\
                 data_dir = \"{}\"\n\
                 [upstream]\n\
                 servers = [\"1.1.1.1\"]\n\
                 [ha]\n\
                 replication_port = 0\n",
                data_dir.display()
            ),
        )
        .unwrap();
        (dir, config_path, data_dir, key.public_key_hex())
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_cli_rotate_signing_key_flags_confirm_and_live_service() {
        // The flag surface is exactly the documented command.
        let cli = Cli::try_parse_from([
            "sito",
            "ha",
            "rotate-signing-key",
            "--confirm",
            "--term",
            "9",
            "--version",
            "20",
        ])
        .expect("parse rotate-signing-key");
        match cli.command {
            Some(Commands::Ha {
                command:
                    HaCommands::RotateSigningKey {
                        confirm,
                        term,
                        version,
                        ..
                    },
            }) => {
                assert!(confirm);
                assert_eq!(term, Some(9));
                assert_eq!(version, Some(20));
            }
            other => panic!("expected ha rotate-signing-key, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["sito", "ha", "rotate-signing-key"]).expect("parse");
        match cli.command {
            Some(Commands::Ha {
                command:
                    HaCommands::RotateSigningKey {
                        confirm,
                        term,
                        version,
                        ..
                    },
            }) => {
                assert!(!confirm);
                assert_eq!(term, None);
                assert_eq!(version, None);
            }
            other => panic!("expected ha rotate-signing-key, got {other:?}"),
        }

        // Without --confirm the command refuses before reading any file.
        let error = run_ha_rotate_signing_key(Path::new("/nonexistent"), false, None, None)
            .expect_err("rotation without --confirm must refuse");
        assert!(error.to_string().contains("--confirm"), "{error}");

        let (dir, config_path, data_dir, old_pubkey) = ha_rotation_fixture("rotate_live");
        let old_key = std::fs::read(data_dir.join("ha_signing.key")).unwrap();

        // A held service lease refuses the rotation and changes nothing.
        let lease = crate::service_lock::ServiceLease::acquire(&data_dir).unwrap();
        let error = run_ha_rotate_signing_key(&config_path, true, None, None)
            .expect_err("a live service must refuse rotation");
        let message = error.to_string();
        assert!(message.contains("service lease"), "{message}");
        assert!(message.contains("systemctl stop sito"), "{message}");
        assert_eq!(
            std::fs::read(data_dir.join("ha_signing.key")).unwrap(),
            old_key
        );
        drop(lease);

        // The same fixture rotates successfully while stopped, with the
        // operator-provided monotonic values.
        let rotation = run_ha_rotate_signing_key(&config_path, true, Some(9), Some(20)).unwrap();
        assert_eq!(rotation.term, 9);
        assert_eq!(rotation.version, 20);
        assert_ne!(rotation.master_pubkey, old_pubkey);
        assert_eq!(rotation.previous_pubkey, old_pubkey);
        assert!(rotation.key_backup.exists());
        assert!(rotation.state_backup.exists());
        assert!(
            !data_dir.join("sito.pid").exists(),
            "the offline rotation must release the temporary service lease"
        );
        let new_key = sito_ha::Ed25519SigningKey::from_pkcs8(
            &std::fs::read(data_dir.join("ha_signing.key")).unwrap(),
        )
        .unwrap();
        assert_eq!(new_key.public_key_hex(), rotation.master_pubkey);
        assert_eq!(
            sito_ha::HaStateStore::new(data_dir.join("ha_state.toml"))
                .load()
                .unwrap()
                .bundle()
                .unwrap()
                .version,
            20
        );

        // A non-master role is refused before the lease is touched.
        let slave_config = dir.join("slave.toml");
        std::fs::write(
            &slave_config,
            format!(
                "config_version = 2\n\
                 [server]\n\
                 role = \"slave\"\n\
                 data_dir = \"{}\"\n\
                 [upstream]\n\
                 servers = [\"1.1.1.1\"]\n\
                 [ha]\n\
                 master_url = \"wss://127.0.0.1:8953\"\n\
                 master_pubkey = \"{}\"\n\
                 slave_token = \"secret\"\n",
                data_dir.display(),
                "00".repeat(32)
            ),
        )
        .unwrap();
        let error = run_ha_rotate_signing_key(&slave_config, true, None, None)
            .expect_err("a slave must never rotate a master key");
        assert!(error.to_string().contains("only an HA master"), "{error}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_cli_rotate_signing_key_refuses_missing_state_and_relative_data_dir() {
        let (dir, config_path, data_dir, _) = ha_rotation_fixture("rotate_errors");
        std::fs::remove_file(data_dir.join("ha_state.toml")).unwrap();
        let error = run_ha_rotate_signing_key(&config_path, true, None, None)
            .expect_err("missing state must refuse rotation");
        assert!(error.to_string().contains("no '"), "{error}");
        assert!(
            !data_dir.join("sito.pid").exists(),
            "a refused rotation must release the lease"
        );

        let relative = dir.join("relative.toml");
        std::fs::write(
            &relative,
            "config_version = 2\n[server]\nrole = \"master\"\ndata_dir = \"state\"\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();
        let error = run_ha_rotate_signing_key(&relative, true, None, None)
            .expect_err("a relative data_dir must refuse rotation");
        assert!(error.to_string().contains("relative"), "{error}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_run_ha_gen_certs_witness_only() {
        let dir = std::env::temp_dir().join(format!(
            "sito_ha_gen_witness_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        run_ha_gen_certs_extended(
            &dir,
            false,
            false,
            true,
            &["witness.test".to_string()],
            None,
            None,
        )
        .expect("witness-only gen-certs");
        assert!(dir.join("ca.crt").is_file());
        assert!(dir.join("witness.crt").is_file());
        assert!(dir.join("witness.key").is_file());
        assert!(
            !dir.join("master.crt").exists() && !dir.join("slave.crt").exists(),
            "witness-only generation must not default to the master/slave pair"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_cli_ha_gen_certs_uid_gid() {
        let cli = Cli::try_parse_from([
            "sito",
            "ha",
            "gen-certs",
            "--dir",
            "/tmp/certs",
            "--uid",
            "65532",
            "--gid",
            "65532",
        ])
        .expect("parse args");
        match cli.command {
            Some(Commands::Ha {
                command: HaCommands::GenCerts { uid, gid, .. },
            }) => {
                assert_eq!(uid, Some(65532));
                assert_eq!(gid, Some(65532));
            }
            other => panic!("expected ha gen-certs command, got {other:?}"),
        }

        // --uid and --gid are a pair: half an ownership request must fail
        // instead of silently producing runtime-unreadable keys.
        let err = Cli::try_parse_from([
            "sito",
            "ha",
            "gen-certs",
            "--dir",
            "/tmp/certs",
            "--uid",
            "65532",
        ])
        .expect_err("--uid without --gid must be rejected");
        assert!(err.to_string().contains("--gid"), "unexpected error: {err}");
    }

    #[cfg(all(feature = "ha", unix))]
    #[test]
    fn test_run_ha_gen_certs_applies_uid_gid() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let dir = std::env::temp_dir().join(format!(
            "sito_ha_gen_certs_owner_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let probe = dir.join("probe");
        std::fs::write(&probe, b"x").unwrap();
        let meta = std::fs::metadata(&probe).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());

        run_ha_gen_certs(&dir, true, true, &[], Some(uid), Some(gid))
            .expect("gen-certs with the invoking uid/gid must succeed");
        for name in ["ca.key", "master.key", "slave.key"] {
            let meta = std::fs::metadata(dir.join(name)).unwrap();
            assert_eq!(meta.uid(), uid, "{name} uid");
            assert_eq!(meta.gid(), gid, "{name} gid");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "{name} mode");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: the healthcheck used to prefer `::1` whenever any bind was
    /// IPv6, which fails on hosts where the v6 loopback is disabled.
    #[test]
    fn test_healthcheck_targets_prefer_ipv4_loopback() {
        let cfg = Config::default();
        assert_eq!(
            cfg.dns.bind.len(),
            2,
            "default binds both wildcard families"
        );
        let (dns, web) = healthcheck_targets_from_config(&cfg);
        assert_eq!(dns.ip().to_string(), "127.0.0.1");
        assert_eq!(dns.port(), cfg.dns.port);
        assert_eq!(web.ip().to_string(), "127.0.0.1");

        // IPv6-only configuration still resolves to the v6 loopback.
        let mut v6_only = Config::default();
        v6_only.dns.bind = vec!["::".parse().unwrap()];
        let (dns, _) = healthcheck_targets_from_config(&v6_only);
        assert!(dns.ip().is_ipv6());

        // A concrete non-wildcard bind is probed directly.
        let mut concrete = Config::default();
        concrete.dns.bind = vec!["10.0.0.5".parse().unwrap()];
        let (dns, _) = healthcheck_targets_from_config(&concrete);
        assert_eq!(dns.ip().to_string(), "10.0.0.5");
    }

    /// Regression for WP-4.5: `--no-setup` without a config used to start the
    /// admin UI on 0.0.0.0 with `admin/adminadmin`.
    #[tokio::test]
    async fn test_no_setup_without_config_generates_random_password_on_loopback() {
        let dir = std::env::temp_dir().join(format!("sito_no_setup_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        config.server.data_dir = dir.clone();

        let password = match prepare_no_setup_bootstrap(&config_path, &mut config)
            .expect("bootstrap preparation")
        {
            NoSetupBootstrap::GeneratedPassword(password) => password,
            other => panic!("expected a generated password, got {other:?}"),
        };
        assert_eq!(password.len(), 48, "random password must be 192-bit hex");
        assert!(
            config.get_web_config().bind.is_loopback(),
            "admin UI must bind loopback when no config exists"
        );
        assert!(
            !config.filtering.enabled,
            "--no-setup without sources must disable filtering instead of SERVFAILing every query"
        );

        let users_file = dir.join("users.toml");
        assert!(users_file.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::metadata(&users_file).unwrap().permissions();
            assert_eq!(perms.mode() & 0o777, 0o600);
        }

        let mgr =
            sito_api::AuthManager::with_storage_checked(&dir, 24, 5, false).expect("load users");
        assert!(matches!(
            mgr.login("admin", "adminadmin", "127.0.0.1").await,
            sito_api::auth::LoginResult::InvalidCredentials { .. }
        ));
        assert!(matches!(
            mgr.login("admin", &password, "127.0.0.1").await,
            sito_api::auth::LoginResult::Success(_)
        ));

        // Existing config: the credential must not be rotated again.
        std::fs::write(&config_path, "config_version = 2\n").unwrap();
        assert_eq!(
            prepare_no_setup_bootstrap(&config_path, &mut config).unwrap(),
            NoSetupBootstrap::NotNeeded
        );

        // No config but existing users: keep them untouched.
        std::fs::remove_file(&config_path).unwrap();
        let mut config = Config::default();
        config.server.data_dir = dir.clone();
        assert_eq!(
            prepare_no_setup_bootstrap(&config_path, &mut config).unwrap(),
            NoSetupBootstrap::KeptExistingUsers
        );
        let mgr =
            sito_api::AuthManager::with_storage_checked(&dir, 24, 5, false).expect("load users");
        assert!(matches!(
            mgr.login("admin", &password, "127.0.0.1").await,
            sito_api::auth::LoginResult::Success(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Single-shot UDP responder that echoes a pre-built DNS message.
    async fn spawn_udp_responder(response: Message) -> SocketAddr {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind responder");
        let addr = socket.local_addr().expect("responder addr");
        let wire = sito_proto::encode_message(&response).expect("encode response");
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((_, peer)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(&wire, peer).await;
            }
        });
        addr
    }

    fn dns_response(id: u16, rcode: ResponseCode) -> Message {
        let mut resp = Message::new(id, MessageType::Response, OpCode::Query);
        resp.metadata.response_code = rcode;
        resp
    }

    /// Held-open UDP socket that never answers, forcing a deterministic timeout.
    async fn spawn_silent_udp() -> (SocketAddr, tokio::net::UdpSocket) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind silent socket");
        let addr = socket.local_addr().expect("silent addr");
        (addr, socket)
    }

    /// Minimal HTTP responder keyed by request path.
    async fn spawn_http_router(routes: Vec<(&'static str, u16, &'static str)>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind http responder");
        let addr = listener.local_addr().expect("http responder addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let Ok(read) = stream.read(&mut buf).await else {
                    continue;
                };
                let request = String::from_utf8_lossy(&buf[..read]);
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = routes
                    .iter()
                    .find(|(route, _, _)| *route == path)
                    .map_or((404, "Not Found"), |(_, status, body)| (*status, *body));
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn test_probe_dns_accepts_matching_noerror_response() {
        let addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        probe_dns(addr, 2_000)
            .await
            .expect("NOERROR response with matching ID must be accepted");
    }

    #[tokio::test]
    async fn test_probe_dns_rejects_message_id_mismatch() {
        let addr = spawn_udp_responder(dns_response(0x1337, ResponseCode::NoError)).await;
        let err = probe_dns(addr, 2_000)
            .await
            .expect_err("mismatched message ID must fail");
        assert!(
            err.to_string().contains("ID mismatch"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_probe_dns_rejects_servfail() {
        let addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::ServFail)).await;
        let err = probe_dns(addr, 2_000)
            .await
            .expect_err("SERVFAIL must fail the healthcheck");
        assert!(
            err.to_string().contains("ServFail"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_probe_dns_rejects_refused() {
        let addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::Refused)).await;
        let err = probe_dns(addr, 2_000)
            .await
            .expect_err("REFUSED must fail the healthcheck");
        assert!(
            err.to_string().contains("Refused"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_probe_dns_rejects_nxdomain() {
        let addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NXDomain)).await;
        let err = probe_dns(addr, 2_000)
            .await
            .expect_err("only NOERROR is a healthy response");
        assert!(
            err.to_string().contains("NXDomain"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_without_fallback_rejects_reachable_web_only() {
        let (dns_addr, _silent) = spawn_silent_udp().await;
        let web_addr =
            spawn_http_router(vec![("/api/v2/status", 503, "Setup not completed")]).await;
        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 200, false, false)
            .await
            .expect_err("web reachability must not mask a broken DNS listener by default");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_fails_when_ha_is_not_ready() {
        let dns_addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        let web_addr =
            spawn_http_router(vec![("/health", 503, r#"{"status":"unavailable"}"#)]).await;

        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 2_000, false, true)
            .await
            .expect_err("a healthy DNS probe must not mask an unready node");
        let message = err.to_string();
        assert!(
            message.contains("not ready"),
            "the healthcheck must report the unready node: {message}"
        );
        // `/health` is public; the healthcheck must not echo internal paths or
        // OS errors from the server's detailed readiness reason into logs.
        assert!(
            !message.contains("Permission denied") && !message.contains("mTLS initialization"),
            "the public healthcheck failure must stay generic: {message}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_passes_when_ha_is_ready() {
        let dns_addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        let web_addr = spawn_http_router(vec![("/health", 200, r#"{"status":"ok"}"#)]).await;

        run_healthcheck_or_web(Some(dns_addr), web_addr, 2_000, false, true)
            .await
            .expect("a ready node must satisfy the healthcheck");
    }

    /// A DNS-only deployment must not ignore a reachable `/health` that says
    /// the node is not ready (for example a broken filter or TLS listener).
    #[tokio::test]
    async fn test_healthcheck_fails_when_reachable_health_is_not_ready_without_ha() {
        let dns_addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        let web_addr =
            spawn_http_router(vec![("/health", 503, r#"{"status":"unavailable"}"#)]).await;

        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 2_000, false, false)
            .await
            .expect_err("a reachable not-ready node must fail the healthcheck");
        assert!(
            err.to_string().contains("not ready"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_ha_required_without_signal_fails_closed() {
        let dns_addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        let web_addr =
            spawn_http_router(vec![("/health", 200, r#"{"setup_pending":false}"#)]).await;

        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 2_000, false, true)
            .await
            .expect_err("a missing generic status field must fail closed");
        assert!(
            err.to_string().contains("readiness") || err.to_string().contains("status: ok"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_ignores_ha_when_not_configured() {
        let dns_addr = spawn_udp_responder(dns_response(0x4242, ResponseCode::NoError)).await;
        // No web listener is required when HA is not part of the role.
        let web_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        run_healthcheck_or_web(Some(dns_addr), web_addr, 200, false, false)
            .await
            .expect("a DNS-only node must stay healthy without an HA check");
    }

    #[cfg(feature = "ha")]
    #[test]
    fn test_ha_readiness_required_from_config() {
        let mut cfg = Config::default();
        cfg.server.role = "master".to_string();
        assert!(
            !ha_readiness_required(&cfg),
            "no [ha] section means no HA readiness gate"
        );

        cfg.ha = Some(toml::from_str("replication_port = 8953").unwrap());
        assert!(ha_readiness_required(&cfg));

        cfg.ha = Some(toml::from_str("replication_port = 0").unwrap());
        assert!(
            !ha_readiness_required(&cfg),
            "an explicitly disabled master replication is not a gate"
        );

        cfg.server.role = "slave".to_string();
        cfg.ha = Some(toml::from_str("master_url = \"wss://10.0.0.1:8953\"").unwrap());
        assert!(ha_readiness_required(&cfg));

        cfg.ha = None;
        assert!(!ha_readiness_required(&cfg));
    }

    /// A build without `ha` never makes replication part of the node's role,
    /// even when the raw document still carries `[ha]` (the validator rejects
    /// such a document before startup), so the healthcheck never gates on it.
    #[cfg(not(feature = "ha"))]
    #[test]
    fn test_ha_readiness_not_required_without_feature() {
        let mut cfg = Config::default();
        cfg.server.role = "master".to_string();
        assert!(!ha_readiness_required(&cfg));
        cfg.ha = Some(toml::from_str("replication_port = 8953").unwrap());
        assert!(!ha_readiness_required(&cfg));

        cfg.server.role = "slave".to_string();
        cfg.ha = Some(toml::from_str("master_url = \"wss://10.0.0.1:8953\"").unwrap());
        assert!(!ha_readiness_required(&cfg));
    }

    #[tokio::test]
    async fn test_healthcheck_setup_fallback_requires_the_middleware_signal() {
        let (dns_addr, _silent) = spawn_silent_udp().await;
        // `/health` is generic and no longer carries `setup_pending`; a generic
        // 200 must not be mistaken for a pending wizard.
        let web_addr = spawn_http_router(vec![
            ("/health", 200, r#"{"status":"ok"}"#),
            ("/api/v2/status", 401, "Unauthorized"),
        ])
        .await;
        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 200, true, false)
            .await
            .expect_err("a generic health response must not satisfy the setup fallback");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_healthcheck_setup_fallback_accepts_503_middleware_signal() {
        let (dns_addr, _silent) = spawn_silent_udp().await;
        let web_addr =
            spawn_http_router(vec![("/api/v2/status", 503, "Setup not completed")]).await;
        run_healthcheck_or_web(Some(dns_addr), web_addr, 200, true, false)
            .await
            .expect("503 setup-pending signal must satisfy the setup fallback");
    }

    #[tokio::test]
    async fn test_healthcheck_setup_fallback_rejects_completed_setup() {
        let (dns_addr, _silent) = spawn_silent_udp().await;
        let web_addr = spawn_http_router(vec![("/api/v2/status", 401, "Unauthorized")]).await;
        let err = run_healthcheck_or_web(Some(dns_addr), web_addr, 200, true, false)
            .await
            .expect_err("completed setup must not mask a broken DNS listener");
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    /// WP-4.3: backups contain secrets (HA tokens, client secrets) and must be
    /// created 0600; restore must also repair the permissions of the config.
    #[test]
    fn test_backup_and_restore_files_are_private() {
        let dir = std::env::temp_dir().join(format!("sito_backup_perm_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();

        let archive = dir.join("backup.tar.gz");
        run_backup(&config_path, Some(&archive)).expect("backup");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&archive).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "backup archive must be owner-only");
        }

        // Restore to a fresh path (and then over a world-readable file).
        let restored = dir.join("restored.toml");
        run_restore(&archive, &restored, false).expect("restore");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&restored).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "restored config must be owner-only");
        }
        let content = std::fs::read_to_string(&restored).unwrap();
        assert!(content.contains("1.1.1.1"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&restored, std::fs::Permissions::from_mode(0o644)).unwrap();
            run_restore(&archive, &restored, true).expect("forced restore");
            let mode = std::fs::metadata(&restored).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "restore must repair loose permissions");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn reset_admin_fixture() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("sito_reset_admin_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "config_version = 2\n[server]\ndata_dir = \"{}\"\n[upstream]\nservers = [\"1.1.1.1\"]\n",
                dir.display()
            ),
        )
        .unwrap();
        (dir, config_path)
    }

    #[test]
    fn test_cli_reset_admin_reset_all_flag() {
        for flag in ["--reset-all", "--reset-users"] {
            let cli = Cli::try_parse_from(["sito", "reset-admin", flag]).expect("parse args");
            assert!(matches!(
                cli.command,
                Some(Commands::ResetAdmin {
                    reset_all: true,
                    ..
                })
            ));
        }
    }

    #[test]
    fn test_cli_reset_force_flags() {
        let cli = Cli::try_parse_from(["sito", "reset-admin", "--force"]).expect("parse args");
        assert!(matches!(
            cli.command,
            Some(Commands::ResetAdmin { force: true, .. })
        ));

        let cli = Cli::try_parse_from(["sito", "reset-sessions", "--force"]).expect("parse args");
        assert!(matches!(
            cli.command,
            Some(Commands::ResetSessions { force: true, .. })
        ));

        let cli = Cli::try_parse_from(["sito", "reset-sessions"]).expect("parse args");
        assert!(matches!(
            cli.command,
            Some(Commands::ResetSessions { force: false, .. })
        ));
    }

    /// The reset must own the service lease for its whole duration, so a
    /// supervisor or `systemctl start` cannot slip a live server between the
    /// run check and the disk writes.
    #[test]
    fn test_reset_holds_service_lease_until_access_is_dropped() {
        let (dir, _config_path) = reset_admin_fixture();
        let access = begin_reset(&dir, "test reset", false, SESSIONS_FORCE_HINT)
            .expect("stopped service must be allowed");
        assert!(matches!(access, ResetAccess::Stopped { .. }));

        let err = crate::service_lock::ServiceLease::acquire(&dir)
            .expect_err("a server must not start while a reset holds the lease");
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

        drop(access);
        drop(
            crate::service_lock::ServiceLease::acquire(&dir)
                .expect("lease must be released when the reset ends"),
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_begin_reset_refuses_or_forces_live_service() {
        let (dir, _config_path) = reset_admin_fixture();
        let lease = crate::service_lock::ServiceLease::acquire(&dir).unwrap();

        let err = begin_reset(&dir, "test reset", false, SESSIONS_FORCE_HINT)
            .expect_err("a live service must be refused without --force");
        let message = err.to_string();
        assert!(message.contains("web sessions and API tokens remain valid"));
        assert!(!message.contains("admin password"));

        let access = begin_reset(&dir, "test reset", true, ADMIN_FORCE_HINT)
            .expect("--force must allow a live service");
        assert!(access.is_running());

        drop(access);
        drop(lease);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_reset_admin_rejects_weak_or_default_passwords() {
        let (dir, config_path) = reset_admin_fixture();
        let _ = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();

        for weak in ["adminadmin", "short", "has space 123"] {
            let err = run_reset_admin(&config_path, Some(weak))
                .expect_err("weak password must be rejected");
            assert!(
                !err.to_string().is_empty(),
                "rejection must explain the password policy"
            );
        }

        // The users file was not rotated by the rejected attempts.
        let mgr = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();
        assert!(matches!(
            mgr.login("admin", "adminadmin", "127.0.0.1").await,
            sito_api::auth::LoginResult::Success(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_reset_admin_without_password_never_writes_default() {
        let (dir, config_path) = reset_admin_fixture();
        let _ = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();

        let outcome = run_reset_admin(&config_path, None).expect("generated-password reset");
        let generated = outcome
            .generated_password
            .expect("missing --password must generate one");
        assert_ne!(generated, "adminadmin");
        validate_reset_admin_password(&generated).expect("generated password meets policy");

        let mgr = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();
        assert!(matches!(
            mgr.login("admin", "adminadmin", "127.0.0.1").await,
            sito_api::auth::LoginResult::InvalidCredentials { .. }
        ));
        assert!(matches!(
            mgr.login("admin", &generated, "127.0.0.1").await,
            sito_api::auth::LoginResult::Success(_)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_reset_admin_preserves_non_admin_users_by_default() {
        let (dir, config_path) = reset_admin_fixture();
        {
            let mgr = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();
            mgr.update_user_password("admin", "OldAdminPassword1!")
                .await;
            mgr.create_user("alice", "AlicePassword1!", sito_api::auth::Role::Operator)
                .await;
        }

        run_reset_admin(&config_path, Some("NewAdminPassword1!")).expect("reset admin password");

        let mgr = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();
        assert!(
            mgr.has_user("alice"),
            "non-admin accounts must be preserved"
        );
        assert_eq!(mgr.role_of("alice"), Some(sito_api::auth::Role::Operator));
        assert!(matches!(
            mgr.login("admin", "NewAdminPassword1!", "127.0.0.1").await,
            sito_api::auth::LoginResult::Success(_)
        ));

        // The explicit full reset is the only path that removes other accounts.
        let outcome =
            run_reset_admin_with_options(&config_path, Some("NewAdminPassword2!"), true, false)
                .unwrap();
        assert!(outcome.reset_all_users);
        let mgr = sito_api::AuthManager::with_storage(&dir, 24, 5).unwrap();
        assert!(!mgr.has_user("alice"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WP-4.4: `reset-sessions` rotates the auth generation so a copied
    /// session/token cannot be replayed.
    #[test]
    fn test_reset_sessions_rotates_auth_generation() {
        let dir =
            std::env::temp_dir().join(format!("sito_reset_sessions_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "config_version = 2\n[server]\ndata_dir = \"{}\"\n[upstream]\nservers = [\"1.1.1.1\"]\n",
                dir.display()
            ),
        )
        .unwrap();

        // Seed a session and a token store plus a users file.
        std::fs::write(dir.join("sessions.toml"), "sessions = []\n").unwrap();
        std::fs::write(dir.join("tokens.toml"), "tokens = []\n").unwrap();

        run_reset_sessions(&config_path).expect("reset sessions");
        assert!(!dir.join("sessions.toml").exists());
        assert!(!dir.join("tokens.toml").exists());
        let generation = std::fs::read_to_string(dir.join("auth_generation")).unwrap();
        assert_eq!(generation.trim(), "1");

        // A second run bumps it again (monotonic).
        run_reset_sessions(&config_path).expect("reset sessions twice");
        let generation = std::fs::read_to_string(dir.join("auth_generation")).unwrap();
        assert_eq!(generation.trim(), "2");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bootstrap_lease_tests {
    use super::prepare_no_setup_bootstrap;
    use crate::service_lock::{ServiceLease, with_service_lease};
    use sito_core::config::Config;

    /// P2-90: the real `--no-setup` bootstrap must refuse to write
    /// `users.toml` while another process owns the service lease. This is a
    /// deterministic regression: the contender is rejected before the
    /// bootstrap closure runs, so no timing window exists.
    #[test]
    fn test_no_setup_bootstrap_requires_the_service_lease() {
        let dir = std::env::temp_dir().join(format!(
            "sito_bootstrap_lease_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.toml");
        let mut config = Config::default();
        config.server.data_dir = dir.clone();

        let held = ServiceLease::acquire(&dir).expect("first lease");
        let err = with_service_lease(&dir, || {
            prepare_no_setup_bootstrap(&config_path, &mut config)
        })
        .expect_err("a held lease must refuse the bootstrap");
        assert!(
            err.to_string().contains("already running"),
            "unexpected lease error: {err}"
        );
        assert!(
            !config_path.exists() && !dir.join("users.toml").exists(),
            "a losing process must not write bootstrap state"
        );

        drop(held);
        let (outcome, lease) = with_service_lease(&dir, || {
            prepare_no_setup_bootstrap(&config_path, &mut config)
        })
        .expect("the bootstrap must run after the lease is released");
        assert!(matches!(
            outcome,
            super::NoSetupBootstrap::GeneratedPassword(_)
        ));
        assert!(dir.join("users.toml").exists());
        drop(lease);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
