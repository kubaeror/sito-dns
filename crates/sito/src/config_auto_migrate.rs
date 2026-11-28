//! Automatic `config.toml` v1 → v2 migration before the installer or the
//! container entrypoint starts 2.0.
//!
//! The 2.0 server and `sito db migrate` both need a config v2 document (at
//! minimum to resolve `server.data_dir`). Rather than requiring every 1.9 →
//! 2.0 upgrade to run `sito config migrate` by hand, the installer and the
//! distroless image entrypoint call [`migrate_config_if_needed`] before the
//! database migration and before the server binds a port.
//!
//! The helper is deliberately conservative:
//!
//! - a missing file is the first-boot wizard path and is left alone;
//! - a v2 file is a no-op (idempotent restart);
//! - a v1/unversioned file is migrated with the same code path as
//!   `sito config migrate --from v1 --to v2 --backup`;
//! - the 0600 `<config>.v1.bak` backup never overwrites an existing backup;
//! - the migrated document is validated with `check-config`, and any failure
//!   restores the original document byte-for-byte before returning an
//!   actionable error;
//! - an explicit opt-out (`--no-config-migrate` / `SITO_NO_CONFIG_MIGRATE=1`)
//!   fails closed on a v1 file instead of starting 2.0 with a document it
//!   cannot read.

use std::path::{Path, PathBuf};

use sito_core::config::{CONFIG_VERSION, CONFIG_VERSION_V1};

use crate::cli::{
    ConfigMigrateOptions, capture_file_identity, run_check_config, run_config_migrate,
    write_file_atomic_preserving,
};

/// Explicit opt-out from automatic `config.toml` migration (container).
///
/// This is intentionally separate from `SITO_NO_MIGRATE`, which only controls
/// the statistics database migration.
pub const NO_CONFIG_MIGRATE_ENV: &str = "SITO_NO_CONFIG_MIGRATE";

/// Result of [`migrate_config_if_needed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigAutoMigrateOutcome {
    /// There is no configuration file yet (first-boot wizard).
    Missing,
    /// The document is already config v2; nothing was written.
    AlreadyV2,
    /// A v1 document was migrated. `backup_path` is the private v1 backup.
    Migrated { backup_path: PathBuf },
}

impl ConfigAutoMigrateOutcome {
    #[must_use]
    pub const fn migrated(&self) -> bool {
        matches!(self, Self::Migrated { .. })
    }
}

/// The top-level schema version of an existing document.
///
/// An absent `config_version` is a 1.9 document (config v1), exactly like the
/// loader and the installer's `read_config_version` treat it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredConfigVersion {
    V1,
    V2,
}

/// Reads only the top-level `config_version` without applying the v2 schema.
///
/// This keeps a malformed/unknown-key v1 document reportable by the migration
/// path instead of pre-empting it with a generic parse error.
pub fn read_declared_version(config_path: &Path) -> Result<DeclaredConfigVersion, anyhow::Error> {
    let source = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}': {e}",
            config_path.display()
        )
    })?;
    let table: toml::Table = toml::from_str(&source).map_err(|e| {
        anyhow::anyhow!(
            "Configuration file '{}' is not valid TOML: {e}",
            config_path.display()
        )
    })?;
    let version = match table.get("config_version") {
        None => CONFIG_VERSION_V1,
        Some(value) => u32::try_from(value.as_integer().unwrap_or(i64::MAX)).unwrap_or(u32::MAX),
    };
    match version {
        CONFIG_VERSION_V1 => Ok(DeclaredConfigVersion::V1),
        v if v == CONFIG_VERSION => Ok(DeclaredConfigVersion::V2),
        other => Err(anyhow::anyhow!(
            "Configuration file '{}' declares unsupported config_version = {other}; this build \
             supports config v{CONFIG_VERSION}. Run `sito config migrate --from v1 --to v2 --backup \
             --config {}` for a 1.9 document.",
            config_path.display(),
            config_path.display()
        )),
    }
}

/// Migrates an existing v1 `config.toml` to v2, with a private backup and
/// validation, unless the caller opted out.
///
/// `opt_out` is the installer's `--no-config-migrate` or the container's
/// `SITO_NO_CONFIG_MIGRATE=1`. It is independent from the statistics-database
/// `--no-migrate`/`SITO_NO_MIGRATE` policy.
pub fn migrate_config_if_needed(
    config_path: &Path,
    backup: bool,
    opt_out: bool,
) -> Result<ConfigAutoMigrateOutcome, anyhow::Error> {
    if !config_path.exists() {
        return Ok(ConfigAutoMigrateOutcome::Missing);
    }
    if !config_path.is_file() {
        anyhow::bail!(
            "Configuration path '{}' exists but is not a regular file.",
            config_path.display()
        );
    }

    match read_declared_version(config_path)? {
        DeclaredConfigVersion::V2 => return Ok(ConfigAutoMigrateOutcome::AlreadyV2),
        DeclaredConfigVersion::V1 => {}
    }

    if opt_out {
        anyhow::bail!(
            "Refusing to start with a config v1 document at '{}' because automatic config \
             migration is disabled (--no-config-migrate / {NO_CONFIG_MIGRATE_ENV}=1). Migrate it \
             explicitly first:\n  sito config migrate --from v1 --to v2 --backup --config {}",
            config_path.display(),
            config_path.display()
        );
    }
    if !backup {
        anyhow::bail!(
            "Automatic config migration of '{}' requires a 0600 v1 backup; the caller disabled \
             it. Run `sito config migrate --from v1 --to v2 --backup --config {}` manually.",
            config_path.display(),
            config_path.display()
        );
    }

    let original = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}' before the automatic migration: {e}",
            config_path.display()
        )
    })?;
    let original_identity = capture_file_identity(config_path)?;

    let migrated = run_config_migrate(
        config_path,
        "v1",
        "v2",
        ConfigMigrateOptions {
            backup,
            ..ConfigMigrateOptions::default()
        },
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "Automatic config migration of '{}' failed; the original document was left in place. \
             Fix the reported key or run `sito config migrate --from v1 --to v2 --backup --config \
             {}` manually. {e}",
            config_path.display(),
            config_path.display()
        )
    })?;

    // `sito config migrate` validates the migrated document before replacing
    // the file, but a full `check-config` additionally validates every typed
    // section (clients, rewrites, web/auth/stats/ha/integrations, TLS
    // material). If that catches anything, restore the exact original bytes so
    // a bad migration never leaves a half-usable config behind.
    if let Err(e) = run_check_config(config_path) {
        let restore = write_file_atomic_preserving(
            config_path,
            original.as_bytes(),
            Some(&original_identity),
            None,
        );
        let suffix = match restore {
            Ok(()) => "The original v1 document was restored.".to_string(),
            Err(restore_error) => format!(
                "Restoring the original document also failed ({restore_error}); restore '{}' \
                 manually before starting the server.",
                migrated.backup_path.as_ref().map_or_else(
                    || config_path.display().to_string(),
                    |p| p.display().to_string()
                )
            ),
        };
        anyhow::bail!(
            "Automatic config migration of '{}' produced a document that failed validation. \
             {suffix} {e}",
            config_path.display()
        );
    }

    let backup_path = migrated.backup_path.ok_or_else(|| {
        anyhow::anyhow!(
            "Automatic config migration of '{}' succeeded without a backup path; refusing to \
             continue without the v1 rollback copy.",
            config_path.display()
        )
    })?;
    Ok(ConfigAutoMigrateOutcome::Migrated { backup_path })
}

/// Executes the hidden `config auto-migrate` command used by the installer.
///
/// This is the same shared helper the container entrypoint calls: a missing
/// file is a fresh boot, v2 is a no-op, and v1 is migrated with a private
/// backup and a post-migration `check-config`.
pub fn run_config_auto_migrate(config_path: &Path) -> Result<(), anyhow::Error> {
    match migrate_config_if_needed(config_path, true, false)? {
        ConfigAutoMigrateOutcome::Missing => {
            println!(
                "No configuration file at '{}'; skipping the automatic config migration.",
                config_path.display()
            );
        }
        ConfigAutoMigrateOutcome::AlreadyV2 => {
            println!(
                "Configuration file '{}' is already config v2; no migration needed.",
                config_path.display()
            );
        }
        ConfigAutoMigrateOutcome::Migrated { backup_path } => {
            println!(
                "Configuration file '{}' migrated to config v2; the v1 backup is '{}' (mode 0600).",
                config_path.display(),
                backup_path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sito_auto_config_migrate_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn v1_document() -> &'static str {
        "config_version = 1\n[server]\nrole = \"master\"\ndata_dir = \"/var/lib/sito\"\n\
         [upstream]\nservers = [\"1.1.1.1\"]\n"
    }

    fn v2_document() -> &'static str {
        "config_version = 2\n[server]\ndata_dir = \"/var/lib/sito\"\n\
         [upstream]\nservers = [\"1.1.1.1\"]\n"
    }

    #[cfg(unix)]
    fn assert_mode_0600(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn test_auto_migrate_v1_writes_v2_and_0600_backup() {
        let dir = temp_dir("v1");
        let path = dir.join("config.toml");
        std::fs::write(&path, v1_document()).unwrap();

        let outcome = migrate_config_if_needed(&path, true, false).unwrap();
        let ConfigAutoMigrateOutcome::Migrated { backup_path } = outcome else {
            panic!("expected a migration");
        };
        assert_eq!(
            backup_path,
            PathBuf::from(format!("{}.v1.bak", path.display()))
        );
        assert_eq!(
            std::fs::read_to_string(&backup_path).unwrap(),
            v1_document()
        );
        #[cfg(unix)]
        assert_mode_0600(&backup_path);
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("config_version = 2")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_v2_is_a_noop() {
        let dir = temp_dir("v2");
        let path = dir.join("config.toml");
        std::fs::write(&path, v2_document()).unwrap();

        assert_eq!(
            migrate_config_if_needed(&path, true, false).unwrap(),
            ConfigAutoMigrateOutcome::AlreadyV2
        );
        assert!(!PathBuf::from(format!("{}.v1.bak", path.display())).exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), v2_document());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_missing_file_is_fresh_boot() {
        let dir = temp_dir("missing");
        let path = dir.join("config.toml");
        assert_eq!(
            migrate_config_if_needed(&path, true, false).unwrap(),
            ConfigAutoMigrateOutcome::Missing
        );
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_unversioned_document_is_v1() {
        let dir = temp_dir("unversioned");
        let path = dir.join("config.toml");
        let source =
            "[server]\ndata_dir = \"/var/lib/sito\"\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        std::fs::write(&path, source).unwrap();

        assert!(
            migrate_config_if_needed(&path, true, false)
                .unwrap()
                .migrated()
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .starts_with("config_version = 2")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_refuses_to_overwrite_an_existing_backup() {
        let dir = temp_dir("existing_backup");
        let path = dir.join("config.toml");
        std::fs::write(&path, v1_document()).unwrap();
        let existing = PathBuf::from(format!("{}.v1.bak", path.display()));
        std::fs::write(&existing, "operator backup\n").unwrap();

        let ConfigAutoMigrateOutcome::Migrated { backup_path } =
            migrate_config_if_needed(&path, true, false).unwrap()
        else {
            panic!("expected a migration");
        };
        assert_eq!(
            std::fs::read_to_string(&existing).unwrap(),
            "operator backup\n"
        );
        assert_ne!(backup_path, existing);
        assert_eq!(
            std::fs::read_to_string(&backup_path).unwrap(),
            v1_document()
        );
        #[cfg(unix)]
        assert_mode_0600(&backup_path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_post_check_failure_restores_the_original_bytes() {
        let dir = temp_dir("post_check_failure");
        let path = dir.join("config.toml");
        let source = "config_version = 1\n[server]\nrole = \"master\"\n\
                      data_dir = \"/var/lib/sito\"\n[upstream]\nservers = [\"1.1.1.1\"]\n\
                      [dns.tls]\ncert = \"/nonexistent/t4-cert.pem\"\n\
                      key = \"/nonexistent/t4-key.pem\"\n";
        std::fs::write(&path, source).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }

        let error = migrate_config_if_needed(&path, true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("failed validation"), "{error}");
        assert!(
            error.contains("original v1 document was restored"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o640,
                "the restored config must keep its original mode"
            );
        }
        // The private v1 backup from the attempted migration remains for
        // rollback/recovery.
        assert_eq!(
            std::fs::read_to_string(format!("{}.v1.bak", path.display())).unwrap(),
            source
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_requires_a_backup() {
        let dir = temp_dir("no_backup");
        let path = dir.join("config.toml");
        std::fs::write(&path, v1_document()).unwrap();

        let error = migrate_config_if_needed(&path, false, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("requires a 0600 v1 backup"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), v1_document());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_opt_out_fails_closed_and_leaves_v1() {
        let dir = temp_dir("opt_out");
        let path = dir.join("config.toml");
        std::fs::write(&path, v1_document()).unwrap();

        let error = migrate_config_if_needed(&path, true, true)
            .unwrap_err()
            .to_string();
        assert!(error.contains(NO_CONFIG_MIGRATE_ENV), "{error}");
        assert!(
            error.contains("sito config migrate --from v1 --to v2 --backup"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), v1_document());
        assert!(!PathBuf::from(format!("{}.v1.bak", path.display())).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_unknown_key_fails_without_touching_the_file() {
        let dir = temp_dir("unknown_key");
        let path = dir.join("config.toml");
        let source = format!("{}[clients]\nbogus = 1\n", v1_document());
        std::fs::write(&path, &source).unwrap();

        let error = migrate_config_if_needed(&path, true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("bogus"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_malformed_v1_fails_without_touching_the_file() {
        let dir = temp_dir("malformed");
        let path = dir.join("config.toml");
        let source = "config_version = 1\n[server\nthis is not toml\n";
        std::fs::write(&path, source).unwrap();

        let error = migrate_config_if_needed(&path, true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("not valid TOML"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_auto_migrate_rejects_an_unsupported_version() {
        let dir = temp_dir("version_3");
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            "config_version = 3\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        )
        .unwrap();

        let error = migrate_config_if_needed(&path, true, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported config_version = 3"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
