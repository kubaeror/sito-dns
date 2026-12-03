//! Image entrypoint: migrate the stats database before the server starts.
//!
//! The published image runs on distroless and therefore has no shell. The
//! entrypoint is the `sito` binary itself in a hidden
//! `--container-entrypoint` mode: it applies the same explicit
//! [`run_db_migrate`](crate::cli::run_db_migrate) path as the CLI and only then
//! falls through to the normal server startup. This mirrors the installer,
//! which runs `sito db migrate` after stopping the old service and before
//! starting the new one.
//!
//! A 1.9 → 2.0 upgrade can still have a config v1 document. Because both the
//! database migration and the server need config v2 to resolve
//! `server.data_dir`, the entrypoint first runs
//! [`migrate_config_if_needed`](crate::config_auto_migrate::migrate_config_if_needed):
//! v2 is a no-op, v1 gets a 0600 `<config>.v1.bak` and a validated v2
//! document (preserving the original owner/mode/xattrs), and any failure exits
//! before the server binds a port. This is independent from the database
//! opt-out:
//!
//! - [`NO_CONFIG_MIGRATE_ENV`] (`SITO_NO_CONFIG_MIGRATE=1`) fails closed on a v1
//!   document instead of migrating it;
//! - [`NO_MIGRATE_ENV`] (`SITO_NO_MIGRATE=1`) still skips only the statistics
//!   database migration.
//!
//! The database migration is skipped when:
//! - there is no configuration file yet (first-boot wizard; the server creates
//!   a fresh database normally), or
//! - `<server.data_dir>/stats.db` does not exist yet (fresh volume), or
//! - [`NO_MIGRATE_ENV`] is set to `1`/`true`. The entrypoint then starts the
//!   server unchanged, so B3's fail-closed startup policy refuses an old
//!   database with the normal `SITO_DB_AUTO_MIGRATE=1` guidance.

use std::path::Path;

use sito_core::config::Config;

use crate::cli::{DbMigrateOptions, run_db_migrate};
use crate::config_auto_migrate::{NO_CONFIG_MIGRATE_ENV, migrate_config_if_needed};

/// Explicit opt-out from the image entrypoint's pre-start migration.
pub const NO_MIGRATE_ENV: &str = "SITO_NO_MIGRATE";

/// Deprecated alias kept for source compatibility with the first T4 cut.
#[deprecated(note = "use NO_CONFIG_MIGRATE_ENV")]
pub const CONFIG_NO_MIGRATE_ENV: &str = NO_CONFIG_MIGRATE_ENV;

/// Parsed config-migration policy for the entrypoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoConfigMigrate {
    /// Migrate an existing v1 config before the database migration.
    Disabled,
    /// Fail closed on a v1 config instead of migrating it.
    Enabled,
}

impl NoConfigMigrate {
    /// Parses the raw environment value.
    ///
    /// Unset, empty, `0` and `false` keep automatic migration; `1` and `true`
    /// disable it. Every other value is a startup error so a typo cannot
    /// silently disable or enable a config rewrite.
    pub fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value {
            None | Some("" | "0" | "false") => Ok(Self::Disabled),
            Some("1" | "true") => Ok(Self::Enabled),
            Some(other) => Err(anyhow::anyhow!(
                "Invalid {NO_CONFIG_MIGRATE_ENV} value '{other}'. Set it to '1' or 'true' to fail \
                 closed on a config v1 document, or unset it (or set '0' or 'false') to let the \
                 container entrypoint migrate the configuration first."
            )),
        }
    }

    /// Reads [`NO_CONFIG_MIGRATE_ENV`] once for this start.
    pub fn from_env() -> anyhow::Result<Self> {
        match std::env::var_os(NO_CONFIG_MIGRATE_ENV) {
            None => Ok(Self::Disabled),
            Some(value) => {
                let value = value.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "{NO_CONFIG_MIGRATE_ENV} is not valid UTF-8. Set it to '1'/'true' to fail \
                         closed on config v1, or unset it to migrate automatically."
                    )
                })?;
                Self::parse(Some(value))
            }
        }
    }

    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Parsed entrypoint migration policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoMigrate {
    /// Run the explicit database migration before starting the server.
    Disabled,
    /// Do not migrate; let the server's B3 fail-closed policy decide.
    Enabled,
}

impl NoMigrate {
    /// Parses the raw environment value.
    ///
    /// Unset, empty, `0` and `false` keep the default migration; `1` and
    /// `true` skip it. Every other value is a startup error: a typo must not
    /// silently disable or enable a database migration.
    pub fn parse(value: Option<&str>) -> anyhow::Result<Self> {
        match value {
            None | Some("" | "0" | "false") => Ok(Self::Disabled),
            Some("1" | "true") => Ok(Self::Enabled),
            Some(other) => Err(anyhow::anyhow!(
                "Invalid {NO_MIGRATE_ENV} value '{other}'. Set it to '1' or 'true' to skip the \
                 pre-start database migration, or unset it (or set '0' or 'false') to let the \
                 container entrypoint run `sito db migrate` first."
            )),
        }
    }

    /// Reads [`NO_MIGRATE_ENV`] once for this start.
    pub fn from_env() -> anyhow::Result<Self> {
        match std::env::var_os(NO_MIGRATE_ENV) {
            None => Ok(Self::Disabled),
            Some(value) => {
                let value = value.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "{NO_MIGRATE_ENV} is not valid UTF-8. Set it to '1'/'true' to skip the \
                         pre-start database migration, or unset it to run it."
                    )
                })?;
                Self::parse(Some(value))
            }
        }
    }

    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Runs the explicit stats database migration before the server starts.
///
/// Returns `Ok(())` when there is nothing to migrate or the migration
/// succeeded. Any migration error is returned with a message that names the
/// entrypoint decision, so the process exits without binding DNS/API ports.
pub async fn migrate_before_start(config_path: &Path) -> anyhow::Result<()> {
    // Config migration comes first: `sito db migrate` parses the config to
    // resolve `server.data_dir`, so a v1 document must become v2 before any
    // database work. This runs regardless of `SITO_NO_MIGRATE`, which is a
    // statistics-database opt-out only.
    // Parse the config opt-out even when no config exists yet: a typo must be
    // a startup error on every container boot, not only when a v1 file happens
    // to be present.
    let config_opt_out = NoConfigMigrate::from_env()?.is_enabled();
    if config_path.is_file() {
        migrate_config_if_needed(config_path, true, config_opt_out).map_err(|e| {
            anyhow::anyhow!(
                "Configuration migration failed before the database migration, so the container \
                 will not start: {e}"
            )
        })?;
    }

    if NoMigrate::from_env()?.is_enabled() {
        // `SITO_NO_MIGRATE` must win. Fail closed on the conflicting pair rather
        // than letting B3 auto-migrate the database the operator explicitly
        // asked the entrypoint not to migrate.
        if crate::db_startup::DbAutoMigrate::from_env()?.is_enabled() {
            anyhow::bail!(
                "Conflicting migration policy: {NO_MIGRATE_ENV} is set but \
                 {DB_AUTO_MIGRATE_ENV}=1 asks the server to auto-migrate. Remove or set \
                 {DB_AUTO_MIGRATE_ENV}=0 to keep the no-migrate opt-out, or unset \
                 {NO_MIGRATE_ENV} to let the entrypoint migrate first.",
                DB_AUTO_MIGRATE_ENV = crate::db_startup::DB_AUTO_MIGRATE_ENV
            );
        }
        eprintln!(
            "{NO_MIGRATE_ENV} is set: skipping the pre-start database migration. If \
             <server.data_dir>/stats.db still needs a migration, the server will refuse to start \
             until `sito db migrate` has run."
        );
        return Ok(());
    }

    // A missing configuration is the first-boot wizard path. The server
    // creates a fresh database when it starts; there is nothing to migrate.
    if !config_path.is_file() {
        return Ok(());
    }

    let content = std::fs::read_to_string(config_path).map_err(|e| {
        anyhow::anyhow!(
            "Failed to read configuration file '{}' before the database migration: {}",
            config_path.display(),
            e
        )
    })?;
    let config = Config::from_toml_str(&content).map_err(|e| {
        anyhow::anyhow!("Configuration validation failed before the database migration: {e}")
    })?;

    // A fresh volume has no stats.db yet. The server creates the current schema
    // without a backup, exactly like a fresh systemd install.
    if !config.server.data_dir.join("stats.db").is_file() {
        return Ok(());
    }

    run_db_migrate(config_path, DbMigrateOptions::default())
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "Database migration failed before starting the server, so the container will \
                 not start: {e}"
            )
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_container_entrypoint_no_migrate_policy_parsing() {
        for disabled in [None, Some(""), Some("0"), Some("false")] {
            assert_eq!(
                NoMigrate::parse(disabled).unwrap(),
                NoMigrate::Disabled,
                "value {disabled:?} must keep the migration enabled"
            );
        }
        for enabled in [Some("1"), Some("true")] {
            assert_eq!(
                NoMigrate::parse(enabled).unwrap(),
                NoMigrate::Enabled,
                "value {enabled:?} must skip the migration"
            );
        }
    }

    #[test]
    fn test_container_entrypoint_rejects_invalid_no_migrate_value() {
        for invalid in ["yes", "TRUE", "2", "on"] {
            let error = NoMigrate::parse(Some(invalid)).unwrap_err().to_string();
            assert!(
                error.contains(NO_MIGRATE_ENV) && error.contains(invalid),
                "the error must name the variable and the invalid value: {error}"
            );
        }
    }

    #[test]
    fn test_container_entrypoint_no_migrate_gate() {
        assert!(!NoMigrate::Disabled.is_enabled());
        assert!(NoMigrate::Enabled.is_enabled());
    }

    #[test]
    fn test_container_entrypoint_no_config_migrate_policy_parsing() {
        for disabled in [None, Some(""), Some("0"), Some("false")] {
            assert_eq!(
                NoConfigMigrate::parse(disabled).unwrap(),
                NoConfigMigrate::Disabled,
                "value {disabled:?} must keep the config migration enabled"
            );
        }
        for enabled in [Some("1"), Some("true")] {
            assert_eq!(
                NoConfigMigrate::parse(enabled).unwrap(),
                NoConfigMigrate::Enabled,
                "value {enabled:?} must disable the config migration"
            );
        }
    }

    #[test]
    fn test_container_entrypoint_rejects_invalid_no_config_migrate_value() {
        for invalid in ["yes", "TRUE", "2", "on"] {
            let error = NoConfigMigrate::parse(Some(invalid))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(NO_CONFIG_MIGRATE_ENV) && error.contains(invalid),
                "the error must name the variable and the invalid value: {error}"
            );
        }
    }

    #[test]
    fn test_container_entrypoint_config_migration_flags_are_distinct() {
        assert_ne!(NO_CONFIG_MIGRATE_ENV, NO_MIGRATE_ENV);
        #[allow(deprecated)]
        {
            assert_eq!(CONFIG_NO_MIGRATE_ENV, NO_CONFIG_MIGRATE_ENV);
        }
        assert!(NoConfigMigrate::Enabled.is_enabled());
        assert!(!NoConfigMigrate::Disabled.is_enabled());
    }
}
