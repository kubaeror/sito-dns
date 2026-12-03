//! Shared configuration reading/validation and owned stats-database opening.
//!
//! The helpers live outside `cli.rs` so the dispatch module stays within the
//! production file-size budget. Error text, ownership-guard lifetime, and the
//! caller-supplied async open are unchanged.

use crate::db_maintenance::{
    FileOwner, OwnershipGuard, migration_created_paths, restore_ownership,
};
use sito_core::config::Config;
use sito_stats::StatsDb;
use std::path::Path;

/// Error-text style for a configuration read/parse failure.
///
/// The commands historically disagreed on whether the parse error names the
/// path; the shared reader keeps each existing message so scripts and operator
/// guidance are unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigReadContext {
    /// `Configuration validation failed for '<path>': ...`
    Validation,
    /// `Configuration validation failed: ...` (maintenance commands).
    ValidationBare,
    /// `Refusing to update: ...` (the update policy must fail closed).
    UpdatePolicy,
}

/// Reads a configuration document with the context's historical read error.
pub(crate) fn read_config_document(
    path: &Path,
    context: ConfigReadContext,
) -> Result<String, anyhow::Error> {
    std::fs::read_to_string(path).map_err(|e| match context {
        ConfigReadContext::UpdatePolicy => anyhow::anyhow!(
            "Refusing to update: cannot read configuration '{}' to determine the update policy: {e}",
            path.display()
        ),
        ConfigReadContext::Validation | ConfigReadContext::ValidationBare => anyhow::anyhow!(
            "Failed to read configuration file '{}': {e}",
            path.display()
        ),
    })
}

/// Parses a configuration document with the context's historical error text.
pub(crate) fn validate_config_document(
    path: &Path,
    content: &str,
    context: ConfigReadContext,
) -> Result<Config, anyhow::Error> {
    Config::from_toml_str(content).map_err(|e| match context {
        ConfigReadContext::Validation => anyhow::anyhow!(
            "Configuration validation failed for '{}': {e}",
            path.display()
        ),
        ConfigReadContext::ValidationBare => {
            anyhow::anyhow!("Configuration validation failed: {e}")
        }
        ConfigReadContext::UpdatePolicy => anyhow::anyhow!(
            "Refusing to update: configuration '{}' is invalid: {e}",
            path.display()
        ),
    })
}

/// Reads and validates a configuration file with the standard CLI messages.
pub(crate) fn read_validated_config(path: &Path) -> Result<Config, anyhow::Error> {
    read_validated_config_for(path, ConfigReadContext::Validation)
}

/// [`read_validated_config`] with an explicit historical error style.
pub(crate) fn read_validated_config_for(
    path: &Path,
    context: ConfigReadContext,
) -> Result<Config, anyhow::Error> {
    let content = read_config_document(path, context)?;
    validate_config_document(path, &content, context)
}

/// Context for [`open_stats_db_owned`]'s historical failure message.
pub(crate) struct StatsDbOpenContext<'a> {
    /// Command purpose inserted after `for` (`clearing`, `anonymization`).
    pub purpose: &'a str,
    /// Optional trailing guidance, including its leading space.
    pub failure_note: &'a str,
}

/// Opens the stats database and restores the ownership of every file the open
/// could have created or touched.
///
/// The returned [`OwnershipGuard`] must stay alive for the caller's operation
/// so late-created WAL/SHM/salt files are also handed back to the service
/// user on drop.
pub(crate) async fn open_stats_db_owned<F, Fut>(
    db_path: &Path,
    data_dir: &Path,
    owner: Option<FileOwner>,
    context: StatsDbOpenContext<'_>,
    open: F,
) -> Result<(StatsDb, OwnershipGuard), anyhow::Error>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<StatsDb, sito_stats::StatsError>>,
{
    let owned_paths = migration_created_paths(db_path, data_dir, None);
    let guard = OwnershipGuard::new(owned_paths.clone(), owner);
    let open_result = open().await;
    // The guard also retries on drop, but this explicit pass surfaces a chown
    // failure to the command instead of swallowing it.
    let ownership = restore_ownership(&owned_paths, owner);

    match open_result {
        Ok(db) => {
            ownership?;
            Ok((db, guard))
        }
        Err(e) => {
            let ownership_note = match ownership {
                Ok(()) => String::new(),
                Err(ownership_error) => {
                    format!(" Restoring file ownership also failed: {ownership_error}")
                }
            };
            Err(anyhow::anyhow!(
                "Failed to open stats database '{}' for {}: {e}.{ownership_note}{}",
                db_path.display(),
                context.purpose,
                context.failure_note
            ))
        }
    }
}
