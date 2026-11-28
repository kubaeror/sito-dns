//! Atomic configuration writer per ADR-0004.
//!
//! Enforces pre-commit validation, writing to `.tmp`, fsync, and atomic rename.

use crate::error::ProblemDetails;
use rand::RngExt;
use sito_core::config::Config;
use std::path::Path;
use tokio::io::AsyncWriteExt;

/// Atomically persists an already-rendered configuration document.
///
/// Used by the HA slave apply path, which must keep the exact document built
/// from the pushed configuration plus node-local fields (`[ha]`, identity,
/// RouterOS credentials) instead of re-serializing the typed config. The
/// document is still validated before it is committed so a restart cannot
/// observe an unloadable file.
pub(crate) async fn save_config_document_atomic(
    path: &Path,
    document: &str,
    config: &Config,
) -> Result<(), ProblemDetails> {
    if let Err(e) = config.validate_full() {
        return Err(ProblemDetails::bad_request(format!(
            "Configuration validation failed: {e}"
        )));
    }
    // The persisted document must parse and validate as a full config: the
    // next process start reads exactly this text.
    if let Err(e) = Config::from_toml_str(document) {
        return Err(ProblemDetails::bad_request(format!(
            "Configuration document validation failed: {e}"
        )));
    }

    write_config_document_atomic(path, document).await
}

/// Creates the temporary sibling that will receive the new config.
///
/// Config files may carry HA tokens, so the file is created `0600` on Unix via
/// `OpenOptionsExt::mode` rather than narrowed after the first write: a local
/// user who opens the inode between creation and a later `chmod` would
/// otherwise retain a read descriptor. `create_new` keeps concurrent writers
/// from sharing the temporary path.
async fn create_private_temp(tmp_path: &Path) -> std::io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        // Inherent `mode` on tokio's OpenOptions (Unix only). The process umask
        // cannot widen this, only narrow it further.
        options.mode(0o600);
    }
    options.open(tmp_path).await
}

async fn write_config_document_atomic(path: &Path, document: &str) -> Result<(), ProblemDetails> {
    // 3. Write to a unique temporary sibling file (avoids concurrent-writer races)
    let suffix: u64 = rand::rng().random();
    let file_name = path.file_name().map_or_else(
        || "config.toml".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let tmp_path = path.with_file_name(format!("{file_name}.{suffix:016x}.tmp"));

    let mut file = create_private_temp(&tmp_path).await.map_err(|e| {
        ProblemDetails::internal_error(format!("Failed to create temporary config file: {e}"))
    })?;

    file.write_all(document.as_bytes()).await.map_err(|e| {
        ProblemDetails::internal_error(format!("Failed to write temporary config file: {e}"))
    })?;

    // 4. fsync to guarantee persistence to disk
    file.sync_all().await.map_err(|e| {
        ProblemDetails::internal_error(format!("Failed to sync config to disk: {e}"))
    })?;

    drop(file);

    // 5. Atomic rename to target path
    if let Err(e) = tokio::fs::rename(&tmp_path, path).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(ProblemDetails::internal_error(format!(
            "Failed to replace config file: {e}"
        )));
    }

    // 6. fsync the parent directory so the rename is durable
    if let Some(parent) = path.parent()
        && let Ok(dir) = tokio::fs::File::open(parent).await
    {
        let _ = dir.sync_all().await;
    }

    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// R-14: the temporary config sibling is `0600` from the first open.
    ///
    /// The process umask is `0o000`, which would make an ordinary create
    /// `0o666`; observing `0o600` before any content is written proves the
    /// creation-time mode, not a later `set_permissions`.
    #[test]
    fn test_config_temp_file_is_0600_from_creation() {
        let dir = std::env::temp_dir().join(format!("sito_cfg_mode_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("config.toml.0000000000000001.tmp");

        let mode = crate::test_umask::with_permissive_umask(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let file = create_private_temp(&tmp).await.expect("create temp");
                drop(file);
            });
            std::fs::metadata(&tmp).unwrap().permissions().mode() & 0o777
        });

        assert_eq!(mode, 0o600, "temp config must be 0600 at creation");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
