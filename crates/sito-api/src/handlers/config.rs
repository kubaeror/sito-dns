//! Configuration management, atomic update, hot-reload, backup and restore handlers.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rand::RngExt;
use sito_core::config::Config;
use std::io::Read;
use std::time::{Duration, Instant};
use tar::{Archive, Builder, Header};

use crate::auth::rbac::RequireAdmin;
use crate::config_apply::{
    ApplyHooks, apply_and_persist_config, apply_and_persist_config_locked_for_request,
    apply_full_config_locked, ensure_no_restart_required, ensure_slave_shared_config_unchanged,
    filter_apply_for, restart_required_field_names, restart_required_fields, validate_full_config,
};
use crate::error::ProblemDetails;
use crate::models::{
    BackupMetadata, ConfigResponse, ConfigUpdateResponse, GenericMessageResponse, HaPublishStatus,
    RestartRequiredResponse, RestoreConfirmRequest, RestorePreparedResponse, UpdateConfigRequest,
};
use crate::state::ServerContext;

/// Placeholder written in place of a secret value. Masked output is valid TOML
/// and round-trips through [`unmask_sensitive_toml`].
pub const SECRET_PLACEHOLDER: &str = "***";

/// Backup archive metadata format written by this version.
pub const BACKUP_METADATA_VERSION: &str = "1.0";

/// Returns true when a TOML key holds a secret value.
fn is_sensitive_key(key: &str) -> bool {
    matches!(
        key,
        "key"
            | "password"
            | "password_hash"
            | "secret"
            | "token"
            | "api_key"
            | "slave_token"
            | "credential"
            | "credentials"
            | "psk"
            | "passphrase"
    ) || key.ends_with("_token")
        || key.ends_with("_password")
        || key.ends_with("_secret")
        || key.ends_with("_secrets")
        || key.ends_with("_key")
}

/// True when the whole table at this path holds secrets (per-client shared
/// secrets are keyed by client name, so the key name alone is not sensitive).
fn is_sensitive_table_path(path: &[String]) -> bool {
    matches!(
        path.join(".").as_str(),
        "clients.client_id_secrets" | "clients.client_id_secrets.*"
    )
}

/// Walks a parsed TOML tree and replaces every secret value with the
/// placeholder. Secret detection is by key path, so nested tables, arrays of
/// tables and inline tables are all covered.
fn mask_value(value: &mut toml::Value, path: &mut Vec<String>) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table.iter_mut() {
                path.push(key.clone());
                if is_sensitive_key(key) || is_sensitive_table_path(path) {
                    *child = toml::Value::String(SECRET_PLACEHOLDER.to_string());
                } else {
                    mask_value(child, path);
                }
                path.pop();
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                mask_value(item, path);
            }
        }
        _ => {}
    }
}

/// Line-based fallback used only when the input is not parseable TOML (the
/// server's own configuration always is). Prefer [`mask_sensitive_toml`].
fn mask_sensitive_toml_fallback(toml_str: &str) -> String {
    toml_str
        .lines()
        .map(|line| {
            let trimmed = line.trim_start();
            match trimmed.split_once('=') {
                Some((lhs, _)) => {
                    let key = lhs.trim().rsplit('.').next().unwrap_or(lhs).trim();
                    let key = key.trim_matches('"').trim_matches('\'');
                    if is_sensitive_key(key) {
                        let (prefix, _) = line.split_at(line.find('=').map_or(0, |i| i + 1));
                        format!("{prefix} \"{SECRET_PLACEHOLDER}\"")
                    } else {
                        line.to_string()
                    }
                }
                None => line.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Masks sensitive values with a TOML-value walk keyed by path
/// (`clients.client_id_secrets.*`, `*.password`, `*.key`, `*.token`,
/// `slave_token`, `secret_key`, ...) and serializes the masked tree. The
/// output is always valid TOML, including for multi-line arrays/tables.
pub fn mask_sensitive_toml(toml_str: &str) -> String {
    let Ok(table) = toml::from_str::<toml::Table>(toml_str) else {
        return mask_sensitive_toml_fallback(toml_str);
    };
    let mut root = toml::Value::Table(table);
    mask_value(&mut root, &mut Vec::new());
    let toml::Value::Table(masked) = root else {
        return mask_sensitive_toml_fallback(toml_str);
    };
    toml::to_string_pretty(&masked).unwrap_or_else(|_| mask_sensitive_toml_fallback(toml_str))
}

/// Restores placeholder values in `new_toml` from `current_toml` by key path.
///
/// This replaces the old line-based matching, which restored the first line
/// with the same key name anywhere in the file and could not handle
/// multi-line values or nested tables.
pub fn unmask_sensitive_toml(new_toml: &str, current_toml: &str) -> String {
    let (Ok(mut new_table), Ok(current_table)) = (
        toml::from_str::<toml::Table>(new_toml),
        toml::from_str::<toml::Table>(current_toml),
    ) else {
        return new_toml.to_string();
    };

    restore_placeholders(&mut new_table, &current_table);
    toml::to_string_pretty(&new_table).unwrap_or_else(|_| new_toml.to_string())
}

fn restore_placeholders(new: &mut toml::Table, current: &toml::Table) {
    for (key, value) in new.iter_mut() {
        let current_child = current.get(key);
        if value.as_str() == Some(SECRET_PLACEHOLDER) {
            if let Some(current_child) = current_child {
                *value = current_child.clone();
            }
            continue;
        }
        match value {
            toml::Value::Table(table) => {
                if let Some(current_table) = current_child.and_then(toml::Value::as_table) {
                    restore_placeholders(table, current_table);
                }
            }
            toml::Value::Array(items) => {
                let Some(current_items) = current_child.and_then(toml::Value::as_array) else {
                    continue;
                };
                for (index, item) in items.iter_mut().enumerate() {
                    if let (toml::Value::Table(table), Some(current_table)) = (
                        item,
                        current_items.get(index).and_then(toml::Value::as_table),
                    ) {
                        restore_placeholders(table, current_table);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Get current full configuration with secrets masked.
#[utoipa::path(
    get,
    path = "/api/v2/config",
    responses(
        (status = 200, description = "Full configuration with masked secrets", body = ConfigResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "The configuration file could not be read", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn get_config(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
) -> Result<Json<ConfigResponse>, ProblemDetails> {
    let raw = tokio::fs::read_to_string(&ctx.config_path)
        .await
        .map_err(|e| ProblemDetails::internal_error(format!("Failed to read config file: {e}")))?;

    let masked = mask_sensitive_toml(&raw);
    Ok(Json(ConfigResponse {
        config_toml: masked,
    }))
}

/// List the settings that only take effect after a process restart (D11).
#[utoipa::path(
    get,
    path = "/api/v2/config/restart-required",
    responses(
        (status = 200, description = "Restart-only configuration fields", body = RestartRequiredResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn get_restart_required(
    _admin: RequireAdmin,
    State(_ctx): State<ServerContext>,
) -> Json<RestartRequiredResponse> {
    Json(RestartRequiredResponse {
        restart_required_fields: restart_required_field_names()
            .into_iter()
            .map(str::to_string)
            .collect(),
        message: "These settings are read at process start. An admin write that changes one of \
                  them returns 409 Conflict with `restart_required` and is not persisted; edit \
                  config.toml and restart, or use the installer"
            .to_string(),
        apply_endpoint: "/api/v2/config".to_string(),
    })
}

/// Update full configuration atomically after pre-commit validation.
#[utoipa::path(
    put,
    path = "/api/v2/config",
    request_body = UpdateConfigRequest,
    responses(
        (status = 200, description = "Configuration updated successfully", body = ConfigUpdateResponse),
        (status = 400, description = "Invalid configuration", body = ProblemDetails),
        (status = 409, description = "Configuration changes restart-only fields; nothing was persisted", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Configuration could not be applied or persisted", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn update_config(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    headers: HeaderMap,
    Json(req): Json<UpdateConfigRequest>,
) -> Result<Json<ConfigUpdateResponse>, ProblemDetails> {
    // The idempotency middleware runs before this handler. Only a request that
    // actually carried the header may be told its key is terminal.
    let idempotency_keyed = headers.contains_key(crate::idempotency::IDEMPOTENCY_KEY_HEADER);
    // Read, unmask, parse and apply while holding the same lock: a concurrent
    // writer could otherwise persist a newer document between this read and
    // the apply, and this handler would overwrite it with a stale snapshot.
    let _apply_guard = ctx.lock_config_apply().await;
    let current_toml = tokio::fs::read_to_string(&ctx.config_path)
        .await
        .unwrap_or_default();

    let unmasked_toml = unmask_sensitive_toml(&req.config_toml, &current_toml);

    // Parse, deep-validate, apply and only then persist: a configuration the
    // server cannot load must never reach the file.
    let parsed: Config = Config::from_toml_str(&unmasked_toml)
        .map_err(|e| ProblemDetails::bad_request(format!("Configuration error: {e}")))?;

    let previous = (**ctx.config.load()).clone();
    // Same pre-checks and precedence as `apply_and_persist_config`: validate
    // the candidate, then the shared (slave) boundary, then restart-only
    // fields, all under the lock so none can race a concurrent writer.
    validate_full_config(&parsed)?;
    ensure_slave_shared_config_unchanged(&ctx, &previous, &parsed)?;
    ensure_no_restart_required(&previous, &parsed)?;
    let filter_apply = filter_apply_for(&previous, &parsed);
    let report = apply_and_persist_config_locked_for_request(
        &ctx,
        &parsed,
        filter_apply,
        hooks.as_dyn(),
        idempotency_keyed,
    )
    .await?;

    Ok(Json(ConfigUpdateResponse {
        message: "Configuration successfully updated".to_string(),
        restart_required: report.restart_required,
        ha_publish: ha_publish_status(report.ha_publish),
    }))
}

/// Maps the internal apply report to the client-visible HA publish status.
fn ha_publish_status(
    report: Option<crate::config_apply::HaPublishReport>,
) -> Option<HaPublishStatus> {
    report.map(|report| HaPublishStatus {
        status: report.status,
        error: report.error,
        retry_at: report.retry_at,
        slaves_connected: report.slaves_connected,
        slaves_queued: report.slaves_queued,
        slaves_coalesced: report.slaves_coalesced,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restore_archive_rejects_decompression_bomb() {
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = Builder::new(enc);
        let bomb = vec![b'a'; (MAX_RESTORE_CONFIG_BYTES + 1) as usize];
        let mut header = Header::new_gnu();
        header.set_size(bomb.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "config.toml", &bomb[..])
            .unwrap();
        let bytes = tar.into_inner().unwrap().finish().unwrap();

        let err = extract_backup_archive(&bytes).expect_err("bomb must be rejected");
        assert!(err.to_string().contains("exceeds"), "got: {err}");
    }

    #[test]
    fn test_restore_archive_rejects_typed_section_errors() {
        let bad_config = "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\nentries = \"not-an-array\"\n";
        let archive = create_backup_archive(bad_config).expect("archive builds");
        let err = extract_backup_archive(&archive).expect_err("must reject typed errors");
        assert!(err.to_string().contains("[clients]"), "got: {err}");
    }

    /// P2-53: the archive's config member must not be world-readable.
    #[test]
    fn test_backup_config_member_is_mode_0600() {
        let archive =
            create_backup_archive("config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n")
                .expect("archive builds");
        let mut tar = Archive::new(GzDecoder::new(archive.as_slice()));
        let mut config_mode = None;
        for entry in tar.entries().unwrap() {
            let entry = entry.unwrap();
            if entry.path().unwrap().to_string_lossy() == "config.toml" {
                config_mode = Some(entry.header().mode().unwrap());
            }
        }
        assert_eq!(config_mode, Some(0o600));
    }

    /// P2-53: an archive written by an unknown future format must be rejected
    /// before its config can be restored.
    #[test]
    fn test_restore_archive_rejects_unknown_metadata_version() {
        let config = "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        let metadata = r#"{"version":"9.9","timestamp":0,"sito_version":"future"}"#;

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = Builder::new(enc);
        for (path, body) in [("config.toml", config), ("metadata.json", metadata)] {
            let mut header = Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, path, body.as_bytes()).unwrap();
        }
        let bytes = tar.into_inner().unwrap().finish().unwrap();

        let err = extract_backup_archive(&bytes).expect_err("unknown metadata must be rejected");
        assert!(
            err.to_string()
                .contains("Unsupported backup metadata version"),
            "got: {err}"
        );
    }

    /// P2-53: `GET /config` and the backup download must not fabricate a
    /// document from in-memory defaults when the real file cannot be read.
    #[tokio::test]
    async fn test_get_config_and_backup_fail_when_file_is_unreadable() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_unreadable");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        // `mock_context` does not create the file; a missing path is the
        // same read failure an unreadable file produces.
        assert!(!ctx.config_path.exists());

        let err = get_config(admin(), State(ctx.clone()))
            .await
            .expect_err("get_config must fail when the file is unreadable");
        assert_eq!(err.status, 500);

        let err = download_backup(admin(), State(ctx.clone()))
            .await
            .expect_err("download_backup must fail when the file is unreadable");
        assert_eq!(err.status, 500);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_mask_sensitive_toml_covers_tokens_arrays_and_tables() {
        let toml_str = r#"[tls]
key = "super-secret-private-key"
cert = "public-cert.pem"

[server]
slave_token = "abc123"

[upstream]
servers = ["1.1.1.1", "9.9.9.9"]
api_key = ["first", "second"]

[web]
header = { api_token = "Bearer xyz", Accept = "text/html" }

[clients.client_id_secrets]
"phone" = "shared-secret-one"
"laptop" = "shared-secret-two"
"#;
        let masked = mask_sensitive_toml(toml_str);
        assert!(!masked.contains("super-secret-private-key"));
        assert!(!masked.contains("abc123"));
        assert!(!masked.contains("first"));
        assert!(!masked.contains("Bearer xyz"));
        assert!(!masked.contains("shared-secret-one"));
        assert!(!masked.contains("shared-secret-two"));
        assert!(masked.contains("cert = \"public-cert.pem\""));
        assert!(masked.contains("\"1.1.1.1\""));
        assert!(masked.contains(SECRET_PLACEHOLDER));

        // The masked output must always be parseable TOML.
        let parsed: toml::Table = toml::from_str(&masked).expect("masked TOML parses");
        assert_eq!(
            parsed["clients"]["client_id_secrets"].as_str(),
            Some(SECRET_PLACEHOLDER)
        );
    }

    #[test]
    fn test_mask_sensitive_toml_multiline_collection() {
        let toml_str = "slave_token = [\n  \"secret1\",\n  \"secret2\",\n]\nname = \"ok\"\n";
        let masked = mask_sensitive_toml(toml_str);
        assert!(!masked.contains("secret1"));
        assert!(!masked.contains("secret2"));
        assert!(masked.contains("name = \"ok\""));
        // Multi-line values are masked as a scalar placeholder, not a broken
        // multi-line fragment: the result parses.
        let parsed: toml::Table = toml::from_str(&masked).expect("masked TOML parses");
        assert_eq!(
            parsed["slave_token"].as_str(),
            Some(SECRET_PLACEHOLDER),
            "masked multi-line value must be valid TOML"
        );
    }

    #[test]
    fn test_mask_round_trip_restores_multiline_and_client_secrets() {
        let original = r#"[server]
slave_token = [
  "multi-line-secret-one",
  "multi-line-secret-two",
]

[clients.client_id_secrets]
"phone" = "phone-secret"
"laptop" = "laptop-secret"

[upstream]
servers = ["1.1.1.1"]
api_key = "upstream-api-key"
"#;
        let masked = mask_sensitive_toml(original);
        assert!(!masked.contains("multi-line-secret-one"));
        assert!(!masked.contains("phone-secret"));
        assert!(!masked.contains("upstream-api-key"));

        // Round-trip: the masked document parses and unmasks back to the
        // original values by key path.
        let _: toml::Table = toml::from_str(&masked).expect("masked output parses");
        let restored = unmask_sensitive_toml(&masked, original);
        let restored: toml::Table = toml::from_str(&restored).expect("unmasked output parses");
        assert_eq!(
            restored["server"]["slave_token"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(
            restored["clients"]["client_id_secrets"]["phone"].as_str(),
            Some("phone-secret")
        );
        assert_eq!(
            restored["clients"]["client_id_secrets"]["laptop"].as_str(),
            Some("laptop-secret")
        );
        assert_eq!(
            restored["upstream"]["api_key"].as_str(),
            Some("upstream-api-key")
        );
        // Non-secret values survive the round trip untouched.
        assert_eq!(
            restored["upstream"]["servers"].as_array().map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn test_unmask_is_path_aware_not_name_based() {
        // Two different tables use the same key name; the line-based matcher
        // used to restore the first occurrence in file order.
        let original = r#"[web]
token = "web-token"

[ha]
token = "ha-token"
"#;
        let masked = mask_sensitive_toml(original);
        let restored = unmask_sensitive_toml(&masked, original);
        let restored: toml::Table = toml::from_str(&restored).unwrap();
        assert_eq!(restored["web"]["token"].as_str(), Some("web-token"));
        assert_eq!(restored["ha"]["token"].as_str(), Some("ha-token"));
    }

    fn admin() -> RequireAdmin {
        RequireAdmin(crate::auth::AuthUser {
            username: "admin".to_string(),
            role: crate::auth::token::Role::Admin,
            token_id: None,
            owner: None,
        })
    }

    /// Allows the candidate apply and fails the rollback commit.
    #[cfg(feature = "ha")]
    struct FailRollbackCommitHooks {
        commits: std::sync::atomic::AtomicUsize,
    }

    #[cfg(feature = "ha")]
    impl crate::config_apply::ConfigApplyHooks for FailRollbackCommitHooks {
        fn prepare<'a>(
            &'a self,
            cfg: &'a Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> crate::config_apply::PrepareFuture<'a> {
            Box::pin(async move {
                Ok(crate::config_apply::PreparedHooks {
                    dnssec_policy: sito_runtime::DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(
            &self,
            _prepared: crate::config_apply::PreparedHooks,
        ) -> crate::config_apply::ApplyFuture<'_> {
            let call = self
                .commits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if call == 0 {
                    Ok(())
                } else {
                    Err(sito_runtime::ApplyError::Internal(
                        "injected rollback commit failure".to_string(),
                    ))
                }
            })
        }
    }

    /// WP-4.2: `PUT /config` with an unparseable/typo upstream must be rejected
    /// with 400 and the file must stay untouched.
    #[tokio::test]
    async fn test_update_config_rejects_invalid_upstream_and_keeps_file() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_put");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let original = "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        tokio::fs::write(&ctx.config_path, original).await.unwrap();
        ctx.set_config(Config::from_toml_str(original).unwrap());

        let err = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: "config_version = 2\n[upstream]\nservers = [\"oops-typo\"]\n"
                    .to_string(),
            }),
        )
        .await
        .expect_err("invalid upstream must be rejected");
        assert_eq!(err.status, 400);
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            original,
            "the rejected configuration must not be persisted"
        );
        assert_eq!(ctx.config.load().upstream.servers, vec!["1.1.1.1"]);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Test apply hooks whose `commit` parks until released, so the lock scope
    /// of a handler can be observed between stages without timing sleeps.
    #[cfg(feature = "ha")]
    struct BlockingCommitHooks {
        entered: std::sync::Arc<tokio::sync::Notify>,
        release: std::sync::Arc<tokio::sync::Notify>,
    }

    #[cfg(feature = "ha")]
    impl crate::config_apply::ConfigApplyHooks for BlockingCommitHooks {
        fn prepare<'a>(
            &'a self,
            cfg: &'a Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> crate::config_apply::PrepareFuture<'a> {
            Box::pin(async move {
                Ok(crate::config_apply::PreparedHooks {
                    dnssec_policy: sito_runtime::DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(
            &self,
            _prepared: crate::config_apply::PreparedHooks,
        ) -> crate::config_apply::ApplyFuture<'_> {
            Box::pin(async move {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            })
        }
    }

    /// S3: `reload_config` must hold the apply lock from the file read through
    /// the HA publish and any oversized-bundle rollback. A blocking apply hook
    /// proves the guard is held while the reload is parked after the initial
    /// read; a second barrier parks publish entry, so the lock check happens
    /// exactly in the window the old code released it.
    #[cfg(feature = "ha")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reload_holds_apply_lock_across_publish_and_rollback() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_lock");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();
        tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&original).unwrap())
            .await
            .unwrap();

        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let hooks = ApplyHooks::new(std::sync::Arc::new(BlockingCommitHooks {
            entered: entered.clone(),
            release: release.clone(),
        }));

        let mut reloaded = original.clone();
        reloaded.dns.cache.min_ttl = original.dns.cache.min_ttl.saturating_add(5);
        let reload_document = toml::to_string_pretty(&reloaded).unwrap();
        tokio::fs::write(&ctx.config_path, &reload_document)
            .await
            .unwrap();

        // Put a coordinator in the promoted-master slot (the effective-master
        // path) and hold its mutex so `publish_bundle` parks at entry. Holding
        // it before the reload starts makes "apply finished, publish not yet
        // done" an observable state instead of a scheduling race.
        let coordinator = sito_ha::MasterCoordinator::new(
            "reload-lock-test".to_string(),
            0,
            std::sync::Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        );
        *ctx.promoted_master_coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(coordinator);
        let coordinator_gate = ctx.promoted_master_coordinator.clone();
        let (gate_held_tx, gate_held_rx) = tokio::sync::oneshot::channel();
        let (gate_release_tx, gate_release_rx) = std::sync::mpsc::channel::<()>();
        let gate_blocker = tokio::task::spawn_blocking(move || {
            let _guard = coordinator_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = gate_held_tx.send(());
            let _ = gate_release_rx.recv();
        });
        gate_held_rx.await.expect("publish gate must be held");

        let reload_ctx = ctx.clone();
        let reload = tokio::spawn(async move {
            reload_config(admin(), State(reload_ctx), Extension(hooks)).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
            .await
            .expect("reload must reach the commit stage");
        assert!(
            ctx.apply_lock.try_lock().is_err(),
            "reload must hold the apply lock while applying"
        );

        release.notify_one();

        // The apply has completed once the guard is obtainable. Pre-fix the
        // guard is released before publish; post-fix publish still holds it.
        let acquired_while_publishing =
            tokio::time::timeout(std::time::Duration::from_millis(500), async {
                loop {
                    match ctx.apply_lock.try_lock() {
                        Ok(guard) => break Some(guard),
                        Err(_) => tokio::task::yield_now().await,
                    }
                }
            })
            .await;
        let leaked_guard = acquired_while_publishing.unwrap_or_default();
        assert!(
            leaked_guard.is_none(),
            "reload must hold the apply lock across the HA publish and rollback"
        );
        drop(leaked_guard);

        // A concurrent full-config write must not read the file or apply while
        // the reload still owns the lock.
        let mut update_candidate = reloaded.clone();
        update_candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        let update_document = toml::to_string_pretty(&update_candidate).unwrap();
        let request_document = update_document.clone();
        let update_ctx = ctx.clone();
        let update = tokio::spawn(async move {
            update_config(
                admin(),
                State(update_ctx),
                Extension(ApplyHooks::default()),
                HeaderMap::new(),
                Json(UpdateConfigRequest {
                    config_toml: request_document,
                }),
            )
            .await
        });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !update.is_finished(),
            "a concurrent update_config must not read/apply until the reload returns"
        );

        gate_release_tx.send(()).expect("release the publish gate");
        gate_blocker.await.expect("gate blocker must finish");

        let Json(_) = tokio::time::timeout(std::time::Duration::from_secs(5), reload)
            .await
            .expect("reload must complete after the publish gate is released")
            .expect("reload task must not panic")
            .expect("reload must succeed");
        let Json(_) = tokio::time::timeout(std::time::Duration::from_secs(5), update)
            .await
            .expect("update must complete after the reload releases the lock")
            .expect("update task must not panic")
            .expect("update must succeed");
        assert_eq!(
            ctx.config.load().upstream.servers,
            vec!["9.9.9.9".to_string()],
            "the queued update must apply after the reload returns"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            update_document
        );
        assert!(
            ctx.apply_lock.try_lock().is_ok(),
            "the apply lock must be released after both writes complete"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The oversized `/config/reload` rollback leaves the rejected document on
    /// disk. The post-rollback republish must therefore be refused by the B2
    /// bundle-equality guard (file document != restored live config); this
    /// pins that fail-closed interaction so nobody relaxes the guard to make
    /// the republish "succeed".
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_reload_oversized_rollback_keeps_bundle_equality_guard() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_oversized");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "reload-oversized-test".to_string(),
            0,
            std::sync::Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));

        let original = (**ctx.config.load()).clone();
        let mut oversized = original.clone();
        // Use a hot field that survives HA sanitization: `server.data_dir` is
        // restart-only, so a document changing it now fails closed with no
        // apply and no publish (R-24), and no oversized bundle is built.
        oversized.web = Some(
            toml::from_str(&format!(
                "public_url = \"https://example.test/{}\"",
                "x".repeat(1_100_000)
            ))
            .unwrap(),
        );
        let oversized_document = toml::to_string_pretty(&oversized).unwrap();
        assert!(
            oversized_document.len() > 1024 * 1024,
            "the oversized fixture must exceed the 1 MiB replication limit"
        );
        tokio::fs::write(&ctx.config_path, &oversized_document)
            .await
            .unwrap();

        let err = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect_err("an unreplicable document must be rejected");
        assert_eq!(err.status, 400, "{err:?}");
        assert!(
            err.detail.contains("replication limit"),
            "the error must explain the replication limit: {err:?}"
        );
        assert_eq!(
            **ctx.config.load(),
            original,
            "the live configuration must be rolled back"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            oversized_document,
            "reload must not rewrite the operator's file"
        );

        let publish_err = ctx
            .publish_bundle()
            .await
            .expect_err("the post-rollback republish must fail closed");
        assert!(
            publish_err
                .to_string()
                .contains("does not match the running configuration"),
            "the B2 equality guard must reject the divergent republish: {publish_err}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// If the oversized reload's in-memory rollback fails, the handler must
    /// not return a plain 400 claiming the previous configuration is active.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_reload_oversized_rollback_failure_reports_divergence() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_oversized_diverged");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "reload-oversized-diverged-test".to_string(),
            0,
            std::sync::Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));

        let original = (**ctx.config.load()).clone();
        let mut oversized = original.clone();
        oversized.web = Some(
            toml::from_str(&format!(
                "public_url = \"https://example.test/{}\"",
                "x".repeat(1_100_000)
            ))
            .unwrap(),
        );
        let oversized_document = toml::to_string_pretty(&oversized).unwrap();
        tokio::fs::write(&ctx.config_path, &oversized_document)
            .await
            .unwrap();
        let hooks = FailRollbackCommitHooks {
            commits: std::sync::atomic::AtomicUsize::new(0),
        };

        let err = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::new(std::sync::Arc::new(hooks))),
        )
        .await
        .expect_err("a failed oversized rollback must report divergence");

        assert_eq!(err.status, 500, "{err:?}");
        assert_eq!(err.error_type, "urn:sito:config:diverged");
        assert!(
            err.detail.contains("injected rollback commit failure"),
            "the detail must name the failed rollback: {}",
            err.detail
        );
        let listeners = ctx.readiness.listeners();
        assert!(
            !listeners.ready,
            "a diverged node must not report readiness"
        );
        assert_eq!(listeners.code, Some("config_divergence"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// R-24: a restart-only reload is fail-closed. The file remains
    /// authoritative, but no live value changes and nothing is published until
    /// the process restarts; the response is still 200 with
    /// `restart_required`.
    ///
    /// The HA lane changes `server.role` as well; a no-HA binary cannot load a
    /// `role = "slave"` file at all, so that lane changes
    /// `server.instance_name` instead (still restart-only).
    #[tokio::test]
    async fn test_reload_restart_only_applies_nothing_and_skips_publish() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_restart_only");
        #[allow(unused_mut)]
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        let mut previous = (**ctx.config.load()).clone();
        previous.server.role = "master".to_string();
        previous.server.data_dir = std::path::PathBuf::from("/var/lib/sito-previous");
        ctx.set_config(previous.clone());
        let applies = ctx.runtime.apply_count();
        let generation = ctx.runtime.generation();

        let mut from_file = previous.clone();
        #[cfg(feature = "ha")]
        {
            from_file.server.role = "slave".to_string();
        }
        #[cfg(not(feature = "ha"))]
        {
            from_file.server.instance_name = "reload-restart-only".to_string();
        }
        from_file.server.data_dir = std::path::PathBuf::from("/srv/sito-next");
        let document = toml::to_string_pretty(&from_file).unwrap();
        tokio::fs::write(&ctx.config_path, &document).await.unwrap();

        #[cfg(feature = "ha")]
        {
            ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
                "reload-restart-only-test".to_string(),
                0,
                std::sync::Arc::new(
                    sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
                ),
                ctx.metrics.clone(),
            ));
        }

        let Json(response) = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect("a restart-only reload must return 200");

        let mut expected_restart = vec!["server.data_dir".to_string()];
        #[cfg(feature = "ha")]
        expected_restart.insert(0, "server.role".to_string());
        #[cfg(not(feature = "ha"))]
        expected_restart.insert(0, "server.instance_name".to_string());
        assert_eq!(response.restart_required, expected_restart);
        assert!(
            response.message.contains("Restart-only"),
            "the message must say restart-only fields changed: {}",
            response.message
        );
        assert!(
            response.message.contains("no live changes were applied"),
            "the message must say nothing was applied: {}",
            response.message
        );
        assert_eq!(
            **ctx.config.load(),
            previous,
            "a restart-only reload must not apply any live value"
        );
        assert_eq!(
            *ctx.runtime.snapshot().config,
            previous,
            "the published runtime generation must keep the previous document"
        );
        assert_eq!(
            ctx.runtime.apply_count(),
            applies,
            "a restart-only reload must not run a live apply"
        );
        assert_eq!(
            ctx.runtime.generation(),
            generation,
            "a restart-only reload must not advance the runtime generation"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            document,
            "the file remains authoritative"
        );
        #[cfg(feature = "ha")]
        {
            let publish = response
                .ha_publish
                .expect("an active coordinator must explain the skipped publish");
            assert_eq!(publish.status, "not_published");
            assert!(
                publish
                    .error
                    .as_deref()
                    .is_some_and(|error| error.contains("server.data_dir")
                        && error.contains("no live changes were applied")),
                "the report must name the unpublishable fields and say nothing was applied: {publish:?}"
            );
            assert_eq!(
                ctx.master_coordinator
                    .as_ref()
                    .expect("coordinator")
                    .get_current_version(),
                0,
                "a restart-only change must not advance the HA bundle version"
            );
        }
        #[cfg(not(feature = "ha"))]
        assert!(
            response.ha_publish.is_none(),
            "a restart-only reload without an active coordinator must omit ha_publish"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// R-24: a document that changes both a hot and a restart-only field is
    /// all-or-nothing. Applying the hot field live would enforce on the master
    /// a policy the restart-only field prevents it from publishing, so slaves
    /// would keep the old policy while the master serves the new one.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_reload_mixed_restart_and_hot_changes_apply_nothing_and_skip_publish() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_mixed");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            "reload-mixed-test".to_string(),
            0,
            std::sync::Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        let previous = (**ctx.config.load()).clone();
        let applies = ctx.runtime.apply_count();
        let generation = ctx.runtime.generation();

        let mut from_file = previous.clone();
        from_file.upstream.servers = vec!["9.9.9.9".to_string()];
        from_file.server.data_dir = std::path::PathBuf::from("/srv/sito-mixed");
        let document = toml::to_string_pretty(&from_file).unwrap();
        tokio::fs::write(&ctx.config_path, &document).await.unwrap();

        let Json(response) = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect("a mixed restart-only reload must return 200");

        assert_eq!(
            response.restart_required,
            vec!["server.data_dir".to_string()]
        );
        assert_eq!(
            ctx.config.load().upstream.servers,
            previous.upstream.servers,
            "the hot upstream change must not be applied beside a restart-only change"
        );
        assert_eq!(
            *ctx.runtime.snapshot().config,
            previous,
            "the live runtime must keep the whole previous document"
        );
        assert_eq!(
            ctx.runtime.apply_count(),
            applies,
            "a mixed reload must not run a live apply"
        );
        assert_eq!(
            ctx.runtime.generation(),
            generation,
            "a mixed reload must not advance the runtime generation"
        );
        assert!(
            response.message.contains("Restart-only")
                && response.message.contains("no live changes were applied"),
            "the message must be truthful: {}",
            response.message
        );
        let publish = response
            .ha_publish
            .expect("an active coordinator must explain the skipped publish");
        assert_eq!(publish.status, "not_published");
        assert!(
            publish
                .error
                .as_deref()
                .is_some_and(|error| error.contains("server.data_dir")
                    && error.contains("no live changes were applied")),
            "the report must name the fields and say nothing was applied: {publish:?}"
        );
        assert_eq!(
            ctx.master_coordinator
                .as_ref()
                .expect("coordinator")
                .get_current_version(),
            0,
            "a mixed reload must not advance the HA bundle version"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            document,
            "the file remains authoritative"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A restart-only reload on an HA-capable build with no active coordinator
    /// has no publish to explain: the response omits `ha_publish` instead of
    /// claiming `not_published`.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_reload_restart_only_without_coordinator_omits_ha_publish() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_restart_only_no_coord");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let mut previous = (**ctx.config.load()).clone();
        previous.server.role = "master".to_string();
        ctx.set_config(previous.clone());

        let mut from_file = previous.clone();
        from_file.server.role = "slave".to_string();
        from_file.server.data_dir = std::path::PathBuf::from("/srv/sito-no-coordinator");
        tokio::fs::write(
            &ctx.config_path,
            toml::to_string_pretty(&from_file).unwrap(),
        )
        .await
        .unwrap();

        let Json(response) = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect("a restart-only reload must return 200");

        assert!(
            response
                .restart_required
                .contains(&"server.role".to_string())
        );
        assert!(
            response.message.contains("no live changes were applied"),
            "the message must say nothing was applied: {}",
            response.message
        );
        assert_eq!(
            **ctx.config.load(),
            previous,
            "without an active coordinator the live config still must not change"
        );
        assert!(
            response.ha_publish.is_none(),
            "without an active coordinator there is no HA publish to report"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A hot-only reload still takes the normal apply-and-publish path.
    #[tokio::test]
    async fn test_reload_hot_change_still_applies_and_publishes() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_hot");
        #[allow(unused_mut)]
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        let previous = (**ctx.config.load()).clone();
        let applies = ctx.runtime.apply_count();

        let mut from_file = previous.clone();
        from_file.upstream.servers = vec!["9.9.9.9".to_string()];
        let document = toml::to_string_pretty(&from_file).unwrap();
        tokio::fs::write(&ctx.config_path, &document).await.unwrap();

        #[cfg(feature = "ha")]
        {
            ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
                "reload-hot-test".to_string(),
                0,
                std::sync::Arc::new(
                    sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
                ),
                ctx.metrics.clone(),
            ));
        }

        let Json(response) = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect("a hot reload must return 200");

        assert!(
            response.restart_required.is_empty(),
            "a hot change must not require a restart: {:?}",
            response.restart_required
        );
        assert_eq!(
            response.message, "Configuration reloaded from disk and applied",
            "a hot reload must report that it applied the document"
        );
        assert_eq!(
            ctx.runtime.apply_count(),
            applies + 1,
            "a hot reload must run exactly one live apply"
        );
        assert_eq!(
            ctx.config.load().upstream.servers,
            vec!["9.9.9.9".to_string()]
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            document
        );
        #[cfg(feature = "ha")]
        {
            assert_eq!(
                response
                    .ha_publish
                    .as_ref()
                    .expect("the publish path must run")
                    .status,
                "no_slaves"
            );
            assert_eq!(
                ctx.master_coordinator
                    .as_ref()
                    .expect("coordinator")
                    .get_current_version(),
                1,
                "a hot reload must publish the new bundle"
            );
        }
        #[cfg(not(feature = "ha"))]
        assert!(
            response.ha_publish.is_none(),
            "no coordinator exists in a no-HA build"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// An invalid value in a restart-only field must be rejected by the same
    /// deep validation as every other write path. Returning 200 without
    /// applying the document must not hide a file that would fail at the next
    /// process restart.
    ///
    /// `web.port = 0` is caught by `Config::from_toml_str` itself; the invalid
    /// `[ha]` case exercises the dependent-crate validation that only the
    /// shared `validate_full_config` path adds.
    #[tokio::test]
    async fn test_reload_rejects_invalid_restart_only_value() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload_invalid_restart");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();

        let mut documents = Vec::new();
        let mut invalid_web = original.clone();
        invalid_web.upstream.servers = vec!["9.9.9.9".to_string()];
        invalid_web.web = Some(toml::from_str("port = 0").unwrap());
        documents.push(toml::to_string_pretty(&invalid_web).unwrap());

        let mut invalid_ha = original.clone();
        invalid_ha.upstream.servers = vec!["9.9.9.9".to_string()];
        invalid_ha.ha = Some(toml::from_str("replication_port = 8953").unwrap());
        documents.push(toml::to_string_pretty(&invalid_ha).unwrap());

        for invalid_document in documents {
            tokio::fs::write(&ctx.config_path, &invalid_document)
                .await
                .unwrap();

            let err = reload_config(
                admin(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
            )
            .await
            .expect_err("an invalid restart-only value must be rejected");
            assert_eq!(err.status, 400, "{err:?}");
            assert_eq!(
                **ctx.config.load(),
                original,
                "the rejected document must not change the live runtime"
            );
            assert_eq!(
                tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
                invalid_document,
                "the handler must not rewrite the operator's file"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// WP-4.2: reloading a file with an invalid `[clients]` section must return
    /// 400 and must not wipe the live clients/runtime snapshot.
    #[tokio::test]
    async fn test_reload_rejects_invalid_clients_without_wiping() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_reload");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let seed = "config_version = 2\n[upstream]\nservers = [\"1.1.1.1\"]\n[clients]\n[[clients.entries]]\nname = \"phone\"\nids = [\"10.0.0.5\"]\n";
        let seed_cfg = Config::from_toml_str(seed).unwrap();
        ctx.set_config(seed_cfg.clone());
        let clients_cfg: sito_clients::ClientsConfig =
            seed_cfg.clients.clone().unwrap().try_into().unwrap();
        ctx.set_clients(sito_clients::ClientRegistry::new(clients_cfg));

        tokio::fs::write(
            &ctx.config_path,
            "config_version = 2\n[clients]\nentries = \"not-an-array\"\n",
        )
        .await
        .unwrap();

        let err = reload_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
        )
        .await
        .expect_err("invalid clients section must be rejected");
        assert_eq!(err.status, 400);

        let live = ctx.config.load();
        let clients = live
            .clients
            .as_ref()
            .and_then(|v| v.get("entries"))
            .and_then(|v| v.as_array())
            .expect("live clients section must survive the rejected reload");
        assert_eq!(clients.len(), 1);
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["1.1.1.1"],
            "runtime snapshot must be untouched"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D11: a full-config write that changes a restart-only field returns
    /// 409 with `restart_required` and leaves both the file and runtime
    /// untouched.
    #[tokio::test]
    async fn test_update_config_restart_only_is_conflict_and_not_persisted() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_put_restart");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = "config_version = 2\n[server]\nrole = \"master\"\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        tokio::fs::write(&ctx.config_path, original).await.unwrap();
        ctx.set_config(Config::from_toml_str(original).unwrap());

        let err = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: "config_version = 2\n[server]\nrole = \"master\"\ndata_dir = \"/srv/other\"\n[upstream]\nservers = [\"1.1.1.1\"]\n"
                    .to_string(),
            }),
        )
        .await
        .expect_err("a restart-only field must be rejected with 409");
        assert_eq!(err.status, 409);
        assert!(
            err.restart_required
                .as_deref()
                .is_some_and(|fields| fields.contains(&"server.data_dir".to_string())),
            "409 must carry restart_required: {err:?}"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            original,
            "a restart-only write must not be persisted"
        );
        assert_eq!(
            ctx.config.load().server.data_dir,
            Config::from_toml_str(original).unwrap().server.data_dir
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    const SLAVE_BASE: &str = r#"config_version = 2
[server]
role = "slave"
instance_name = "slave-a"
log_level = "info"

[upstream]
servers = ["9.9.9.9"]

[clients.client_id_secrets]
laptop = "node-secret"
"#;

    /// Seeds a slave context whose file and live configuration match `base`.
    async fn slave_context(temp_dir: &std::path::Path, base: &str) -> ServerContext {
        let ctx = crate::test_support::mock_context(temp_dir).await;
        tokio::fs::write(&ctx.config_path, base).await.unwrap();
        ctx.set_config(Config::from_toml_str(base).unwrap());
        ctx
    }

    #[cfg(feature = "ha")]
    fn slave_edit(base: &str, old: &str, new: &str) -> String {
        assert!(base.contains(old), "test edit target must exist: {old}");
        base.replace(old, new)
    }

    /// C1: a slave edit that changes shared configuration is rejected with
    /// `urn:sito:ha:shared_config_read_only`, names the changed paths, and
    /// persists/applies nothing.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_slave_shared_config_edit_is_409_and_not_persisted() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_shared");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;

        let err = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: slave_edit(SLAVE_BASE, "9.9.9.9", "1.1.1.1"),
            }),
        )
        .await
        .expect_err("a shared-field edit on a slave must be rejected");

        assert_eq!(err.status, 409, "{err:?}");
        assert_eq!(err.error_type, "urn:sito:ha:shared_config_read_only");
        assert_eq!(err.title, "HA Shared Configuration Read-Only");
        assert_eq!(
            err.shared_config_fields.as_deref().map(Vec::as_slice),
            Some(["upstream.servers".to_string()].as_slice())
        );
        assert!(
            err.detail.contains("upstream.servers"),
            "the detail must name the rejected field: {}",
            err.detail
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            SLAVE_BASE,
            "a rejected shared edit must not be persisted"
        );
        assert_eq!(
            ctx.config.load().upstream.servers,
            vec!["9.9.9.9".to_string()],
            "a rejected shared edit must not be applied"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a node-local-only edit is accepted, applied and persisted, and the
    /// slave does not publish anything to the master or return an HA report.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_slave_node_local_config_edit_succeeds_without_ha_publish() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_local");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;

        let Json(report) = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: slave_edit(
                    SLAVE_BASE,
                    "log_level = \"info\"",
                    "log_level = \"debug\"",
                ),
            }),
        )
        .await
        .expect("a node-local-only edit must be accepted on a slave");

        assert!(report.ha_publish.is_none(), "a slave must never publish");
        assert_eq!(ctx.config.load().server.log_level, "debug");
        let persisted = tokio::fs::read_to_string(&ctx.config_path).await.unwrap();
        assert!(persisted.contains("log_level = \"debug\""));
        assert!(
            persisted.contains("9.9.9.9"),
            "the shared upstream list must be preserved: {persisted}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a mixed edit is rejected and only the shared paths are named; the
    /// node-local part is not persisted either.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_slave_mixed_config_edit_names_only_shared_paths() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_mixed");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;

        let mixed = slave_edit(SLAVE_BASE, "9.9.9.9", "1.1.1.1")
            .replace("log_level = \"info\"", "log_level = \"trace\"");

        let err = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest { config_toml: mixed }),
        )
        .await
        .expect_err("a mixed edit must be rejected as a whole");

        assert_eq!(err.status, 409);
        assert_eq!(
            err.shared_config_fields.as_deref().map(Vec::as_slice),
            Some(["upstream.servers".to_string()].as_slice()),
            "only the shared part may be reported"
        );
        assert_eq!(ctx.config.load().server.log_level, "info");
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            SLAVE_BASE
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a configured master accepts the same shared edit.
    #[tokio::test]
    async fn test_master_shared_config_edit_is_allowed() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_master_shared");
        let master_base = SLAVE_BASE.replace("role = \"slave\"", "role = \"master\"");
        let ctx = slave_context(&temp_dir, &master_base).await;

        let Json(report) = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: master_base.replace("9.9.9.9", "1.1.1.1"),
            }),
        )
        .await
        .expect("a master may change shared configuration");

        assert!(report.ha_publish.is_none(), "no coordinator in this test");
        assert_eq!(ctx.config.load().upstream.servers, vec!["1.1.1.1"]);
        assert!(
            tokio::fs::read_to_string(&ctx.config_path)
                .await
                .unwrap()
                .contains("1.1.1.1")
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a promoted effective master is no longer a read-only replica.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_effective_master_shared_config_edit_is_allowed() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_effective_master");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;
        ctx.ha_write_gate.mark_effective_master();
        ctx.ha_write_gate.allow();

        let Json(_) = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: slave_edit(SLAVE_BASE, "9.9.9.9", "1.1.1.1"),
            }),
        )
        .await
        .expect("a promoted effective master may change shared configuration");
        assert_eq!(ctx.config.load().upstream.servers, vec!["1.1.1.1"]);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a node-local edit leaves the shared bundle projection intact, so a
    /// restart preserves both the master's shared state and the local change.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_slave_node_local_edit_preserves_shared_bundle_across_restart() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_restart");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;
        // The persisted document is the canonical serialization of the parsed
        // configuration, so compare the shared projection of that form.
        let shared_before = sito_ha::shared_config_digest(
            &toml::to_string_pretty(&**ctx.config.load()).expect("serialize live config"),
        );

        let Json(_) = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: slave_edit(
                    SLAVE_BASE,
                    "log_level = \"info\"",
                    "log_level = \"debug\"",
                ),
            }),
        )
        .await
        .expect("node-local edit");

        let persisted = tokio::fs::read_to_string(&ctx.config_path).await.unwrap();
        assert_eq!(
            sito_ha::shared_config_digest(&persisted),
            shared_before,
            "the shared bundle projection must survive a node-local edit"
        );
        let restarted = Config::from_toml_str(&persisted).expect("restart document parses");
        assert_eq!(restarted.server.log_level, "debug");
        assert_eq!(restarted.upstream.servers, vec!["9.9.9.9".to_string()]);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: the locked apply variant used by UI handlers enforces the same
    /// shared boundary as the REST wrapper.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_locked_apply_path_rejects_shared_edit_on_slave() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_locked");
        let ctx = slave_context(&temp_dir, SLAVE_BASE).await;
        let _guard = ctx.lock_config_apply().await;
        let mut candidate = (**ctx.config.load()).clone();
        candidate.upstream.servers = vec!["1.1.1.1".to_string()];

        let err = crate::config_apply::apply_and_persist_config_locked(
            &ctx,
            &candidate,
            crate::config_apply::FilterApply::Deferred,
            None,
        )
        .await
        .expect_err("the UI/locked apply path must reject shared changes");
        assert_eq!(err.status, 409, "{err:?}");
        assert_eq!(err.error_type, "urn:sito:ha:shared_config_read_only");
        assert_eq!(
            err.shared_config_fields.as_deref().map(Vec::as_slice),
            Some(["upstream.servers".to_string()].as_slice())
        );
        assert_eq!(
            ctx.config.load().upstream.servers,
            vec!["9.9.9.9".to_string()]
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            SLAVE_BASE
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// C1: a node-local API edit is local-only and must not create or advance
    /// the HA watermark.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_slave_node_local_edit_does_not_write_ha_watermark() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_slave_watermark");
        let mut ctx = slave_context(&temp_dir, SLAVE_BASE).await;
        let watermark_path = temp_dir.join("ha_watermark.toml");
        ctx.slave_tracker = Some(
            sito_ha::SlaveStatusTracker::new("slave-a".to_string(), 0, None)
                .with_watermark_path(watermark_path.clone())
                .expect("watermark path"),
        );

        let Json(_) = update_config(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            HeaderMap::new(),
            Json(UpdateConfigRequest {
                config_toml: slave_edit(
                    SLAVE_BASE,
                    "log_level = \"info\"",
                    "log_level = \"debug\"",
                ),
            }),
        )
        .await
        .expect("a node-local edit applies locally");

        assert!(
            !watermark_path.exists(),
            "a node-local edit must not create the HA watermark"
        );
        assert_eq!(
            ctx.slave_tracker.as_ref().expect("tracker").get_version(),
            0,
            "a node-local edit must not advance the applied HA version"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A no-HA build must reject an HA config write with the feature message,
    /// not a 409 that tells the operator to restart into an unloadable config.
    #[cfg(not(feature = "ha"))]
    #[tokio::test]
    async fn test_update_config_no_ha_feature_is_bad_request() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_put_no_ha");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        for document in [
            "config_version = 2\n[server]\nrole = \"master\"\n[upstream]\nservers = [\"1.1.1.1\"]\n[ha]\nreplication_port = 8953\n",
            "config_version = 2\n[server]\nrole = \"slave\"\n[upstream]\nservers = [\"1.1.1.1\"]\n",
        ] {
            let err = update_config(
                admin(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
                HeaderMap::new(),
                Json(UpdateConfigRequest {
                    config_toml: document.to_string(),
                }),
            )
            .await
            .expect_err("a no-HA build must reject HA configuration writes");
            assert_eq!(err.status, 400, "{err:?}");
            assert!(
                err.detail.contains("--features ha"),
                "the error must name the feature: {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D11: the read-only preview publishes the same matrix the write path
    /// enforces.
    #[tokio::test]
    async fn test_restart_required_preview_lists_the_matrix() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_restart_preview");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let Json(preview) = get_restart_required(admin(), State(ctx.clone())).await;
        for field in [
            "server.role",
            "server.data_dir",
            "server.instance_name",
            "web",
            "tls",
            "acme",
        ] {
            assert!(
                preview
                    .restart_required_fields
                    .iter()
                    .any(|candidate| candidate == field),
                "preview is missing '{field}': {:?}",
                preview.restart_required_fields
            );
        }
        assert_eq!(
            preview.restart_required_fields.len(),
            crate::config_apply::restart_required_field_names().len(),
            "preview and enforcement must use the same matrix"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D11 parity: restoring a backup that changes a restart-only field
    /// returns 409 and does not overwrite the live file.
    #[tokio::test]
    async fn test_confirm_restore_restart_only_is_conflict_and_not_persisted() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_restore_restart");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = "config_version = 2\n[server]\ndata_dir = \"/var/lib/sito\"\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        tokio::fs::write(&ctx.config_path, original).await.unwrap();
        ctx.set_config(Config::from_toml_str(original).unwrap());

        let restored = "config_version = 2\n[server]\ndata_dir = \"/srv/restored\"\n[upstream]\nservers = [\"1.1.1.1\"]\n";
        let token = "restart-test-token".to_string();
        ctx.restore_tokens.lock().unwrap().insert(
            token.clone(),
            (
                restored.to_string(),
                Instant::now() + Duration::from_secs(60),
            ),
        );

        let err = confirm_restore(
            admin(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(RestoreConfirmRequest {
                confirmation_token: token,
            }),
        )
        .await
        .expect_err("restart-only restore must be rejected");
        assert_eq!(err.status, 409);
        assert!(
            err.restart_required
                .as_deref()
                .is_some_and(|fields| fields.contains(&"server.data_dir".to_string()))
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            original,
            "the restore must not persist a restart-only configuration"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// WP-4.2: a persist failure rolls the in-memory apply back.
    #[tokio::test]
    async fn test_persist_failure_rolls_back_in_memory_config() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_rollback");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.config_path = std::path::PathBuf::from("/proc/forbidden_cfg_test/config.toml");

        let original_ttl = ctx.config.load().dns.cache.min_ttl;
        let mut candidate = (**ctx.config.load()).clone();
        candidate.dns.cache.min_ttl = original_ttl.saturating_add(42);

        let err = crate::config_apply::apply_and_persist_config(
            &ctx,
            &candidate,
            crate::config_apply::FilterApply::Sync,
            None,
        )
        .await
        .expect_err("persist must fail");
        assert_eq!(err.status, 500);
        assert_eq!(
            ctx.config.load().dns.cache.min_ttl,
            original_ttl,
            "in-memory apply must be rolled back when the persist fails"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

/// Reload configuration from disk without server restart.
// The file is authoritative, but a reload is all-or-nothing with respect to the
// restart-only matrix. If the document changes any restart-only field (the set
// returned by `GET /api/v2/config/restart-required`), nothing is applied live
// and nothing is published: the response is `200` with `restart_required`
// naming the changed fields and a message that the file takes effect only after
// a restart.
//
// Applying the hot fields in that case would leave the live runtime and the HA
// bundle behind the authoritative file: this node would enforce a policy it
// cannot publish (R-24). The previous implementation preserved the restart-only
// values and applied the other fields, which let a mixed document diverge from
// its slaves while HA stayed green.
//
// A document with no restart-only changes keeps the normal hot path: the parsed
// document is applied and the resulting bundle is published. On a node with an
// active HA coordinator, an oversized bundle rolls the live apply back and
// returns 400.
//
// The whole document is deep-validated first, including restart-only fields,
// so an invalid file is rejected with 400 instead of failing at the next
// process restart.
//
// The apply lock is held from the file read through the apply, the HA publish
// and any oversized-bundle rollback, so a concurrent writer cannot read a
// stale document or persist between those steps.
//
// Oversized-bundle rollback is deliberately fail-closed: the rejected document
// stays on disk (this endpoint does not rewrite an operator file), so the
// post-rollback republish reads the rejected document while the live config is
// the previous one. The HA bundle-equality guard rejects that mismatched
// publish; it is logged and the handler still returns the 400 that the live
// configuration was restored. `test_reload_oversized_rollback_keeps_bundle_equality_guard`
// pins this interaction.
#[utoipa::path(
    post,
    path = "/api/v2/config/reload",
    responses(
        (status = 200, description = "Configuration reloaded and applied, or restart-only fields changed and nothing was applied", body = ConfigUpdateResponse),
        (status = 400, description = "Invalid configuration on disk", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Configuration could not be read, applied, or persisted", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn reload_config(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
) -> Result<Json<ConfigUpdateResponse>, ProblemDetails> {
    // The lock spans read, apply, publish and rollback: a concurrent writer
    // must not read an older document or persist between those steps.
    let _apply_guard = ctx.lock_config_apply().await;
    let raw = tokio::fs::read_to_string(&ctx.config_path)
        .await
        .map_err(|e| ProblemDetails::internal_error(format!("Failed to read config file: {e}")))?;

    let parsed = Config::from_toml_str(&raw)
        .map_err(|e| ProblemDetails::bad_request(format!("Invalid configuration on disk: {e}")))?;
    // Validate the whole authoritative document with the same shared validator
    // as every other write path, including restart-only fields. An invalid
    // restart-only value must be a 400 now, not a failure at the next restart.
    validate_full_config(&parsed)?;

    let previous = (**ctx.config.load()).clone();
    let restart_required = restart_required_fields(&previous, &parsed);

    if !restart_required.is_empty() {
        // R-24: fail closed for the whole document. Applying the hot fields
        // beside a restart-only change would enforce values on this node that
        // it cannot publish until the restart, so the master and its slaves
        // would run different policies while HA still looked healthy. A node
        // with no active HA coordinator has no publish to explain, so it omits
        // `ha_publish` instead of claiming `not_published`.
        let ha_publish = if ctx.active_master_coordinator().is_some() {
            Some(
                crate::config_apply::HaPublishReport::not_published_for_restart_required(
                    &restart_required,
                ),
            )
        } else {
            None
        };
        return Ok(Json(ConfigUpdateResponse {
            message: format!(
                "Restart-only configuration fields changed ({}); no live changes were applied until the service is restarted to apply the file",
                restart_required.join(", ")
            ),
            restart_required,
            ha_publish: ha_publish_status(ha_publish),
        }));
    }

    let filter_apply = filter_apply_for(&previous, &parsed);
    let mut report = apply_full_config_locked(&ctx, &parsed, filter_apply, hooks.as_dyn()).await?;
    report.restart_required = restart_required;

    let (publish_result, retry_delay) = ctx.publish_bundle_with_retry().await;
    match publish_result {
        Ok(sito_ha_types::PublishOutcome::TooLarge { bytes, limit }) => {
            // The document is already on disk; refuse to serve an
            // unreplicable configuration and roll the live apply back.
            if let Err(e) =
                apply_full_config_locked(&ctx, &previous, filter_apply, hooks.as_dyn()).await
            {
                // The rejected document stays on disk. If the live
                // rollback also fails, returning a plain 400 would claim
                // the previous configuration is active while the runtime
                // may still serve the unreplicable candidate.
                let detail = format!(
                    "the oversized HA bundle was rejected (above the {limit}-byte replication limit) and the operator's document was left on disk, but the in-memory rollback to the previous configuration failed ({}). The live runtime may still be the rejected candidate. Re-read the configuration and restart the service once they agree",
                    e.detail
                );
                tracing::error!(
                    error = %e.detail,
                    bytes,
                    limit,
                    "Failed to roll back an oversized HA reload; live and on-disk state may diverge"
                );
                ctx.readiness
                    .set_listeners_unavailable("config_divergence", detail.clone());
                return Err(ProblemDetails::config_diverged(detail));
            }
            if let Err(e) = ctx.publish_bundle().await {
                // Expected while the rejected document remains on disk: the
                // B2 bundle-equality guard refuses a document that differs
                // from the restored live config. Keep the rollback fail-closed;
                // do not relax that guard to make this republish succeed.
                tracing::warn!(
                    error = %e,
                    "Restored the previous configuration after an oversized HA reload, but the rejected document on disk differs from it; the post-rollback republish is refused by the bundle-equality guard"
                );
            }
            return Err(ProblemDetails::bad_request(format!(
                "The configuration produces a {bytes}-byte HA bundle, above the {limit}-byte WebSocket replication limit; the previous configuration remains active"
            )));
        }
        Ok(outcome) => {
            if ctx.active_master_coordinator().is_some() {
                report.ha_publish =
                    Some(crate::config_apply::HaPublishReport::from_outcome(outcome));
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "HA publication failed after a config reload");
            report.ha_publish = Some(crate::config_apply::HaPublishReport::failed_with_retry(
                e.to_string(),
                retry_delay,
            ));
        }
    }

    Ok(Json(ConfigUpdateResponse {
        message: "Configuration reloaded from disk and applied".to_string(),
        restart_required: report.restart_required,
        ha_publish: ha_publish_status(report.ha_publish),
    }))
}

/// Download a complete configuration backup archive (.tar.gz).
#[utoipa::path(
    get,
    path = "/api/v2/config/backup",
    responses(
        (status = 200, description = "Gzipped tar archive containing config and metadata", content_type = "application/gzip"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
/// Create a compressed .tar.gz archive containing config.toml and metadata.json
pub fn create_backup_archive(config_toml: &str) -> anyhow::Result<Vec<u8>> {
    let metadata = BackupMetadata {
        version: BACKUP_METADATA_VERSION.to_string(),
        timestamp: chrono::Utc::now().timestamp(),
        sito_version: env!("CARGO_PKG_VERSION").to_string(),
    };
    let meta_json = serde_json::to_vec_pretty(&metadata)?;

    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = Builder::new(enc);

    // Add config.toml. The archive may contain secrets, so the member mode
    // must not grant group/world read access even if it is extracted as root.
    let mut cfg_header = Header::new_gnu();
    cfg_header.set_size(config_toml.len() as u64);
    cfg_header.set_mode(0o600);
    cfg_header.set_cksum();
    tar.append_data(&mut cfg_header, "config.toml", config_toml.as_bytes())?;

    // Add metadata.json
    let mut meta_header = Header::new_gnu();
    meta_header.set_size(meta_json.len() as u64);
    meta_header.set_mode(0o644);
    meta_header.set_cksum();
    tar.append_data(&mut meta_header, "metadata.json", &meta_json[..])?;

    let enc = tar.into_inner()?;
    let compressed = enc.finish()?;
    Ok(compressed)
}

/// Maximum decompressed size accepted for `config.toml` inside a restore archive.
const MAX_RESTORE_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum decompressed size accepted for `metadata.json` inside a restore archive.
const MAX_RESTORE_METADATA_BYTES: u64 = 64 * 1024;
/// Maximum combined decompressed size accepted for a restore archive. Caps
/// gzip bombs even when individual entries lie about their sizes.
const MAX_RESTORE_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

/// Extract and validate a compressed .tar.gz archive containing config.toml and metadata.json
pub fn extract_backup_archive(archive_bytes: &[u8]) -> anyhow::Result<(String, BackupMetadata)> {
    if archive_bytes.is_empty() {
        anyhow::bail!("Archive body is empty");
    }

    let gz = GzDecoder::new(archive_bytes);
    let mut archive = Archive::new(gz);

    let mut restored_config_toml = None;
    let mut restored_metadata = None;
    let mut total_read: u64 = 0;

    let entries = archive.entries()?;
    for entry_res in entries {
        let entry = entry_res?;
        let path = entry.path()?.to_string_lossy().to_string();

        let cap = if path == "config.toml" || path.ends_with("/config.toml") {
            MAX_RESTORE_CONFIG_BYTES
        } else if path == "metadata.json" || path.ends_with("/metadata.json") {
            MAX_RESTORE_METADATA_BYTES
        } else {
            continue;
        };

        // Read at most cap+1 bytes so an oversized (or lying) entry is
        // rejected without buffering it in full.
        let mut limited = entry.take(cap + 1);
        let mut bytes = Vec::new();
        limited.read_to_end(&mut bytes)?;
        let read = bytes.len() as u64;
        if read > cap {
            anyhow::bail!("Restore archive entry '{path}' exceeds the {cap}-byte limit");
        }
        total_read = total_read.saturating_add(read);
        if total_read > MAX_RESTORE_TOTAL_BYTES {
            anyhow::bail!(
                "Restore archive expands beyond the {MAX_RESTORE_TOTAL_BYTES}-byte limit"
            );
        }

        let s = String::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("Restore archive entry '{path}' is not UTF-8: {e}"))?;
        if path == "config.toml" || path.ends_with("/config.toml") {
            restored_config_toml = Some(s);
        } else if let Ok(meta) = serde_json::from_str::<BackupMetadata>(&s) {
            restored_metadata = Some(meta);
        }
    }

    let meta =
        restored_metadata.ok_or_else(|| anyhow::anyhow!("Archive is missing metadata.json"))?;
    if meta.version != BACKUP_METADATA_VERSION {
        anyhow::bail!(
            "Unsupported backup metadata version '{}'; this server supports version '{BACKUP_METADATA_VERSION}'",
            meta.version
        );
    }
    let config_toml = restored_config_toml
        .ok_or_else(|| anyhow::anyhow!("Archive does not contain a valid config.toml"))?;

    // Pre-validation of restored configuration (including typed sections and
    // every upstream target, so a typo in `servers` cannot be restored).
    let restored = Config::from_toml_str(&config_toml)
        .map_err(|e| anyhow::anyhow!("Restored configuration validation failed: {e}"))?;
    crate::config_apply::validate_full_config_sync(&restored)
        .map_err(|e| anyhow::anyhow!("Restored configuration validation failed: {e}"))?;

    Ok((config_toml, meta))
}

/// Download a complete configuration backup archive (.tar.gz).
#[utoipa::path(
    get,
    path = "/api/v2/config/backup",
    responses(
        (status = 200, description = "Gzipped tar archive containing config and metadata", content_type = "application/gzip"),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "The backup could not be read or archived", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn download_backup(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
) -> Result<Response, ProblemDetails> {
    let config_content = tokio::fs::read_to_string(&ctx.config_path)
        .await
        .map_err(|e| ProblemDetails::internal_error(format!("Failed to read config file: {e}")))?;

    let compressed = create_backup_archive(&config_content)
        .map_err(|e| ProblemDetails::internal_error(format!("Backup archiving failed: {e}")))?;

    let filename = format!(
        "sito-backup-{}.tar.gz",
        chrono::Utc::now().format("%Y%m%d%H%M%S")
    );

    Ok((
        [
            (CONTENT_TYPE, "application/gzip"),
            (
                CONTENT_DISPOSITION,
                &format!("attachment; filename=\"{filename}\""),
            ),
        ],
        compressed,
    )
        .into_response())
}

/// Upload and validate a backup archive (.tar.gz), generating a confirmation token.
#[utoipa::path(
    post,
    path = "/api/v2/config/restore",
    request_body(content = String, description = "Gzipped tar archive", content_type = "application/gzip"),
    responses(
        (status = 200, description = "Backup validated and confirmation token issued", body = RestorePreparedResponse),
        (status = 400, description = "Corrupted or invalid backup", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn prepare_restore(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
    body: Bytes,
) -> Result<Json<RestorePreparedResponse>, ProblemDetails> {
    let (config_toml, _meta) =
        extract_backup_archive(&body).map_err(|e| ProblemDetails::bad_request(e.to_string()))?;

    let mut token_bytes = [0u8; 16];
    rand::rng().fill(&mut token_bytes);
    let token = hex::encode(token_bytes);

    // Save token with 5-minute expiry, pruning expired entries and capping the
    // number of outstanding restorations.
    let expires_at = Instant::now() + Duration::from_secs(300);
    {
        let mut tokens = ctx
            .restore_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        tokens.retain(|_, (_, expiry)| *expiry > now);
        while tokens.len() >= 32 {
            let Some(oldest) = tokens
                .iter()
                .min_by_key(|(_, (_, expiry))| *expiry)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            tokens.remove(&oldest);
        }
        tokens.insert(token.clone(), (config_toml.clone(), expires_at));
    }

    Ok(Json(RestorePreparedResponse {
        confirmation_token: token,
        message: "Backup verified successfully. Submit confirmation token to apply restoration."
            .to_string(),
        config_preview: mask_sensitive_toml(&config_toml),
    }))
}

/// Confirm and apply configuration restoration using confirmation token.
#[utoipa::path(
    post,
    path = "/api/v2/config/restore/confirm",
    request_body = RestoreConfirmRequest,
    responses(
        (status = 200, description = "Restoration completed successfully", body = GenericMessageResponse),
        (status = 400, description = "Invalid or expired confirmation token", body = ProblemDetails),
        (status = 409, description = "Restored configuration changes restart-only fields; nothing was persisted", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Restored configuration could not be applied or persisted", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Config",
)]
pub async fn confirm_restore(
    _admin: RequireAdmin,
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    Json(req): Json<RestoreConfirmRequest>,
) -> Result<Json<GenericMessageResponse>, ProblemDetails> {
    let pending = {
        let mut map = ctx
            .restore_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&req.confirmation_token)
    };

    let (config_toml, expires_at) = pending.ok_or_else(|| {
        ProblemDetails::bad_request("Invalid or expired restore confirmation token")
    })?;

    if Instant::now() > expires_at {
        return Err(ProblemDetails::bad_request(
            "Restore confirmation token has expired",
        ));
    }

    let parsed = Config::from_toml_str(&config_toml)
        .map_err(|e| ProblemDetails::bad_request(format!("Configuration error: {e}")))?;

    // Apply first, persist second: a restored config that cannot be applied is
    // rejected without touching the current file.
    let previous = (**ctx.config.load()).clone();
    let filter_apply = filter_apply_for(&previous, &parsed);
    apply_and_persist_config(&ctx, &parsed, filter_apply, hooks.as_dyn()).await?;

    Ok(Json(GenericMessageResponse {
        message: "Configuration successfully restored from backup".to_string(),
    }))
}
