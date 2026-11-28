//! Local DNS rewrite management endpoints per section 12.1.
//!
//! Entries carry a stable, persisted `id` (stored next to the entry in the
//! raw TOML so the `sito-rewrites` config struct stays unchanged). Clients that
//! still send legacy numeric indices are supported: an unknown id that parses
//! as an index resolves positionally, and `legacy-N` ids map to index `N`.

use crate::auth::RequireOperator;
use crate::config_apply::{FilterApply, apply_and_persist_config_locked};
use crate::error::ProblemDetails;
use crate::models::{AddRewriteRequest, GenericMessageResponse, RewriteDto};
use crate::state::ServerContext;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use rand::RngExt;
use sito_rewrites::{RewriteEntryConfig, RewritesConfig};

/// Rewrite configuration plus the stable ids of its entries (same order).
#[derive(Debug, Clone)]
pub(crate) struct RewriteStore {
    pub cfg: RewritesConfig,
    pub ids: Vec<String>,
}

pub(crate) fn new_rewrite_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    format!("rw_{}", hex::encode(bytes))
}

/// Loads the rewrite configuration, recovering persisted ids from the raw
/// TOML table and synthesizing deterministic legacy ids for entries that
/// predate stable ids.
pub(crate) fn load_rewrite_store(ctx: &ServerContext) -> RewriteStore {
    let raw = ctx.config.load().rewrites.clone();
    let cfg: RewritesConfig = raw
        .as_ref()
        .and_then(|v| v.clone().try_into().ok())
        .unwrap_or_default();

    let mut ids: Vec<String> = Vec::with_capacity(cfg.entries.len());
    if let Some(entries) = raw
        .as_ref()
        .and_then(|v| v.get("entries"))
        .and_then(|v| v.as_array())
        && entries.len() == cfg.entries.len()
    {
        for (idx, entry) in entries.iter().enumerate() {
            ids.push(
                entry
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|id| !id.is_empty())
                    .map_or_else(|| format!("legacy-{idx}"), ToString::to_string),
            );
        }
    }
    if ids.len() != cfg.entries.len() {
        ids = (0..cfg.entries.len())
            .map(|i| format!("legacy-{i}"))
            .collect();
    }

    RewriteStore { cfg, ids }
}

/// Applies and persists rewrites with their stable ids embedded in the raw TOML
/// value. The caller **must** hold [`ServerContext::apply_lock`] and must have
/// read the store after acquiring it.
pub(crate) async fn save_rewrite_store_locked(
    ctx: &ServerContext,
    store: &RewriteStore,
) -> Result<(), ProblemDetails> {
    // Single persistence gate for both the JSON API and the UI: reject an
    // invalid entry before it can be written to disk or applied live.
    store.cfg.validate().map_err(|error| {
        ProblemDetails::bad_request(format!("Invalid rewrites configuration: {error}"))
    })?;

    let mut new_cfg = (**ctx.config.load()).clone();
    let mut value = toml::Value::try_from(&store.cfg).map_err(|e| {
        ProblemDetails::internal_error(format!("Failed to serialize rewrites: {e}"))
    })?;
    if let Some(entries) = value.get_mut("entries").and_then(|v| v.as_array_mut()) {
        for (entry, id) in entries.iter_mut().zip(store.ids.iter()) {
            if let Some(table) = entry.as_table_mut() {
                table.insert("id".to_string(), toml::Value::String(id.clone()));
            }
        }
    }
    new_cfg.rewrites = Some(value);

    // `apply_inner` rebuilds the rewrite table together with the runtime
    // snapshot; a persist failure rolls the live table back.
    apply_and_persist_config_locked(ctx, &new_cfg, FilterApply::Deferred, None).await?;
    Ok(())
}

/// Resolves a rewrite id to an index, accepting persisted ids, legacy
/// `legacy-N` ids and (for backward compatibility) plain numeric indices.
pub(crate) fn resolve_rewrite_index(store: &RewriteStore, id: &str) -> Option<usize> {
    if let Some(idx) = store.ids.iter().position(|candidate| candidate == id) {
        return Some(idx);
    }
    let index = id
        .parse::<usize>()
        .ok()
        .or_else(|| id.strip_prefix("legacy-").and_then(|n| n.parse().ok()))?;
    (index < store.cfg.entries.len()).then_some(index)
}

fn to_dto(id: String, entry: RewriteEntryConfig) -> RewriteDto {
    RewriteDto {
        id,
        domain: entry.domain,
        record_type: entry.r#type,
        answer: entry.answer,
        exception_clients: entry.exception_clients,
    }
}

/// Rejects an invalid rewrite entry before it can be persisted.
fn validate_rewrite_entry(entry: &RewriteEntryConfig) -> Result<(), ProblemDetails> {
    entry
        .validate()
        .map_err(|error| ProblemDetails::bad_request(format!("Invalid rewrite entry: {error}")))
}

#[utoipa::path(
    get,
    path = "/api/v2/rewrites",
    responses(
        (status = 200, description = "DNS rewrites retrieved", body = Vec<RewriteDto>),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    tag = "Rewrites",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn get_rewrites(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
) -> Json<Vec<RewriteDto>> {
    let store = load_rewrite_store(&ctx);
    let dtos = store
        .ids
        .into_iter()
        .zip(store.cfg.entries)
        .map(|(id, e)| to_dto(id, e))
        .collect();
    Json(dtos)
}

#[utoipa::path(
    post,
    path = "/api/v2/rewrites",
    request_body = AddRewriteRequest,
    responses(
        (status = 201, description = "DNS rewrite created", body = RewriteDto),
        (status = 400, description = "Bad Request", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Rewrite configuration could not be applied or persisted", body = ProblemDetails)
    ),
    tag = "Rewrites",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn add_rewrite(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
    Json(payload): Json<AddRewriteRequest>,
) -> Result<(StatusCode, Json<RewriteDto>), ProblemDetails> {
    let _apply_guard = ctx.lock_config_apply().await;
    let mut store = load_rewrite_store(&ctx);

    let id = new_rewrite_id();
    let entry = RewriteEntryConfig {
        domain: payload.domain.clone(),
        r#type: payload.record_type.clone(),
        answer: payload.answer.clone(),
        exception_clients: payload.exception_clients.clone(),
    };
    validate_rewrite_entry(&entry)?;

    store.cfg.entries.push(entry);
    store.ids.push(id.clone());
    save_rewrite_store_locked(&ctx, &store).await?;

    Ok((
        StatusCode::CREATED,
        Json(RewriteDto {
            id,
            domain: payload.domain,
            record_type: payload.record_type,
            answer: payload.answer,
            exception_clients: payload.exception_clients,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/v2/rewrites/{id}",
    request_body = AddRewriteRequest,
    params(("id" = String, Path, description = "Stable rewrite ID")),
    responses(
        (status = 200, description = "DNS rewrite updated", body = RewriteDto),
        (status = 400, description = "Bad Request", body = ProblemDetails),
        (status = 404, description = "Not Found", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Rewrite configuration could not be applied or persisted", body = ProblemDetails)
    ),
    tag = "Rewrites",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn update_rewrite(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
    Path(id): Path<String>,
    Json(payload): Json<AddRewriteRequest>,
) -> Result<Json<RewriteDto>, ProblemDetails> {
    let _apply_guard = ctx.lock_config_apply().await;
    let mut store = load_rewrite_store(&ctx);
    let idx = resolve_rewrite_index(&store, &id)
        .ok_or_else(|| ProblemDetails::not_found(format!("Rewrite with ID {id} not found")))?;

    store.cfg.entries[idx] = RewriteEntryConfig {
        domain: payload.domain.clone(),
        r#type: payload.record_type.clone(),
        answer: payload.answer.clone(),
        exception_clients: payload.exception_clients.clone(),
    };
    validate_rewrite_entry(&store.cfg.entries[idx])?;

    save_rewrite_store_locked(&ctx, &store).await?;

    Ok(Json(RewriteDto {
        id,
        domain: payload.domain,
        record_type: payload.record_type,
        answer: payload.answer,
        exception_clients: payload.exception_clients,
    }))
}

#[utoipa::path(
    delete,
    path = "/api/v2/rewrites/{id}",
    params(("id" = String, Path, description = "Stable rewrite ID")),
    responses(
        (status = 200, description = "DNS rewrite deleted", body = GenericMessageResponse),
        (status = 404, description = "Not Found", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Rewrite configuration could not be applied or persisted", body = ProblemDetails)
    ),
    tag = "Rewrites",
    security(("bearer_auth" = []), ("cookie_auth" = [])),
)]
pub async fn delete_rewrite(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
    Path(id): Path<String>,
) -> Result<Json<GenericMessageResponse>, ProblemDetails> {
    let _apply_guard = ctx.lock_config_apply().await;
    let mut store = load_rewrite_store(&ctx);
    let idx = resolve_rewrite_index(&store, &id)
        .ok_or_else(|| ProblemDetails::not_found(format!("Rewrite with ID {id} not found")))?;

    let removed = store.cfg.entries.remove(idx);
    store.ids.remove(idx);
    save_rewrite_store_locked(&ctx, &store).await?;

    Ok(Json(GenericMessageResponse {
        message: format!("Rewrite for '{}' deleted successfully", removed.domain),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthUser;
    use crate::auth::token::Role;
    use crate::models::AddRewriteRequest;
    use arc_swap::ArcSwap;
    use axum::extract::State;
    use sito_core::config::Config;
    use std::sync::{Arc, Mutex};

    async fn mock_context(temp_dir: &std::path::Path) -> ServerContext {
        let db_path = temp_dir.join("test.db");
        let stats_db = sito_stats::StatsDb::open(&db_path).await.unwrap();
        let querylog_writer = sito_stats::QueryLogWriter::spawn(stats_db.clone(), 100);
        let querylog_sender = querylog_writer.sender();
        let metrics = sito_stats::MetricsRegistry::new("1.2.1", "test");
        let auth_mgr = Arc::new(crate::auth::AuthManager::new());
        let mut config = Config::default();
        config.filtering.enabled = false;
        let config_arc = Arc::new(ArcSwap::new(Arc::new(config.clone())));
        let filter = Arc::new(
            sito_filter::HostsFilterEngine::init(config.filtering, temp_dir.to_path_buf()).await,
        );
        let cache = Arc::new(sito_cache::DnsCache::new(Default::default()));
        let bootstrap = sito_upstream::BootstrapResolver::new(
            vec!["127.0.0.1".parse().unwrap()],
            std::time::Duration::from_secs(1),
        );
        let upstream = Arc::new(
            sito_upstream::UpstreamManager::from_config(&Default::default(), &bootstrap)
                .await
                .unwrap(),
        );
        let clients = Arc::new(ArcSwap::new(Arc::new(sito_clients::ClientRegistry::new(
            Default::default(),
        ))));
        let rewrites = Arc::new(ArcSwap::new(Arc::new(sito_rewrites::RewriteTable::new(
            Default::default(),
        ))));
        let runtime = Arc::new(sito_runtime::RuntimeState::new(
            config_arc.clone(),
            clients.clone(),
            rewrites.clone(),
        ));
        let runtime_lists = Arc::new(sito_clients::RuntimeLists::from_arcs(
            Arc::new(
                sito_clients::ParentalRegistry::try_bundled()
                    .expect("bundled parental lists must load"),
            ),
            Arc::new(
                sito_clients::ServiceRegistry::try_bundled().expect("bundled services must load"),
            ),
        ));

        ServerContext {
            config: config_arc,
            runtime,
            runtime_lists,
            config_path: temp_dir.join("config.toml"),
            auth_mgr,
            stats_db,
            idempotency: crate::idempotency::IdempotencyStore::disabled(),
            querylog_sender,
            metrics,
            filter,
            cache,
            upstream,
            clients,
            rewrites,
            start_time: std::time::Instant::now(),
            restore_tokens: Arc::new(Mutex::new(std::collections::HashMap::new())),
            apply_lock: Arc::new(tokio::sync::Mutex::new(())),
            ha_write_gate: Arc::new(crate::state::HaWriteGate::new()),
            promotion_status: Default::default(),
            master_coordinator: None,
            promoted_master_coordinator: std::sync::Arc::new(std::sync::Mutex::new(None)),
            slave_tracker: None,
            resync_sender: None,
            setup_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            readiness: Arc::new(crate::readiness::ReadinessState::default()),
            cert_validity_cache: Arc::new(sito_transport::CertificateValidityCache::new()),
            acme_challenges: None,
            dns_starter: None,
        }
    }

    fn operator() -> RequireOperator {
        RequireOperator(AuthUser {
            username: "operator".to_string(),
            role: Role::Operator,
            token_id: None,
            owner: None,
        })
    }

    #[tokio::test]
    async fn test_add_and_update_reject_invalid_entries_without_persisting() {
        let temp_dir =
            std::env::temp_dir().join(format!("sito_rewrite_validation_{}", rand::random::<u64>()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;

        // An invalid add returns 400 and persists nothing.
        let err = add_rewrite(
            operator(),
            State(ctx.clone()),
            Json(AddRewriteRequest {
                domain: "bad..name".to_string(),
                record_type: "A".to_string(),
                answer: "10.0.0.1".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .expect_err("an invalid rewrite must be rejected");
        assert_eq!(err.status, 400);
        assert!(
            err.detail.contains("rewrite") && err.detail.contains("domain"),
            "the error must be explicit: {}",
            err.detail
        );
        assert_eq!(load_rewrite_store(&ctx).cfg.entries, Vec::new());
        assert!(
            ctx.config.load().rewrites.is_none(),
            "nothing may be persisted for an invalid add"
        );

        let (status, Json(created)) = add_rewrite(
            operator(),
            State(ctx.clone()),
            Json(AddRewriteRequest {
                domain: "printer.lan".to_string(),
                record_type: "A".to_string(),
                answer: "10.0.0.1".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .expect("valid add");
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created.answer, "10.0.0.1");

        // An invalid update returns 400 and leaves the stored entry unchanged.
        let err = update_rewrite(
            operator(),
            State(ctx.clone()),
            Path(created.id.clone()),
            Json(AddRewriteRequest {
                domain: "printer.lan".to_string(),
                record_type: "A".to_string(),
                answer: "not-an-ip".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .expect_err("an invalid rewrite update must be rejected");
        assert_eq!(err.status, 400);
        assert!(
            err.detail.contains("answer"),
            "the error must be explicit: {}",
            err.detail
        );

        let store = load_rewrite_store(&ctx);
        assert_eq!(store.cfg.entries.len(), 1);
        assert_eq!(store.cfg.entries[0].answer, "10.0.0.1");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_stable_ids_survive_delete_and_update() {
        let temp_dir =
            std::env::temp_dir().join(format!("sito_rewrite_ids_{}", rand::random::<u64>()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;

        let a = add_rewrite(
            operator(),
            State(ctx.clone()),
            Json(AddRewriteRequest {
                domain: "a.lan".to_string(),
                record_type: "A".to_string(),
                answer: "10.0.0.1".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .1
        .0;
        let b = add_rewrite(
            operator(),
            State(ctx.clone()),
            Json(AddRewriteRequest {
                domain: "b.lan".to_string(),
                record_type: "A".to_string(),
                answer: "10.0.0.2".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .1
        .0;

        // Delete the first entry: the second entry's id must keep working.
        let _removed = delete_rewrite(operator(), State(ctx.clone()), Path(a.id.clone()))
            .await
            .unwrap();

        let updated = update_rewrite(
            operator(),
            State(ctx.clone()),
            Path(b.id.clone()),
            Json(AddRewriteRequest {
                domain: "b.lan".to_string(),
                record_type: "A".to_string(),
                answer: "10.0.0.99".to_string(),
                exception_clients: Vec::new(),
            }),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(updated.id, b.id);
        assert_eq!(updated.answer, "10.0.0.99");

        let list = get_rewrites(operator(), State(ctx.clone())).await.0;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].domain, "b.lan");
        assert_eq!(list[0].answer, "10.0.0.99");
        assert_eq!(list[0].id, b.id);

        // Stable ids persist across a fresh load (and thus across restarts).
        let reloaded = load_rewrite_store(&ctx);
        assert_eq!(reloaded.ids, vec![b.id.clone()]);

        // Legacy numeric index still resolves.
        assert_eq!(resolve_rewrite_index(&reloaded, "0"), Some(0));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
