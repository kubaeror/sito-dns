//! Upstream DNS server configuration and latency probing handlers.

use axum::Json;
use axum::extract::{Extension, State};
use sito_core::config::{PerDomainUpstream, UpstreamConfig, UpstreamStrategy};
use std::sync::Arc;

use crate::auth::rbac::RequireOperator;
use crate::config_apply::{ApplyHooks, FilterApply, apply_and_persist_config_locked};
use crate::error::ProblemDetails;
use crate::models::{
    PerDomainUpstreamDto, UpstreamConfigDto, UpstreamTestItem, UpstreamTestRequest,
    UpstreamTestResponse,
};
use crate::state::ServerContext;

/// Get current upstream DNS configuration.
#[utoipa::path(
    get,
    path = "/api/v2/upstream",
    responses(
        (status = 200, description = "Current upstream DNS configuration", body = UpstreamConfigDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Upstream",
)]
pub async fn get_upstream_config(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
) -> Json<UpstreamConfigDto> {
    let cfg = ctx.config.load();
    Json(upstream_config_dto(&cfg.upstream))
}

/// Builds the wire DTO from the effective upstream configuration.
///
/// Shared by GET and PUT so a PUT response always reports the state that was
/// actually applied, including fields the request omitted and had preserved.
fn upstream_config_dto(up: &UpstreamConfig) -> UpstreamConfigDto {
    let strategy_str = match up.strategy {
        UpstreamStrategy::Failover => "failover",
        UpstreamStrategy::Parallel => "parallel",
        UpstreamStrategy::LoadBalance => "load_balance",
    };

    let bootstrap_strs = up
        .bootstrap
        .iter()
        .map(std::string::ToString::to_string)
        .collect();

    let per_domain = (!up.per_domain.is_empty()).then(|| {
        up.per_domain
            .iter()
            .map(|rule| PerDomainUpstreamDto {
                domains: rule.domains.clone(),
                servers: rule.servers.clone(),
                weights: (!rule.weights.is_empty()).then(|| rule.weights.clone()),
            })
            .collect()
    });

    UpstreamConfigDto {
        servers: up.servers.clone(),
        bootstrap: bootstrap_strs,
        strategy: strategy_str.to_string(),
        timeout_ms: up.timeout_ms,
        probe_domain: up.probe_domain.clone(),
        pool_size: up.pool_size,
        // Omit the field when the config is unweighted so the response keeps
        // its pre-F1 shape for default deployments.
        weights: (!up.weights.is_empty()).then(|| up.weights.clone()),
        // Same rule for per-domain rules: omitting an empty list keeps the
        // response shape of unconfigured deployments stable.
        per_domain,
    }
}

/// Update upstream DNS configuration.
#[utoipa::path(
    put,
    path = "/api/v2/upstream",
    request_body = UpstreamConfigDto,
    responses(
        (status = 200, description = "Updated upstream DNS configuration", body = UpstreamConfigDto),
        (status = 400, description = "Invalid configuration", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails),
        (status = 500, description = "Upstream configuration could not be applied or persisted", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Upstream",
)]
pub async fn update_upstream_config(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
    Extension(hooks): Extension<ApplyHooks>,
    Json(dto): Json<UpstreamConfigDto>,
) -> Result<Json<UpstreamConfigDto>, ProblemDetails> {
    let strategy = match dto.strategy.as_str() {
        "failover" => UpstreamStrategy::Failover,
        "parallel" | "fastest" => UpstreamStrategy::Parallel,
        "load_balance" | "round_robin" => UpstreamStrategy::LoadBalance,
        other => {
            return Err(ProblemDetails::bad_request(format!(
                "Invalid upstream strategy '{other}'. Valid options: failover, parallel, load_balance"
            )));
        }
    };

    let mut bootstrap_ips = Vec::new();
    for b in &dto.bootstrap {
        let ip = b
            .parse()
            .map_err(|e| ProblemDetails::bad_request(format!("Invalid bootstrap IP '{b}': {e}")))?;
        bootstrap_ips.push(ip);
    }

    let _apply_guard = ctx.lock_config_apply().await;
    let mut new_config = (**ctx.config.load()).clone();
    // Omitted weights preserve the stored list; an explicit `[]` clears it.
    let weights = dto
        .weights
        .clone()
        .unwrap_or_else(|| new_config.upstream.weights.clone());
    // Same legacy contract for per-domain rules: omitting the field preserves
    // the stored list, while `[]` clears it. Within a submitted rule an
    // omitted `weights` preserves the stored weights when the server list at
    // the same index is unchanged (a domains-only edit keeps its weights);
    // otherwise it is unweighted. An explicit `[]` always clears that rule's
    // weights.
    let existing_per_domain = new_config.upstream.per_domain.clone();
    let per_domain = dto.per_domain.as_ref().map_or_else(
        || existing_per_domain.clone(),
        |rules| {
            rules
                .iter()
                .enumerate()
                .map(|(index, rule)| PerDomainUpstream {
                    domains: rule.domains.clone(),
                    servers: rule.servers.clone(),
                    weights: rule.weights.clone().unwrap_or_else(|| {
                        existing_per_domain
                            .get(index)
                            .filter(|existing| existing.servers == rule.servers)
                            .map_or_else(Vec::new, |existing| existing.weights.clone())
                    }),
                })
                .collect()
        },
    );
    new_config.upstream = UpstreamConfig {
        servers: dto.servers.clone(),
        bootstrap: bootstrap_ips,
        strategy,
        timeout_ms: dto.timeout_ms,
        probe_domain: dto.probe_domain.clone(),
        pool_size: dto.pool_size,
        allow_private_targets: new_config.upstream.allow_private_targets,
        ecs: new_config.upstream.ecs,
        per_domain,
        weights,
    };

    // The shared pipeline reloads (and validates) the upstream manager,
    // applies hook-owned scoped upstreams, and rolls every live component back
    // when the persist step fails.
    apply_and_persist_config_locked(&ctx, &new_config, FilterApply::Deferred, hooks.as_dyn())
        .await?;

    // Return the effective configuration rather than echoing the request: a
    // legacy PUT omits fields that were preserved, and clients need the full
    // applied state to verify the result.
    let effective = ctx.config.load().upstream.clone();
    Ok(Json(upstream_config_dto(&effective)))
}

/// Test upstream server latency and availability.
#[utoipa::path(
    post,
    path = "/api/v2/upstream/test",
    request_body = UpstreamTestRequest,
    responses(
        (status = 200, description = "Latency test results", body = UpstreamTestResponse),
        (status = 400, description = "Too many upstream servers in one request", body = ProblemDetails),
        (status = 401, description = "Unauthorized", body = ProblemDetails),
        (status = 403, description = "Forbidden", body = ProblemDetails)
    ),
    security(("bearer_auth" = []), ("cookie_auth" = [])),
    tag = "Upstream",
)]
pub async fn test_upstream_servers(
    _operator: RequireOperator,
    State(ctx): State<ServerContext>,
    Json(req): Json<UpstreamTestRequest>,
) -> Result<Json<UpstreamTestResponse>, ProblemDetails> {
    if req.servers.len() > crate::probe::MAX_PROBE_SERVERS {
        return Err(ProblemDetails::bad_request(format!(
            "At most {} upstream servers may be tested per request",
            crate::probe::MAX_PROBE_SERVERS
        )));
    }
    let probe_domain = ctx.config.load().upstream.probe_domain.clone();
    let server_count = req.servers.len();

    let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let mut set = tokio::task::JoinSet::new();
    for (idx, server) in req.servers.into_iter().enumerate() {
        let Ok(permit) = semaphore.clone().acquire_owned().await else {
            break;
        };
        let domain = probe_domain.clone();
        set.spawn(async move {
            let _permit = permit;
            let start = std::time::Instant::now();
            let outcome = tokio::time::timeout(
                crate::probe::PROBE_TIMEOUT,
                crate::probe::probe_upstream_target(&server, &domain),
            )
            .await;
            let item = match outcome {
                Ok(Ok(_)) => UpstreamTestItem {
                    server,
                    rtt_ms: Some(start.elapsed().as_millis() as u64),
                    healthy: true,
                    error: None,
                },
                Ok(Err(e)) => UpstreamTestItem {
                    server,
                    rtt_ms: None,
                    healthy: false,
                    error: Some(e),
                },
                Err(_) => UpstreamTestItem {
                    server,
                    rtt_ms: None,
                    healthy: false,
                    error: Some("probe timed out".to_string()),
                },
            };
            (idx, item)
        });
    }

    let mut results: Vec<Option<UpstreamTestItem>> = (0..server_count).map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((idx, item)) => {
                if idx < results.len() {
                    results[idx] = Some(item);
                }
            }
            Err(e) => {
                tracing::error!("Upstream probe task failed: {e}");
            }
        }
    }

    Ok(Json(UpstreamTestResponse {
        results: results.into_iter().flatten().collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::rbac::AuthUser;
    use crate::auth::token::Role;
    use arc_swap::ArcSwap;
    use sito_core::config::Config;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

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
            start_time: Instant::now(),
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

    #[tokio::test]
    async fn test_update_upstream_config_hot_reloads() {
        let temp_dir =
            std::env::temp_dir().join(format!("sito_upstream_test_{}", rand::random::<u64>()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;

        let operator = RequireOperator(AuthUser {
            username: "operator".to_string(),
            role: Role::Operator,
            token_id: None,
            owner: None,
        });

        let dto = UpstreamConfigDto {
            servers: vec!["1.1.1.1:53".to_string()],
            bootstrap: vec!["1.0.0.1".to_string()],
            strategy: "load_balance".to_string(),
            timeout_ms: 3000,
            probe_domain: "cloudflare.com".to_string(),
            pool_size: 4,
            weights: Some(vec![3]),
            per_domain: None,
        };

        let res = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(dto),
        )
        .await;
        assert!(res.is_ok());

        assert_eq!(ctx.upstream.strategy(), UpstreamStrategy::LoadBalance);
        assert_eq!(ctx.upstream.timeout(), Duration::from_millis(3000));
        assert_eq!(ctx.config.load().upstream.weights, vec![3]);
        let statuses = ctx.upstream.statuses().await;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].0, "1.1.1.1:53");

        // Test invalid upstream server fails and does not change config
        let bad_dto = UpstreamConfigDto {
            servers: vec!["invalid-ip-without-port".to_string()],
            bootstrap: vec!["1.0.0.1".to_string()],
            strategy: "failover".to_string(),
            timeout_ms: 1000,
            probe_domain: "example.com".to_string(),
            pool_size: 2,
            weights: Some(vec![1]),
            per_domain: None,
        };

        let bad_res = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(bad_dto),
        )
        .await;
        assert!(bad_res.is_err());
        // Strategy remains LoadBalance
        assert_eq!(ctx.upstream.strategy(), UpstreamStrategy::LoadBalance);

        // A weight of 0 is rejected rather than silently disabling the
        // upstream, and the live configuration is unchanged.
        let zero_weight = UpstreamConfigDto {
            servers: vec!["1.1.1.1:53".to_string()],
            bootstrap: vec!["1.0.0.1".to_string()],
            strategy: "load_balance".to_string(),
            timeout_ms: 3000,
            probe_domain: "cloudflare.com".to_string(),
            pool_size: 4,
            weights: Some(vec![0]),
            per_domain: None,
        };
        let error = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(zero_weight),
        )
        .await
        .expect_err("zero weight must be rejected");
        assert_eq!(error.status, 400);
        assert!(
            error.detail.contains("upstream.weights[0]") && error.detail.contains('0'),
            "unexpected error: {}",
            error.detail
        );
        assert_eq!(ctx.config.load().upstream.weights, vec![3]);

        // A mismatched weight/server count is rejected too.
        let misaligned = UpstreamConfigDto {
            servers: vec!["1.1.1.1:53".to_string(), "1.0.0.1:53".to_string()],
            bootstrap: vec!["1.0.0.1".to_string()],
            strategy: "load_balance".to_string(),
            timeout_ms: 3000,
            probe_domain: "cloudflare.com".to_string(),
            pool_size: 4,
            weights: Some(vec![1]),
            per_domain: None,
        };
        let error = update_upstream_config(
            operator,
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(misaligned),
        )
        .await
        .expect_err("misaligned weights must be rejected");
        assert_eq!(error.status, 400);
        assert!(
            error.detail.contains("upstream.weights"),
            "unexpected error: {}",
            error.detail
        );
    }

    /// The API accepts an omitted weight list (the default) and round-trips
    /// explicit weights through the same config path.
    #[tokio::test]
    async fn test_upstream_weights_api_round_trip_and_legacy_default() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_upstream_weights_api_{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;
        let operator = RequireOperator(AuthUser {
            username: "operator".to_string(),
            role: Role::Operator,
            token_id: None,
            owner: None,
        });

        // Legacy request shape: no `weights` key at all.
        let legacy: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53", "1.0.0.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2
        }))
        .expect("legacy payload without weights");
        assert_eq!(legacy.weights, None);
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(legacy),
        )
        .await
        .expect("legacy payload must still apply");
        assert_eq!(ctx.config.load().upstream.weights, Vec::<u32>::new());
        let current = get_upstream_config(operator.clone(), State(ctx.clone())).await;
        assert!(
            current.0.weights.is_none(),
            "an unweighted config must keep the pre-F1 response shape"
        );

        let weighted = UpstreamConfigDto {
            servers: vec!["1.1.1.1:53".to_string(), "1.0.0.1:53".to_string()],
            bootstrap: vec!["9.9.9.9".to_string()],
            strategy: "load_balance".to_string(),
            timeout_ms: 3000,
            probe_domain: "example.com".to_string(),
            pool_size: 2,
            weights: Some(vec![5, 2]),
            per_domain: None,
        };
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(weighted),
        )
        .await
        .expect("explicit weights must apply");
        assert_eq!(ctx.config.load().upstream.weights, vec![5, 2]);
        let current = get_upstream_config(operator.clone(), State(ctx.clone())).await;
        assert_eq!(current.0.weights, Some(vec![5, 2]));

        // A later client that omits the field must preserve the stored
        // weights instead of clearing them.
        let legacy_again: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53", "1.0.0.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2
        }))
        .expect("legacy payload without weights");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(legacy_again),
        )
        .await
        .expect("an omitted weights field must apply");
        assert_eq!(
            ctx.config.load().upstream.weights,
            vec![5, 2],
            "omitted weights must preserve the stored list"
        );

        // An explicit empty list is the supported way to reset to defaults.
        let cleared = UpstreamConfigDto {
            servers: vec!["1.1.1.1:53".to_string(), "1.0.0.1:53".to_string()],
            bootstrap: vec!["9.9.9.9".to_string()],
            strategy: "load_balance".to_string(),
            timeout_ms: 3000,
            probe_domain: "example.com".to_string(),
            pool_size: 2,
            weights: Some(Vec::new()),
            per_domain: None,
        };
        let _ = update_upstream_config(
            operator,
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(cleared),
        )
        .await
        .expect("an explicit empty list must clear weights");
        assert_eq!(ctx.config.load().upstream.weights, Vec::<u32>::new());
    }

    /// WP-F: per-domain rules round-trip through the DTO, an omitted field
    /// preserves the stored rules (legacy PUT), and `[]` clears them.
    #[tokio::test]
    async fn test_upstream_per_domain_api_round_trip_and_legacy_semantics() {
        let temp_dir = std::env::temp_dir().join(format!(
            "sito_upstream_per_domain_api_{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;
        let operator = RequireOperator(AuthUser {
            username: "operator".to_string(),
            role: Role::Operator,
            token_id: None,
            owner: None,
        });

        let payload: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": [
                {
                    "domains": ["lan", "168.192.in-addr.arpa"],
                    "servers": ["192.168.1.1:53", "192.168.1.2:53"],
                    "weights": [4, 1]
                },
                {
                    "domains": ["corp.example"],
                    "servers": ["10.0.0.53:53"]
                }
            ]
        }))
        .expect("per-domain payload parses");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(payload),
        )
        .await
        .expect("per-domain rules must apply");

        let stored = ctx.config.load().upstream.per_domain.clone();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].weights, vec![4, 1]);
        assert_eq!(stored[1].weights, Vec::<u32>::new());

        let current = get_upstream_config(operator.clone(), State(ctx.clone())).await;
        let rules = current.0.per_domain.expect("rules rendered");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].weights, Some(vec![4, 1]));
        assert_eq!(rules[1].weights, None, "unweighted rules omit weights");

        // A rule that omits `weights` but keeps the same domains and servers
        // at the same index preserves the stored list.
        let preserved: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": [
                {
                    "domains": ["lan", "168.192.in-addr.arpa"],
                    "servers": ["192.168.1.1:53", "192.168.1.2:53"]
                },
                {
                    "domains": ["corp.example"],
                    "servers": ["10.0.0.53:53"]
                }
            ]
        }))
        .expect("payload without rule weights");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(preserved),
        )
        .await
        .expect("omitted rule weights must apply");
        assert_eq!(
            ctx.config.load().upstream.per_domain[0].weights,
            vec![4, 1],
            "unchanged rules keep their stored weights"
        );

        // A domains-only edit keeps the weights because they align with the
        // (unchanged) server list.
        let domain_only: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": [
                {
                    "domains": ["renamed.lan"],
                    "servers": ["192.168.1.1:53", "192.168.1.2:53"]
                },
                {
                    "domains": ["corp.example"],
                    "servers": ["10.0.0.53:53"]
                }
            ]
        }))
        .expect("domain-only payload");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(domain_only),
        )
        .await
        .expect("domain-only edit applies");
        assert_eq!(
            ctx.config.load().upstream.per_domain[0].weights,
            vec![4, 1],
            "a domains-only edit must keep weights aligned with the same servers"
        );

        // Changing the rule (different servers) without weights drops the old
        // alignment instead of applying it to the new server list.
        let changed: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": [{
                "domains": ["lan"],
                "servers": ["192.168.1.1:53"]
            }]
        }))
        .expect("changed rule payload");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(changed),
        )
        .await
        .expect("changed rule applies");
        assert!(
            ctx.config.load().upstream.per_domain[0].weights.is_empty(),
            "a changed server list must not inherit stale weights"
        );

        // Restore the two-rule fixture for the legacy-preservation check.
        let fixture: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": [
                {
                    "domains": ["lan", "168.192.in-addr.arpa"],
                    "servers": ["192.168.1.1:53", "192.168.1.2:53"],
                    "weights": [4, 1]
                },
                {
                    "domains": ["corp.example"],
                    "servers": ["10.0.0.53:53"]
                }
            ]
        }))
        .expect("fixture payload");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(fixture),
        )
        .await
        .expect("fixture applies");
        let stored = ctx.config.load().upstream.per_domain.clone();

        // Legacy client: no `per_domain` key at all preserves the stored rules.
        let legacy: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2
        }))
        .expect("legacy payload without per_domain");
        assert!(legacy.per_domain.is_none());
        let legacy_response = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(legacy),
        )
        .await
        .expect("legacy payload must preserve rules");
        assert_eq!(ctx.config.load().upstream.per_domain, stored);
        let echoed = legacy_response
            .0
            .per_domain
            .expect("PUT must return the effective rules, not just the request");
        assert_eq!(echoed.len(), 2);
        assert_eq!(
            echoed[0].weights,
            Some(vec![4, 1]),
            "PUT must report preserved weights"
        );

        // Explicit [] clears every rule.
        let cleared: UpstreamConfigDto = serde_json::from_value(serde_json::json!({
            "servers": ["1.1.1.1:53"],
            "bootstrap": ["9.9.9.9"],
            "strategy": "load_balance",
            "timeout_ms": 3000,
            "probe_domain": "example.com",
            "pool_size": 2,
            "per_domain": []
        }))
        .expect("empty per_domain payload");
        let _ = update_upstream_config(
            operator.clone(),
            State(ctx.clone()),
            Extension(ApplyHooks::default()),
            Json(cleared),
        )
        .await
        .expect("explicit empty list must clear rules");
        assert_eq!(
            ctx.config.load().upstream.per_domain,
            Vec::<sito_core::config::PerDomainUpstream>::new()
        );
        let current = get_upstream_config(operator, State(ctx.clone())).await;
        assert!(
            current.0.per_domain.is_none(),
            "an empty rule list keeps the response field omitted"
        );
    }

    /// WP-F: invalid per-domain input is rejected with field-addressed
    /// Problem Details and leaves the live configuration untouched.
    #[tokio::test]
    async fn test_upstream_per_domain_api_rejects_invalid_rules() {
        fn payload(rules: &serde_json::Value) -> UpstreamConfigDto {
            serde_json::from_value(serde_json::json!({
                "servers": ["1.1.1.1:53"],
                "bootstrap": ["9.9.9.9"],
                "strategy": "load_balance",
                "timeout_ms": 3000,
                "probe_domain": "example.com",
                "pool_size": 2,
                "per_domain": rules
            }))
            .expect("payload parses")
        }

        let temp_dir = std::env::temp_dir().join(format!(
            "sito_upstream_per_domain_invalid_{}",
            rand::random::<u64>()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let ctx = mock_context(&temp_dir).await;
        let operator = RequireOperator(AuthUser {
            username: "operator".to_string(),
            role: Role::Operator,
            token_id: None,
            owner: None,
        });

        let cases = [
            (
                serde_json::json!([{
                    "domains": ["lan"],
                    "servers": ["192.168.1.1:53", "192.168.1.2:53"],
                    "weights": [2]
                }]),
                "upstream.per_domain[0].weights",
            ),
            (
                serde_json::json!([{
                    "domains": ["lan"],
                    "servers": ["192.168.1.1:53"],
                    "weights": [0]
                }]),
                "upstream.per_domain[0].weights[0]",
            ),
            (
                serde_json::json!([{
                    "domains": ["lan"],
                    "servers": ["192.168.1.1:53"],
                    "weights": [101]
                }]),
                "upstream.per_domain[0].weights[0]",
            ),
            (
                serde_json::json!([{
                    "domains": [""],
                    "servers": ["192.168.1.1:53"]
                }]),
                "upstream.per_domain[0].domains[0]",
            ),
            (
                serde_json::json!([{
                    "domains": ["bad..example.com"],
                    "servers": ["192.168.1.1:53"]
                }]),
                "upstream.per_domain[0].domains[0]",
            ),
            (
                serde_json::json!([{
                    "domains": ["xn--"],
                    "servers": ["192.168.1.1:53"]
                }]),
                "upstream.per_domain[0].domains[0]",
            ),
            (
                serde_json::json!([{
                    "domains": ["lan"],
                    "servers": []
                }]),
                "upstream.per_domain[0].servers",
            ),
        ];

        for (rules, field) in cases {
            let error = update_upstream_config(
                operator.clone(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
                Json(payload(&rules)),
            )
            .await
            .expect_err("invalid per-domain rule must be rejected");
            assert_eq!(error.status, 400, "field {field}: {}", error.detail);
            assert!(
                error.detail.contains(field),
                "expected {field} in: {}",
                error.detail
            );
            assert!(
                ctx.config.load().upstream.per_domain.is_empty(),
                "a rejected rule must not be applied"
            );
        }
    }
}
