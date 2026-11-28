//! Server startup orchestration.

#[allow(clippy::wildcard_imports)]
use super::*;

/// True when DNS listeners must stay gated because setup is still pending.
/// A persisted configuration can exist after a failed first-boot refresh, so
/// the startup flag alone is not authoritative; an active setup token keeps a
/// deployment with a persisted config gated across restarts. Programmatic
/// callers that pass `requested_setup_pending = false` and supply their config
/// in memory keep the historical ungated behavior.
pub(super) fn should_gate_dns(
    requested_setup_pending: bool,
    setup_token_required: bool,
    persisted_config: bool,
) -> bool {
    requested_setup_pending || (setup_token_required && persisted_config)
}

/// Final gate immediately before binding DNS listeners.
///
/// Setup completion alone is not enough on a fresh HA slave: the first valid
/// bundle must have been applied and watermarked. This is the same predicate
/// used by the startup select, exposed for regression tests that exercise the
/// gate around `DnsListenerManager::start`.
#[cfg(feature = "ha")]
pub(super) fn dns_start_ready(
    setup_done: bool,
    ha_acl_gate: bool,
    tracker: Option<&sito_ha::SlaveStatusTracker>,
) -> bool {
    setup_done
        && (!ha_acl_gate || tracker.is_some_and(sito_ha::SlaveStatusTracker::has_applied_bundle))
}

/// Runs the DNS server with an optional custom shutdown receiver (useful for testing).
pub async fn run_server_with_shutdown(
    config: Config,
    custom_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> anyhow::Result<()> {
    let config_path = config.server.data_dir.join("config.toml");
    Box::pin(run_server_full(config, config_path, custom_shutdown, false)).await
}

/// Runs the DNS server with custom config path, shutdown receiver, and setup-pending mode.
///
/// Acquires the service lease for `config.server.data_dir` for the whole server
/// lifetime. Callers that already acquired it before a bootstrap mutation must
/// use [`run_server_with_lease`] so the same lease is held continuously.
pub async fn run_server_full(
    config: Config,
    config_path: impl AsRef<Path>,
    custom_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
    setup_pending: bool,
) -> anyhow::Result<()> {
    let service_lease = crate::service_lock::acquire_service_lease(&config.server.data_dir)?;
    run_server_with_lease(
        config,
        config_path,
        custom_shutdown,
        setup_pending,
        service_lease,
    )
    .await
}

/// Runs the DNS server with a caller-held service lease.
///
/// The lease must have been acquired before any bootstrap mutation (P2-90) and
/// is held until this function returns, covering the whole server lifetime.
pub async fn run_server_with_lease(
    config: Config,
    config_path: impl AsRef<Path>,
    custom_shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
    setup_pending: bool,
    service_lease: crate::service_lock::ServiceLease,
) -> anyhow::Result<()> {
    validate_typed_sections(&config)?;

    // Make the historical wildcard defaults visible at startup. This is a
    // warning, not a refusal: existing Docker/quickstart configurations must
    // keep starting. 1.10.0 changes the defaults and is documented separately.
    for warning in exposure_warnings_for_phase(&config, ExposurePhase::Startup) {
        warn!("NETWORK EXPOSURE: {warning}");
    }

    // Hold the single-instance lease for the whole server lifetime. The reset
    // commands use the same lease to distinguish "stopped" from "running" and
    // refuse to pretend that credentials/sessions were revoked live.
    let _service_lease = service_lease;

    // Canonicalize so the file watcher compares absolute event paths, and so
    // the default relative `config.toml` still yields a watchable directory.
    let config_path_buf = canonical_config_path(config_path.as_ref());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let in_flight = Arc::new(AtomicUsize::new(0));

    let components = init_runtime_components(&config, &shutdown_rx).await?;
    let stats_db = components.stats_db;
    let metrics = components.metrics;
    let querylog_writer = components.querylog_writer;
    let querylog_sender = components.querylog_sender;
    let upstream_manager = components.upstream_manager;
    let cache = components.cache;
    let filter_engine = components.filter_engine;
    metrics.set_filter_rules(filter_engine.rule_count());

    // Initialize DNSSEC validator. The authenticated chain cache lives under
    // the data dir and is reused across hot reloads; it is deliberately not
    // part of HA bundles or backups (each node rebuilds its own).
    let dnssec_chain_cache = Arc::new(sito_dnssec::ChainCache::new(Some(
        config.server.data_dir.join("dnssec-chain-cache.toml"),
    )));
    dnssec_chain_cache.load(unix_now());
    let dnssec_swap = Arc::new(ArcSwap::from(Arc::new(
        DnssecValidator::from_config_with_cache(
            &config.dns.dnssec,
            Some(dnssec_chain_cache.clone()),
        ),
    )));

    // Initialize client registry
    let clients_config = clients_from_config(&config)?;
    // Compile per-group rule sets so group `lists`/`custom_rules` actually
    // apply (previously they were stored but never evaluated).
    filter_engine.set_group_rules(sito_runtime::group_rule_sets(&clients_config));

    // Build per-client upstream managers for entries that opt out of the globals.
    let scoped =
        build_scoped_upstreams(&config, &clients_config, &ScopedUpstreams::default()).await?;
    let scoped_upstreams: Arc<ArcSwap<HashMap<String, Arc<UpstreamManager>>>> =
        Arc::new(ArcSwap::from_pointee(scoped.managers));
    let scoped_upstream_clients: Arc<ArcSwap<HashMap<String, String>>> =
        Arc::new(ArcSwap::from_pointee(scoped.client_keys));

    let client_registry = Arc::new(sito_clients::ClientRegistry::new(clients_config));

    // Initialize parental and service registries
    let (parental_registry, service_registry) = load_bundled_registries()?;
    let runtime_lists = Arc::new(sito_clients::RuntimeLists::from_arcs(
        parental_registry.clone(),
        service_registry.clone(),
    ));
    let integrations = integrations_from_config(&config)?;
    // `validate_typed_sections` above already validated `[integrations.lists]`
    // (generic rules and known bundled categories), so this block only starts
    // the refresh task and does not duplicate validation.
    if let Some(ref integrations) = integrations
        && let Some(ref lists_cfg) = integrations.lists
        && !lists_cfg.categories.is_empty()
    {
        let lists_cfg = lists_cfg.clone();
        let lists_store = runtime_lists.clone();
        let lists_data_dir = config.server.data_dir.clone();
        let lists_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            run_list_refresh(lists_cfg, lists_store, lists_data_dir, lists_shutdown).await;
        });
    }

    // Initialize local rewrites table
    let rewrites_config = rewrites_from_config(&config)?;
    let rewrite_table = Arc::new(sito_rewrites::RewriteTable::new(rewrites_config));

    // Initialize MikroTik RouterOS integration if configured. The HTTP stack
    // lives in the optional `sito-routeros` crate; a build without the
    // `routeros` feature rejects an enabled integration during config
    // validation instead of silently ignoring it.
    #[cfg(feature = "routeros")]
    if let Some(integrations) = integrations
        && let Some(mikrotik_cfg) = integrations.mikrotik
        && mikrotik_cfg.enabled
    {
        let _routeros_handle = sito_routeros::spawn_routeros_sync(
            mikrotik_cfg,
            client_registry.clone(),
            shutdown_rx.clone(),
        );
    }

    // Setup ArcSwaps for hot-reloadable components and a coherent runtime view
    let config_arc = Arc::new(ArcSwap::new(Arc::new(config.clone())));
    let clients_arc = Arc::new(ArcSwap::new(client_registry.clone()));
    let rewrites_arc = Arc::new(ArcSwap::new(rewrite_table.clone()));
    let runtime = Arc::new(
        sito_runtime::RuntimeState::new(
            config_arc.clone(),
            clients_arc.clone(),
            rewrites_arc.clone(),
        )
        .with_cache(cache.clone()),
    );
    // Seed the coherent snapshot with the components created above. This is
    // startup bootstrap, not an apply, so the generation is not advanced.
    runtime.bootstrap_components(
        Some(filter_engine.snapshot()),
        filter_engine.group_snapshots(),
        sito_runtime::DnssecPolicy::from_validator(&config.dns.dnssec, dnssec_swap.load_full()),
        sito_runtime::TransportPolicy::from(&config),
    );
    // Scheduled/partial list refreshes publish outside a config apply; keep
    // the runtime snapshot (and therefore the query path) on the new rules.
    {
        let refresh_runtime = Arc::clone(&runtime);
        let refresh_cache = Arc::clone(&cache);
        let refresh_metrics = metrics.clone();
        filter_engine.set_snapshot_observer(Arc::new(move |snapshot, groups| {
            // Called while the filter engine holds its reload guard, so the
            // config generation cannot change between the read and publish.
            let expected = refresh_runtime.generation();
            match refresh_runtime.publish_filter(Some(snapshot), groups, expected) {
                Ok(_) => {
                    // A successful filter publish flushes entries tagged with
                    // the old filter epoch; keep the size gauge truthful for
                    // scheduled refreshes as well as API-triggered ones.
                    refresh_metrics.set_cache_size_bytes(
                        i64::try_from(refresh_cache.weighted_size()).unwrap_or(i64::MAX),
                    );
                }
                Err(error) => tracing::debug!(
                    error = %error,
                    "Discarding a scheduled blocklist refresh that raced a config apply"
                ),
            }
        }));
    }

    // Construct pipeline with query logging and Prometheus metrics
    let pipeline = Arc::new(
        DnsPipeline::new(
            config_arc.clone(),
            filter_engine.clone(),
            cache.clone(),
            upstream_manager.clone(),
            dnssec_swap.load_full(),
            clients_arc.clone(),
            parental_registry,
            service_registry,
            rewrites_arc.clone(),
            in_flight.clone(),
        )
        .with_runtime(runtime.clone())
        .with_runtime_lists(runtime_lists.clone())
        .with_shared_scoped_upstreams(scoped_upstreams.clone())
        .with_stats(querylog_sender.clone(), metrics.clone()),
    );

    // Initialize High Availability (HA) clustering subsystem per role. Without
    // the `ha` feature the process runs as a normal master: the API keeps the
    // same handle fields at `None` and answers the HA routes with 501.
    #[cfg(feature = "ha")]
    let mut ha_runtime = init_ha(&config, &config_path_buf, &metrics, &shutdown_rx)?;
    #[cfg(feature = "ha")]
    let ha_acl_unprovisioned =
        slave_acl_unprovisioned(&config.server.role, ha_runtime.tracker.as_ref());
    #[cfg(feature = "ha")]
    if ha_acl_unprovisioned {
        if let Some(tracker) = ha_runtime.tracker.as_ref() {
            tracker.mark_acl_unprovisioned();
        }
        warn!(
            "HA slave has no applied configuration bundle/watermark: reporting acl_unprovisioned and holding DNS listeners until the master pushes the first valid bundle"
        );
    }
    #[cfg(not(feature = "ha"))]
    let ha_acl_unprovisioned = false;
    #[cfg(feature = "ha")]
    let ha_write_gate = ha_runtime.write_gate.clone();
    #[cfg(feature = "ha")]
    let promotion_status = ha_runtime.promotion_status_handle();
    #[cfg(not(feature = "ha"))]
    let promotion_status = sito_api::PromotionStatusHandle::default();
    #[cfg(feature = "ha")]
    let promoted_master_coordinator = ha_runtime.promoted_master.clone();
    #[cfg(not(feature = "ha"))]
    let promoted_master_coordinator = Arc::new(Mutex::new(None));
    #[cfg(not(feature = "ha"))]
    let ha_write_gate = Arc::new(sito_api::state::HaWriteGate::new());
    #[cfg(feature = "ha")]
    let _ha_config = ha_runtime.config.clone();
    #[cfg(feature = "ha")]
    let (master_coordinator, slave_tracker, resync_sender) = (
        ha_runtime.coordinator.clone(),
        ha_runtime.tracker.clone(),
        ha_runtime.resync_sender.clone(),
    );
    #[cfg(not(feature = "ha"))]
    let (master_coordinator, slave_tracker, resync_sender): (
        Option<sito_api::state::MasterCoordinatorHandle>,
        Option<sito_api::state::SlaveTrackerHandle>,
        Option<tokio::sync::mpsc::Sender<()>>,
    ) = (None, None, None);

    // Administrative REST API server
    let auth_cfg = config.get_auth_config();
    // Only bootstrap the default admin when no persisted configuration exists
    // (setup wizard / --no-setup first boot). If config.toml exists but
    // users.toml is missing, fail closed instead of silently re-enabling the
    // default credentials.
    let bootstrap_allowed = !config_path_buf.exists();
    let auth_mgr = Arc::new(sito_api::AuthManager::with_storage_full(
        &config.server.data_dir,
        auth_cfg.session_ttl_hours,
        auth_cfg.login_rate_limit,
        bootstrap_allowed,
        auth_cfg.session_persist,
        auth_cfg.token_default_ttl_days,
        auth_cfg.token_max_ttl_days,
    )?);
    auth_mgr.set_api_rate_limit(auth_cfg.api_rate_limit_per_minute);
    auth_mgr.spawn_pruner(shutdown_rx.clone());

    // A failed first-boot refresh can leave config.toml persisted while setup
    // is still incomplete. The setup token (or the caller's explicit flag) is
    // authoritative; never bind DNS just because a config file now exists.
    let setup_pending = should_gate_dns(
        setup_pending,
        auth_mgr.setup_token_required(),
        config_path_buf.exists(),
    );

    let dns_start_pending = setup_pending || ha_acl_unprovisioned;
    let (dns_start_tx, mut dns_start_rx) = tokio::sync::mpsc::unbounded_channel();
    let dns_starter = if dns_start_pending {
        Some(dns_start_tx)
    } else {
        None
    };
    #[cfg(feature = "ha")]
    if let (Some(tracker), Some(starter)) = (ha_runtime.tracker.as_ref(), dns_starter.as_ref()) {
        tracker.set_dns_starter(starter.clone());
    }

    // Rate limiters created by listeners; shared so hot reloads can update them.
    let rate_limiters: Arc<std::sync::Mutex<Vec<Arc<sito_transport::RateLimiter>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    // Listener generation and TLS acceptors, shared so bind/port changes can be
    // applied in-process by the watcher and the API/UI config write paths.
    let listener_manager: Arc<tokio::sync::Mutex<Option<DnsListenerManager>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let listener_acceptors: Arc<tokio::sync::Mutex<Option<ListenerAcceptors>>> =
        Arc::new(tokio::sync::Mutex::new(None));

    // Server-owned readiness (listeners/TLS) read by `/health` and `/status`.
    let readiness = Arc::new(sito_api::ReadinessState::default());
    // Mtime/size cache shared by `/health`, startup and watcher reloads so the
    // unauthenticated probe never re-parses certificate files.
    let cert_validity_cache = Arc::new(sito_transport::CertificateValidityCache::new());

    let apply_hooks = Arc::new(ServerApplyHooks {
        dnssec: dnssec_swap.clone(),
        dnssec_chain_cache: dnssec_chain_cache.clone(),
        scoped_upstreams: scoped_upstreams.clone(),
        scoped_upstream_clients: scoped_upstream_clients.clone(),
        rate_limiters: rate_limiters.clone(),
        listener_manager: listener_manager.clone(),
        listener_acceptors: listener_acceptors.clone(),
        pipeline: pipeline.clone(),
        readiness: readiness.clone(),
        cert_validity_cache: cert_validity_cache.clone(),
    });

    // D12 readiness state shared with the API. Challenge flags are updated by
    // `init_tls_and_acme`/`start_dns_listeners`; issuance errors by the ACME
    // manager.
    let acme_challenges = AcmeChallengeAvailability::new(false, false);

    // Node-local API replay store. A store that cannot be opened does not
    // prevent startup: unkeyed requests keep working, keyed requests fail
    // closed with 503 until the store is repaired or the kill switch is off.
    let idempotency = match sito_api::idempotency::IdempotencyStore::open(
        config.server.data_dir.join("idempotency.db"),
    )
    .await
    {
        Ok(store) => {
            let web = config.get_web_config();
            if let Err(error) = store.cleanup(web.idempotency_max_entries).await {
                tracing::warn!(error = %error, "Idempotency store startup cleanup failed");
            }
            store
        }
        Err(error) => {
            tracing::warn!(error = %error, "Idempotency store could not be opened");
            sito_api::idempotency::IdempotencyStore::disabled()
        }
    };

    // Periodic bounded idempotency cleanup (startup already ran one sweep):
    // promote stale pending rows to unknown, delete expired rows and evict the
    // oldest completed rows without ever evicting pending/unknown markers.
    let idempotency_cleanup_store = idempotency.clone();
    let idempotency_cleanup_config = config_arc.clone();
    let mut idempotency_cleanup_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(sito_api::idempotency::CLEANUP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick; startup cleanup ran synchronously.
        interval.tick().await;
        loop {
            tokio::select! {
                res = idempotency_cleanup_shutdown.changed() => {
                    if res.is_err() || *idempotency_cleanup_shutdown.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let max_entries = idempotency_cleanup_config
                        .load()
                        .get_web_config()
                        .idempotency_max_entries;
                    if let Err(error) = idempotency_cleanup_store.cleanup(max_entries).await {
                        tracing::warn!(error = %error, "Idempotency periodic cleanup failed");
                    }
                }
            }
        }
    });

    let server_ctx = sito_api::ServerContext {
        config: config_arc.clone(),
        runtime: runtime.clone(),
        runtime_lists: runtime_lists.clone(),
        config_path: config_path_buf.clone(),
        auth_mgr,
        stats_db: stats_db.clone(),
        idempotency,
        querylog_sender: querylog_sender.clone(),
        metrics: metrics.clone(),
        filter: filter_engine.clone(),
        cache: cache.clone(),
        upstream: upstream_manager.clone(),
        clients: clients_arc.clone(),
        rewrites: rewrites_arc.clone(),
        start_time: Instant::now(),
        restore_tokens: Arc::new(Mutex::new(HashMap::new())),
        apply_lock: Arc::new(tokio::sync::Mutex::new(())),
        ha_write_gate: ha_write_gate.clone(),
        promotion_status,
        master_coordinator,
        promoted_master_coordinator: promoted_master_coordinator.clone(),
        slave_tracker,
        resync_sender,
        setup_pending: Arc::new(std::sync::atomic::AtomicBool::new(setup_pending)),
        readiness: readiness.clone(),
        cert_validity_cache: cert_validity_cache.clone(),
        acme_challenges: Some(acme_challenges.clone()),
        dns_starter,
    };

    #[cfg(feature = "ha")]
    ha_runtime.start_master_promotion(config_arc.clone(), &shutdown_rx);

    let api_router = sito_api::create_router_with_hooks(
        server_ctx.clone(),
        sito_api::config_apply::ApplyHooks::new(apply_hooks.clone()),
    );
    let web_cfg = config_arc.load().get_web_config();
    if web_cfg.enabled {
        let web_addr = SocketAddr::new(web_cfg.bind, web_cfg.port);
        let listener = tokio::net::TcpListener::bind(web_addr).await.map_err(|e| {
            anyhow::anyhow!("Failed to bind web admin interface to {web_addr}: {e}")
        })?;
        let bound_addr = listener.local_addr()?;
        let mut api_shutdown_rx = shutdown_rx.clone();
        let make_svc = api_router.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, make_svc)
                .with_graceful_shutdown(async move {
                    while !*api_shutdown_rx.borrow_and_update() {
                        if api_shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });
        info!("sito admin REST API listening on http://{bound_addr}");
    }

    // Periodic stats retention cleanup task (every 24h).
    // `retention_days`, `rollup_retention_days` and `rollup_client_names` are
    // read on every cycle so config hot-reload applies. A bounded catch-up
    // sweep runs on every startup after a short delay (capped at 5 minutes)
    // plus jitter, so restart-heavy deployments still retain data.
    let retention_db = stats_db.clone();
    let retention_config = config_arc.clone();
    let retention_metrics = metrics.clone();
    let mut retention_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let last_success = retention_db
            .retention_last_success_ms()
            .await
            .unwrap_or_else(|e| {
                warn!("Could not read last stats retention timestamp: {e}");
                None
            });
        let interval_ms = i64::try_from(RETENTION_INTERVAL.as_millis()).unwrap_or(i64::MAX);
        let base_delay_ms = retention_startup_delay_ms(last_success, now_ms, interval_ms);
        let jitter_ms = (rand::random::<u64>() % (RETENTION_STARTUP_JITTER_MAX_SECS * 1000 + 1))
            .try_into()
            .unwrap_or(i64::MAX);
        let delay_ms = base_delay_ms.saturating_add(jitter_ms).max(0);
        let delay = Duration::from_millis(u64::try_from(delay_ms).unwrap_or(u64::MAX));

        // Always run one bounded catch-up at startup. The delay only avoids
        // duplicate work when the last sweep is recent; it is capped so a
        // restart-heavy process still runs retention within a few minutes.
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            res = retention_shutdown_rx.changed() => {
                if res.is_err() || *retention_shutdown_rx.borrow() {
                    return;
                }
            }
        }
        run_stats_retention_sweep(&retention_db, &retention_config, &retention_metrics).await;

        let mut interval = tokio::time::interval(RETENTION_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick; the startup catch-up above ran.
        interval.tick().await;
        loop {
            tokio::select! {
                res = retention_shutdown_rx.changed() => {
                    if res.is_err() || *retention_shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    run_stats_retention_sweep(
                        &retention_db,
                        &retention_config,
                        &retention_metrics,
                    ).await;
                }
            }
        }
    });

    // Periodic DNSSEC chain-cache flush. The query path only updates an
    // in-memory dirty flag; disk I/O stays on this background task (and on the
    // shutdown path below).
    let flush_cache = dnssec_chain_cache.clone();
    let mut flush_shutdown_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CHAIN_CACHE_FLUSH_INTERVAL);
        interval.tick().await;
        loop {
            tokio::select! {
                result = flush_shutdown_rx.changed() => {
                    if result.is_err() || *flush_shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    if !flush_cache.is_dirty() {
                        continue;
                    }
                    let cache = flush_cache.clone();
                    let _ = tokio::task::spawn_blocking(move || cache.flush()).await;
                }
            }
        }
    });

    // Spawn config file watcher for hot-reload. It shares the same
    // apply/validate pipeline and hook components as the API/UI write paths.
    tokio::spawn(run_config_watcher(ConfigWatcher {
        ctx: server_ctx.clone(),
        hooks: apply_hooks.clone(),
        shutdown_rx: shutdown_rx.clone(),
    }));

    let mut cert_watchers = init_tls_and_acme(
        &config,
        &shutdown_rx,
        &listener_acceptors,
        &acme_challenges,
        &readiness,
        &cert_validity_cache,
    )
    .await?;
    {
        let acceptors = listener_acceptors.lock().await.clone();
        publish_tls_readiness(
            &readiness,
            &config,
            acceptors.as_ref(),
            None,
            &cert_validity_cache,
        );
    }

    if dns_start_pending {
        if setup_pending {
            info!(
                "Server running in setup-pending mode: DNS listeners (ports 53/853/443) are not bound until setup completes via web panel"
            );
        } else {
            info!(
                "HA slave is acl_unprovisioned: admin/HA client is running, DNS listeners stay unbound until the first valid bundle applies"
            );
        }

        // A fresh slave must run its replication worker before the listeners
        // exist so the first bundle can arrive. The worker's apply hook sees no
        // listener manager yet, so it applies the non-listener components and
        // persists the document; the gate below then starts listeners from the
        // applied configuration. A setup-pending slave keeps the historical
        // ordering (worker starts only after the wizard completes) so a bundle
        // cannot bypass setup gating.
        #[cfg(feature = "ha")]
        let mut slave_worker_started = false;
        #[cfg(feature = "ha")]
        if ha_acl_unprovisioned && !setup_pending {
            spawn_slave_worker_after_listeners(
                &mut ha_runtime,
                &server_ctx,
                &apply_hooks,
                &runtime,
                &filter_engine,
                &metrics,
                &config_path_buf,
                &shutdown_rx,
            );
            slave_worker_started = true;
        }

        let shutdown = wait_for_shutdown_signal(custom_shutdown);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                res = &mut shutdown => {
                    res?;
                    break;
                }
                Some(()) = dns_start_rx.recv() => {
                    let setup_done = !server_ctx.is_setup_pending();
                    #[cfg(feature = "ha")]
                    let bundle_ready = !ha_acl_unprovisioned
                        || ha_runtime
                            .tracker
                            .as_ref()
                            .is_some_and(sito_ha::SlaveStatusTracker::has_applied_bundle);
                    #[cfg(not(feature = "ha"))]
                    let bundle_ready = true;
                    #[cfg(feature = "ha")]
                    let start_ready = dns_start_ready(
                        setup_done,
                        ha_acl_unprovisioned,
                        ha_runtime.tracker.as_ref(),
                    );
                    #[cfg(not(feature = "ha"))]
                    let start_ready = setup_done;

                    if !start_ready {
                        info!(
                            setup_done,
                            bundle_ready,
                            "DNS start gate not satisfied yet; keeping listeners unbound"
                        );
                        // A setup-pending slave starts its worker only after the
                        // wizard completes, so a bundle cannot bypass setup
                        // gating. It still must wait for the first bundle before
                        // serving DNS.
                        #[cfg(feature = "ha")]
                        if setup_done && !bundle_ready && !slave_worker_started {
                            spawn_slave_worker_after_listeners(
                                &mut ha_runtime,
                                &server_ctx,
                                &apply_hooks,
                                &runtime,
                                &filter_engine,
                                &metrics,
                                &config_path_buf,
                                &shutdown_rx,
                            );
                            slave_worker_started = true;
                        }
                        continue;
                    }

                    if setup_pending {
                        info!("Setup wizard completed and HA provisioning satisfied: binding and starting DNS listeners in-process...");
                    } else {
                        info!("HA provisioning satisfied: binding and starting DNS listeners in-process...");
                    }
                    let current_cfg = config_arc.load();
                // The wizard may have configured TLS/ACME after startup, when
                // the initial acceptors were built from the empty config.
                // Re-initialize so DoT/DoH/DoQ listen immediately instead of
                // requiring a restart.
                let tls_init_error = match init_tls_and_acme(
                    &current_cfg,
                    &shutdown_rx,
                    &listener_acceptors,
                    &acme_challenges,
                    &readiness,
                    &cert_validity_cache,
                )
                .await
                {
                    Ok(watchers) => {
                        cert_watchers.extend(watchers);
                        None
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            "Failed to initialize TLS after setup; encrypted listeners may be unavailable"
                        );
                        Some(e)
                    }
                };
                let acceptors = listener_acceptors
                    .lock()
                    .await
                    .clone()
                    .unwrap_or(ListenerAcceptors {
                        dot: None,
                        doh: None,
                        doq: None,
                        doh3: None,
                        acme_challenges: AcmeChallengeAvailability::default(),
                    });
                // A failure here used to be a warning only; readiness now
                // reflects that a configured encrypted listener is not serving.
                publish_tls_readiness(
                    &readiness,
                    &current_cfg,
                    Some(&acceptors),
                    tls_init_error.as_ref(),
                    &cert_validity_cache,
                );
                for warning in
                    exposure_warnings_for_phase(&current_cfg, ExposurePhase::DnsListeners)
                {
                    warn!("NETWORK EXPOSURE: {warning}");
                }
                let manager = DnsListenerManager::start(
                    &current_cfg,
                    pipeline.clone(),
                    acceptors,
                    rate_limiters.clone(),
                )
                .await?;
                *listener_manager.lock().await = Some(manager);
                readiness.set_listeners_ready();
                #[cfg(feature = "ha")]
                if !slave_worker_started {
                    spawn_slave_worker_after_listeners(
                        &mut ha_runtime,
                        &server_ctx,
                        &apply_hooks,
                        &runtime,
                        &filter_engine,
                        &metrics,
                        &config_path_buf,
                        &shutdown_rx,
                    );
                }

                info!(
                    port = current_cfg.dns.port,
                    bind = ?current_cfg.dns.bind,
                    "sito DNS server successfully initialized and listening"
                );

                wait_for_shutdown_signal(None).await?;
                    break;
                }
            }
        }
    } else {
        let acceptors = listener_acceptors
            .lock()
            .await
            .clone()
            .unwrap_or(ListenerAcceptors {
                dot: None,
                doh: None,
                doq: None,
                doh3: None,
                acme_challenges: AcmeChallengeAvailability::default(),
            });
        // Start from the current configuration (the watcher may already have
        // applied a file change during startup), not the stale startup copy.
        let listener_config = config_arc.load();
        for warning in exposure_warnings_for_phase(&listener_config, ExposurePhase::DnsListeners) {
            warn!("NETWORK EXPOSURE: {warning}");
        }
        let manager = DnsListenerManager::start(
            &listener_config,
            pipeline.clone(),
            acceptors,
            rate_limiters.clone(),
        )
        .await?;
        *listener_manager.lock().await = Some(manager);
        readiness.set_listeners_ready();
        #[cfg(feature = "ha")]
        spawn_slave_worker_after_listeners(
            &mut ha_runtime,
            &server_ctx,
            &apply_hooks,
            &runtime,
            &filter_engine,
            &metrics,
            &config_path_buf,
            &shutdown_rx,
        );

        info!(
            port = listener_config.dns.port,
            bind = ?listener_config.dns.bind,
            "sito DNS server successfully initialized and listening"
        );

        // Wait for termination signal
        wait_for_shutdown_signal(custom_shutdown).await?;
    }

    shutdown_server(
        &shutdown_tx,
        &listener_manager,
        &in_flight,
        querylog_writer,
        cert_watchers,
        &dnssec_chain_cache,
    )
    .await;
    Ok(())
}
