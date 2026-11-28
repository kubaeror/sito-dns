//! Test-only helpers shared by handler unit tests.

use crate::state::ServerContext;
use arc_swap::ArcSwap;
use sito_core::config::Config;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Builds an in-memory [`ServerContext`] backed by `temp_dir` for handler
/// tests. The auth manager is a memory-only manager with the default admin
/// account, and the config file is *not* created (handlers that persist must
/// write it).
pub async fn mock_context(temp_dir: &Path) -> ServerContext {
    let db_path = temp_dir.join("test.db");
    let stats_db = sito_stats::StatsDb::open(&db_path).await.unwrap();
    let idempotency = crate::idempotency::IdempotencyStore::open(temp_dir.join("idempotency.db"))
        .await
        .expect("open idempotency store");
    let querylog_writer = sito_stats::QueryLogWriter::spawn(stats_db.clone(), 100);
    let querylog_sender = querylog_writer.sender();
    let metrics = sito_stats::MetricsRegistry::new("1.2.1", "test");
    let auth_mgr = Arc::new(crate::auth::AuthManager::new());
    // Filtering is disabled in the mock context: `Config::default()` has no
    // sources, and an enabled-with-zero-sources engine now fails closed.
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
    let runtime = Arc::new(
        sito_runtime::RuntimeState::new(config_arc.clone(), clients.clone(), rewrites.clone())
            .with_cache(cache.clone()),
    );
    runtime.bootstrap_components(
        Some(filter.snapshot()),
        filter.group_snapshots(),
        sito_runtime::DnssecPolicy::from_config(&config_arc.load().dns.dnssec),
        sito_runtime::TransportPolicy::from(&**config_arc.load()),
    );
    let runtime_lists = Arc::new(sito_clients::RuntimeLists::from_arcs(
        Arc::new(
            sito_clients::ParentalRegistry::try_bundled()
                .expect("bundled parental lists must load"),
        ),
        Arc::new(sito_clients::ServiceRegistry::try_bundled().expect("bundled services must load")),
    ));

    // Handler tests exercise the API, not the DNS startup transaction; publish
    // the ready state that a successfully started server would publish.
    let readiness = crate::readiness::ReadinessState::default();
    readiness.set_listeners_ready();
    readiness.set_tls_ready();

    ServerContext {
        config: config_arc,
        runtime,
        runtime_lists,
        config_path: temp_dir.join("config.toml"),
        auth_mgr,
        stats_db,
        idempotency,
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
        readiness: Arc::new(readiness),
        cert_validity_cache: Arc::new(sito_transport::CertificateValidityCache::new()),
        acme_challenges: None,
        dns_starter: None,
    }
}

/// Creates a unique temporary directory for a test.
pub fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}_{}", rand::random::<u64>()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}
