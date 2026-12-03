//! Shared acceptance-test `ServerContext` builder.
//!
//! M5/M6/M8/M10 used to carry four near-identical 50-field `ServerContext`
//! literals. The builder owns the literal once; each suite only selects the
//! documented options it varied (filtering, auth, setup state, readiness,
//! idempotency, stats writer, metrics, embedded UI and HA handles).

use arc_swap::ArcSwap;
use sito_api::auth::{AuthManager, Role};
use sito_api::state::ServerContext;
use sito_cache::DnsCache;
use sito_core::config::Config;
use sito_filter::HostsFilterEngine;
use sito_stats::{MetricsRegistry, QueryLogWriter, StatsDb};
use sito_upstream::UpstreamManager;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How the builder seeds the bootstrap administrator.
#[derive(Clone, Debug, Default)]
pub enum TestAuthMode {
    /// Keep the memory-only `admin` account with its bootstrap password.
    #[default]
    BootstrapAdmin,
    /// Rotate the bootstrap administrator to this password so the first-boot
    /// gate does not close the configured-deployment paths under test.
    Password(String),
}

/// A built acceptance-test context plus the handles the suites need to keep
/// alive or inspect.
pub struct TestContext {
    pub ctx: ServerContext,
    pub temp_dir: PathBuf,
    pub config_path: PathBuf,
    pub querylog_writer: QueryLogWriter,
    /// Admin bearer token when [`TestContextBuilder::admin_token`] was used.
    pub admin_token: Option<String>,
    /// Whether the caller marked this as an embedded-UI context.
    pub embedded_ui: bool,
}

/// Builder for the shared acceptance-test context.
pub struct TestContextBuilder {
    temp_dir: PathBuf,
    config: Option<Config>,
    auth_mode: TestAuthMode,
    setup_pending: bool,
    idempotency: bool,
    readiness_ready: bool,
    filter_observer: bool,
    stats_writer_capacity: usize,
    metrics_version: String,
    metrics_commit: String,
    embed_ui: bool,
    admin_token: bool,
    #[cfg(feature = "ha")]
    master_coordinator: Option<sito_ha::MasterCoordinator>,
    #[cfg(feature = "ha")]
    slave_tracker: Option<sito_ha::SlaveStatusTracker>,
    #[cfg(feature = "ha")]
    resync_sender: Option<tokio::sync::mpsc::Sender<()>>,
}

impl TestContextBuilder {
    /// Builds in an existing temporary directory and creates it when missing.
    pub fn new(temp_dir: impl Into<PathBuf>) -> Self {
        Self {
            temp_dir: temp_dir.into(),
            config: None,
            auth_mode: TestAuthMode::BootstrapAdmin,
            setup_pending: false,
            idempotency: false,
            readiness_ready: false,
            filter_observer: false,
            stats_writer_capacity: 100,
            metrics_version: "0.1.0".to_string(),
            metrics_commit: "test-commit".to_string(),
            embed_ui: false,
            admin_token: false,
            #[cfg(feature = "ha")]
            master_coordinator: None,
            #[cfg(feature = "ha")]
            slave_tracker: None,
            #[cfg(feature = "ha")]
            resync_sender: None,
        }
    }

    /// Builds in a fresh unique directory named `sito_<label>_<random>`.
    pub fn unique(label: &str) -> Self {
        let temp_dir = std::env::temp_dir().join(format!("sito_{label}_{}", rand::random::<u64>()));
        Self::new(temp_dir)
    }

    /// Replaces the default configuration. The builder still forces
    /// `server.data_dir` to its temporary directory.
    #[must_use]
    pub fn config(mut self, config: Config) -> Self {
        self.config = Some(config);
        self
    }

    /// Mutates the configuration before it is persisted.
    #[must_use]
    pub fn configure(mut self, mutate: impl FnOnce(&mut Config)) -> Self {
        let mut config = self.config.take().unwrap_or_default();
        mutate(&mut config);
        self.config = Some(config);
        self
    }

    #[must_use]
    pub fn auth_mode(mut self, mode: TestAuthMode) -> Self {
        self.auth_mode = mode;
        self
    }

    #[must_use]
    pub fn setup_pending(mut self, pending: bool) -> Self {
        self.setup_pending = pending;
        self
    }

    #[must_use]
    pub fn idempotency(mut self, enabled: bool) -> Self {
        self.idempotency = enabled;
        self
    }

    #[must_use]
    pub fn readiness_ready(mut self, ready: bool) -> Self {
        self.readiness_ready = ready;
        self
    }

    #[must_use]
    pub fn filter_observer(mut self, enabled: bool) -> Self {
        self.filter_observer = enabled;
        self
    }

    #[must_use]
    pub fn stats_writer_capacity(mut self, capacity: usize) -> Self {
        self.stats_writer_capacity = capacity;
        self
    }

    #[must_use]
    pub fn metrics(mut self, version: impl Into<String>, commit: impl Into<String>) -> Self {
        self.metrics_version = version.into();
        self.metrics_commit = commit.into();
        self
    }

    /// Marks the context as an embedded-UI acceptance context. The routes
    /// themselves are selected at compile time by `sito-api/embed-ui`.
    #[must_use]
    pub fn embed_ui(mut self) -> Self {
        self.embed_ui = true;
        self
    }

    /// Creates an Admin bearer token after the auth mode is applied.
    #[must_use]
    pub fn admin_token(mut self) -> Self {
        self.admin_token = true;
        self
    }

    #[cfg(feature = "ha")]
    #[must_use]
    pub fn master_coordinator(mut self, coordinator: sito_ha::MasterCoordinator) -> Self {
        self.master_coordinator = Some(coordinator);
        self
    }

    #[cfg(feature = "ha")]
    #[must_use]
    pub fn slave_tracker(mut self, tracker: sito_ha::SlaveStatusTracker) -> Self {
        self.slave_tracker = Some(tracker);
        self
    }

    #[cfg(feature = "ha")]
    #[must_use]
    pub fn resync_sender(mut self, sender: tokio::sync::mpsc::Sender<()>) -> Self {
        self.resync_sender = Some(sender);
        self
    }

    pub async fn build(self) -> TestContext {
        tokio::fs::create_dir_all(&self.temp_dir)
            .await
            .expect("create the acceptance-test directory");

        let mut config = self.config.unwrap_or_default();
        config.server.data_dir = self.temp_dir.clone();
        let config_path = self.temp_dir.join("config.toml");
        let config_toml = toml::to_string_pretty(&config).expect("serialize the test config");
        tokio::fs::write(&config_path, &config_toml)
            .await
            .expect("write the test config");

        let config_arc = Arc::new(ArcSwap::new(Arc::new(config.clone())));
        let cache = Arc::new(DnsCache::new(config.dns.cache.clone()));
        let metrics = MetricsRegistry::new(&self.metrics_version, &self.metrics_commit);
        let filter = if self.filter_observer {
            Arc::new(
                HostsFilterEngine::init_with_observer(
                    config.filtering.clone(),
                    self.temp_dir.clone(),
                    Some(metrics.compile_observer()),
                )
                .await,
            )
        } else {
            Arc::new(HostsFilterEngine::init(config.filtering.clone(), self.temp_dir.clone()).await)
        };
        let bootstrap = sito_upstream::BootstrapResolver::new(
            vec!["127.0.0.1".parse().expect("loopback IP")],
            Duration::from_secs(1),
        );
        let upstream = Arc::new(
            UpstreamManager::from_config(&config.upstream, &bootstrap)
                .await
                .expect("build the test upstream manager"),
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

        let auth_mgr = Arc::new(AuthManager::new());
        if let TestAuthMode::Password(password) = &self.auth_mode {
            auth_mgr.update_user_password("admin", password).await;
        }
        let admin_token = if self.admin_token {
            let (_meta, token) = auth_mgr
                .create_token("admin", Role::Admin, None)
                .await
                .expect("create the acceptance-test admin token");
            Some(token.token)
        } else {
            None
        };

        let stats_db = StatsDb::open(self.temp_dir.join("test_stats.db"))
            .await
            .expect("open the acceptance-test stats database");
        let querylog_writer = QueryLogWriter::spawn(stats_db.clone(), self.stats_writer_capacity);
        let querylog_sender = querylog_writer.sender();

        let idempotency = if self.idempotency {
            sito_api::idempotency::IdempotencyStore::open(self.temp_dir.join("idempotency.db"))
                .await
                .expect("open the acceptance-test idempotency store")
        } else {
            sito_api::idempotency::IdempotencyStore::disabled()
        };

        let readiness = sito_api::readiness::ReadinessState::default();
        if self.readiness_ready {
            readiness.set_listeners_ready();
            readiness.set_tls_ready();
        }

        let ctx = ServerContext {
            config: config_arc,
            runtime,
            runtime_lists,
            config_path: config_path.clone(),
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
            start_time: Instant::now(),
            restore_tokens: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            apply_lock: Arc::new(tokio::sync::Mutex::new(())),
            ha_write_gate: Arc::new(sito_api::state::HaWriteGate::new()),
            promotion_status: Default::default(),
            master_coordinator: {
                #[cfg(feature = "ha")]
                {
                    self.master_coordinator
                }
                #[cfg(not(feature = "ha"))]
                {
                    None
                }
            },
            promoted_master_coordinator: std::sync::Arc::new(std::sync::Mutex::new(None)),
            slave_tracker: {
                #[cfg(feature = "ha")]
                {
                    self.slave_tracker
                }
                #[cfg(not(feature = "ha"))]
                {
                    None
                }
            },
            resync_sender: {
                #[cfg(feature = "ha")]
                {
                    self.resync_sender
                }
                #[cfg(not(feature = "ha"))]
                {
                    None
                }
            },
            setup_pending: Arc::new(std::sync::atomic::AtomicBool::new(self.setup_pending)),
            readiness: Arc::new(readiness),
            cert_validity_cache: Arc::new(sito_transport::CertificateValidityCache::new()),
            acme_challenges: None,
            dns_starter: None,
        };

        TestContext {
            ctx,
            temp_dir: self.temp_dir,
            config_path,
            querylog_writer,
            admin_token,
            embedded_ui: self.embed_ui,
        }
    }
}
