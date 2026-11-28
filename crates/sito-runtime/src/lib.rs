//! `sito-runtime`
//!
//! Coherent view of the configuration state that can change at runtime.
//!
//! Every hot-reloadable component that a DNS query reads is part of one
//! immutable [`RuntimeSnapshot`] behind a single `ArcSwap`:
//!
//! * the configuration, client registry and rewrite table;
//! * the compiled filter snapshot (and per-client-group snapshots);
//! * the DNSSEC policy together with the prepared validator;
//! * the cache policy and the transport/listener policy.
//!
//! Writers stage every component first, then call [`RuntimeState::apply`],
//! which validates the candidate, advances the single cache generation and
//! publishes the new snapshot with one `ArcSwap::store`. A failed stage
//! publishes nothing, so queries observe either the complete old generation or
//! the complete new one — never a mixture. The generation counter is owned by
//! `sito-cache` ([`sito_cache::PolicyEpoch`]); the runtime re-exports it as
//! [`RuntimeGeneration`] so there is exactly one epoch in the process.
//! Filter-only refreshes ([`RuntimeState::publish_filter`]) do not advance it:
//! the DNSSEC policy did not change, and a refresh must not invalidate a
//! config generation that a staged apply is checking.
//!
//! The legacy component handles (`config_handle`, `clients_handle`,
//! `rewrites_handle`) are mirrors for the admin UI and HA worker. The DNS query
//! path reads the snapshot, never the mirrors.

use arc_swap::ArcSwap;
use sito_cache::{DnsCache, PolicyEpoch};
use sito_clients::{ClientRegistry, ClientsConfig};
use sito_core::config::{CacheConfig, Config, DnsConfig, DnssecConfig};
use sito_core::error::{ConfigError, UpstreamError};
use sito_dnssec::DnssecValidator;
use sito_filter::{FilterSnapshot, GroupRuleSet, GroupSnapshots};
use sito_rewrites::{RewriteTable, RewritesConfig};
use sito_transport::TlsError;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Stable key for a per-client upstream scope.
///
/// The server builds its scoped-upstream map with this key and the DNS query
/// path looks it up with the same function. It includes every inherited
/// `[upstream]` setting that affects manager construction, not just the server
/// list: a reload that only changes the bootstrap, timeout, strategy, pool size
/// or `allow_private_targets` must not keep the stale manager (and its old SSRF
/// policy) alive. The resolved weight list is part of the key too: two clients
/// may share a server list but configure different weights, and inherited
/// weights change when the global list changes.
///
/// Keeping this in one place is deliberate. The builder and the query path
/// previously formatted keys independently, so the production map was keyed by
/// a fingerprint while lookups used a plain `servers.join(",")`; every scoped
/// client silently fell back to the global upstreams.
#[must_use]
pub fn scoped_upstream_key(config: &Config, servers: &[String], weights: &[u32]) -> String {
    let up = &config.upstream;
    format!(
        "{}|weights={:?}|bootstrap={:?}|timeout_ms={}|strategy={:?}|pool_size={}|allow_private_targets={}",
        servers.join(","),
        weights,
        up.bootstrap,
        up.timeout_ms,
        up.strategy,
        up.pool_size,
        up.allow_private_targets
    )
}

/// Monotonic generation of one runtime configuration.
///
/// This is the cache's [`PolicyEpoch`] under its runtime name: there is one
/// counter, so a query cannot capture a runtime generation from one apply and
/// a cache epoch from another. Config applies advance it; filter-only
/// refreshes do not.
pub type RuntimeGeneration = PolicyEpoch;

/// DNSSEC policy plus the prepared validator that enforces it.
///
/// The validator is built during staging and carried by the snapshot, so a
/// query that reads the policy also reads the exact validator that belongs to
/// it. `config` is retained for callers that compare policies (mode, anchors,
/// NTAs) and for cache re-key decisions.
#[derive(Clone)]
pub struct DnssecPolicy {
    pub config: DnssecConfig,
    pub validator: Arc<DnssecValidator>,
}

impl DnssecPolicy {
    /// Builds a validator for `config` without a shared chain cache.
    #[must_use]
    pub fn from_config(config: &DnssecConfig) -> Self {
        Self {
            config: config.clone(),
            validator: Arc::new(DnssecValidator::from_config(config)),
        }
    }

    /// Uses an already-built validator (for example one sharing the chain
    /// cache across hot reloads).
    #[must_use]
    pub fn from_validator(config: &DnssecConfig, validator: Arc<DnssecValidator>) -> Self {
        Self {
            config: config.clone(),
            validator,
        }
    }

    /// DNSSEC mode currently enforced by the validator.
    #[must_use]
    pub fn mode(&self) -> sito_dnssec::DnssecMode {
        self.validator.mode
    }
}

impl std::fmt::Debug for DnssecPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnssecPolicy")
            .field("config", &self.config)
            .field("mode", &self.mode())
            .finish_non_exhaustive()
    }
}

/// Listener and admission settings a published generation was built for.
///
/// The listeners are owned by the server binary, but the policy they were
/// derived from travels with the runtime generation so the admin API, the
/// watcher and HA can compare what the running generation expects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPolicy {
    pub bind: Vec<std::net::IpAddr>,
    pub dns_port: u16,
    pub dot_port: u16,
    pub doh_port: u16,
    pub doq_port: u16,
    pub doh3_port: u16,
    pub max_tcp_connections: usize,
    pub rate_limit_per_ip: u32,
    pub tls: Option<sito_core::config::TlsConfig>,
}

impl From<&DnsConfig> for TransportPolicy {
    fn from(dns: &DnsConfig) -> Self {
        Self {
            bind: dns.bind.clone(),
            dns_port: dns.port,
            dot_port: dns.dot_port,
            doh_port: dns.doh_port,
            doq_port: dns.doq_port,
            doh3_port: dns.doh3_port,
            max_tcp_connections: dns.max_tcp_connections,
            rate_limit_per_ip: dns.rate_limit_per_ip,
            tls: dns.tls.clone(),
        }
    }
}

impl From<&Config> for TransportPolicy {
    fn from(config: &Config) -> Self {
        Self::from(&config.dns)
    }
}

/// Whether a cache-policy change is a TTL-only (warm-entry) change.
///
/// `true` only when at least one TTL/resize field changed and the fields that
/// alter cache semantics rather than clamping (`enabled`, `prefetch`) did not.
/// The caller must additionally require that the filter and DNSSEC policy are
/// unchanged before taking the warm path; those changes still invalidate every
/// old entry through the policy/filter epochs.
fn cache_apply_is_warm(current: &CacheConfig, next: &CacheConfig) -> bool {
    let ttl_or_size_changed = current.min_ttl != next.min_ttl
        || current.max_ttl != next.max_ttl
        || current.negative_ttl_max != next.negative_ttl_max
        || current.serve_stale_hours != next.serve_stale_hours
        || current.size_mb != next.size_mb;
    ttl_or_size_changed && current.enabled == next.enabled && current.prefetch == next.prefetch
}

/// Everything a successful apply publishes together.
#[derive(Clone)]
pub struct ApplyPlan {
    pub config: Config,
    pub clients: ClientsConfig,
    pub rewrites: RewritesConfig,
    /// Compiled filter snapshot. Required when `filtering.enabled`.
    pub filter: Option<Arc<FilterSnapshot>>,
    /// Per-client-group compiled snapshots published with the global one.
    pub group_filters: Arc<GroupSnapshots>,
    pub dnssec_policy: DnssecPolicy,
    pub cache_policy: CacheConfig,
    pub transport_policy: TransportPolicy,
}

impl std::fmt::Debug for ApplyPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplyPlan")
            .field("config", &self.config)
            .field("filter", &self.filter.as_ref().map(|f| f.rule_count))
            .field("group_filters", &self.group_filters.len())
            .field("dnssec_policy", &self.dnssec_policy)
            .field("cache_policy", &self.cache_policy)
            .field("transport_policy", &self.transport_policy)
            .finish_non_exhaustive()
    }
}

/// Error returned by [`RuntimeState::apply`].
///
/// HA publication is intentionally absent: D8 says a valid local apply is not
/// rolled back when replication fails. An oversized bundle is detected only
/// after the local apply and persist; the apply path then rolls the runtime and
/// the persisted document back to the previous configuration (D8) and reports a
/// normal `ProblemDetails`, so it never reaches this enum.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error(transparent)]
    Validation(#[from] ConfigError),
    #[error(transparent)]
    Filter(#[from] sito_filter::FilterError),
    #[error(transparent)]
    Upstream(#[from] UpstreamError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("apply hook failed: {0}")]
    Internal(String),
    #[error(
        "runtime generation conflict: expected {expected}, current {actual}; the plan was staged \
         against a generation that is no longer active"
    )]
    GenerationConflict {
        expected: RuntimeGeneration,
        actual: RuntimeGeneration,
    },
}

/// Immutable, internally consistent set of runtime components.
#[derive(Clone)]
pub struct RuntimeSnapshot {
    /// Generation that produced every component below.
    pub generation: RuntimeGeneration,
    pub config: Arc<Config>,
    pub clients: Arc<ClientRegistry>,
    pub rewrites: Arc<RewriteTable>,
    /// Global compiled filter rules. `None` means filtering is disabled for
    /// this generation.
    pub filter: Option<Arc<FilterSnapshot>>,
    /// Filter generation. Advances on every filter-only refresh and on an
    /// apply that changes the filter/group snapshots; cache entries carry it
    /// so an in-flight query with old rules cannot repopulate the cache.
    pub filter_epoch: u64,
    /// Per-client-group compiled rules, evaluated with the same generation.
    pub group_filters: Arc<GroupSnapshots>,
    /// DNSSEC policy and the validator prepared for it.
    pub dnssec_policy: DnssecPolicy,
    /// Cache policy the generation was published with.
    pub cache_policy: CacheConfig,
    /// Listener/admission policy the generation was published with.
    pub transport_policy: TransportPolicy,
}

/// Shared holder publishing [`RuntimeSnapshot`] values atomically.
pub struct RuntimeState {
    snapshot: ArcSwap<RuntimeSnapshot>,
    /// The single generation counter. Every apply that can change a validation
    /// or filtering decision — filter/DNSSEC changes and non-TTL cache-policy
    /// changes — advances it, and the cache filters entries and in-flight
    /// inserts by it. A TTL-only cache apply and a filter-only refresh leave it
    /// unchanged; their entries stay warm (the TTL apply re-clamps them lazily).
    cache: Arc<DnsCache>,
    /// Monotonic filter generation, independent of the config/DNSSEC
    /// generation so a filter-only refresh cannot invalidate a staged apply's
    /// generation check.
    filter_epoch: AtomicU64,
    /// Mirrors for the admin UI and HA worker; the query path reads `snapshot`.
    config: Arc<ArcSwap<Config>>,
    clients: Arc<ArcSwap<ClientRegistry>>,
    rewrites: Arc<ArcSwap<RewriteTable>>,
    write_lock: Mutex<()>,
    /// Serializes whole config applies (validation → before-publish commit →
    /// cache re-key → store). A sync `std::sync::Mutex` cannot be held across
    /// the await of a listener/hook commit, so this async mutex owns the
    /// critical section; the snapshot itself still uses `write_lock`.
    apply_mutex: Arc<tokio::sync::Mutex<()>>,
    apply_count: AtomicU64,
    /// Test-only hook invoked immediately before the single `store`, after the
    /// plan is fully staged. Lets the torn-read test hold the writer at the
    /// only point where a reader could observe a partially applied state.
    #[cfg(test)]
    before_publish: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for RuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeState")
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl RuntimeState {
    /// Creates the state from the existing handles, taking an initial snapshot.
    ///
    /// The initial cache policy comes from the config; call [`Self::with_cache`]
    /// before serving queries so the runtime and the DNS cache share one
    /// generation counter.
    #[must_use]
    pub fn new(
        config: Arc<ArcSwap<Config>>,
        clients: Arc<ArcSwap<ClientRegistry>>,
        rewrites: Arc<ArcSwap<RewriteTable>>,
    ) -> Self {
        let config_snapshot = config.load_full();
        let cache = Arc::new(DnsCache::new(config_snapshot.dns.cache.clone()));
        let transport_policy = TransportPolicy::from(&*config_snapshot);
        let snapshot = RuntimeSnapshot {
            generation: cache.policy_epoch(),
            config: config_snapshot.clone(),
            clients: clients.load_full(),
            rewrites: rewrites.load_full(),
            filter: None,
            filter_epoch: 1,
            group_filters: Arc::new(GroupSnapshots::default()),
            dnssec_policy: DnssecPolicy::from_config(&config_snapshot.dns.dnssec),
            cache_policy: config_snapshot.dns.cache.clone(),
            transport_policy,
        };
        Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            cache,
            filter_epoch: AtomicU64::new(1),
            config,
            clients,
            rewrites,
            write_lock: Mutex::new(()),
            apply_mutex: Arc::new(tokio::sync::Mutex::new(())),
            apply_count: AtomicU64::new(0),
            #[cfg(test)]
            before_publish: Mutex::new(None),
        }
    }

    /// Shares the process cache so the runtime generation and the cache epoch
    /// are the same counter.
    ///
    /// Call this during construction, before any `apply` or `publish_filter`:
    /// it seeds the runtime from the cache and writes the `max` back. Rebasing
    /// an already-advanced runtime onto a cache shared with a live runtime
    /// would raise that cache's epoch and invalidate its entries without a
    /// matching snapshot.
    #[must_use]
    pub fn with_cache(self, cache: Arc<DnsCache>) -> Self {
        let generation = cache.policy_epoch();
        let current = self.snapshot.load_full();
        // A runtime that already advanced must not be rebased onto a
        // lower-epoch cache; keep the shared cache at least as new.
        let filter_epoch = cache
            .filter_epoch()
            .max(self.filter_epoch.load(Ordering::Acquire));
        cache.set_filter_epoch(filter_epoch);
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            generation,
            filter_epoch,
            ..(*current).clone()
        }));
        Self {
            cache,
            filter_epoch: AtomicU64::new(filter_epoch),
            ..self
        }
    }

    /// Installs the components that are created outside the config apply path
    /// during startup (filter engine, DNSSEC validator, listener policy).
    ///
    /// This does not advance the generation: it is bootstrap, not an apply.
    pub fn bootstrap_components(
        &self,
        filter: Option<Arc<FilterSnapshot>>,
        group_filters: Arc<GroupSnapshots>,
        dnssec_policy: DnssecPolicy,
        transport_policy: TransportPolicy,
    ) {
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        // Bootstrap is startup-only: it must not invalidate a live cache that
        // may be shared with another pipeline/runtime. Keep the counter
        // monotonic instead of bumping it.
        let filter_epoch = self
            .filter_epoch
            .load(Ordering::Acquire)
            .max(self.cache.filter_epoch())
            .max(current.filter_epoch);
        self.filter_epoch.store(filter_epoch, Ordering::Release);
        self.cache.set_filter_epoch(filter_epoch);
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            filter,
            filter_epoch,
            group_filters,
            dnssec_policy,
            transport_policy,
            ..(*current).clone()
        }));
    }

    /// Returns a coherent snapshot to use for the whole duration of a query.
    #[must_use]
    pub fn snapshot(&self) -> Arc<RuntimeSnapshot> {
        self.snapshot.load_full()
    }

    /// The generation a query or caller is currently observing.
    #[must_use]
    pub fn generation(&self) -> RuntimeGeneration {
        self.snapshot.load().generation
    }

    /// Number of successful [`Self::apply`] calls. Used by the parity tests
    /// that prove API, HA and watcher all execute the same publish function.
    #[must_use]
    pub fn apply_count(&self) -> u64 {
        self.apply_count.load(Ordering::Acquire)
    }

    /// The mutable config handle (used by code that only reads through `load`).
    #[must_use]
    pub fn config_handle(&self) -> &Arc<ArcSwap<Config>> {
        &self.config
    }

    /// The mutable client-registry handle.
    #[must_use]
    pub fn clients_handle(&self) -> &Arc<ArcSwap<ClientRegistry>> {
        &self.clients
    }

    /// The mutable rewrite-table handle.
    #[must_use]
    pub fn rewrites_handle(&self) -> &Arc<ArcSwap<RewriteTable>> {
        &self.rewrites
    }

    /// Validates, stages and publishes `plan` atomically.
    ///
    /// Nothing visible changes until every check passed: config validation,
    /// cache-policy validation, filter presence (when filtering is enabled),
    /// and the generation check (when the caller supplied one through
    /// [`Self::apply_expecting`]). A TTL-only cache-policy change publishes the
    /// new policy without advancing the generation and keeps warm entries
    /// (lazily re-clamped); any filter, DNSSEC or other cache-policy change
    /// advances the generation and invalidates old entries. A single
    /// `ArcSwap::store` publishes the new snapshot.
    pub async fn apply(&self, plan: ApplyPlan) -> Result<RuntimeGeneration, ApplyError> {
        self.apply_expecting(plan, None).await
    }

    /// Like [`Self::apply`] but rejects the plan when the config generation
    /// changed since the caller staged it.
    pub async fn apply_expecting(
        &self,
        plan: ApplyPlan,
        expected: Option<RuntimeGeneration>,
    ) -> Result<RuntimeGeneration, ApplyError> {
        self.apply_expecting_with(plan, expected, async { Ok(()) })
            .await
    }

    /// Staged apply with a commit hook.
    ///
    /// `before_publish` runs inside the apply critical section, after the
    /// generation check and before the cache re-key + snapshot store. It is the
    /// only place a component owned by a higher layer (listeners, scoped
    /// upstreams, the global upstream manager) may be swapped. Because every
    /// whole config apply takes `apply_mutex`, a generation conflict cannot be
    /// reported after `before_publish` has run: the check and the commit are one
    /// atomic step. `before_publish` must only mutate components that the new
    /// snapshot supersedes; a failure returns before any runtime publish.
    pub async fn apply_expecting_with<F>(
        &self,
        plan: ApplyPlan,
        expected: Option<RuntimeGeneration>,
        before_publish: F,
    ) -> Result<RuntimeGeneration, ApplyError>
    where
        F: std::future::Future<Output = Result<(), ApplyError>>,
    {
        // 1. Validate before taking the lock: a rejected plan must not delay
        //    readers and must not touch the cache.
        plan.config.validate_full()?;
        plan.cache_policy.validate()?;
        // The typed plan components must be exactly what the candidate config
        // serializes to; a direct caller cannot smuggle a registry/rewrite
        // table that disagrees with the published config.
        let typed_clients: ClientsConfig = match plan.config.clients.as_ref() {
            Some(value) => value.clone().try_into().map_err(|e| {
                ConfigError::validation("clients", format!("invalid [clients] configuration: {e}"))
            })?,
            None => ClientsConfig::default(),
        };
        if typed_clients != plan.clients {
            return Err(ApplyError::Validation(ConfigError::validation(
                "clients",
                "the staged client registry does not match plan.config.clients",
            )));
        }
        let typed_rewrites: RewritesConfig = match plan.config.rewrites.as_ref() {
            Some(value) => value.clone().try_into().map_err(|e| {
                ConfigError::validation(
                    "rewrites",
                    format!("invalid [rewrites] configuration: {e}"),
                )
            })?,
            None => RewritesConfig::default(),
        };
        if typed_rewrites != plan.rewrites {
            return Err(ApplyError::Validation(ConfigError::validation(
                "rewrites",
                "the staged rewrite table does not match plan.config.rewrites",
            )));
        }
        if plan.config.filtering.enabled && plan.filter.is_none() {
            return Err(ApplyError::Filter(
                sito_filter::FilterError::NoUsableRules {
                    details:
                        "a staged apply with filtering enabled requires a compiled filter snapshot"
                            .to_string(),
                },
            ));
        }

        // 2. Enter the whole-apply critical section. Every config apply — API,
        //    HA, watcher, restore — passes through here, so the generation
        //    check cannot be invalidated after it passes.
        let _apply_guard = self.apply_mutex.clone().lock_owned().await;
        let current = self.snapshot.load_full();
        if let Some(expected) = expected
            && expected != current.generation
        {
            return Err(ApplyError::GenerationConflict {
                expected,
                actual: current.generation,
            });
        }

        let registry = ClientRegistry::with_stores(
            plan.clients.clone(),
            current.clients.routeros_leases_store(),
            current.clients.unidentified_store(),
        );
        let rewrites = RewriteTable::new(plan.rewrites.clone());

        // 3. Commit the fallible higher-layer components. This is inside the
        //    same critical section as the generation check, so a conflict
        //    cannot be reported after this point.
        before_publish.await?;

        // 4. Re-key the cache after every fallible stage succeeded. Holding the
        //    apply mutex means no other apply can interleave and leave the live
        //    cache config different from the published snapshot.
        //
        //    A TTL-only change keeps warm entries: the cache publishes the new
        //    policy and TTL epoch atomically, entries stay servable, and each
        //    one is re-clamped lazily on its next access. Any filter, DNSSEC or
        //    non-TTL cache-policy change keeps the existing epoch-invalidation
        //    behaviour, so old validation/filter decisions cannot be served.
        // Compare compiled content, not `Arc` identity: a `Sync` apply always
        // rebuilds the snapshot even when `[filtering]` and the client groups
        // are unchanged, and that must not invalidate warm cache entries.
        let filter_changed = !filter_content_eq(current.filter.as_ref(), plan.filter.as_ref())
            || !group_filters_eq(&current.group_filters, &plan.group_filters);
        let dnssec_changed = current.dnssec_policy.config != plan.dnssec_policy.config;
        let warm_cache_apply = !filter_changed
            && !dnssec_changed
            && cache_apply_is_warm(&current.cache_policy, &plan.cache_policy);
        if warm_cache_apply {
            self.cache
                .update_config_for_ttl_apply(plan.cache_policy.clone())
                .await;
        } else {
            self.cache
                .update_config_for_generation(plan.cache_policy.clone())
                .await;
        }
        let generation = if warm_cache_apply {
            current.generation
        } else {
            self.cache.advance_policy_epoch()
        };
        let filter_epoch = if filter_changed {
            self.filter_epoch.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            current.filter_epoch
        };
        self.cache.set_filter_epoch(filter_epoch);

        // 5. One publish. Queries load either `current` or `next`.
        let next = RuntimeSnapshot {
            generation,
            filter_epoch,
            config: Arc::new(plan.config.clone()),
            clients: Arc::new(registry),
            rewrites: Arc::new(rewrites),
            filter: plan.filter,
            group_filters: plan.group_filters,
            dnssec_policy: plan.dnssec_policy,
            cache_policy: plan.cache_policy,
            transport_policy: plan.transport_policy,
        };
        #[cfg(test)]
        if let Some(hook) = sito_core::sync::lock_or_recover(&self.before_publish).clone() {
            hook();
        }
        self.snapshot.store(Arc::new(next.clone()));

        // 6. Mirror the handles used by the admin UI/HA worker. These stores
        //    are not read by the DNS query path; the coherent value is the
        //    snapshot above.
        self.config.store(next.config.clone());
        self.clients.store(next.clients.clone());
        self.rewrites.store(next.rewrites.clone());

        // Every previous entry belongs to an older generation and is already
        // unservable; reclaim it when the rule set or DNSSEC policy changed.
        // A warm TTL-only apply leaves both unchanged, so warm entries survive.
        if filter_changed || dnssec_changed {
            self.cache.flush();
        }

        self.apply_count.fetch_add(1, Ordering::AcqRel);
        Ok(generation)
    }

    /// Publishes a refreshed filter snapshot without changing the config.
    ///
    /// Filter-only publication does **not** advance [`Self::generation`] or the
    /// cache's DNSSEC epoch: the DNSSEC policy did not change, and a refresh
    /// must not invalidate a config generation that a staged apply is checking.
    /// The caller must pass the config generation the refresh was compiled for;
    /// a config apply that landed first makes the publish fail with
    /// [`ApplyError::GenerationConflict`] instead of overwriting the newer
    /// generation's filter with older rules.
    ///
    /// The engine's reload guard must be held across this call and the
    /// subsequent engine publish, so a config apply cannot stage a new filter in
    /// between.
    pub fn publish_filter(
        &self,
        filter: Option<Arc<FilterSnapshot>>,
        group_filters: Arc<GroupSnapshots>,
        expected: RuntimeGeneration,
    ) -> Result<RuntimeGeneration, ApplyError> {
        // A whole apply owns the critical section; a refresh must not publish a
        // filter while it is committing. The caller holds the filter engine
        // guard, so this is normally free rather than contended.
        let Ok(_apply_guard) = self.apply_mutex.try_lock() else {
            let actual = self.generation();
            return Err(ApplyError::GenerationConflict { expected, actual });
        };
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        if current.generation != expected {
            return Err(ApplyError::GenerationConflict {
                expected,
                actual: current.generation,
            });
        }
        let filter_epoch = self.filter_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        self.cache.set_filter_epoch(filter_epoch);
        let next = RuntimeSnapshot {
            filter,
            filter_epoch,
            group_filters,
            ..(*current).clone()
        };
        self.snapshot.store(Arc::new(next));
        // Entries are tagged with the old filter epoch and already unservable;
        // the flush only reclaims their memory. The DNSSEC epoch stays
        // unchanged.
        self.cache.flush();
        Ok(current.generation)
    }

    /// Publishes a new configuration while preserving the other components.
    ///
    /// Compatibility helper for startup/test code. Admin writes, the watcher
    /// and HA must use [`Self::apply`].
    pub fn set_config(&self, config: Config) {
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        let config = Arc::new(config);
        self.config.store(config.clone());
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            config,
            ..(*current).clone()
        }));
    }

    /// Publishes a new client registry while preserving the other components.
    pub fn set_clients(&self, clients: ClientRegistry) {
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        let clients = Arc::new(clients);
        self.clients.store(clients.clone());
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            clients,
            ..(*current).clone()
        }));
    }

    /// Publishes a new rewrite table while preserving the other components.
    pub fn set_rewrites(&self, rewrites: RewriteTable) {
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        let rewrites = Arc::new(rewrites);
        self.rewrites.store(rewrites.clone());
        self.snapshot.store(Arc::new(RuntimeSnapshot {
            rewrites,
            ..(*current).clone()
        }));
    }

    /// Replaces every component at once.
    ///
    /// Compatibility helper for test harnesses; production entry points use
    /// [`Self::apply`].
    pub fn replace(&self, mut snapshot: RuntimeSnapshot) {
        let _guard = self.lock();
        let current = self.snapshot.load_full();
        // Keep the filter epoch monotonic across test/harness snapshots so a
        // lower snapshot cannot resurrect entries from an old filter. A
        // snapshot that changes the filter/group content also advances the
        // epoch, because old entries were produced under different rules.
        let floor = snapshot
            .filter_epoch
            .max(self.filter_epoch.load(Ordering::Acquire))
            .max(self.cache.filter_epoch());
        let filter_changed = !filter_ptr_eq(current.filter.as_ref(), snapshot.filter.as_ref())
            || !Arc::ptr_eq(&current.group_filters, &snapshot.group_filters);
        let filter_epoch = if filter_changed { floor + 1 } else { floor };
        snapshot.filter_epoch = filter_epoch;
        self.filter_epoch.store(filter_epoch, Ordering::Release);
        self.cache.set_filter_epoch(filter_epoch);
        self.config.store(snapshot.config.clone());
        self.clients.store(snapshot.clients.clone());
        self.rewrites.store(snapshot.rewrites.clone());
        self.snapshot.store(Arc::new(snapshot));
    }

    #[cfg(test)]
    fn set_before_publish_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *sito_core::sync::lock_or_recover(&self.before_publish) = hook;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        sito_core::sync::lock_or_recover(&self.write_lock)
    }
}

fn filter_ptr_eq(a: Option<&Arc<FilterSnapshot>>, b: Option<&Arc<FilterSnapshot>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

/// Two compiled snapshots are semantically equal when they contain the same
/// rules and the same compile outcome.
///
/// A `Sync` apply recompiles even an unchanged `[filtering]` section into a new
/// `Arc`, so pointer identity alone would classify every config apply as a
/// filter change and needlessly invalidate the cache. Comparing the rules also
/// catches a list body that changed between refreshes: those produce different
/// rules and must still flush old-filter answers.
fn filter_snapshot_eq(a: &FilterSnapshot, b: &FilterSnapshot) -> bool {
    a.unavailable == b.unavailable
        && a.dropped_regex_patterns == b.dropped_regex_patterns
        && a.rule_count == b.rule_count
        && a.rules == b.rules
}

fn filter_content_eq(a: Option<&Arc<FilterSnapshot>>, b: Option<&Arc<FilterSnapshot>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b) || filter_snapshot_eq(a, b),
        _ => false,
    }
}

fn group_filters_eq(a: &GroupSnapshots, b: &GroupSnapshots) -> bool {
    a.len() == b.len()
        && a.iter().all(|(name, left)| {
            b.get(name)
                .is_some_and(|right| Arc::ptr_eq(left, right) || filter_snapshot_eq(left, right))
        })
}

/// Maps client-group policy onto the filter engine's per-group rule sets.
///
/// Shared by the server startup path and the staged apply so both compile the
/// same groups.
#[must_use]
pub fn group_rule_sets(clients: &ClientsConfig) -> Vec<GroupRuleSet> {
    let mut groups: Vec<GroupRuleSet> = clients
        .groups
        .iter()
        .filter(|(_, group)| !group.lists.is_empty() || !group.custom_rules.is_empty())
        .map(|(name, group)| GroupRuleSet {
            name: name.clone(),
            lists: group.lists.clone(),
            custom_rules: group.custom_rules.clone(),
        })
        .collect();
    groups.sort_by(|a, b| a.name.cmp(&b.name));
    groups
}

#[cfg(test)]
mod tests;
