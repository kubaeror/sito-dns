//! Single configuration apply/validate pipeline (WP-4.2).
//!
//! Every write path — the file watcher, `PUT /config`, `POST /config/reload`,
//! backup restore and the setup wizard — goes through [`apply_full_config`]:
//!
//! 1. deep validation of the whole candidate (typed sections plus every
//!    upstream target, including `per_domain[].servers`);
//! 2. apply to the live components (upstream manager, filter engine, clients,
//!    rewrites, cache, query log, runtime snapshot and — through
//!    [`ConfigApplyHooks`] — DNSSEC, per-client scoped upstreams, rate
//!    limiters, listener rebind and log level);
//! 3. roll the in-memory components back to the previous configuration when
//!    any step fails.
//!
//! [`apply_and_persist_config`] adds the persist step *after* a successful
//! apply and rolls back the in-memory apply when the write fails, so the file
//! and the runtime never diverge silently.

use crate::config_validation::validate_typed_sections;
use crate::config_writer::save_config_document_atomic;
use crate::error::ProblemDetails;
use crate::state::ServerContext;
use sito_core::config::Config;
use sito_filter::PreparedFilterSnapshot;
use sito_ha_types::PublishOutcome;
use sito_runtime::{ApplyError, ApplyPlan, DnssecPolicy, RuntimeGeneration, TransportPolicy};
use sito_upstream::{BootstrapResolver, PreparedUpstream};
use std::any::Any;
use std::sync::Arc;

/// Future returned by the apply hooks (boxed so the trait stays object-safe
/// without an extra macro dependency in the server binary).
pub type ApplyFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ApplyError>> + Send + 'a>>;

/// Future returned by [`ConfigApplyHooks::prepare`].
pub type PrepareFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<PreparedHooks, ApplyError>> + Send + 'a>,
>;

/// Hook-owned components prepared for a staged apply but not yet live.
///
/// `commit` is opaque to `sito-api` so the server binary can carry DNSSEC,
/// per-client upstream, rate-limiter and listener state without the API crate
/// depending on every transport type. It is typed as `Any` only for
/// downcasting in the single implementation; it is never inspected here.
pub struct PreparedHooks {
    /// DNSSEC policy and validator the plan publishes.
    pub dnssec_policy: DnssecPolicy,
    /// Opaque, fully prepared commit payload.
    pub commit: Box<dyn Any + Send + Sync>,
}

impl std::fmt::Debug for PreparedHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedHooks")
            .field("dnssec_policy", &self.dnssec_policy)
            .finish_non_exhaustive()
    }
}

/// Components owned by the server binary rather than [`ServerContext`]
/// (DNSSEC validator, per-client scoped upstreams, rate limiters, DNS listener
/// rebind, log level). Implemented in `crates/sito/src/server.rs` and shared
/// with the API through an axum `Extension`.
///
/// `prepare` must not change any live component; `commit` installs the
/// prepared state and is the only fallible step that may still reject the
/// apply (for example a listener cannot rebind). Neither method publishes the
/// runtime snapshot: [`sito_runtime::RuntimeState::apply`] is the only writer.
pub trait ConfigApplyHooks: Send + Sync {
    /// Prepares the hook-owned components for `cfg`/`clients` without
    /// publishing them.
    fn prepare<'a>(
        &'a self,
        cfg: &'a Config,
        clients: &'a sito_clients::ClientsConfig,
    ) -> PrepareFuture<'a>;

    /// Installs the prepared components. Called only after every other stage
    /// succeeded and before the runtime snapshot is published.
    fn commit(&self, prepared: PreparedHooks) -> ApplyFuture<'_>;
}

/// Router extension carrying the optional apply hooks. `None` in unit tests
/// and embedders that do not own the extra components.
#[derive(Clone, Default)]
pub struct ApplyHooks(pub Option<Arc<dyn ConfigApplyHooks>>);

impl ApplyHooks {
    #[must_use]
    pub fn new(hooks: Arc<dyn ConfigApplyHooks>) -> Self {
        Self(Some(hooks))
    }

    #[must_use]
    pub fn as_dyn(&self) -> Option<&dyn ConfigApplyHooks> {
        self.0.as_deref()
    }
}

/// Whether the filter engine is reloaded synchronously or the (network)
/// blocklist fetch is queued for a background refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterApply {
    /// Fetch/compile blocklists before returning (API writes, watcher).
    Sync,
    /// Apply everything else and let the caller queue the list fetch. Valid
    /// only when `[filtering]` is unchanged (clients, upstreams, rewrites...).
    Deferred,
}

/// Chooses the filter mode for an apply based on whether `[filtering]` changed.
///
/// A deferred apply reuses the already-loaded rule snapshot, so it is only
/// valid when the filtering configuration is unchanged. Any filtering change
/// (including a list toggle or custom rule edit) must fetch/compile
/// synchronously instead of silently keeping stale rules.
#[must_use]
pub fn filter_apply_for(previous: &Config, candidate: &Config) -> FilterApply {
    if previous.filtering == candidate.filtering {
        FilterApply::Deferred
    } else {
        FilterApply::Sync
    }
}

/// Result of a successful apply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedReport {
    /// Settings that changed but are only read at process start.
    pub restart_required: Vec<String>,
    /// HA publication result on a master, or `None` for non-HA nodes.
    pub ha_publish: Option<HaPublishReport>,
}

/// Client-visible summary of an HA publication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaPublishReport {
    /// `queued`, `connected_no_delivery`, `no_slaves` or `failed`.
    ///
    /// `queued` means the bundle was persisted and at least one slave was
    /// directly enqueued or coalesced; `connected_no_delivery` means slaves are
    /// connected but every channel was closed, so nothing was queued. Neither
    /// is delivery proof: delivery is confirmed by the slave ACK.
    pub status: String,
    /// Failure detail, never containing secret material.
    pub error: Option<String>,
    /// RFC3339 timestamp of the first scheduled retry.
    pub retry_at: Option<String>,
    /// Connected slaves observed during the publish (including closed channels).
    pub slaves_connected: Option<usize>,
    /// Slaves with a direct channel enqueue.
    pub slaves_queued: Option<usize>,
    /// Slaves scheduled for coalesced/deferred delivery.
    pub slaves_coalesced: Option<usize>,
}

impl HaPublishReport {
    #[must_use]
    pub fn from_outcome(outcome: PublishOutcome) -> Self {
        match outcome {
            PublishOutcome::Published {
                slaves_connected,
                slaves_queued,
                slaves_coalesced,
                ..
            } => Self {
                // "queued" only when something was actually enqueued. A
                // connected-but-closed peer is `connected_no_delivery`, not a
                // delivery claim and not `no_slaves`.
                status: if slaves_queued + slaves_coalesced > 0 {
                    "queued".to_string()
                } else {
                    "connected_no_delivery".to_string()
                },
                error: None,
                retry_at: None,
                slaves_connected: Some(slaves_connected),
                slaves_queued: Some(slaves_queued),
                slaves_coalesced: Some(slaves_coalesced),
            },
            PublishOutcome::NoSlaves => Self {
                status: "no_slaves".to_string(),
                error: None,
                retry_at: None,
                slaves_connected: Some(0),
                slaves_queued: Some(0),
                slaves_coalesced: Some(0),
            },
            // Callers normally treat this as an apply error before building a
            // report; keep a faithful representation for completeness.
            PublishOutcome::TooLarge { bytes, limit } => Self {
                status: "failed".to_string(),
                error: Some(format!(
                    "configuration bundle is {bytes} bytes, above the {limit}-byte replication limit"
                )),
                retry_at: None,
                slaves_connected: None,
                slaves_queued: None,
                slaves_coalesced: None,
            },
        }
    }

    /// Builds a failed report with the historical one-second retry estimate.
    ///
    /// Compatibility wrapper for external callers; use
    /// [`Self::failed_with_retry`] when the caller knows the delay of the retry
    /// loop that was actually scheduled.
    #[must_use]
    pub fn failed(error: impl Into<String>) -> Self {
        Self::failed_with_retry(error, Some(std::time::Duration::from_secs(1)))
    }

    /// Builds a failed report from the actual retry schedule.
    ///
    /// `retry_delay` is the delay before the first attempt of the retry loop
    /// that was actually started, or `None` when no new loop was scheduled
    /// (HA inactive, or an existing loop already owns the backoff schedule).
    /// Guessing a fixed one-second delay misleads operators when the next
    /// attempt is much later.
    #[must_use]
    pub fn failed_with_retry(
        error: impl Into<String>,
        retry_delay: Option<std::time::Duration>,
    ) -> Self {
        let retry_at = retry_delay.and_then(|delay| {
            let delta = chrono::TimeDelta::from_std(delay).ok()?;
            chrono::Utc::now()
                .checked_add_signed(delta)
                .map(|at| at.to_rfc3339())
        });
        Self {
            status: "failed".to_string(),
            error: Some(error.into()),
            retry_at,
            slaves_connected: None,
            slaves_queued: None,
            slaves_coalesced: None,
        }
    }

    /// Report for `/config/reload` when the document changes restart-only
    /// fields: the live runtime keeps the previous values and the new document
    /// is deliberately not published to HA slaves.
    #[must_use]
    pub fn not_published_for_restart_required(restart_required: &[String]) -> Self {
        Self {
            status: "not_published".to_string(),
            error: Some(format!(
                "restart_required: configuration changes restart-only fields ({}); the runtime keeps the previous values until a process restart and the document was not published to HA slaves",
                restart_required.join(", ")
            )),
            retry_at: None,
            slaves_connected: None,
            slaves_queued: None,
            slaves_coalesced: None,
        }
    }
}

/// Deep validation of a candidate configuration.
///
/// Beyond the typed sections this validates every upstream target
/// syntactically, so `servers = ["oops-typo"]` is rejected before any
/// component or file is touched.
pub fn validate_full_config(cfg: &Config) -> Result<(), ProblemDetails> {
    validate_full_config_sync(cfg)
        .map_err(|e| ProblemDetails::bad_request(format!("Configuration error: {e}")))
}

/// Synchronous core of [`validate_full_config`] for callers that cannot await
/// (archive pre-validation, `check-config`).
///
/// This is the single full validator pipeline: core v2 rules (including
/// unknown-key rejection and upstream targets) followed by the dependent-crate
/// typed sections.
pub fn validate_full_config_sync(cfg: &Config) -> Result<(), String> {
    cfg.validate_full().map_err(|e| e.to_string())?;
    validate_typed_sections(cfg).map_err(|e| e.to_string())
}

/// Validates a single upstream target: `host`, `ip[:port]`, `[v6][:port]` or a
/// `udp://`/`tls://`/`https://`/`quic://` URL.
///
/// Compatibility wrapper around the `sito-core` validator so existing API
/// callers keep their path while every entry point shares one implementation.
pub fn validate_upstream_target(target: &str) -> Result<(), String> {
    sito_core::config::validate_upstream_target(target)
}

/// Applies `candidate` to the live server, rolling back on failure.
///
/// Every apply path acquires [`ServerContext::apply_lock`], so an older
/// document that was already read from disk cannot overwrite the runtime after
/// a newer push acquired the lock first.
pub async fn apply_full_config(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    let _apply_guard = ctx.apply_lock.lock().await;
    apply_full_config_locked(ctx, candidate, filter_apply, hooks).await
}

/// Fully staged apply: every component was validated/prepared and no live
/// state has changed yet.
struct StagedApply {
    plan: ApplyPlan,
    prepared_filter: PreparedFilterSnapshot,
    prepared_upstream: PreparedUpstream,
    prepared_hooks: Option<PreparedHooks>,
    /// Generation observed before staging; `apply_expecting` rejects the plan
    /// if a concurrent writer published in between.
    expected: RuntimeGeneration,
}

/// Apply implementation that must be called with [`ServerContext::apply_lock`]
/// already held.
///
/// WP-1.4: nothing is published until every stage succeeded. The only
/// fallible commit step is the hook-owned listener rebind, which runs before
/// the runtime snapshot store; a failure there leaves the previous generation
/// (`ctx.runtime.snapshot()`) untouched.
pub(crate) async fn apply_full_config_locked(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    apply_full_config_locked_for_request(ctx, candidate, filter_apply, hooks, false).await
}

/// [`apply_full_config_locked`] variant that knows whether the originating
/// request carried an `Idempotency-Key`.
///
/// Only the `GenerationConflict` problem detail depends on it: an unkeyed
/// client must not be told that "its" key is terminal.
async fn apply_full_config_locked_for_request(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
    idempotency_keyed: bool,
) -> Result<AppliedReport, ProblemDetails> {
    validate_full_config(candidate)?;

    let previous = (**ctx.config.load()).clone();
    // Box both large stages so an admin handler's future stays small. The
    // staged plan owns the compiled filter and upstream generation; keeping it
    // in the caller's async state would balloon every handler future.
    let staged = Box::pin(stage_config(ctx, candidate, filter_apply, hooks)).await?;
    Box::pin(commit_staged(
        ctx,
        staged,
        hooks,
        previous,
        candidate,
        idempotency_keyed,
    ))
    .await
}

/// Commits a fully staged plan: hook-owned components, upstream generation,
/// then the single runtime snapshot publish.
async fn commit_staged(
    ctx: &ServerContext,
    staged: StagedApply,
    hooks: Option<&dyn ConfigApplyHooks>,
    previous: Config,
    candidate: &Config,
    idempotency_keyed: bool,
) -> Result<AppliedReport, ProblemDetails> {
    let StagedApply {
        plan,
        prepared_filter,
        prepared_upstream,
        prepared_hooks,
        expected,
    } = staged;
    let anonymize = plan.config.privacy.anonymize_querylog;

    // The generation check and every commit run inside
    // `RuntimeState::apply_expecting_with`'s critical section. A filter refresh
    // cannot advance the config generation, and another config apply cannot
    // interleave, so a conflict can no longer be reported after the listener
    // rebind or upstream publish.
    let before_publish = async {
        if let (Some(hooks), Some(prepared)) = (hooks, prepared_hooks) {
            // Listener rebind is the only fallible higher-layer step. It runs
            // first; DNSSEC/scoped-upstream installs after it are infallible.
            hooks.commit(prepared).await?;
        }
        // Upstream publication is infallible (all construction/validation was
        // staged).
        ctx.upstream.publish(prepared_upstream);
        Ok(())
    };
    let _generation = ctx
        .runtime
        .apply_expecting_with(plan, Some(expected), before_publish)
        .await
        .map_err(|error| problem_from_apply_for_request(error, idempotency_keyed))?;

    // Publish the filter to the engine for status/API/scheduled-refresh
    // bookkeeping. The query path already reads the snapshot published above,
    // so this cannot tear a query. The prepared guard is still held here, so a
    // refresh cannot publish an older filter in between.
    match ctx.filter.publish_prepared(prepared_filter) {
        Ok(rule_count) => ctx.metrics.set_filter_rules(rule_count),
        Err(e) => {
            tracing::error!(
                error = %e,
                "Applied runtime generation, but the filter engine rejected the staged snapshot"
            );
            ctx.metrics.set_filter_rules(ctx.filter.rule_count());
        }
    }
    ctx.querylog_sender.set_anonymize(anonymize);
    // The per-account API rate limit is deliberately hot-applied: the
    // extractor reads this atomic on every authenticated request.
    ctx.auth_mgr
        .set_api_rate_limit(candidate.get_auth_config().api_rate_limit_per_minute);
    // An apply that changes filter rules or the DNSSEC policy flushes the
    // response cache inside the runtime publish; refresh the footprint gauge
    // so it cannot keep reporting reclaimed entries.
    ctx.publish_cache_size();
    // P1-19: switching `stats.rollup_client_names` off must scrub names from
    // already-written rollups now, not only on the next restart.
    let previous_names = previous.get_stats_config().rollup_client_names;
    let current_names = candidate.get_stats_config().rollup_client_names;
    if previous_names != current_names
        && let Err(e) = ctx.stats_db.set_rollup_client_names(current_names).await
    {
        tracing::error!(
            error = %e,
            enabled = current_names,
            "Failed to re-apply stats.rollup_client_names to existing rollups; names may remain until a later scrub or restart"
        );
    }
    prune_stale_upstream_metrics(ctx, &previous, candidate);

    Ok(AppliedReport {
        restart_required: restart_required_fields(&previous, candidate),
        ha_publish: None,
    })
}

/// Drops health/RTT/error series for upstream names that disappeared in a
/// successful apply. The config is already live here, so these labels cannot
/// be produced again and would otherwise stay in the exposition forever.
///
/// A `[clients]` section that cannot be parsed is logged and pruning is
/// skipped: a malformed optional section could hide a name that is still live,
/// and keeping a stale series is safer than pruning a live one.
fn prune_stale_upstream_metrics(ctx: &ServerContext, previous: &Config, candidate: &Config) {
    let (Some(previous_names), Some(current_names)) = (
        active_upstream_names(previous),
        active_upstream_names(candidate),
    ) else {
        return;
    };
    for name in previous_names.difference(&current_names) {
        ctx.metrics.remove_upstream_health(name);
    }
}

/// Every configured upstream name that can still emit per-upstream series:
/// the global `[upstream.servers]` list, every `[upstream.per_domain[].servers]`
/// scope and every per-client scope (`[clients.entries[].upstreams]` for entries
/// that do not inherit the global list).
///
/// The names are unioned once instead of pruning scope by scope, so a label
/// that is still live through any other scope is never removed.
///
/// Returns `None` when the optional `[clients]` section cannot be parsed; the
/// caller then skips pruning rather than risk dropping a live label.
fn active_upstream_names(config: &Config) -> Option<std::collections::BTreeSet<String>> {
    let mut names: std::collections::BTreeSet<String> = config
        .upstream
        .servers
        .iter()
        .cloned()
        .chain(
            config
                .upstream
                .per_domain
                .iter()
                .flat_map(|rule| rule.servers.iter().cloned()),
        )
        .collect();

    if config.clients.is_none() {
        return Some(names);
    }
    let clients = match clients_from_config(config) {
        Ok(clients) => clients,
        Err(error) => {
            tracing::warn!(
                detail = %error.detail,
                "Skipping stale upstream metric pruning: the optional [clients] section could not be parsed"
            );
            return None;
        }
    };
    for entry in &clients.entries {
        // `use_global_upstreams = true` entries use the global list; any
        // `upstreams` they still carry are not built as a scope.
        if entry.use_global_upstreams {
            continue;
        }
        if let Some(upstreams) = &entry.upstreams {
            names.extend(upstreams.iter().cloned());
        }
    }
    Some(names)
}

/// Applies `candidate` and persists it only after the apply succeeded. A
/// persist failure rolls the in-memory apply back so file and runtime stay in
/// sync.
pub async fn apply_and_persist_config(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    let _apply_guard = ctx.lock_config_apply().await;
    // D11: an admin write that changes a restart-only field is a 409 and is
    // not persisted. Do this under the apply lock so the comparison cannot
    // race a concurrent apply.
    let previous = (**ctx.config.load()).clone();
    // Validate before the restart-only gate: a no-HA build must surface the
    // actionable "rebuild with --features ha" error for `[ha]`/slave writes
    // instead of a 409 that tells the operator to restart into a config the
    // binary will refuse to load.
    validate_full_config(candidate)?;
    // The shared gate wins over `restart_required`: a slave edit that changes
    // master-managed configuration must be reported as read-only, even when
    // the same field is also restart-only.
    ensure_slave_shared_config_unchanged(ctx, &previous, candidate)?;
    ensure_no_restart_required(&previous, candidate)?;
    apply_and_persist_config_locked(ctx, candidate, filter_apply, hooks).await
}

/// Rejects a local configuration write that changes HA-shared configuration on
/// a replica slave.
///
/// The shared boundary is [`sito_ha::shared_config_diff`]: both the running
/// document and the candidate are sanitized with the HA bundle sanitizer and
/// compared semantically. An empty diff is a node-local-only edit and is
/// allowed; any shared path returns `409 Conflict`
/// (`urn:sito:ha:shared_config_read_only`) with the changed paths and persists
/// nothing. A promoted effective master is no longer a replica and is
/// unaffected. A no-HA build has no replica workers and always allows the
/// write (validation still rejects `role = "slave"`).
// The no-HA branch is deliberately infallible while the callers stay generic.
#[cfg_attr(not(feature = "ha"), allow(clippy::unnecessary_wraps))]
pub(crate) fn ensure_slave_shared_config_unchanged(
    ctx: &ServerContext,
    current: &Config,
    candidate: &Config,
) -> Result<(), ProblemDetails> {
    #[cfg(feature = "ha")]
    {
        if ctx.config.load().server.role != "slave" || ctx.ha_write_gate.is_effective_master() {
            return Ok(());
        }
        let current_document = toml::to_string_pretty(current).map_err(|e| {
            ProblemDetails::internal_error(format!(
                "Failed to serialize the running configuration for the HA shared-diff check: {e}"
            ))
        })?;
        let candidate_document = toml::to_string_pretty(candidate).map_err(|e| {
            ProblemDetails::internal_error(format!(
                "Failed to serialize the candidate configuration for the HA shared-diff check: {e}"
            ))
        })?;
        let changed = sito_ha::shared_config_diff(&current_document, &candidate_document);
        if changed.is_empty() {
            return Ok(());
        }
        Err(shared_config_read_only(changed))
    }
    #[cfg(not(feature = "ha"))]
    {
        let _ = (ctx, current, candidate);
        Ok(())
    }
}

/// Builds the `409 Conflict` for a shared-field edit on a replica slave.
#[cfg(feature = "ha")]
fn shared_config_read_only(changed: Vec<String>) -> ProblemDetails {
    let mut problem = ProblemDetails::conflict(format!(
        "HA replica slaves cannot change master-managed (shared) configuration. Rejected fields: {}. \
         Submit these changes to the master node. Only node-local settings (identity, logging, [ha], \
         DNS bind/TLS, web bind/TLS/ACME, MikroTik credentials and clients.client_id_secrets) may be \
         edited locally. Restart-only fields (server.role, server.instance_name, server.data_dir, \
         server.log_format, auth, web enabled/bind/port, tls, acme, ha, integrations) are not \
         hot-applied: node-local ones require editing config.toml and restarting this node, while \
         shared ones must be changed on the master and pushed before restarting. Nothing was applied \
         or persisted.",
        changed.join(", ")
    ));
    problem.error_type = "urn:sito:ha:shared_config_read_only".to_string();
    problem.title = "HA Shared Configuration Read-Only".to_string();
    problem.shared_config_fields = Some(Box::new(changed));
    problem
}

/// Builds the stable `409 Conflict` for a blocked ADR-0010 write gate.
///
/// The file watcher is a write path and must report the same problem type as
/// the API gate: `urn:sito:ha:promotion_read_only` for a witness/quiesce block
/// or `urn:sito:ha:promotion_fenced` for a durable fence.
fn ha_write_gate_problem(reason: &str, fenced: bool) -> ProblemDetails {
    let mut problem = ProblemDetails::conflict(if fenced {
        "This node is fenced for HA automatic promotion. Reconcile the cluster and clear the fence before submitting changes."
    } else {
        "HA automatic promotion is not writable yet. Configuration changes are disabled until the node holds the lease and has published."
    });
    problem.error_type = if fenced {
        "urn:sito:ha:promotion_fenced".to_string()
    } else {
        "urn:sito:ha:promotion_read_only".to_string()
    };
    problem.title = "HA Promotion Read-Only".to_string();
    problem.detail = reason.to_string();
    problem
}

/// Rejects a candidate that changes a restart-only field (D11).
///
/// The error is a 409 Conflict carrying `restart_required`; callers must not
/// apply or persist the candidate. Startup-only settings never produce a
/// silent no-op write.
pub fn ensure_no_restart_required(
    previous: &Config,
    candidate: &Config,
) -> Result<(), ProblemDetails> {
    let restart_required = restart_required_fields(previous, candidate);
    if restart_required.is_empty() {
        return Ok(());
    }
    Err(ProblemDetails::conflict_with_restart(
        restart_required.clone(),
        format!(
            "restart_required: configuration changes restart-only fields ({}); nothing was applied or persisted. Edit config.toml and restart the service (or use the installer). GET /api/v2/config/restart-required lists the matrix",
            restart_required.join(", ")
        ),
    ))
}

/// Applies `candidate` and persists it, assuming the caller already holds
/// [`ServerContext::apply_lock`].
///
/// The caller **must** hold `ServerContext::apply_lock` (acquired through
/// [`ServerContext::lock_config_apply`]) from before it reads the current
/// configuration until this future completes. Calling this without the guard
/// re-introduces the lost-update race; do not call
/// [`apply_and_persist_config`] while already holding the lock (it would
/// deadlock).
pub async fn apply_and_persist_config_locked(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    apply_and_persist_config_locked_for_request(ctx, candidate, filter_apply, hooks, false).await
}

/// [`apply_and_persist_config_locked`] variant used by the admin config write,
/// which knows whether the request carried an `Idempotency-Key`.
///
/// The flag only changes the `GenerationConflict` detail; persistence and
/// apply semantics are identical.
pub(crate) async fn apply_and_persist_config_locked_for_request(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
    idempotency_keyed: bool,
) -> Result<AppliedReport, ProblemDetails> {
    // UI handlers acquire the lock themselves and call this variant directly.
    // Enforce the slave shared boundary here as well so no local persist path
    // can bypass it.
    let previous = (**ctx.config.load()).clone();
    ensure_slave_shared_config_unchanged(ctx, &previous, candidate)?;
    let document = toml::to_string_pretty(candidate)
        .map_err(|e| ProblemDetails::internal_error(format!("Serialization failed: {e}")))?;
    apply_and_persist_document_locked_for_request(
        ctx,
        candidate,
        &document,
        filter_apply,
        hooks,
        idempotency_keyed,
    )
    .await
}

/// Applies `candidate` and atomically persists `document` only after the apply
/// succeeded.
///
/// The HA slave uses this variant to keep the exact document built from the
/// pushed configuration plus node-local fields. A persist failure rolls the
/// in-memory apply back so the file and the running server stay in sync.
pub async fn apply_and_persist_document(
    ctx: &ServerContext,
    candidate: &Config,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    let _apply_guard = ctx.apply_lock.lock().await;
    apply_and_persist_document_locked(ctx, candidate, document, filter_apply, hooks).await
}

/// HA push variant of [`apply_and_persist_document`].
///
/// A restart-only change cannot take effect in the running process, so the
/// candidate is rejected **before** anything is applied or persisted. The HA
/// slave worker then ACKs `applied: false` and both the live configuration and
/// the persisted file keep their previous state. The check runs under
/// [`ServerContext::apply_lock`] together with the apply, so a concurrent
/// watcher write cannot invalidate it between check and persist.
pub async fn apply_and_persist_document_rejecting_restart(
    ctx: &ServerContext,
    candidate: &Config,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    let _apply_guard = ctx.apply_lock.lock().await;
    apply_and_persist_document_rejecting_restart_locked(
        ctx,
        candidate,
        document,
        filter_apply,
        hooks,
    )
    .await
}

/// Lock-held variant of [`apply_and_persist_document_rejecting_restart`].
///
/// The caller **must** already hold [`ServerContext::apply_lock`]. The HA push
/// path uses this after it has read the live node-local configuration and built
/// the merged document while holding the same lock, so a concurrent node-local
/// write cannot commit between the snapshot read and the persist.
///
/// Like the locked config variant, this must not be called through
/// [`apply_and_persist_document_rejecting_restart`] while already holding the
/// lock (it would deadlock).
pub async fn apply_and_persist_document_rejecting_restart_locked(
    ctx: &ServerContext,
    candidate: &Config,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    let previous = (**ctx.config.load()).clone();
    // See `apply_and_persist_config`: feature-support validation must win over
    // the restart-only gate so HA pushes fail with the actionable reason.
    validate_full_config(candidate)?;
    ensure_no_restart_required(&previous, candidate)?;
    apply_and_persist_document_locked(ctx, candidate, document, filter_apply, hooks).await
}

/// How the previous `config.toml` was read before an apply, for rollback.
#[derive(Debug)]
enum PreviousDocumentRead {
    Present(String),
    Missing,
    /// The file existed but could not be read. A rollback must not treat this
    /// like `Missing`: deleting the newly written document could destroy the
    /// only copy of a configuration that was previously present.
    Unreadable(std::io::Error),
}

async fn read_previous_document(path: &std::path::Path) -> PreviousDocumentRead {
    match tokio::fs::read_to_string(path).await {
        Ok(document) => PreviousDocumentRead::Present(document),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PreviousDocumentRead::Missing,
        Err(e) => PreviousDocumentRead::Unreadable(e),
    }
}

/// Restores (or removes) the on-disk document after an oversized HA bundle.
///
/// `Missing` is the only case where removing the new document is safe. An
/// unreadable previous document is preserved and logged: the apply already
/// failed, and deleting the file would make the operator's previous
/// configuration unrecoverable.
async fn rollback_document_after_oversized_bundle(
    config_path: &std::path::Path,
    previous: &Config,
    previous_document: &PreviousDocumentRead,
) -> bool {
    match previous_document {
        PreviousDocumentRead::Present(document) => {
            if let Err(e) = save_config_document_atomic(config_path, document, previous).await {
                tracing::error!(
                    error = %e.detail,
                    "Failed to restore the previous configuration document after an oversized HA bundle"
                );
                return false;
            }
            true
        }
        PreviousDocumentRead::Missing => match tokio::fs::remove_file(config_path).await {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "Failed to remove the rejected configuration document after an oversized HA bundle"
                );
                false
            }
        },
        PreviousDocumentRead::Unreadable(error) => {
            tracing::error!(
                error = %error,
                "Could not read the previous configuration document during an oversized-HA-bundle rollback; preserving the newly written document instead of deleting it. Fix or restore config.toml before restarting."
            );
            false
        }
    }
}

/// Persist variant that must be called with [`ServerContext::apply_lock`] held.
async fn apply_and_persist_document_locked(
    ctx: &ServerContext,
    candidate: &Config,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<AppliedReport, ProblemDetails> {
    apply_and_persist_document_locked_for_request(
        ctx,
        candidate,
        document,
        filter_apply,
        hooks,
        false,
    )
    .await
}

/// [`apply_and_persist_document_locked`] variant that carries the request's
/// `Idempotency-Key` presence down to the `GenerationConflict` mapping.
async fn apply_and_persist_document_locked_for_request(
    ctx: &ServerContext,
    candidate: &Config,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
    idempotency_keyed: bool,
) -> Result<AppliedReport, ProblemDetails> {
    let previous = (**ctx.config.load()).clone();
    let previous_document = read_previous_document(&ctx.config_path).await;
    let mut report = apply_full_config_locked_for_request(
        ctx,
        candidate,
        filter_apply,
        hooks,
        idempotency_keyed,
    )
    .await?;

    if let Err(e) = save_config_document_atomic(&ctx.config_path, document, candidate).await {
        // Roll back with the same filter mode that was applied: a Deferred
        // apply never touched the filter engine, so a Sync rollback could
        // fail on an unrelated filter-source error and leave the runtime at
        // the rejected candidate.
        if let Err(rollback_err) =
            apply_full_config_locked(ctx, &previous, filter_apply, hooks).await
        {
            // The candidate is live but the previous document is still on
            // disk (the persist failed). Neither side can be trusted to
            // describe the running state: publish a blocking readiness reason
            // and a stable problem type instead of a generic persist error.
            let detail = format!(
                "the candidate configuration could not be persisted ({}) and the in-memory rollback to the previous configuration also failed ({}); the live runtime is the candidate while config.toml still holds the previous document. Re-read the configuration and restart the service once they agree",
                e.detail, rollback_err.detail
            );
            tracing::error!(
                persist_error = %e.detail,
                rollback_error = %rollback_err.detail,
                "Configuration persist and rollback both failed; live and on-disk state diverged"
            );
            ctx.readiness
                .set_listeners_unavailable("config_divergence", detail.clone());
            return Err(ProblemDetails::config_diverged(detail));
        }
        return Err(e);
    }

    let (publish_result, retry_delay) = ctx.publish_bundle_with_retry().await;
    match publish_result {
        Ok(PublishOutcome::TooLarge { bytes, limit }) => {
            // An oversized bundle is the one HA failure that is an apply
            // error: the configuration cannot be replicated at all. Roll both
            // the live configuration and the persisted document back (D8) and
            // republish the restored configuration so readiness recovers.
            tracing::error!(
                bytes,
                limit,
                "HA bundle exceeds the replication limit; rolling back the local apply"
            );
            let document_restored = rollback_document_after_oversized_bundle(
                &ctx.config_path,
                &previous,
                &previous_document,
            )
            .await;
            match (
                apply_full_config_locked(ctx, &previous, filter_apply, hooks).await,
                document_restored,
            ) {
                (Err(e), restored) => {
                    // The live runtime may still be the unreplicable candidate.
                    // Reporting a plain 400 would claim the previous
                    // configuration is active while the two sides disagree;
                    // surface the stable divergence problem and make readiness
                    // not-ready instead. Name the on-disk outcome truthfully:
                    // the document rollback has its own logged failure path.
                    let document_state = if restored {
                        "the previous config.toml was restored"
                    } else {
                        "restoring the previous config.toml also failed, so the rejected document may remain on disk"
                    };
                    let detail = format!(
                        "the oversized HA bundle was rejected and {document_state}, but the in-memory rollback to the previous configuration failed ({}). The live runtime may still be the rejected candidate while the file and runtime disagree. Re-read the configuration and restart the service once they agree",
                        e.detail
                    );
                    tracing::error!(
                        persist_error = %e.detail,
                        bytes,
                        limit,
                        "Failed to roll back in-memory configuration after an oversized HA bundle; live and on-disk state may diverge"
                    );
                    ctx.readiness
                        .set_listeners_unavailable("config_divergence", detail.clone());
                    return Err(ProblemDetails::config_diverged(detail));
                }
                (Ok(_), false) => {
                    // The live rollback succeeded, but the document rollback
                    // failed, so the file may still describe the rejected
                    // candidate. Returning 400 with "previous active" would
                    // hide that mismatch.
                    let detail = format!(
                        "the oversized HA bundle was rejected and the live runtime was rolled back to the previous configuration, but restoring the previous config.toml failed, so the file may still hold the rejected {bytes}-byte document. Fix config.toml or restart the service once it matches the live configuration"
                    );
                    tracing::error!(
                        bytes,
                        limit,
                        "Oversized HA bundle was rolled back live, but the previous configuration document could not be restored"
                    );
                    ctx.readiness
                        .set_listeners_unavailable("config_divergence", detail.clone());
                    return Err(ProblemDetails::config_diverged(detail));
                }
                (Ok(_), true) => {}
            }
            if let Err(e) = ctx.publish_bundle().await {
                tracing::warn!(
                    error = %e,
                    "Failed to republish the restored configuration after an oversized HA bundle"
                );
            }
            return Err(ProblemDetails::bad_request(format!(
                "The configuration produces a {bytes}-byte HA bundle, above the {limit}-byte WebSocket replication limit; it was not applied. Reduce filter lists/rules or configuration size"
            )));
        }
        Ok(outcome) => {
            if ctx.active_master_coordinator().is_some() {
                report.ha_publish = Some(HaPublishReport::from_outcome(outcome));
            }
        }
        Err(e) => {
            // D8: the local apply and persist succeeded; an HA publish failure
            // must not roll it back. Surface the failure, leave HA readiness
            // false, and let the background retry recover.
            tracing::error!(error = %e, "HA publication failed after a successful local apply");
            report.ha_publish = Some(HaPublishReport::failed_with_retry(
                e.to_string(),
                retry_delay,
            ));
        }
    }

    Ok(report)
}

/// Result of handling a configuration file change.
#[derive(Debug)]
pub enum ConfigFileApplyOutcome {
    /// The file already matches the live runtime configuration (typically the
    /// HA applier's own write or an identical save); nothing was re-applied.
    SelfWriteIgnored,
    /// The new configuration was applied and published to slaves.
    Applied(AppliedReport),
    /// The document was rejected; the running configuration is untouched.
    Rejected(ProblemDetails),
}

/// Applies a configuration document read from disk (file-watcher path).
///
/// Every event is serialized with the other apply/persist paths and then
/// re-reads the file. The document is suppressed only when it parses to the
/// *current* runtime configuration (typically the HA applier's own write, a
/// duplicate event, or an identical external save). An identical external save
/// therefore does not force a full re-apply; use `POST /api/v2/config/reload`
/// when an explicit reload is required. A file that differs from the runtime —
/// including an external revert to an older document — is always applied, but
/// only after the same gates as the admin write paths pass:
///
/// 1. no restart-only field changed,
/// 2. the ADR-0010 HA write gate is open,
/// 3. a replica slave is not changing master-managed (shared) configuration.
///
/// A rejected document is not applied and the operator's file is left as
/// written; the server never rewrites an external edit.
///
/// If the on-disk document is rejected (parse or validation failure), the
/// running configuration is left untouched by design. In that case the file
/// and runtime can diverge until an operator fixes the file or restores a
/// valid document; the runtime is not rolled forward to a rejected file.
pub async fn apply_config_document_event(
    ctx: &ServerContext,
    document: &str,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> ConfigFileApplyOutcome {
    // Serialize with every other apply/persist path, then re-read the file.
    // An event for push A can be delivered after push B has already written
    // and applied; applying the stale A document would regress the runtime to
    // an older configuration even though B was ACKed.
    let _apply_guard = ctx.apply_lock.lock().await;

    let mut current = document.to_string();
    match tokio::fs::read_to_string(&ctx.config_path).await {
        Ok(on_disk) if on_disk != current => {
            tracing::debug!(
                path = %ctx.config_path.display(),
                "Configuration watcher event was stale; applying the current file content"
            );
            current = on_disk;
        }
        _ => {}
    }

    let new_cfg = match Config::from_toml_str(&current) {
        Ok(cfg) => cfg,
        Err(e) => {
            return ConfigFileApplyOutcome::Rejected(ProblemDetails::bad_request(format!(
                "Invalid hot-reloaded configuration: {e}"
            )));
        }
    };

    // Compare against the live runtime, not a time-limited record of writes: an
    // external revert to an older (but recently self-written) document must be
    // applied.
    if new_cfg == **ctx.config.load() {
        return ConfigFileApplyOutcome::SelfWriteIgnored;
    }

    // The watcher is a write path: a document the admin API would reject must
    // not be applied just because it arrived through an external file edit.
    // The self-write check above intentionally runs first so an HA push's own
    // applied document is still ignored while a gate is closed.
    let previous = (**ctx.config.load()).clone();
    // D11: restart-only settings cannot take effect without a process restart.
    // Reject the document instead of applying a partial configuration and
    // reporting a success the operator cannot use.
    if let Err(problem) = ensure_no_restart_required(&previous, &new_cfg) {
        return ConfigFileApplyOutcome::Rejected(problem);
    }
    // ADR-0010: a blocked/fenced promotion gate makes every mutating write
    // read-only. The file watcher must not bypass it.
    if let Some((reason, fenced)) = ctx.ha_write_gate.blocked() {
        return ConfigFileApplyOutcome::Rejected(ha_write_gate_problem(&reason, fenced));
    }
    // A replica slave's shared configuration is master-owned; an external
    // edit must not silently install drift behind the master's back.
    if let Err(problem) = ensure_slave_shared_config_unchanged(ctx, &previous, &new_cfg) {
        return ConfigFileApplyOutcome::Rejected(problem);
    }

    // Capture the live configuration before applying so an unreplicable
    // (oversized) document can be rolled back. The file itself is the
    // operator's external edit and is left in place; only the running
    // configuration must not adopt it.
    match apply_full_config_locked(ctx, &new_cfg, filter_apply, hooks).await {
        Ok(report) => {
            // A slave's shared configuration is master-owned. If an external
            // edit changed the document, the applied-config digest no longer
            // matches and the node must stop reporting `Synced` instead of
            // silently serving drift until the next push.
            #[cfg(feature = "ha")]
            if let Some(ref tracker) = ctx.slave_tracker
                && let Err(e) = tracker.verify_applied_config(&current)
            {
                tracing::warn!(error = %e, "Failed to verify the applied HA configuration digest");
            }
            match ctx.publish_bundle().await {
                Ok(PublishOutcome::TooLarge { bytes, limit }) => {
                    if let Err(e) =
                        apply_full_config_locked(ctx, &previous, filter_apply, hooks).await
                    {
                        // The file is the operator's external edit and is
                        // deliberately never rewritten here. If the live
                        // rollback also fails, the runtime and the file (and
                        // the HA expectations for them) disagree; do not claim
                        // the previous configuration remains active.
                        let detail = format!(
                            "the configuration produces a {bytes}-byte HA bundle, above the {limit}-byte replication limit, and the in-memory rollback to the previous configuration failed ({}). The live runtime may still be the rejected candidate; the external file was not rewritten. Re-read the configuration and restart the service once they agree",
                            e.detail
                        );
                        tracing::error!(
                            error = %e.detail,
                            bytes,
                            limit,
                            "Failed to roll back an oversized file-watcher apply; live and file state may diverge"
                        );
                        ctx.readiness
                            .set_listeners_unavailable("config_divergence", detail.clone());
                        return ConfigFileApplyOutcome::Rejected(ProblemDetails::config_diverged(
                            detail,
                        ));
                    }
                    if let Err(e) = ctx.publish_bundle().await {
                        tracing::warn!(
                            error = %e,
                            "Failed to republish the restored configuration after an oversized file-watcher apply"
                        );
                    }
                    ConfigFileApplyOutcome::Rejected(ProblemDetails::bad_request(format!(
                        "The configuration produces a {bytes}-byte HA bundle, above the {limit}-byte replication limit; the previous configuration remains active and the file was not rolled back"
                    )))
                }
                Ok(_) => ConfigFileApplyOutcome::Applied(report),
                Err(e) => {
                    // D8: a persisted local edit is not rolled back because HA
                    // publication failed; readiness and retry handle recovery.
                    tracing::warn!(error = %e, "HA publication failed after a file-watcher apply");
                    ConfigFileApplyOutcome::Applied(report)
                }
            }
        }
        Err(e) => ConfigFileApplyOutcome::Rejected(e),
    }
}

/// Stages every component for `candidate` without changing live state.
async fn stage_config(
    ctx: &ServerContext,
    candidate: &Config,
    filter_apply: FilterApply,
    hooks: Option<&dyn ConfigApplyHooks>,
) -> Result<StagedApply, ProblemDetails> {
    let expected = ctx.runtime.generation();

    // A deferred apply reuses the currently loaded filter rules, so it must
    // never be used to publish a changed `[filtering]` section. Fail loudly
    // instead of leaving the runtime snapshot and filter engine disagreeing.
    match filter_apply {
        FilterApply::Sync => {}
        FilterApply::Deferred => {
            let current = ctx.config.load();
            if candidate.filtering != current.filtering {
                return Err(ProblemDetails::internal_error(
                    "Deferred filter apply cannot change [filtering]; use FilterApply::Sync",
                ));
            }
        }
    }

    // Typed dependent-crate sections are validated by the single validator
    // (`validate_full_config` above); here they are converted for the plan.
    let clients = clients_from_config(candidate)?;
    let rewrites = rewrites_from_config(candidate)?;

    // Filter: compile/fetch on a staging engine. On failure the live snapshot
    // and status are untouched and the apply returns before any publish.
    let prepared_filter = match filter_apply {
        FilterApply::Sync => {
            ctx.filter
                .prepare_with_groups(
                    &candidate.filtering,
                    Some(sito_runtime::group_rule_sets(&clients)),
                )
                .await
        }
        FilterApply::Deferred => {
            ctx.filter
                .prepare_current_with_groups(Some(sito_runtime::group_rule_sets(&clients)))
                .await
        }
    };
    if let Some(error) = prepared_filter.error.as_ref() {
        return Err(ProblemDetails::internal_error(format!(
            "Failed to apply filter configuration: {error}"
        )));
    }

    // Upstream: construct and validate every server (including per-domain
    // scopes) into a prepared manager that is not live yet.
    let bootstrap = BootstrapResolver::from_config(&candidate.upstream);
    let prepared_upstream = ctx
        .upstream
        .prepare(&candidate.upstream, &bootstrap)
        .await
        .map_err(|e| problem_from_apply(ApplyError::Upstream(e)))?;

    // Hook-owned components: DNSSEC validator, scoped upstreams, listener
    // plan. Prepare must not mutate anything.
    let prepared_hooks = match hooks {
        Some(hooks) => Some(
            hooks
                .prepare(candidate, &clients)
                .await
                .map_err(problem_from_apply)?,
        ),
        None => None,
    };
    let dnssec_policy = prepared_hooks.as_ref().map_or_else(
        || DnssecPolicy::from_config(&candidate.dns.dnssec),
        |p| p.dnssec_policy.clone(),
    );

    let plan = ApplyPlan {
        config: candidate.clone(),
        clients,
        rewrites,
        filter: Some(Arc::clone(&prepared_filter.snapshot)),
        group_filters: Arc::clone(&prepared_filter.group_snapshots),
        dnssec_policy,
        cache_policy: candidate.dns.cache.clone(),
        transport_policy: TransportPolicy::from(candidate),
    };

    Ok(StagedApply {
        plan,
        prepared_filter,
        prepared_upstream,
        prepared_hooks,
        expected,
    })
}

/// Maps an apply error to the REST problem document.
pub(crate) fn problem_from_apply(error: ApplyError) -> ProblemDetails {
    problem_from_apply_for_request(error, false)
}

/// Maps an apply error, conditioning the `GenerationConflict` guidance on
/// whether the originating request carried an `Idempotency-Key`.
///
/// Unkeyed clients have no key to discard, so they must not be told that
/// "their" key is terminal; only keyed requests get the terminal-key guidance.
pub(crate) fn problem_from_apply_for_request(
    error: ApplyError,
    idempotency_keyed: bool,
) -> ProblemDetails {
    match error {
        ApplyError::Validation(e) => {
            ProblemDetails::bad_request(format!("Configuration error: {e}"))
        }
        ApplyError::Upstream(e) => {
            ProblemDetails::bad_request(format!("Invalid upstream configuration: {e}"))
        }
        ApplyError::Filter(e) => {
            ProblemDetails::internal_error(format!("Failed to apply filter configuration: {e}"))
        }
        ApplyError::Tls(e) => {
            ProblemDetails::internal_error(format!("Failed to prepare TLS/listeners: {e}"))
        }
        ApplyError::Internal(reason) => {
            ProblemDetails::internal_error(format!("Configuration apply failed: {reason}"))
        }
        ApplyError::GenerationConflict { expected, actual } => {
            let guidance = if idempotency_keyed {
                "this Idempotency-Key is terminal for the idempotency store. Retry the write with a new Idempotency-Key; a retry with the same key replays this 409 instead of applying again"
            } else {
                "retry the write"
            };
            ProblemDetails::conflict(format!(
                "configuration generation changed while the write was staged (expected {expected}, current {actual}); {guidance}"
            ))
        }
    }
}

fn clients_from_config(cfg: &Config) -> Result<sito_clients::ClientsConfig, ProblemDetails> {
    match cfg.clients.as_ref() {
        Some(value) => value.clone().try_into().map_err(|e| {
            ProblemDetails::bad_request(format!("invalid [clients] configuration: {e}"))
        }),
        None => Ok(sito_clients::ClientsConfig::default()),
    }
}

fn rewrites_from_config(cfg: &Config) -> Result<sito_rewrites::RewritesConfig, ProblemDetails> {
    match cfg.rewrites.as_ref() {
        Some(value) => value.clone().try_into().map_err(|e| {
            ProblemDetails::bad_request(format!("invalid [rewrites] configuration: {e}"))
        }),
        None => Ok(sito_rewrites::RewritesConfig::default()),
    }
}

/// Stages and publishes one filter refresh, tied to `expected` (the config
/// generation the caller captured together with `filtering`).
///
/// Both the generation **and** the filtering configuration are re-checked after
/// the engine guard is acquired. A refresh whose `filtering` value came from an
/// older config therefore cannot overwrite the newer generation's filter, even
/// when its own generation read happened after that apply committed.
#[cfg(test)]
pub(crate) async fn apply_filter_refresh(
    engine: &sito_filter::HostsFilterEngine,
    runtime: &sito_runtime::RuntimeState,
    filtering: &sito_core::config::FilteringConfig,
    expected: RuntimeGeneration,
) -> Result<usize, ApplyError> {
    let prepared = engine.prepare(filtering).await;

    // The prepared value holds the engine reload guard. While it is held no
    // config apply can stage/publish a new filter, so this check is stable.
    let live = runtime.snapshot();
    if live.generation != expected || &live.config.filtering != filtering {
        // Dropping `prepared` releases the guard without publishing either the
        // engine state or the runtime snapshot.
        return Err(ApplyError::GenerationConflict {
            expected,
            actual: live.generation,
        });
    }

    if prepared.error.is_some() {
        // Keep the previous rules; publish the failure status only. With the
        // staged error still present, `publish_prepared` returns it after
        // installing the status, so that error is the one we report. An `Ok`
        // here would mean the staged error vanished; surface that as an
        // internal error instead of logging a false success/failure.
        let publish = engine.publish_prepared(prepared);
        if let Err(error) = publish {
            return Err(ApplyError::Filter(error));
        }
        tracing::error!("Filter publish unexpectedly succeeded after a staged load failure");
        return Err(ApplyError::Internal(
            "filter apply failed but the staged error was not reported".to_string(),
        ));
    }

    let snapshot = prepared.snapshot.clone();
    let groups = prepared.group_snapshots.clone();
    runtime.publish_filter(Some(snapshot), groups, expected)?;
    engine
        .publish_prepared(prepared)
        .map_err(ApplyError::Filter)
}

/// Settings that are only read at process start; changing them needs a
/// restart. This is the single matrix shared by the REST API, the UI and the
/// watcher's warning log.
///
/// Everything else — `[dns]` (including the DNSSEC validator and rate
/// limiters), `[upstream]`, `[filtering]`, `[clients]`, `[rewrites]`,
/// `[privacy]`, `[stats]` and `server.log_level` — is hot-applied by
/// [`apply_full_config`], directly or through the hooks.
#[must_use]
pub fn restart_required_fields(old: &Config, new: &Config) -> Vec<String> {
    let mut fields = Vec::new();
    let mark = |changed: bool, name: &str, fields: &mut Vec<String>| {
        if changed {
            fields.push(name.to_string());
        }
    };

    // `[server]`: role/instance/data-dir shape HA and the runtime, log_format
    // is installed at startup. `log_level` is hot-reloadable.
    mark(
        old.server.role != new.server.role,
        "server.role",
        &mut fields,
    );
    mark(
        old.server.instance_name != new.server.instance_name,
        "server.instance_name",
        &mut fields,
    );
    mark(
        old.server.data_dir != new.server.data_dir,
        "server.data_dir",
        &mut fields,
    );
    mark(
        old.server.log_format != new.server.log_format,
        "server.log_format",
        &mut fields,
    );
    // [auth] sessions/token policy is read once at startup. Compare the
    // effective typed policy, not the raw TOML: an explicitly configured
    // default (`[auth]` with the default values) is equivalent to omitting the
    // section, and HA sanitization strips inert legacy keys such as
    // `admin_password_hash`/`tokens` from the replicated table.
    // `auth.api_rate_limit_per_minute` is the exception: it is hot-applied
    // through the live limiter, so it is excluded from the restart comparison.
    let auth_without_live_limit = |config: &Config| {
        let mut auth = config.get_auth_config();
        auth.api_rate_limit_per_minute = sito_core::config::DEFAULT_API_RATE_LIMIT_PER_MINUTE;
        auth
    };
    mark(
        auth_without_live_limit(old) != auth_without_live_limit(new),
        "auth",
        &mut fields,
    );
    // Only the admin listener's enabled/bind/port are bound at startup;
    // `web.trusted_proxies`, `web.metrics_auth`, `web.public_url` and
    // `web.tls_terminated_by_proxy` are read per request and hot-applied.
    let web_old = old.get_web_config();
    let web_new = new.get_web_config();
    mark(
        web_old.enabled != web_new.enabled
            || web_old.bind != web_new.bind
            || web_old.port != web_new.port,
        "web",
        &mut fields,
    );
    // TLS/ACME material feeds the listener acceptors built at startup. Compare
    // the effective configuration (`dns.tls` wins over top-level `[tls]`;
    // `[acme]` wins over legacy `[web] acme_*`) and the raw top-level aliases,
    // so editing either alias is reported even when the other is unchanged.
    mark(
        old.get_tls_config() != new.get_tls_config()
            || old.dns.tls != new.dns.tls
            || old.tls != new.tls,
        "tls",
        &mut fields,
    );
    mark(
        old.get_acme_config() != new.get_acme_config() || old.acme != new.acme,
        "acme",
        &mut fields,
    );
    // HA workers and integrations are initialized at startup.
    mark(old.ha != new.ha, "ha", &mut fields);
    mark(
        old.integrations != new.integrations,
        "integrations",
        &mut fields,
    );
    fields
}

/// Returns `candidate` with every restart-only field restored from `previous`.
///
/// `reload_config` applies only the hot part of an on-disk document to the live
/// runtime: the file remains authoritative, while restart-only values stay at
/// their previous runtime values until the process restarts. The set of fields
/// is keyed off [`restart_required_fields`], so the two cannot drift.
#[must_use]
pub(crate) fn preserve_restart_only(previous: &Config, candidate: &Config) -> Config {
    let restart_only = restart_required_fields(previous, candidate);
    if restart_only.is_empty() {
        // Nothing is restart-only, so keep the candidate exactly as parsed:
        // leaving the raw sections untouched also keeps the live config
        // byte-semantically equal to the authoritative file for the HA
        // bundle-equality guard.
        return candidate.clone();
    }

    let reported = |name: &str| restart_only.iter().any(|field| field == name);
    let mut preserved = candidate.clone();

    if restart_only
        .iter()
        .any(|field| field.starts_with("server."))
    {
        preserved.server.role.clone_from(&previous.server.role);
        preserved
            .server
            .instance_name
            .clone_from(&previous.server.instance_name);
        preserved
            .server
            .data_dir
            .clone_from(&previous.server.data_dir);
        preserved
            .server
            .log_format
            .clone_from(&previous.server.log_format);
    }

    // `[auth]` is restart-only except for the hot API rate limit. Rebuild the
    // effective typed policy from the previous runtime and take only the hot
    // limit from the candidate.
    if reported("auth") {
        let mut auth = previous.get_auth_config();
        auth.api_rate_limit_per_minute = candidate.get_auth_config().api_rate_limit_per_minute;
        preserved.auth = toml::Value::try_from(&auth)
            .ok()
            .or_else(|| previous.auth.clone());
    }

    // `[web]` listener settings and the legacy `acme_*` aliases are
    // restart-only; the remaining web fields are hot. The legacy aliases also
    // drive the "acme" matrix entry, so rebuild web for either name.
    if reported("web") || reported("acme") {
        let mut web = previous.get_web_config();
        let hot = candidate.get_web_config();
        web.trusted_proxies = hot.trusted_proxies;
        web.metrics_auth = hot.metrics_auth;
        web.public_url = hot.public_url;
        web.tls_terminated_by_proxy = hot.tls_terminated_by_proxy;
        web.idempotency_enabled = hot.idempotency_enabled;
        web.idempotency_ttl_hours = hot.idempotency_ttl_hours;
        web.idempotency_max_entries = hot.idempotency_max_entries;
        preserved.web = toml::Value::try_from(&web)
            .ok()
            .or_else(|| previous.web.clone());
    }

    // TLS/ACME material is consumed by the startup acceptors. Restore both
    // effective and raw aliases so `get_tls_config()`/`get_acme_config()` and
    // the matrix agree exactly.
    if reported("tls") {
        preserved.tls.clone_from(&previous.tls);
        preserved.dns.tls.clone_from(&previous.dns.tls);
    }
    if reported("acme") {
        preserved.acme.clone_from(&previous.acme);
    }
    if reported("ha") {
        preserved.ha.clone_from(&previous.ha);
    }
    if reported("integrations") {
        preserved.integrations.clone_from(&previous.integrations);
    }

    preserved
}

/// The complete restart-only matrix (D11), in the order reported by
/// [`restart_required_fields`].
///
/// `GET /api/v2/config/restart-required` publishes this list so the UI can
/// show which edits require a process restart. Keep it in sync with the
/// comparisons above; the parity test asserts every name is reachable.
#[must_use]
pub fn restart_required_field_names() -> Vec<&'static str> {
    vec![
        "server.role",
        "server.instance_name",
        "server.data_dir",
        "server.log_format",
        "auth",
        "web",
        "tls",
        "acme",
        "ha",
        "integrations",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sito_core::config::FilterListConfig;
    use std::time::Duration;

    /// The publish report must say "queued", not "delivered", and expose the
    /// connected/queued/coalesced distinction.
    #[test]
    fn test_ha_publish_report_distinguishes_queued_from_connected() {
        let report = HaPublishReport::from_outcome(PublishOutcome::Published {
            version: 7,
            term: 1,
            slaves_connected: 3,
            slaves_queued: 1,
            slaves_coalesced: 1,
        });
        assert_eq!(report.status, "queued");
        assert_eq!(report.slaves_connected, Some(3));
        assert_eq!(report.slaves_queued, Some(1));
        assert_eq!(report.slaves_coalesced, Some(1));
        assert!(report.error.is_none());

        let no_slaves = HaPublishReport::from_outcome(PublishOutcome::NoSlaves);
        assert_eq!(no_slaves.status, "no_slaves");
        assert_eq!(no_slaves.slaves_connected, Some(0));

        // Connected peers whose channels are all closed are not a queue claim
        // and not "no slaves": report the honest no-delivery status.
        let no_delivery = HaPublishReport::from_outcome(PublishOutcome::Published {
            version: 8,
            term: 1,
            slaves_connected: 2,
            slaves_queued: 0,
            slaves_coalesced: 0,
        });
        assert_eq!(no_delivery.status, "connected_no_delivery");
        assert_eq!(no_delivery.slaves_connected, Some(2));
        assert_eq!(no_delivery.slaves_queued, Some(0));
    }

    /// S7 wording: only a request that carried an `Idempotency-Key` may be
    /// told that its key is terminal. Unkeyed callers keep the plain retry
    /// guidance.
    #[test]
    fn test_generation_conflict_guidance_depends_on_idempotency_key() {
        let conflict = || ApplyError::GenerationConflict {
            expected: runtime_generation(1),
            actual: runtime_generation(2),
        };

        let keyed = problem_from_apply_for_request(conflict(), true);
        assert_eq!(keyed.status, 409);
        assert!(keyed.detail.contains("new Idempotency-Key"));
        assert!(keyed.detail.contains("same key replays this 409"));

        let unkeyed = problem_from_apply_for_request(conflict(), false);
        assert_eq!(unkeyed.status, 409);
        assert!(unkeyed.detail.contains("retry the write"));
        assert!(
            !unkeyed.detail.contains("Idempotency-Key"),
            "an unkeyed client has no key to discard: {}",
            unkeyed.detail
        );
    }

    fn runtime_generation(value: u64) -> sito_runtime::RuntimeGeneration {
        sito_runtime::RuntimeGeneration::new(value)
    }

    /// Fails the second hook commit (the rollback) while allowing the first
    /// candidate apply to succeed. Used to pin the divergence behavior when a
    /// persisted/oversized write cannot be rolled back in memory.
    struct FailRollbackCommitHooks {
        commits: std::sync::atomic::AtomicUsize,
    }

    impl FailRollbackCommitHooks {
        fn new() -> Self {
            Self {
                commits: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl ConfigApplyHooks for FailRollbackCommitHooks {
        fn prepare<'a>(
            &'a self,
            cfg: &'a Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> PrepareFuture<'a> {
            Box::pin(async move {
                Ok(PreparedHooks {
                    dnssec_policy: sito_runtime::DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(&self, _prepared: PreparedHooks) -> ApplyFuture<'_> {
            let call = self
                .commits
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if call == 0 {
                    Ok(())
                } else {
                    Err(ApplyError::Internal(
                        "injected rollback commit failure".to_string(),
                    ))
                }
            })
        }
    }

    #[test]
    fn test_filter_apply_for_defers_only_when_filtering_is_unchanged() {
        let previous = Config::default();

        let mut unrelated = previous.clone();
        unrelated.dns.cache.min_ttl = unrelated.dns.cache.min_ttl.saturating_add(1);
        unrelated.upstream.servers = vec!["9.9.9.9".to_string()];
        assert_eq!(
            filter_apply_for(&previous, &unrelated),
            FilterApply::Deferred,
            "unrelated cache/upstream edits may reuse the loaded rules"
        );

        let mut filtering = unrelated.clone();
        filtering
            .filtering
            .custom_rules
            .push("||changed.example^".to_string());
        assert_eq!(
            filter_apply_for(&previous, &filtering),
            FilterApply::Sync,
            "a filtering change must fetch/compile synchronously"
        );
    }

    /// P2-40 regression: an unrelated apply must not fail because a filter
    /// source went away since the last refresh.
    #[tokio::test]
    async fn test_unrelated_apply_succeeds_while_filter_source_is_unavailable() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_deferred_outage");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let list_path = temp_dir.join("outage-list.txt");
        std::fs::write(&list_path, "||ads.example^\n").unwrap();
        let mut seed = (**ctx.config.load()).clone();
        seed.filtering.enabled = true;
        seed.filtering.lists = vec![FilterListConfig {
            name: "Local".to_string(),
            url: format!("file://{}", list_path.display()),
            enabled: true,
            refresh_hours: None,
        }];
        apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
            .await
            .expect("seed filter list loads");
        std::fs::remove_file(&list_path).expect("simulate an unavailable source");

        let mut candidate = seed.clone();
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        candidate.dns.cache.min_ttl = candidate.dns.cache.min_ttl.saturating_add(5);
        candidate.dns.dnssec.validate = !seed.dns.dnssec.validate;
        let filter_apply = filter_apply_for(&ctx.config.load(), &candidate);
        assert_eq!(filter_apply, FilterApply::Deferred);

        apply_and_persist_config(&ctx, &candidate, filter_apply, None)
            .await
            .expect("an unrelated change must apply without refetching the missing list");
        let live = ctx.config.load();
        assert_eq!(live.upstream.servers, vec!["9.9.9.9"]);
        assert_eq!(live.dns.cache.min_ttl, candidate.dns.cache.min_ttl);
        assert_eq!(live.dns.dnssec.validate, candidate.dns.dnssec.validate);

        let mut filtered = candidate.clone();
        filtered
            .filtering
            .custom_rules
            .push("||new-filter.example^".to_string());
        assert_eq!(
            filter_apply_for(&live, &filtered),
            FilterApply::Sync,
            "a filtering change must switch back to a synchronous apply"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A caller that wrongly defers a filtering change must get an explicit
    /// error instead of a runtime/config pair compiled from different rules.
    #[tokio::test]
    async fn test_deferred_apply_rejects_filtering_change() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_deferred_unsafe");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut seed = (**ctx.config.load()).clone();
        seed.filtering.enabled = true;
        seed.filtering.custom_rules = vec!["||keep.example^".to_string()];
        apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
            .await
            .expect("seed apply");
        let persisted_before = tokio::fs::read_to_string(&ctx.config_path).await.unwrap();

        let mut candidate = seed.clone();
        candidate
            .filtering
            .custom_rules
            .push("||must-not-stick.example^".to_string());
        let err = apply_and_persist_config(&ctx, &candidate, FilterApply::Deferred, None)
            .await
            .expect_err("a deferred filtering change must be rejected");
        assert_eq!(err.status, 500);
        assert_eq!(
            ctx.config.load().filtering.custom_rules,
            seed.filtering.custom_rules,
            "the rejected change must not reach the live config"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            persisted_before,
            "the rejected change must not be persisted"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Deferred D4b: `retry_at` must reflect the retry loop that was actually
    /// scheduled, and must be absent when no new loop was started.
    #[test]
    fn test_ha_publish_report_retry_at_matches_actual_schedule() {
        let before = chrono::Utc::now();
        let report =
            HaPublishReport::failed_with_retry("publish failed", Some(Duration::from_secs(2)));
        assert_eq!(report.status, "failed");
        let retry_at = chrono::DateTime::parse_from_rfc3339(
            report
                .retry_at
                .as_deref()
                .expect("a scheduled retry has a time"),
        )
        .expect("RFC3339 retry_at")
        .with_timezone(&chrono::Utc);
        let delay = retry_at.signed_duration_since(before);
        assert!(
            delay >= chrono::TimeDelta::try_seconds(1).unwrap()
                && delay <= chrono::TimeDelta::try_seconds(3).unwrap(),
            "retry_at must be the scheduled delay, not a fixed guess: {delay}"
        );

        let report = HaPublishReport::failed_with_retry("publish failed", None);
        assert!(
            report.retry_at.is_none(),
            "an already-running retry loop must not advertise a new retry time"
        );

        // The compatibility constructor keeps the historical one-second
        // estimate so external Rust callers do not need to change.
        let report = HaPublishReport::failed("publish failed");
        assert!(report.retry_at.is_some());
    }

    #[test]
    fn test_upstream_target_validation_rejects_typos() {
        // Regression: `PUT /config` with a typo used to be persisted (and only
        // later rejected by the watcher, or never for per-domain servers).
        assert!(validate_upstream_target("oops-typo").is_err());
        assert!(validate_upstream_target("localhost").is_err());
        assert!(validate_upstream_target("").is_err());
        assert!(validate_upstream_target("sdns://AQcAAAAAAAA").is_err());
        assert!(validate_upstream_target("1.1.1.1:notaport").is_err());
        assert!(validate_upstream_target("1.1.1.1:0").is_err());
        assert!(validate_upstream_target("[::1").is_err());
    }

    #[test]
    fn test_upstream_target_validation_accepts_real_targets() {
        for target in [
            "1.1.1.1",
            "1.1.1.1:53",
            "9.9.9.9",
            "[::1]:853",
            "[2001:db8::1]",
            "2001:db8::1",
            "dns.quad9.net",
            "dns.quad9.net.",
            "udp://1.1.1.1",
            "tls://dns.quad9.net",
            "tls://dns.quad9.net:853",
            "https://cloudflare-dns.com/dns-query",
            "quic://dns.adguard-dns.com",
            "dns1.example",
        ] {
            assert!(
                validate_upstream_target(target).is_ok(),
                "target '{target}' must be accepted"
            );
        }
    }

    /// A DNSSEC policy change invalidates every cached validation decision:
    /// an old Insecure/Unchecked entry must not outlive the policy that
    /// produced it.
    #[tokio::test]
    async fn test_dnssec_policy_change_flushes_response_cache() {
        use sito_proto::{
            DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType,
        };

        let temp_dir = crate::test_support::temp_dir("sito_cfg_dnssec_flush");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        for (index, change) in ["mode", "trust_anchors", "nta"].into_iter().enumerate() {
            let name = sito_proto::Name::from_ascii(format!("policy-{index}.example.")).unwrap();
            let mut query = Message::new(
                u16::try_from(index).unwrap() + 1,
                MessageType::Query,
                OpCode::Query,
            );
            query
                .queries
                .push(Query::query(name.clone(), RecordType::A));
            let mut response = Message::response(query.metadata.id, OpCode::Query);
            response.queries = query.queries.clone();
            response.answers.push(Record::from_rdata(
                name.clone(),
                300,
                RData::A(sito_proto::rdata::A("192.0.2.200".parse().unwrap())),
            ));
            ctx.cache.insert(&query, &response).await;
            assert!(
                ctx.cache
                    .get(&name, RecordType::A, DNSClass::IN)
                    .await
                    .is_some(),
                "cache seed for {change} must succeed"
            );
            ctx.metrics.set_cache_size_bytes(4_096);

            let mut candidate = (**ctx.config.load()).clone();
            match change {
                "mode" => candidate.dns.dnssec.mode = "disabled".to_string(),
                "trust_anchors" => candidate
                    .dns
                    .dnssec
                    .trust_anchors
                    .push("example.:13:AQID".to_string()),
                "nta" => candidate.dns.dnssec.nta.push("nta.example".to_string()),
                other => panic!("unhandled policy change {other}"),
            }
            apply_full_config(&ctx, &candidate, FilterApply::Deferred, None)
                .await
                .unwrap();

            assert!(
                ctx.cache
                    .get(&name, RecordType::A, DNSClass::IN)
                    .await
                    .is_none(),
                "changing dnssec {change} must flush cached validation decisions"
            );
            assert!(
                ctx.metrics
                    .render_prometheus()
                    .contains("sito_cache_size_bytes 0"),
                "a flushing apply must publish the reclaimed cache size"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A TTL-only HA slave push (which uses the same apply function as the API
    /// and the file watcher) keeps warm entries and does not advance the
    /// generation. Filter/DNSSEC invalidation is covered separately.
    #[tokio::test]
    async fn test_ha_ttl_only_push_keeps_warm_cache_entries() {
        use sito_proto::{
            DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType,
        };

        let temp_dir = crate::test_support::temp_dir("sito_cfg_ha_warm_ttl");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let name = sito_proto::Name::from_ascii("ha-warm-ttl.example.").unwrap();
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query
            .queries
            .push(Query::query(name.clone(), RecordType::A));
        let mut response = Message::response(7, OpCode::Query);
        response.queries = query.queries.clone();
        response.answers.push(Record::from_rdata(
            name.clone(),
            300,
            RData::A(sito_proto::rdata::A("192.0.2.210".parse().unwrap())),
        ));
        ctx.cache.insert(&query, &response).await;
        let before = ctx
            .cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .expect("cache seed must be warm");
        assert_eq!(before.answers[0].ttl, 300);

        let generation = ctx.runtime.generation();
        let filter_epoch = ctx.cache.filter_epoch();
        let applies = ctx.runtime.apply_count();

        let mut candidate = (**ctx.config.load()).clone();
        candidate.dns.cache.min_ttl = 0;
        candidate.dns.cache.max_ttl = 5;
        let document = toml::to_string_pretty(&candidate).unwrap();
        apply_and_persist_document_rejecting_restart(
            &ctx,
            &candidate,
            &document,
            FilterApply::Deferred,
            None,
        )
        .await
        .expect("HA TTL-only push");

        assert_eq!(ctx.runtime.apply_count(), applies + 1);
        assert_eq!(
            ctx.runtime.generation(),
            generation,
            "a TTL-only HA push must not advance the generation"
        );
        assert_eq!(ctx.cache.policy_epoch(), generation);
        assert_eq!(
            ctx.cache.filter_epoch(),
            filter_epoch,
            "a TTL-only HA push must not touch the filter epoch"
        );

        let after = ctx
            .cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .expect("a TTL-only HA push must keep warm entries servable");
        assert!(
            after.answers[0].ttl <= 5,
            "the warm entry must be re-clamped to the pushed max_ttl (got {})",
            after.answers[0].ttl
        );

        let persisted =
            Config::from_toml_str(&tokio::fs::read_to_string(&ctx.config_path).await.unwrap())
                .expect("persisted config must parse");
        assert_eq!(persisted.dns.cache.max_ttl, 5);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Production HA uses `FilterApply::Sync` and a non-empty client group.
    /// A TTL-only push must keep warm entries when the recompiled filter/group
    /// content is identical, and a group rule change must still invalidate.
    #[tokio::test]
    async fn test_ha_sync_ttl_only_push_with_groups_warm_then_invalidates() {
        use sito_proto::{
            DNSClass, Message, MessageType, OpCode, Query, RData, Record, RecordType,
        };

        let temp_dir = crate::test_support::temp_dir("sito_cfg_ha_sync_warm_groups");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut clients = sito_clients::ClientsConfig::default();
        clients.groups.insert(
            "kids".to_string(),
            sito_clients::ClientGroupConfig {
                custom_rules: vec!["||blocked-by-group.example^".to_string()],
                ..Default::default()
            },
        );

        let mut seed = (**ctx.config.load()).clone();
        seed.filtering.enabled = true;
        seed.filtering.custom_rules = vec!["||global-sync.example^".to_string()];
        seed.clients = Some(toml::Value::try_from(&clients).unwrap());
        apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
            .await
            .expect("initial Sync apply");

        let initial = ctx.runtime.snapshot();
        assert!(
            !initial
                .filter
                .as_ref()
                .expect("global filter")
                .rules
                .is_empty(),
            "the fixture must compile non-empty global rules"
        );
        assert!(
            !initial
                .group_filters
                .get("kids")
                .expect("kids group")
                .rules
                .is_empty(),
            "the fixture must compile non-empty group rules"
        );

        let name = sito_proto::Name::from_ascii("sync-ha-warm.example.").unwrap();
        let mut query = Message::new(8, MessageType::Query, OpCode::Query);
        query
            .queries
            .push(Query::query(name.clone(), RecordType::A));
        let mut response = Message::response(8, OpCode::Query);
        response.queries = query.queries.clone();
        response.answers.push(Record::from_rdata(
            name.clone(),
            300,
            RData::A(sito_proto::rdata::A("192.0.2.211".parse().unwrap())),
        ));
        ctx.cache.insert(&query, &response).await;

        let generation = ctx.runtime.generation();
        let filter_epoch = ctx.cache.filter_epoch();

        // TTL-only push: `Sync` recompiles the same global and group rules into
        // new Arcs; content equality must keep the entry warm.
        let mut ttl_only = seed.clone();
        ttl_only.dns.cache.min_ttl = 0;
        ttl_only.dns.cache.max_ttl = 5;
        let document = toml::to_string_pretty(&ttl_only).unwrap();
        apply_and_persist_document_rejecting_restart(
            &ctx,
            &ttl_only,
            &document,
            FilterApply::Sync,
            None,
        )
        .await
        .expect("HA Sync TTL-only push");

        assert_eq!(
            ctx.runtime.generation(),
            generation,
            "identical recompiled filter content must keep a TTL-only apply warm"
        );
        assert_eq!(
            ctx.cache.filter_epoch(),
            filter_epoch,
            "identical recompiled filter content must not advance the filter epoch"
        );
        let warm = ctx
            .cache
            .get(&name, RecordType::A, DNSClass::IN)
            .await
            .expect("warm entry must survive a Sync TTL-only push");
        assert!(
            warm.answers[0].ttl <= 5,
            "the warm entry must be re-clamped to the pushed max_ttl (got {})",
            warm.answers[0].ttl
        );

        // A group rule change must invalidate: the compiled group snapshots
        // differ even though the cache policy is otherwise unchanged.
        let mut group_changed = ttl_only.clone();
        let mut changed_clients: sito_clients::ClientsConfig = group_changed
            .clients
            .clone()
            .expect("clients")
            .try_into()
            .expect("clients config");
        changed_clients
            .groups
            .get_mut("kids")
            .expect("kids group")
            .custom_rules
            .push("||blocked-second.example^".to_string());
        group_changed.clients = Some(toml::Value::try_from(&changed_clients).unwrap());
        let document = toml::to_string_pretty(&group_changed).unwrap();
        apply_and_persist_document_rejecting_restart(
            &ctx,
            &group_changed,
            &document,
            FilterApply::Sync,
            None,
        )
        .await
        .expect("HA Sync group-change push");

        assert!(
            ctx.runtime.generation() > generation,
            "a group rule change must advance the generation"
        );
        assert!(
            ctx.cache.filter_epoch() > filter_epoch,
            "a group rule change must advance the filter epoch"
        );
        assert!(
            ctx.cache
                .get(&name, RecordType::A, DNSClass::IN)
                .await
                .is_none(),
            "a group rule change must invalidate entries from the old generation"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// B regression: two rapid pushes end at the newer document (a stale event
    /// for A re-reads B), but an external revert to the older A document within
    /// the old 120 s window must be applied, leaving runtime and file at A.
    #[tokio::test]
    async fn test_rapid_pushes_end_at_newest_and_external_revert_is_applied() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_rapid_pushes");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut first = (**ctx.config.load()).clone();
        first.upstream.servers = vec!["1.1.1.1".to_string()];
        let first_document = toml::to_string_pretty(&first).unwrap();
        let mut second = first.clone();
        second.upstream.servers = vec!["9.9.9.9".to_string()];
        let second_document = toml::to_string_pretty(&second).unwrap();

        // Push A then push B before A's watcher event is handled. The file
        // already contains B when the stale A event arrives.
        tokio::fs::write(&ctx.config_path, &first_document)
            .await
            .unwrap();
        tokio::fs::write(&ctx.config_path, &second_document)
            .await
            .unwrap();

        match apply_config_document_event(&ctx, &first_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::Applied(_) => {}
            other => panic!("the current file (B) must be applied, got {other:?}"),
        }
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["9.9.9.9".to_string()],
            "the stale A event must apply the current file B, not A"
        );

        // A pending stale-A event delivered after B is live re-reads B and is a
        // no-op: the runtime stays at B.
        match apply_config_document_event(&ctx, &first_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::SelfWriteIgnored => {}
            other => panic!("a stale event must re-read the live B file, got {other:?}"),
        }
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["9.9.9.9".to_string()],
            "two rapid pushes must end at the newer document"
        );

        // An external revert to A (which was a self-write moments ago) must be
        // applied: the runtime must not stay ahead of the file.
        tokio::fs::write(&ctx.config_path, &first_document)
            .await
            .unwrap();
        match apply_config_document_event(&ctx, &first_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::Applied(_) => {}
            other => panic!("an external revert must be applied, got {other:?}"),
        }
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["1.1.1.1".to_string()],
            "the runtime and file must both end at the reverted document"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The watcher suppresses only a document that already matches the live
    /// runtime; changed documents are applied normally.
    #[tokio::test]
    async fn test_config_document_event_suppresses_only_current_runtime() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_watcher");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let equal_document = toml::to_string_pretty(&**ctx.config.load()).unwrap();
        match apply_config_document_event(&ctx, &equal_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::SelfWriteIgnored => {}
            other => panic!("an equal document must be ignored, got {other:?}"),
        }

        let mut changed = (**ctx.config.load()).clone();
        changed.upstream.servers = vec!["9.9.9.9".to_string()];
        let changed_document = toml::to_string_pretty(&changed).unwrap();
        match apply_config_document_event(&ctx, &changed_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::Applied(_) => {}
            other => panic!("a changed document must be applied, got {other:?}"),
        }
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["9.9.9.9".to_string()]
        );

        match apply_config_document_event(&ctx, &changed_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::SelfWriteIgnored => {}
            other => panic!("the runtime-matching document must be suppressed, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// S2: the file watcher must enforce the same restart-only, HA write-gate
    /// and replica shared-config boundaries as the admin write paths. None of
    /// the rejected documents may be applied; the operator's file is left as
    /// written (an external edit is not the server's to rewrite).
    #[tokio::test]
    async fn test_config_document_event_rejects_restart_only_and_fenced_changes() {
        // 1. Restart-only change: rejected before any apply, file preserved.
        let temp_dir = crate::test_support::temp_dir("sito_cfg_watcher_restart_only");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();
        let mut restart_only = original.clone();
        restart_only.web = Some(toml::from_str("port = 19090").unwrap());
        let restart_document = toml::to_string_pretty(&restart_only).unwrap();
        tokio::fs::write(&ctx.config_path, &restart_document)
            .await
            .unwrap();

        match apply_config_document_event(&ctx, &restart_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::Rejected(problem) => {
                assert_eq!(problem.status, 409, "restart-only edit: {problem:?}");
                assert!(
                    problem
                        .restart_required
                        .as_deref()
                        .is_some_and(|fields| fields.contains(&"web".to_string())),
                    "the rejection must name the restart-only field: {problem:?}"
                );
            }
            other => panic!("a restart-only watcher edit must be rejected, got {other:?}"),
        }
        assert_eq!(
            **ctx.config.load(),
            original,
            "a rejected restart-only edit must not change the runtime"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            restart_document,
            "the watcher must leave the operator's file as written"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);

        // 2. A blocked/fenced HA write gate rejects a hot change before apply.
        let temp_dir = crate::test_support::temp_dir("sito_cfg_watcher_fenced");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();
        let mut hot_change = original.clone();
        hot_change.upstream.servers = vec!["9.9.9.9".to_string()];
        let hot_document = toml::to_string_pretty(&hot_change).unwrap();
        tokio::fs::write(&ctx.config_path, &hot_document)
            .await
            .unwrap();
        ctx.ha_write_gate.fence("ha_promotion_fenced");

        match apply_config_document_event(&ctx, &hot_document, FilterApply::Sync, None).await {
            ConfigFileApplyOutcome::Rejected(problem) => {
                assert_eq!(problem.status, 409, "fenced edit: {problem:?}");
                assert_eq!(
                    problem.error_type, "urn:sito:ha:promotion_fenced",
                    "the watcher must surface the same stable fence type as the API"
                );
            }
            other => panic!("a fenced watcher edit must be rejected, got {other:?}"),
        }
        assert_eq!(
            **ctx.config.load(),
            original,
            "a rejected fenced edit must not change the runtime"
        );
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            hot_document,
            "the watcher must leave the operator's file as written"
        );

        // 3. A replica slave may not change master-managed configuration
        // through the watcher either, and no watermark may be written.
        #[cfg(feature = "ha")]
        {
            let temp_dir = crate::test_support::temp_dir("sito_cfg_watcher_slave_shared");
            let mut ctx = crate::test_support::mock_context(&temp_dir).await;
            let slave_document = "config_version = 2\n[server]\nrole = \"slave\"\ninstance_name = \"slave-a\"\n[upstream]\nservers = [\"9.9.9.9\"]\n";
            tokio::fs::write(&ctx.config_path, slave_document)
                .await
                .unwrap();
            ctx.set_config(Config::from_toml_str(slave_document).unwrap());
            let original = (**ctx.config.load()).clone();
            let watermark_path = temp_dir.join("ha_watermark.toml");
            ctx.slave_tracker = Some(
                sito_ha::SlaveStatusTracker::new("slave-a".to_string(), 0, None)
                    .with_watermark_path(watermark_path.clone())
                    .expect("watermark path"),
            );

            let mut shared_change = original.clone();
            shared_change.upstream.servers = vec!["1.1.1.1".to_string()];
            let shared_document = toml::to_string_pretty(&shared_change).unwrap();
            tokio::fs::write(&ctx.config_path, &shared_document)
                .await
                .unwrap();

            match apply_config_document_event(&ctx, &shared_document, FilterApply::Sync, None).await
            {
                ConfigFileApplyOutcome::Rejected(problem) => {
                    assert_eq!(problem.status, 409, "slave shared edit: {problem:?}");
                    assert_eq!(
                        problem.error_type, "urn:sito:ha:shared_config_read_only",
                        "the watcher must enforce the replica shared boundary"
                    );
                    assert_eq!(
                        problem.shared_config_fields.as_deref().map(Vec::as_slice),
                        Some(["upstream.servers".to_string()].as_slice())
                    );
                }
                other => {
                    panic!("a shared-field watcher edit on a slave must be rejected, got {other:?}")
                }
            }
            assert_eq!(
                **ctx.config.load(),
                original,
                "a rejected shared-field edit must not change the runtime"
            );
            assert_eq!(
                tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
                shared_document,
                "the watcher must leave the operator's file as written"
            );
            assert!(
                !watermark_path.exists(),
                "a rejected shared-field edit must not write the HA watermark"
            );
            assert_eq!(
                ctx.slave_tracker.as_ref().expect("tracker").get_version(),
                0,
                "a rejected shared-field edit must not advance the applied HA version"
            );

            let _ = std::fs::remove_dir_all(&temp_dir);
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// WP-2.7: a successful apply prunes metrics for upstream names that were
    /// removed, while keeping series for names that still exist.
    #[tokio::test]
    async fn test_config_apply_prunes_removed_upstream_series() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_upstream_metrics");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["1.1.1.1".to_string()];
        ctx.config.store(std::sync::Arc::new(previous.clone()));

        for name in ["1.1.1.1", "9.9.9.9"] {
            ctx.metrics.observe_upstream_rtt(name, 0.010);
            ctx.metrics.inc_upstream_errors(name, "timeout");
            ctx.metrics.set_upstream_health(name, 0.0);
        }

        let mut candidate = previous;
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the upstream change must apply");

        let rendered = ctx.metrics.render_prometheus();
        assert!(
            !rendered.contains(r#"upstream="1.1.1.1""#),
            "a removed upstream must be pruned from every metric family: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "a retained upstream must keep its series: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_errors_total{upstream="9.9.9.9",kind="timeout"}"#),
            "a retained upstream must keep its error series: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Builds a client entry for the pruning tests. `upstreams` is `None` when
    /// the entry inherits the global list.
    fn prune_test_client(
        name: &str,
        ids: &[&str],
        use_global_upstreams: bool,
        upstreams: &[&str],
    ) -> sito_clients::ClientEntryConfig {
        sito_clients::ClientEntryConfig {
            name: name.to_string(),
            ids: ids.iter().map(|id| (*id).to_string()).collect(),
            group: "default".to_string(),
            ignore_query_log: false,
            ignore_stats: false,
            use_global_upstreams,
            upstreams: (!upstreams.is_empty()).then(|| {
                upstreams
                    .iter()
                    .map(|upstream| (*upstream).to_string())
                    .collect()
            }),
            upstream_weights: Default::default(),
            trusted: false,
        }
    }

    fn set_prune_test_clients(config: &mut Config, entries: Vec<sito_clients::ClientEntryConfig>) {
        let clients = sito_clients::ClientsConfig {
            entries,
            ..Default::default()
        };
        config.clients = Some(toml::Value::try_from(&clients).expect("[clients] serializes"));
    }

    fn seed_prune_test_metrics(ctx: &ServerContext, names: &[&str]) {
        for name in names {
            ctx.metrics.observe_upstream_rtt(name, 0.010);
            ctx.metrics.inc_upstream_errors(name, "timeout");
            ctx.metrics.set_upstream_health(name, 0.0);
        }
    }

    /// G1: an upstream that only existed in a per-client scope must be pruned
    /// when that client drops it, while a sibling scope entry survives.
    #[tokio::test]
    async fn test_config_apply_prunes_removed_client_only_upstream() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_client_only");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["9.9.9.9".to_string()];
        set_prune_test_clients(
            &mut previous,
            vec![prune_test_client(
                "laptop",
                &["10.70.0.10"],
                false,
                &["10.60.0.53", "10.60.0.54"],
            )],
        );
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["9.9.9.9", "10.60.0.53", "10.60.0.54"]);

        let mut candidate = previous;
        set_prune_test_clients(
            &mut candidate,
            vec![prune_test_client(
                "laptop",
                &["10.70.0.10"],
                false,
                &["10.60.0.53"],
            )],
        );
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the client-only upstream removal must apply");

        let rendered = ctx.metrics.render_prometheus();
        assert!(
            !rendered.contains(r#"upstream="10.60.0.54""#),
            "the removed per-client-only upstream must be pruned: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_health{upstream="10.60.0.53"}"#),
            "the retained per-client upstream must keep its series: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "the global upstream must keep its series: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1: switching a client back to the global upstream list retires its
    /// former per-client scope, so those labels are pruned.
    #[tokio::test]
    async fn test_config_apply_prunes_upstream_after_use_global_conversion() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_use_global");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["9.9.9.9".to_string()];
        set_prune_test_clients(
            &mut previous,
            vec![prune_test_client(
                "phone",
                &["10.70.0.11"],
                false,
                &["10.60.0.60"],
            )],
        );
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["9.9.9.9", "10.60.0.60"]);

        let mut candidate = previous;
        set_prune_test_clients(
            &mut candidate,
            vec![prune_test_client("phone", &["10.70.0.11"], true, &[])],
        );
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the use_global_upstreams conversion must apply");

        let rendered = ctx.metrics.render_prometheus();
        assert!(
            !rendered.contains(r#"upstream="10.60.0.60""#),
            "the retired per-client scope must be pruned: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "the global upstream must keep its series: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1: a name shared by the global list and two client scopes stays live
    /// while any scope still references it, and is pruned once the last one
    /// drops it (no sequential per-scope pruning).
    #[tokio::test]
    async fn test_config_apply_keeps_upstream_shared_across_scopes() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_shared_scope");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let shared = "9.9.9.9";

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec![shared.to_string(), "1.1.1.1".to_string()];
        set_prune_test_clients(
            &mut previous,
            vec![
                prune_test_client("one", &["10.70.0.21"], false, &[shared]),
                prune_test_client("two", &["10.70.0.22"], false, &[shared]),
            ],
        );
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &[shared, "1.1.1.1"]);

        // Drop the name from the global list only.
        let mut candidate = previous.clone();
        candidate.upstream.servers = vec!["1.1.1.1".to_string()];
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("removing the global-only reference must apply");
        assert!(
            ctx.metrics
                .render_prometheus()
                .contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "a name still live through two client scopes must not be pruned"
        );

        // Drop it from client "one"; client "two" still uses it.
        set_prune_test_clients(
            &mut candidate,
            vec![
                prune_test_client("one", &["10.70.0.21"], true, &[]),
                prune_test_client("two", &["10.70.0.22"], false, &[shared]),
            ],
        );
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("removing one of two client references must apply");
        assert!(
            ctx.metrics
                .render_prometheus()
                .contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "a name still live through the last client scope must not be pruned"
        );

        // Drop the last reference.
        set_prune_test_clients(
            &mut candidate,
            vec![
                prune_test_client("one", &["10.70.0.21"], true, &[]),
                prune_test_client("two", &["10.70.0.22"], true, &[]),
            ],
        );
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("removing the last reference must apply");
        assert!(
            !ctx.metrics
                .render_prometheus()
                .contains(r#"upstream="9.9.9.9""#),
            "the name must be pruned once no scope references it"
        );
        assert!(
            ctx.metrics
                .render_prometheus()
                .contains(r#"sito_upstream_health{upstream="1.1.1.1"}"#),
            "the retained global upstream must keep its series"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1 regression: per-domain-only removals still prune (the original
    /// `[upstream]`/`per_domain` behavior).
    #[tokio::test]
    async fn test_config_apply_prunes_removed_per_domain_upstream() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_per_domain");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["9.9.9.9".to_string()];
        previous.upstream.per_domain = vec![sito_core::config::PerDomainUpstream {
            domains: vec!["internal.example".to_string()],
            servers: vec!["10.60.0.70".to_string()],
            weights: Vec::new(),
        }];
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["9.9.9.9", "10.60.0.70"]);

        let mut candidate = previous;
        candidate.upstream.per_domain.clear();
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the per-domain removal must apply");

        let rendered = ctx.metrics.render_prometheus();
        assert!(
            !rendered.contains(r#"upstream="10.60.0.70""#),
            "a removed per-domain-only upstream must still be pruned: {rendered}"
        );
        assert!(
            rendered.contains(r#"sito_upstream_health{upstream="9.9.9.9"}"#),
            "the global upstream must keep its series: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1: a configuration without a `[clients]` section is handled as "no
    /// client scopes" instead of panicking or skipping global pruning.
    #[tokio::test]
    async fn test_config_apply_without_clients_section_does_not_panic() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_no_clients");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["1.1.1.1".to_string()];
        assert!(previous.clients.is_none(), "the test needs no [clients]");
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["1.1.1.1"]);

        let mut candidate = previous;
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("a config without [clients] must still apply");
        assert!(
            !ctx.metrics
                .render_prometheus()
                .contains(r#"upstream="1.1.1.1""#),
            "global pruning must still work without a [clients] section"
        );

        let names = active_upstream_names(&candidate).expect("no [clients] means no parse failure");
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            vec!["9.9.9.9".to_string()]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1: the `sito_dnssec_bogus_total` series for a removed per-client-only
    /// name is pruned together with the health/RTT/error series.
    #[tokio::test]
    async fn test_config_apply_prunes_dnssec_bogus_for_removed_client_upstream() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_client_bogus");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["9.9.9.9".to_string()];
        set_prune_test_clients(
            &mut previous,
            vec![prune_test_client(
                "lab",
                &["10.70.0.31"],
                false,
                &["10.60.0.80"],
            )],
        );
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["10.60.0.80"]);
        ctx.metrics.inc_dnssec_bogus("10.60.0.80");

        let mut candidate = previous;
        set_prune_test_clients(
            &mut candidate,
            vec![prune_test_client("lab", &["10.70.0.31"], true, &[])],
        );
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the client-only upstream removal must apply");

        let rendered = ctx.metrics.render_prometheus();
        assert!(
            !rendered.contains(r#"sito_dnssec_bogus_total{upstream="10.60.0.80"}"#),
            "the removed per-client name must lose its dnssec_bogus series: {rendered}"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// G1: a malformed `[clients]` section can hide a live label, so pruning is
    /// skipped (logged) instead of dropping series that may still be produced.
    #[tokio::test]
    async fn test_config_apply_skips_pruning_when_clients_malformed() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_prune_malformed_clients");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.upstream.servers = vec!["1.1.1.1".to_string()];
        // Not a table: the typed conversion fails, but the config is already
        // live (for example restored from an older in-memory snapshot).
        previous.clients = Some(toml::Value::String("not-a-table".to_string()));
        ctx.config.store(std::sync::Arc::new(previous.clone()));
        seed_prune_test_metrics(&ctx, &["1.1.1.1"]);
        assert!(
            active_upstream_names(&previous).is_none(),
            "a malformed [clients] section must not yield a name set"
        );

        let mut candidate = (**ctx.config.load()).clone();
        candidate.clients = None;
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        apply_full_config(&ctx, &candidate, FilterApply::Sync, None)
            .await
            .expect("the apply must not fail because the previous [clients] is malformed");
        assert!(
            ctx.metrics
                .render_prometheus()
                .contains(r#"sito_upstream_health{upstream="1.1.1.1"}"#),
            "pruning must be skipped when the previous [clients] section is malformed"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D-01: the HA path persists the exact document it built (preserving
    /// `[ha]`, identity and credentials) while applying the same config.
    #[tokio::test]
    async fn test_apply_and_persist_document_preserves_document() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_document");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut candidate = (**ctx.config.load()).clone();
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        candidate.dns.cache.min_ttl = 60;
        // The document intentionally contains formatting/comments the typed
        // serializer would drop; it must be written byte-for-byte.
        let document = format!(
            "{}\n# node-local section preserved by the HA applier\n",
            toml::to_string_pretty(&candidate).unwrap()
        );

        apply_and_persist_document(&ctx, &candidate, &document, FilterApply::Sync, None)
            .await
            .unwrap();

        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            document,
            "the persisted document must not be re-serialized"
        );
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["9.9.9.9".to_string()]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// S6: when the persist fails and the in-memory rollback also fails, the
    /// node must not report a generic persist error or stay ready: the live
    /// configuration and `config.toml` may now disagree.
    #[tokio::test]
    async fn test_persist_rollback_failure_marks_readiness_not_ready() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_persist_rollback_diverged");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.config_path = std::path::PathBuf::from("/proc/forbidden_diverged_test/config.toml");

        let original = (**ctx.config.load()).clone();
        let mut candidate = original.clone();
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        candidate.dns.cache.min_ttl = original.dns.cache.min_ttl.saturating_add(7);
        let document = toml::to_string_pretty(&candidate).unwrap();
        let hooks = FailRollbackCommitHooks::new();

        let error = apply_and_persist_document(
            &ctx,
            &candidate,
            &document,
            FilterApply::Sync,
            Some(&hooks),
        )
        .await
        .expect_err("the persist and its rollback must both fail");
        assert_eq!(error.status, 500);
        assert_eq!(
            error.error_type, "urn:sito:config:diverged",
            "a persist+rollback failure must use the stable divergence type: {error:?}"
        );
        assert!(
            error
                .detail
                .contains("config.toml still holds the previous document"),
            "the problem detail must describe the live/file mismatch: {}",
            error.detail
        );

        let listeners = ctx.readiness.listeners();
        assert!(
            !listeners.ready,
            "a diverged node must not report readiness"
        );
        assert_eq!(listeners.code, Some("config_divergence"));

        // The rollback failed, so the candidate is still live and the file was
        // never written. That mismatch is exactly what readiness now reports.
        assert_eq!(
            ctx.config.load().upstream.servers,
            vec!["9.9.9.9".to_string()]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[cfg(feature = "ha")]
    fn oversized_web_candidate(original: &Config) -> (Config, String) {
        let mut candidate = original.clone();
        // A hot field that survives HA sanitization and pushes the signed
        // bundle over the 1 MiB replication limit.
        candidate.web = Some(
            toml::from_str(&format!(
                "public_url = \"https://example.test/{}\"",
                "x".repeat(1_100_000)
            ))
            .unwrap(),
        );
        let document = toml::to_string_pretty(&candidate).unwrap();
        assert!(
            document.len() > 1024 * 1024,
            "the oversized fixture must exceed the 1 MiB replication limit"
        );
        (candidate, document)
    }

    #[cfg(feature = "ha")]
    async fn master_context_for_oversized(
        temp_dir: &std::path::Path,
        label: &str,
    ) -> crate::state::ServerContext {
        let mut ctx = crate::test_support::mock_context(temp_dir).await;
        ctx.master_coordinator = Some(sito_ha::MasterCoordinator::new(
            label.to_string(),
            0,
            std::sync::Arc::new(
                sito_ha::Ed25519SigningKey::generate().expect("test signing key must generate"),
            ),
            ctx.metrics.clone(),
        ));
        ctx
    }

    /// An oversized bundle whose in-memory rollback also fails must not claim
    /// the previous configuration is active: the live runtime may still be the
    /// rejected candidate while the previous document was restored on disk.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_oversized_bundle_rollback_failure_marks_readiness_not_ready() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_oversized_rollback_diverged");
        let ctx = master_context_for_oversized(&temp_dir, "oversized-rollback-test").await;

        let original = (**ctx.config.load()).clone();
        let (candidate, document) = oversized_web_candidate(&original);
        let hooks = FailRollbackCommitHooks::new();

        let error = apply_and_persist_document(
            &ctx,
            &candidate,
            &document,
            FilterApply::Sync,
            Some(&hooks),
        )
        .await
        .expect_err("the oversized publish and its rollback must both fail");

        assert_eq!(error.status, 500, "{error:?}");
        assert_eq!(error.error_type, "urn:sito:config:diverged");
        assert!(
            error.detail.contains("oversized HA bundle")
                && error.detail.contains("rollback")
                && error.detail.contains("injected rollback commit failure"),
            "the detail must name the oversized bundle and the failed rollback: {}",
            error.detail
        );
        let listeners = ctx.readiness.listeners();
        assert!(
            !listeners.ready,
            "a diverged node must not report readiness"
        );
        assert_eq!(listeners.code, Some("config_divergence"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// The file-watcher variant has the same divergence contract: the external
    /// file is never rewritten, but a failed live rollback must be truthful.
    #[cfg(feature = "ha")]
    #[tokio::test]
    async fn test_oversized_watcher_apply_rollback_failure_reports_divergence() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_oversized_watcher_diverged");
        let ctx = master_context_for_oversized(&temp_dir, "oversized-watcher-test").await;

        let original = (**ctx.config.load()).clone();
        let (_candidate, document) = oversized_web_candidate(&original);
        tokio::fs::write(&ctx.config_path, &document).await.unwrap();
        let hooks = FailRollbackCommitHooks::new();

        let outcome =
            apply_config_document_event(&ctx, &document, FilterApply::Sync, Some(&hooks)).await;

        let ConfigFileApplyOutcome::Rejected(error) = outcome else {
            panic!("an oversized watcher apply must be rejected, got {outcome:?}");
        };
        assert_eq!(error.status, 500, "{error:?}");
        assert_eq!(error.error_type, "urn:sito:config:diverged");
        assert!(
            error.detail.contains("injected rollback commit failure")
                && error.detail.contains("external file was not rewritten"),
            "the detail must explain the preserved file and failed rollback: {}",
            error.detail
        );
        let listeners = ctx.readiness.listeners();
        assert!(
            !listeners.ready,
            "a diverged node must not report readiness"
        );
        assert_eq!(listeners.code, Some("config_divergence"));
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            document,
            "the watcher must never rewrite the operator's file"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D-01: a persist failure rolls the applied components back, including
    /// the live filter snapshot.
    #[tokio::test]
    async fn test_apply_and_persist_document_rolls_back_on_persist_failure() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_document_rollback");
        let mut ctx = crate::test_support::mock_context(&temp_dir).await;
        ctx.config_path = std::path::PathBuf::from("/proc/forbidden_document_test/config.toml");

        let original_ttl = ctx.config.load().dns.cache.min_ttl;
        let mut candidate = (**ctx.config.load()).clone();
        candidate.dns.cache.min_ttl = original_ttl.saturating_add(42);
        candidate.filtering.custom_rules = vec!["||must-not-stick.test^".to_string()];
        let document = toml::to_string_pretty(&candidate).unwrap();

        let err = apply_and_persist_document(&ctx, &candidate, &document, FilterApply::Sync, None)
            .await
            .expect_err("persist must fail");
        assert_eq!(err.status, 500);
        assert_eq!(ctx.config.load().dns.cache.min_ttl, original_ttl);
        assert!(
            ctx.runtime
                .snapshot()
                .config
                .filtering
                .custom_rules
                .is_empty(),
            "the runtime snapshot must be rolled back"
        );
        assert_eq!(
            ctx.filter.rule_count(),
            0,
            "the live filter snapshot must be rolled back"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_restart_required_matrix_is_truthful() {
        let old = Config::default();
        let mut new = old.clone();

        // Hot-applied sections must not claim restart-required.
        new.dns.port = old.dns.port.saturating_add(1);
        new.dns.rate_limit_per_ip = old.dns.rate_limit_per_ip.saturating_add(1);
        new.server.log_level = "debug".to_string();
        new.upstream.servers = vec!["9.9.9.9".to_string()];
        assert!(
            restart_required_fields(&old, &new).is_empty(),
            "hot-applied fields reported as restart-only: {:?}",
            restart_required_fields(&old, &new)
        );

        // Restart-only sections are reported.
        let mut auth = toml::Table::new();
        auth.insert("session_ttl_hours".to_string(), toml::Value::Integer(1));
        new.auth = Some(toml::Value::Table(auth));
        let fields = restart_required_fields(&old, &new);
        assert!(fields.iter().any(|f| f == "auth"), "got {fields:?}");

        new.web = Some(toml::from_str::<toml::Value>("port = 9090").unwrap());
        let fields = restart_required_fields(&old, &new);
        assert!(fields.iter().any(|f| f == "web"), "got {fields:?}");

        // Hot-applied `[web]` settings must not be reported as restart-only.
        let mut new_web = old.clone();
        new_web.web = Some(
            toml::from_str::<toml::Value>(
                r#"
                trusted_proxies = ["10.0.0.1"]
                public_url = "https://dns.example.com"
                "#,
            )
            .unwrap(),
        );
        assert!(
            restart_required_fields(&old, &new_web).is_empty(),
            "trusted_proxies/public_url are hot-applied: {:?}",
            restart_required_fields(&old, &new_web)
        );

        // `dns.doh_dedicated_hostname` is rebound in-process by the watcher and
        // must not be reported (WP-6.5 false positive).
        let mut new2 = old.clone();
        new2.dns.doh_dedicated_hostname = "dns.example.com".to_string();
        assert!(
            restart_required_fields(&old, &new2).is_empty(),
            "changing only the DoH hostname must not require a restart: {:?}",
            restart_required_fields(&old, &new2)
        );
    }

    /// D5a: `auth.api_rate_limit_per_minute` is deliberately hot-applied so an
    /// operator can tune the account ceiling without a restart, unlike the rest
    /// of `[auth]`.
    #[tokio::test]
    async fn test_api_rate_limit_change_is_hot_applied() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_api_rate_limit");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let previous = (**ctx.config.load()).clone();
        let mut candidate = previous.clone();
        candidate.auth =
            Some(toml::from_str("api_rate_limit_per_minute = 10").expect("valid [auth] table"));

        let report = apply_full_config(&ctx, &candidate, FilterApply::Deferred, None)
            .await
            .expect("a rate-limit-only auth change must apply without a restart");
        assert!(
            report.restart_required.is_empty(),
            "the live rate limit must not claim restart-required: {:?}",
            report.restart_required
        );
        assert_eq!(
            ctx.auth_mgr.api_rate_limit_per_minute(),
            10,
            "the live limiter must pick up the applied configuration"
        );

        // Other [auth] policy changes still require a restart.
        let mut restarting = candidate.clone();
        restarting.auth = Some(
            toml::from_str(
                "api_rate_limit_per_minute = 10\nlogin_rate_limit = 7\nsession_ttl_hours = 12",
            )
            .expect("valid [auth] table"),
        );
        assert!(
            restart_required_fields(&candidate, &restarting)
                .iter()
                .any(|field| field == "auth"),
            "restart-only auth policy must still be reported"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// `[dns.tls]` is the effective TLS source (top-level `[tls]` is the
    /// alias). Both must be restart-required, as must legacy `[web] acme_*`
    /// keys resolved through `get_acme_config()`.
    #[test]
    fn test_restart_required_tracks_effective_tls_and_legacy_acme() {
        let old = Config::default();

        let mut dns_tls = old.clone();
        dns_tls.dns.tls = Some(
            toml::from_str::<sito_core::config::TlsConfig>(
                r#"
                cert = "/etc/sito/new-cert.pem"
                key = "/etc/sito/new-key.pem"
                "#,
            )
            .unwrap(),
        );
        assert!(
            restart_required_fields(&old, &dns_tls)
                .iter()
                .any(|field| field == "tls"),
            "[dns.tls] changes feed the startup TLS acceptors"
        );

        let mut top_level_tls = old.clone();
        top_level_tls.tls = dns_tls.dns.tls.clone();
        assert!(
            restart_required_fields(&old, &top_level_tls)
                .iter()
                .any(|field| field == "tls"),
            "top-level [tls] is still a supported alias and requires a restart"
        );

        let mut legacy_acme = old.clone();
        legacy_acme.web = Some(
            toml::from_str::<toml::Value>(
                r#"
                acme_enabled = true
                acme_domains = ["dns.example.com"]
                "#,
            )
            .unwrap(),
        );
        assert!(
            restart_required_fields(&old, &legacy_acme)
                .iter()
                .any(|field| field == "acme"),
            "legacy [web] acme_* keys are resolved by get_acme_config() and must be restart-required"
        );

        // An unrelated [web] change remains hot-applied.
        let mut unrelated_web = old.clone();
        unrelated_web.web =
            Some(toml::from_str::<toml::Value>(r#"trusted_proxies = ["10.0.0.1"]"#).unwrap());
        assert_eq!(
            restart_required_fields(&old, &unrelated_web),
            Vec::<String>::new()
        );
    }

    /// Regression: HA restores the slave's node-local `[web]` identity before
    /// the restart check runs. A master with `web.enabled = true` (and its own
    /// proxy/public-URL settings) must therefore not make a slave that
    /// disabled the listener report `restart_required: web`. A genuine
    /// listener-shape change on the slave still requires a restart.
    #[test]
    fn test_restart_web_ignores_preserved_node_local_identity() {
        let live = Config::from_toml_str(
            r#"
config_version = 2

[web]
enabled = false
bind = "127.0.0.1"
port = 8081
trusted_proxies = ["10.0.0.2"]
metrics_auth = false
public_url = "https://slave.example"
tls_terminated_by_proxy = true
"#,
        )
        .expect("live slave config");

        // Document as produced by `build_persisted_config`: the live web
        // identity is restored while the master's cluster-shared `[web]`
        // keys survive.
        let preserved = Config::from_toml_str(
            r#"
config_version = 2

[web]
enabled = false
bind = "127.0.0.1"
port = 8081
trusted_proxies = ["10.0.0.2"]
metrics_auth = false
public_url = "https://slave.example"
tls_terminated_by_proxy = true
acme_enabled = false
"#,
        )
        .expect("merged persisted config");

        assert!(
            restart_required_fields(&live, &preserved).is_empty(),
            "preserved node-local web identity must not require a restart: {:?}",
            restart_required_fields(&live, &preserved)
        );

        // Changing the actual listener shape locally still requires a restart.
        let mut enabled = preserved.clone();
        let mut web = enabled.get_web_config();
        web.enabled = true;
        enabled.set_web_config(web);
        let fields = restart_required_fields(&live, &enabled);
        assert!(
            fields.iter().any(|field| field == "web"),
            "a genuine web listener change must still be reported: {fields:?}"
        );
    }

    /// Regression: `[auth]` was compared as raw TOML, so a master that spells
    /// out the default policy (or carries inert legacy keys) was treated as a
    /// restart-only change against a slave that omits `[auth]`. That made
    /// every push fail with `restart_required: auth`. Only a real effective
    /// policy difference may require a restart.
    #[test]
    fn test_restart_auth_compares_effective_policy_not_raw_toml() {
        let without_auth = Config::default();

        let mut with_default_auth = without_auth.clone();
        with_default_auth.auth = Some(
            toml::from_str(
                r"
                session_ttl_hours = 24
                login_rate_limit = 5
                session_persist = true
                token_default_ttl_days = 90
                ",
            )
            .unwrap(),
        );
        assert!(
            restart_required_fields(&without_auth, &with_default_auth).is_empty(),
            "explicit defaults must be equivalent to omitting [auth]: {:?}",
            restart_required_fields(&without_auth, &with_default_auth)
        );
        assert!(
            restart_required_fields(&with_default_auth, &without_auth).is_empty(),
            "removing an explicit-default [auth] must not require a restart: {:?}",
            restart_required_fields(&with_default_auth, &without_auth)
        );

        // Sanitization strips these inert legacy keys from replicated bundles;
        // their presence must not look like a policy change either.
        let mut legacy_auth = without_auth.clone();
        legacy_auth.auth = Some(
            toml::from_str(
                r#"
                admin_password_hash = "$argon2id$legacy"
                tokens = ["legacy-token"]
                "#,
            )
            .unwrap(),
        );
        assert!(
            restart_required_fields(&without_auth, &legacy_auth).is_empty(),
            "inert legacy [auth] keys must not require a restart: {:?}",
            restart_required_fields(&without_auth, &legacy_auth)
        );

        // A genuine policy change still needs a restart.
        let mut changed_policy = without_auth.clone();
        changed_policy.auth = Some(toml::from_str("session_ttl_hours = 1").unwrap());
        let fields = restart_required_fields(&without_auth, &changed_policy);
        assert!(
            fields.iter().any(|field| field == "auth"),
            "a real [auth] policy change must be reported: {fields:?}"
        );
    }

    /// Hook used to observe what the runtime snapshot contains at the moment
    /// hook-owned components are applied.
    struct RuntimeProbeHook {
        runtime: Arc<sito_runtime::RuntimeState>,
        seen_filter_enabled: Arc<std::sync::atomic::AtomicBool>,
        fail: bool,
    }

    impl ConfigApplyHooks for RuntimeProbeHook {
        fn prepare<'a>(
            &'a self,
            cfg: &'a Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> PrepareFuture<'a> {
            Box::pin(async move {
                // A prepare stage must observe the previous generation.
                self.seen_filter_enabled.store(
                    self.runtime.snapshot().config.filtering.enabled,
                    std::sync::atomic::Ordering::SeqCst,
                );
                if self.fail {
                    return Err(ApplyError::Internal("injected hook failure".to_string()));
                }
                Ok(PreparedHooks {
                    dnssec_policy: DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(&self, _prepared: PreparedHooks) -> ApplyFuture<'_> {
            Box::pin(async { Ok(()) })
        }
    }

    /// WP-1.4: config, clients, rewrites and the compiled filter snapshot are
    /// staged first and published together. A prepare hook observes the old
    /// generation; after apply a reader observes the new config and the new
    /// rules from one snapshot.
    #[tokio::test]
    async fn test_apply_publishes_config_and_filter_together_after_staging() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_filter_order");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.filtering.enabled = false;
        previous.filtering.lists.clear();
        previous.filtering.custom_rules.clear();
        ctx.config.store(Arc::new(previous.clone()));

        let mut candidate = previous.clone();
        candidate.filtering.enabled = true;
        candidate.filtering.custom_rules = vec!["||ordered.example^".to_string()];

        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook = RuntimeProbeHook {
            runtime: Arc::clone(&ctx.runtime),
            seen_filter_enabled: Arc::clone(&seen),
            fail: false,
        };
        apply_full_config(&ctx, &candidate, FilterApply::Sync, Some(&hook))
            .await
            .unwrap();

        assert!(
            !seen.load(std::sync::atomic::Ordering::SeqCst),
            "prepare must observe the previous generation, not the candidate"
        );
        let snapshot = ctx.runtime.snapshot();
        assert_eq!(
            snapshot.config.filtering.custom_rules,
            vec!["||ordered.example^".to_string()]
        );
        let filter = snapshot
            .filter
            .as_ref()
            .expect("the applied generation carries the compiled filter");
        assert_eq!(filter.rule_count, 1);
        assert_eq!(ctx.filter.rule_count(), 1);
        assert_eq!(ctx.filter.status().state, sito_filter::FilterState::Ready);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// P1-26: a later hook failure rolls the runtime snapshot back so the old
    /// config and the old filter snapshot both remain active.
    #[tokio::test]
    async fn test_failed_hook_leaves_old_config_and_filter() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_filter_hook_fail");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut previous = (**ctx.config.load()).clone();
        previous.filtering.enabled = true;
        previous.filtering.custom_rules = vec!["||old.example^".to_string()];
        apply_full_config(&ctx, &previous, FilterApply::Sync, None)
            .await
            .unwrap();
        assert_eq!(ctx.filter.rule_count(), 1);

        let mut candidate = previous.clone();
        candidate.filtering.custom_rules = vec!["||new.example^".to_string()];

        let hook = RuntimeProbeHook {
            runtime: Arc::clone(&ctx.runtime),
            seen_filter_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fail: true,
        };
        apply_full_config(&ctx, &candidate, FilterApply::Sync, Some(&hook))
            .await
            .expect_err("the injected hook failure must reject the apply");

        assert_eq!(
            ctx.runtime.snapshot().config.filtering.custom_rules,
            vec!["||old.example^".to_string()],
            "the runtime snapshot must be rolled back"
        );
        let snapshot = ctx.filter.snapshot();
        let client = sito_core::client::ClientContext::new("127.0.0.1".parse().unwrap());
        assert!(
            snapshot
                .evaluate("old.example", sito_proto::RecordType::A, &client)
                .is_blocked(),
            "the old filter snapshot must remain active"
        );
        assert!(
            snapshot
                .evaluate("new.example", sito_proto::RecordType::A, &client)
                .is_allowed(),
            "the rejected filter snapshot must not remain active"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    mod write_serialization {
        use super::*;
        use crate::auth::AuthUser;
        use crate::auth::RequireOperator;
        use crate::auth::token::Role;
        use crate::models::{ClientDto, UpdateFilterListRequest, UpstreamConfigDto};
        use axum::Json;
        use axum::extract::{Extension, Path, State};
        use sito_core::config::FilterListConfig;

        fn operator() -> RequireOperator {
            RequireOperator(AuthUser {
                username: "operator".to_string(),
                role: Role::Operator,
                token_id: None,
                owner: None,
            })
        }

        fn local_list(temp_dir: &std::path::Path) -> FilterListConfig {
            let list_path = temp_dir.join("local-list.txt");
            std::fs::write(&list_path, "||ads.example^\n||tracker.example^\n").unwrap();
            FilterListConfig {
                name: "Local".to_string(),
                url: format!("file://{}", list_path.display()),
                enabled: true,
                refresh_hours: None,
            }
        }

        /// Two admin writers started concurrently must both survive: the second
        /// one re-reads the config only after acquiring `apply_lock`, so it
        /// cannot overwrite the first one's change with a stale snapshot.
        #[tokio::test]
        async fn test_concurrent_filter_toggle_and_client_save_preserve_both() {
            let temp_dir = crate::test_support::temp_dir("sito_cfg_concurrent_writers");
            let ctx = crate::test_support::mock_context(&temp_dir).await;

            let mut seed = (**ctx.config.load()).clone();
            seed.filtering.lists = vec![local_list(&temp_dir)];
            apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
                .await
                .unwrap();

            let toggle = crate::handlers::filtering::update_filter_list(
                operator(),
                State(ctx.clone()),
                Path("Local".to_string()),
                Json(UpdateFilterListRequest {
                    name: None,
                    url: None,
                    enabled: Some(false),
                    refresh_hours: None,
                }),
            );
            let add = crate::handlers::clients::create_client(
                operator(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
                Json(ClientDto {
                    name: "phone".to_string(),
                    ip: vec!["10.50.0.5".to_string()],
                    mac: Vec::new(),
                    subnet: Vec::new(),
                    group: "default".to_string(),
                    doh_path: None,
                    dot_sni: None,
                    ignore_query_log: false,
                    ignore_stats: false,
                    use_global_upstreams: None,
                    upstreams: None,
                    upstream_weights: None,
                    trusted: None,
                    has_secret: false,
                    secret_hint: None,
                }),
            );

            let (toggle_result, add_result) = tokio::join!(toggle, add);
            let _ = toggle_result.expect("filter toggle must succeed");
            let _ = add_result.expect("client save must succeed");

            let live = ctx.config.load();
            assert_eq!(
                live.filtering.lists.len(),
                1,
                "the filter list must not be lost by the concurrent client save"
            );
            assert!(
                !live.filtering.lists[0].enabled,
                "the filter toggle must not be overwritten by the client save"
            );
            let live_clients: sito_clients::ClientsConfig =
                live.clients.clone().unwrap().try_into().unwrap();
            assert!(
                live_clients.entries.iter().any(|c| c.name == "phone"),
                "the client save must not be overwritten by the filter toggle"
            );

            // The same both-changes invariant must hold in the runtime snapshot
            // and in the persisted file (which is what a restart reads).
            let snapshot = ctx.runtime.snapshot();
            assert!(!snapshot.config.filtering.lists[0].enabled);
            let runtime_clients: sito_clients::ClientsConfig =
                snapshot.config.clients.clone().unwrap().try_into().unwrap();
            assert!(runtime_clients.entries.iter().any(|c| c.name == "phone"));

            let persisted =
                Config::from_toml_str(&tokio::fs::read_to_string(&ctx.config_path).await.unwrap())
                    .expect("persisted config must parse");
            assert_eq!(persisted.filtering.lists.len(), 1);
            assert!(!persisted.filtering.lists[0].enabled);
            let persisted_clients: sito_clients::ClientsConfig =
                persisted.clients.clone().unwrap().try_into().unwrap();
            assert!(persisted_clients.entries.iter().any(|c| c.name == "phone"));

            let _ = std::fs::remove_dir_all(&temp_dir);
        }

        /// A persist failure must not leave a partially applied writer live.
        #[tokio::test]
        async fn test_config_write_persist_failure_rolls_back_live_state() {
            let temp_dir = crate::test_support::temp_dir("sito_cfg_write_rollback");
            let mut ctx = crate::test_support::mock_context(&temp_dir).await;

            let mut seed = (**ctx.config.load()).clone();
            seed.filtering.lists = vec![local_list(&temp_dir)];
            seed.filtering.custom_rules = vec!["||keep.test^".to_string()];
            seed.upstream.servers = vec!["1.1.1.1".to_string()];
            let mut clients: sito_clients::ClientsConfig = seed
                .clients
                .clone()
                .map_or_else(Default::default, |value| value.try_into().unwrap());
            clients.entries.push(sito_clients::ClientEntryConfig {
                name: "keep".to_string(),
                ids: vec!["10.60.0.5".to_string()],
                group: "default".to_string(),
                ignore_query_log: false,
                ignore_stats: false,
                use_global_upstreams: true,
                upstreams: None,
                upstream_weights: Default::default(),
                trusted: false,
            });
            seed.clients = Some(toml::Value::try_from(&clients).unwrap());
            apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
                .await
                .unwrap();

            let previous_runtime = ctx.runtime.snapshot();
            let previous_upstreams = ctx.upstream.statuses().await;
            let previous_rules = ctx.filter.snapshot().rules.len();

            // Every write now fails at the persist step, after the live apply.
            ctx.config_path = std::path::PathBuf::from("/proc/forbidden_writer_test/config.toml");

            let filter_err = crate::handlers::filtering::set_filtering_rules(
                operator(),
                State(ctx.clone()),
                Json(crate::models::CustomRulesDto {
                    rules: vec!["||must-not-stick.test^".to_string()],
                }),
            )
            .await
            .expect_err("filter persist must fail");
            assert_eq!(filter_err.status, 500);
            assert_eq!(
                ctx.config.load().filtering.custom_rules,
                vec!["||keep.test^".to_string()],
                "the previous filter rules must stay live"
            );
            assert_eq!(
                ctx.filter.snapshot().rules.len(),
                previous_rules,
                "the previous filter snapshot must stay live"
            );

            let client_err = crate::handlers::clients::create_client(
                operator(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
                Json(ClientDto {
                    name: "must-not-stick".to_string(),
                    ip: vec!["10.60.0.9".to_string()],
                    mac: Vec::new(),
                    subnet: Vec::new(),
                    group: "default".to_string(),
                    doh_path: None,
                    dot_sni: None,
                    ignore_query_log: false,
                    ignore_stats: false,
                    use_global_upstreams: None,
                    upstreams: None,
                    upstream_weights: None,
                    trusted: None,
                    has_secret: false,
                    secret_hint: None,
                }),
            )
            .await
            .expect_err("client persist must fail");
            assert_eq!(client_err.status, 500);
            let live_clients: sito_clients::ClientsConfig = ctx
                .config
                .load()
                .clients
                .clone()
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(
                live_clients
                    .entries
                    .iter()
                    .map(|c| c.name.as_str())
                    .collect::<Vec<_>>(),
                vec!["keep"],
                "the previous client must stay live"
            );
            let registry = ctx.clients.load();
            let mut probe = sito_core::client::ClientContext::new("10.60.0.9".parse().unwrap());
            let _ = registry.resolve(&mut probe, registry.timezone().at_utc(chrono::Utc::now()));
            assert!(
                probe.client_name.is_none(),
                "the rejected client must not reach the registry"
            );

            let upstream_err = crate::handlers::upstream::update_upstream_config(
                operator(),
                State(ctx.clone()),
                Extension(ApplyHooks::default()),
                Json(UpstreamConfigDto {
                    servers: vec!["9.9.9.9".to_string()],
                    bootstrap: vec!["1.0.0.1".to_string()],
                    strategy: "failover".to_string(),
                    timeout_ms: 2000,
                    probe_domain: "example.com".to_string(),
                    pool_size: 2,
                    weights: None,
                    per_domain: None,
                }),
            )
            .await
            .expect_err("upstream persist must fail");
            assert_eq!(upstream_err.status, 500);
            assert_eq!(
                ctx.config.load().upstream.servers,
                vec!["1.1.1.1".to_string()],
                "the previous upstream config must stay live"
            );
            assert_eq!(
                ctx.upstream.statuses().await,
                previous_upstreams,
                "the previous upstream manager must stay live"
            );
            assert_eq!(
                ctx.runtime.snapshot().config.filtering.custom_rules,
                previous_runtime.config.filtering.custom_rules,
                "the runtime snapshot must be rolled back after each failure"
            );

            let _ = std::fs::remove_dir_all(&temp_dir);
        }

        /// Guard against re-introducing a direct config write in an admin
        /// handler: every write must acquire `apply_lock` and persist through
        /// the apply pipeline.
        ///
        /// Startup/restore-only code that cannot use the runtime pipeline may
        /// be whitelisted by adding its `src/...` path here with a comment.
        #[test]
        fn test_no_direct_config_writes_in_handlers_or_ui() {
            let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
            let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(src.join("handlers"))
                .expect("handlers directory")
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
                .collect();
            files.push(src.join("ui").join("handlers.rs"));

            // Startup/restore-only exceptions (none today).
            let allowlist: &[&str] = &[];
            let mut offenders = Vec::new();
            for file in files {
                let Ok(content) = std::fs::read_to_string(&file) else {
                    continue;
                };
                let relative = file
                    .strip_prefix(&src)
                    .unwrap_or(&file)
                    .display()
                    .to_string();
                for (index, line) in content.lines().enumerate() {
                    // `config_writer::save_config_document_atomic` is the only
                    // persistence primitive; handlers must go through
                    // `config_apply` instead of calling it directly.
                    if line.contains("save_config") && !allowlist.contains(&relative.as_str()) {
                        offenders.push(format!("{relative}:{}", index + 1));
                    }
                }
            }

            assert!(
                offenders.is_empty(),
                "direct config writes bypass the apply lock: {offenders:?}"
            );
        }
    }

    /// D11: the preview matrix must cover exactly the fields the comparison
    /// can report. Each name is reachable with a minimal mutation.
    #[test]
    fn test_restart_matrix_names_are_all_reachable() {
        let old = Config::default();
        let names = restart_required_field_names();
        let mut seen = std::collections::HashSet::new();

        let mutations: Vec<(&str, Config)> = vec![
            ("server.role", {
                let mut c = old.clone();
                c.server.role = "slave".to_string();
                c
            }),
            ("server.instance_name", {
                let mut c = old.clone();
                c.server.instance_name = "other".to_string();
                c
            }),
            ("server.data_dir", {
                let mut c = old.clone();
                c.server.data_dir = std::path::PathBuf::from("/srv/sito");
                c
            }),
            ("server.log_format", {
                let mut c = old.clone();
                c.server.log_format = "pretty".to_string();
                c
            }),
            ("auth", {
                let mut c = old.clone();
                c.auth = Some(toml::from_str::<toml::Value>("session_ttl_hours = 1").unwrap());
                c
            }),
            ("web", {
                let mut c = old.clone();
                c.web = Some(toml::from_str::<toml::Value>("port = 9090").unwrap());
                c
            }),
            ("tls", {
                let mut c = old.clone();
                c.dns.tls = Some(
                    toml::from_str::<sito_core::config::TlsConfig>(
                        "cert = \"/etc/sito/cert.pem\"\nkey = \"/etc/sito/key.pem\"",
                    )
                    .unwrap(),
                );
                c
            }),
            ("acme", {
                let mut c = old.clone();
                c.acme = Some(sito_core::config::AcmeConfig {
                    enabled: true,
                    domains: vec!["dns.example.com".to_string()],
                    ..Default::default()
                });
                c
            }),
            ("ha", {
                let mut c = old.clone();
                c.ha = Some(toml::from_str::<toml::Value>("replication_port = 8954").unwrap());
                c
            }),
            ("integrations", {
                let mut c = old.clone();
                c.integrations =
                    Some(toml::from_str::<toml::Value>("[lists]\nrefresh_hours = 12").unwrap());
                c
            }),
        ];

        for (expected, candidate) in mutations {
            let fields = restart_required_fields(&old, &candidate);
            assert!(
                fields.iter().any(|field| field == expected),
                "mutation should report '{expected}': {fields:?}"
            );
            for field in fields {
                assert!(
                    names.contains(&field.as_str()),
                    "reported field '{field}' is missing from the preview matrix"
                );
                seen.insert(field);
            }
        }

        for name in names {
            assert!(
                seen.contains(name),
                "restart-only field '{name}' has no reachable mutation; the matrix is not truthful"
            );
        }
    }

    /// Reload parity: every restart-only name reported by the matrix is
    /// restored by [`preserve_restart_only`], while hot siblings in the same
    /// section keep the candidate values.
    #[test]
    fn test_preserve_restart_only_matrix_parity() {
        let previous = Config::default();

        for name in restart_required_field_names() {
            let mut candidate = previous.clone();
            match name {
                "server.role" => candidate.server.role = "slave".to_string(),
                "server.instance_name" => candidate.server.instance_name = "other".to_string(),
                "server.data_dir" => {
                    candidate.server.data_dir = std::path::PathBuf::from("/srv/other");
                }
                "server.log_format" => candidate.server.log_format = "pretty".to_string(),
                "auth" => {
                    candidate.auth =
                        Some(toml::from_str::<toml::Value>("session_ttl_hours = 1").unwrap());
                }
                "web" => {
                    candidate.web = Some(toml::from_str::<toml::Value>("port = 9090").unwrap());
                }
                "tls" => {
                    candidate.dns.tls = Some(
                        toml::from_str::<sito_core::config::TlsConfig>(
                            "cert = \"/etc/sito/cert.pem\"\nkey = \"/etc/sito/key.pem\"",
                        )
                        .unwrap(),
                    );
                }
                "acme" => {
                    candidate.acme = Some(sito_core::config::AcmeConfig {
                        enabled: true,
                        domains: vec!["dns.example.com".to_string()],
                        ..Default::default()
                    });
                }
                "ha" => {
                    candidate.ha =
                        Some(toml::from_str::<toml::Value>("replication_port = 8954").unwrap());
                }
                "integrations" => {
                    candidate.integrations =
                        Some(toml::from_str::<toml::Value>("[lists]\nrefresh_hours = 12").unwrap());
                }
                other => panic!("unhandled restart-only field '{other}'"),
            }

            let reported = restart_required_fields(&previous, &candidate);
            assert!(
                reported.iter().any(|field| field == name),
                "mutation for '{name}' reported {reported:?}"
            );
            let preserved = preserve_restart_only(&previous, &candidate);
            let residual = restart_required_fields(&previous, &preserved);
            assert!(
                residual.is_empty(),
                "'{name}' was not preserved; still restart-only: {residual:?}"
            );
        }

        // Hot fields in a restart-only section follow the candidate while the
        // restart-only siblings stay at the previous values.
        let mut mixed = previous.clone();
        mixed.auth = Some(
            toml::from_str::<toml::Value>("session_ttl_hours = 1\napi_rate_limit_per_minute = 42")
                .unwrap(),
        );
        mixed.web = Some(
            toml::from_str::<toml::Value>(
                "port = 9090\ntrusted_proxies = [\"10.0.0.1\"]\nmetrics_auth = false\nidempotency_ttl_hours = 48",
            )
            .unwrap(),
        );
        let preserved = preserve_restart_only(&previous, &mixed);
        assert_eq!(
            preserved.get_auth_config().session_ttl_hours,
            previous.get_auth_config().session_ttl_hours,
            "auth restart-only policy must be preserved"
        );
        assert_eq!(
            preserved.get_auth_config().api_rate_limit_per_minute,
            42,
            "the hot API rate limit must follow the candidate"
        );
        assert_eq!(
            preserved.get_web_config().port,
            previous.get_web_config().port,
            "web listener settings must be preserved"
        );
        assert_eq!(
            preserved.get_web_config().trusted_proxies,
            vec!["10.0.0.1".parse::<std::net::IpAddr>().unwrap()],
            "hot web settings must follow the candidate"
        );
        assert!(
            !preserved.get_web_config().metrics_auth,
            "hot web metrics_auth must follow the candidate"
        );
        assert_eq!(preserved.get_web_config().idempotency_ttl_hours, 48);

        // Legacy `[web] acme_*` aliases are restart-only through the "acme"
        // matrix entry even though they live in the web section.
        let mut legacy_acme = previous.clone();
        legacy_acme.web = Some(
            toml::from_str::<toml::Value>(
                "acme_enabled = true\nacme_domains = [\"dns.example.com\"]",
            )
            .unwrap(),
        );
        let reported = restart_required_fields(&previous, &legacy_acme);
        assert!(
            reported.iter().any(|field| field == "acme"),
            "legacy acme aliases must be reported: {reported:?}"
        );
        let preserved = preserve_restart_only(&previous, &legacy_acme);
        assert!(
            restart_required_fields(&previous, &preserved).is_empty(),
            "legacy acme aliases must be preserved"
        );
        assert!(
            preserved.get_acme_config().is_none_or(|acme| !acme.enabled),
            "the previous acme configuration must be preserved"
        );
    }

    /// WP-1.4 acceptance: the admin API, HA push and file watcher all execute
    /// the same staged apply and publish exactly one runtime generation.
    #[tokio::test]
    async fn test_api_ha_and_watcher_share_one_apply_function() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_apply_parity");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut api_config = (**ctx.config.load()).clone();
        api_config.upstream.servers = vec!["1.1.1.1".to_string()];
        let generation = ctx.runtime.generation();
        let applies = ctx.runtime.apply_count();
        apply_and_persist_config(&ctx, &api_config, FilterApply::Deferred, None)
            .await
            .expect("admin API apply");
        assert_eq!(ctx.runtime.apply_count(), applies + 1, "API applies once");
        assert_eq!(
            ctx.runtime.generation(),
            generation.next(),
            "API advances the generation"
        );
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["1.1.1.1"]
        );

        // HA slave push: same function, exact document preserved.
        let mut ha_config = api_config.clone();
        ha_config.upstream.servers = vec!["9.9.9.9".to_string()];
        let ha_document = toml::to_string_pretty(&ha_config).unwrap();
        let generation = ctx.runtime.generation();
        let applies = ctx.runtime.apply_count();
        apply_and_persist_document_rejecting_restart(
            &ctx,
            &ha_config,
            &ha_document,
            FilterApply::Deferred,
            None,
        )
        .await
        .expect("HA apply");
        assert_eq!(ctx.runtime.apply_count(), applies + 1, "HA applies once");
        assert_eq!(
            ctx.runtime.generation(),
            generation.next(),
            "HA advances the generation"
        );
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["9.9.9.9"]
        );

        // File watcher: same function again.
        let mut watched = ha_config.clone();
        watched.upstream.servers = vec!["1.0.0.1".to_string()];
        let watched_document = toml::to_string_pretty(&watched).unwrap();
        tokio::fs::write(&ctx.config_path, &watched_document)
            .await
            .unwrap();
        let generation = ctx.runtime.generation();
        let applies = ctx.runtime.apply_count();
        match apply_config_document_event(&ctx, &watched_document, FilterApply::Deferred, None)
            .await
        {
            ConfigFileApplyOutcome::Applied(_) => {}
            other => panic!("watcher must apply the changed document, got {other:?}"),
        }
        assert_eq!(
            ctx.runtime.apply_count(),
            applies + 1,
            "watcher applies once"
        );
        assert_eq!(
            ctx.runtime.generation(),
            generation.next(),
            "watcher advances the generation"
        );
        assert_eq!(
            ctx.runtime.snapshot().config.upstream.servers,
            vec!["1.0.0.1"]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Source guard: no entry point may publish runtime components directly.
    /// The single publish is `RuntimeState::apply`; every path stages a plan
    /// and calls it with an expected generation.
    #[test]
    fn test_no_entry_point_publishes_runtime_components_directly() {
        let source = include_str!("config_apply.rs");
        let direct_replace = concat!("runtime", ".replace(");
        assert!(
            !source.contains(direct_replace),
            "config_apply must publish through RuntimeState::apply, not replace()"
        );
        assert!(
            source.contains("stage_config(") && source.contains("apply_expecting_with("),
            "every apply path must stage a plan and call apply_expecting_with"
        );
    }

    /// End-to-end variant of the torn-read test: a reader thread observes the
    /// API apply through `ServerContext::runtime`, and every snapshot must pair
    /// the config with the filter compiled for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_end_to_end_reader_never_sees_torn_config_and_filter() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_e2e_torn");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut seed = (**ctx.config.load()).clone();
        seed.filtering.enabled = true;
        seed.filtering.custom_rules = vec!["||old-e2e.example^".to_string()];
        apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
            .await
            .expect("seed apply");

        let start = Arc::new(std::sync::Barrier::new(2));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first_read = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let new_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pairs = Arc::new(std::sync::Mutex::new(std::collections::HashSet::<(
            String,
            Option<String>,
        )>::new()));
        let reader_runtime = Arc::clone(&ctx.runtime);
        let reader_start = Arc::clone(&start);
        let reader_stop = Arc::clone(&stop);
        let reader_first = Arc::clone(&first_read);
        let reader_new = Arc::clone(&new_seen);
        let reader_pairs = Arc::clone(&pairs);
        let reader = std::thread::spawn(move || {
            reader_start.wait();
            while !reader_stop.load(std::sync::atomic::Ordering::Acquire) {
                let snapshot = reader_runtime.snapshot();
                let config_rule = snapshot.config.filtering.custom_rules.first().cloned();
                let filter_rule = snapshot
                    .filter
                    .as_ref()
                    .and_then(|filter| filter.rules.first().map(|rule| rule.raw.clone()));
                let config_rule = config_rule.unwrap_or_default();
                if config_rule == "||new-e2e.example^" {
                    reader_new.store(true, std::sync::atomic::Ordering::Release);
                }
                reader_pairs
                    .lock()
                    .unwrap()
                    .insert((config_rule, filter_rule));
                reader_first.store(true, std::sync::atomic::Ordering::Release);
            }
        });

        start.wait();
        while !first_read.load(std::sync::atomic::Ordering::Acquire) {
            std::hint::spin_loop();
        }
        let mut next = seed.clone();
        next.filtering.custom_rules = vec!["||new-e2e.example^".to_string()];
        apply_and_persist_config(&ctx, &next, FilterApply::Sync, None)
            .await
            .expect("new generation apply");
        // The apply has returned, so the new snapshot is live. Wait until the
        // reader has actually observed it before stopping, otherwise this test
        // depends on thread scheduling.
        while !new_seen.load(std::sync::atomic::Ordering::Acquire) {
            std::hint::spin_loop();
        }
        stop.store(true, std::sync::atomic::Ordering::Release);
        reader.join().expect("reader thread");

        let pairs = pairs.lock().unwrap();
        assert!(
            pairs.contains(&(
                "||old-e2e.example^".to_string(),
                Some("||old-e2e.example^".to_string())
            )),
            "the reader must observe the old generation: {pairs:?}"
        );
        assert!(
            pairs.contains(&(
                "||new-e2e.example^".to_string(),
                Some("||new-e2e.example^".to_string())
            )),
            "the reader must observe the new generation: {pairs:?}"
        );
        for (config_rule, filter_rule) in pairs.iter() {
            assert_eq!(
                filter_rule.as_deref(),
                Some(config_rule.as_str()),
                "config and filter must be from the same generation"
            );
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// Finding 4 regression: a background refresh whose `filtering` value was
    /// captured before a newer config apply must be discarded even when its
    /// generation read happens after that apply committed.
    #[tokio::test]
    async fn test_stale_filter_refresh_cannot_overwrite_newer_generation() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_stale_refresh");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut old = (**ctx.config.load()).clone();
        old.filtering.enabled = true;
        old.filtering.custom_rules = vec!["||old-refresh.example^".to_string()];
        apply_and_persist_config(&ctx, &old, FilterApply::Sync, None)
            .await
            .expect("old generation");
        let stale_filtering = old.filtering.clone();
        let stale_expected = ctx.runtime.generation();

        let mut new = old.clone();
        new.filtering.custom_rules = vec!["||new-config.example^".to_string()];
        apply_and_persist_config(&ctx, &new, FilterApply::Sync, None)
            .await
            .expect("new generation");
        let after_apply = ctx.runtime.snapshot();
        assert_eq!(
            after_apply.config.filtering.custom_rules,
            vec!["||new-config.example^".to_string()]
        );

        let error = crate::config_apply::apply_filter_refresh(
            &ctx.filter,
            &ctx.runtime,
            &stale_filtering,
            stale_expected,
        )
        .await
        .expect_err("a refresh compiled for the older filtering config must be discarded");
        assert!(
            matches!(error, ApplyError::GenerationConflict { .. }),
            "got {error:?}"
        );

        let after_refresh = ctx.runtime.snapshot();
        assert_eq!(
            after_refresh.config.filtering.custom_rules,
            vec!["||new-config.example^".to_string()],
            "the newer config must survive the stale refresh"
        );
        assert_eq!(
            after_refresh
                .filter
                .as_ref()
                .unwrap()
                .rules
                .first()
                .map(|rule| rule.raw.as_str()),
            Some("||new-config.example^"),
            "the newer filter must survive the stale refresh"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A refresh can read the current generation *after* a newer apply
    /// committed while still carrying an older `filtering` value. The
    /// generation matches, so the filtering comparison is the only guard that
    /// prevents it from overwriting the newer rules.
    #[tokio::test]
    async fn test_filter_refresh_with_matching_generation_but_stale_filtering_is_rejected() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_stale_filtering_only");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut old = (**ctx.config.load()).clone();
        old.filtering.enabled = true;
        old.filtering.custom_rules = vec!["||old-filtering.example^".to_string()];
        apply_and_persist_config(&ctx, &old, FilterApply::Sync, None)
            .await
            .expect("old generation");
        let stale_filtering = old.filtering.clone();

        let mut new = old.clone();
        new.filtering.custom_rules = vec!["||new-filtering.example^".to_string()];
        apply_and_persist_config(&ctx, &new, FilterApply::Sync, None)
            .await
            .expect("new generation");

        // Deliberately pass the *current* generation with the old filtering
        // value: only the filtering comparison can reject this refresh.
        let error = crate::config_apply::apply_filter_refresh(
            &ctx.filter,
            &ctx.runtime,
            &stale_filtering,
            ctx.runtime.generation(),
        )
        .await
        .expect_err("a refresh with stale filtering but a matching generation must be discarded");
        assert!(
            matches!(error, ApplyError::GenerationConflict { .. }),
            "got {error:?}"
        );

        let after = ctx.runtime.snapshot();
        assert_eq!(
            after.config.filtering.custom_rules,
            vec!["||new-filtering.example^".to_string()],
            "the newer filtering configuration must survive"
        );
        assert_eq!(
            after
                .filter
                .as_ref()
                .unwrap()
                .rules
                .first()
                .map(|rule| rule.raw.as_str()),
            Some("||new-filtering.example^"),
            "the newer filter must survive"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A failure in the hook commit step (e.g. a listener cannot rebind) must
    /// leave the runtime snapshot, filter engine and upstream manager on the
    /// previous generation.
    struct CommitFailHook;

    impl ConfigApplyHooks for CommitFailHook {
        fn prepare<'a>(
            &'a self,
            cfg: &'a Config,
            _clients: &'a sito_clients::ClientsConfig,
        ) -> PrepareFuture<'a> {
            Box::pin(async move {
                Ok(PreparedHooks {
                    dnssec_policy: DnssecPolicy::from_config(&cfg.dns.dnssec),
                    commit: Box::new(()),
                })
            })
        }

        fn commit(&self, _prepared: PreparedHooks) -> ApplyFuture<'_> {
            Box::pin(async {
                Err(ApplyError::Internal(
                    "injected listener commit failure".to_string(),
                ))
            })
        }
    }

    #[tokio::test]
    async fn test_commit_failure_leaves_every_component_on_the_old_generation() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_commit_fail");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut seed = (**ctx.config.load()).clone();
        seed.upstream.servers = vec!["1.1.1.1".to_string()];
        seed.filtering.enabled = true;
        seed.filtering.custom_rules = vec!["||keep.example^".to_string()];
        apply_and_persist_config(&ctx, &seed, FilterApply::Sync, None)
            .await
            .expect("seed apply");

        let before = ctx.runtime.snapshot();
        let generation = before.generation;
        let upstream_before = ctx.upstream.statuses().await;
        let rules_before = ctx.filter.rule_count();

        let mut candidate = seed.clone();
        candidate.upstream.servers = vec!["9.9.9.9".to_string()];
        candidate.filtering.custom_rules = vec!["||must-not-stick.example^".to_string()];
        let error = apply_full_config(&ctx, &candidate, FilterApply::Sync, Some(&CommitFailHook))
            .await
            .expect_err("the injected commit failure must reject the apply");
        assert_eq!(error.status, 500);

        assert_eq!(ctx.runtime.generation(), generation);
        assert_eq!(
            ctx.runtime.snapshot().config.filtering.custom_rules,
            vec!["||keep.example^".to_string()]
        );
        assert_eq!(ctx.config.load().upstream.servers, vec!["1.1.1.1"]);
        assert_eq!(
            ctx.upstream.statuses().await,
            upstream_before,
            "the staged upstream set must not be published on commit failure"
        );
        assert_eq!(
            ctx.filter.rule_count(),
            rules_before,
            "the staged filter must not be published on commit failure"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A Deferred apply (clients API/UI save) must rebuild the per-group
    /// snapshots from the already-loaded rules; otherwise a new group rule is
    /// not enforced until the next scheduled refresh.
    #[tokio::test]
    async fn test_deferred_apply_rebuilds_group_snapshots() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_deferred_groups");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut clients = sito_clients::ClientsConfig::default();
        clients.groups.insert(
            "kids".to_string(),
            sito_clients::ClientGroupConfig {
                custom_rules: vec!["||blocked-by-group.example^".to_string()],
                ..Default::default()
            },
        );

        let mut candidate = (**ctx.config.load()).clone();
        candidate.clients = Some(toml::Value::try_from(&clients).unwrap());
        apply_and_persist_config(&ctx, &candidate, FilterApply::Deferred, None)
            .await
            .expect("deferred clients save");

        let snapshot = ctx.runtime.snapshot();
        let group_snapshot = snapshot
            .group_filters
            .get("kids")
            .expect("the deferred apply must compile the new group rules");
        let client = sito_core::client::ClientContext::new("127.0.0.1".parse().unwrap());
        assert!(
            group_snapshot
                .evaluate(
                    "blocked-by-group.example",
                    sito_proto::RecordType::A,
                    &client
                )
                .is_blocked(),
            "the new group rule must be enforced immediately"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// P1-19: flipping `stats.rollup_client_names` true -> false through the
    /// live apply pipeline scrubs names from existing rollups without a
    /// restart.
    #[tokio::test]
    async fn test_live_apply_scrubs_rollup_client_names() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_rollup_scrub");
        let ctx = crate::test_support::mock_context(&temp_dir).await;

        let mut with_names = (**ctx.config.load()).clone();
        let mut stats = with_names.get_stats_config();
        stats.rollup_client_names = true;
        with_names.stats = Some(toml::Value::try_from(stats).unwrap());
        apply_and_persist_config(&ctx, &with_names, FilterApply::Deferred, None)
            .await
            .unwrap();

        let old_ts = chrono::Utc::now().timestamp_millis() - 100 * 86_400_000;
        let entry = sito_stats::QueryLogEntry::new(
            old_ts,
            "10.7.7.7",
            Some("live-named-device".to_string()),
            "live-apply.example",
            1,
            Some(0),
            "allowed",
            "udp",
        );
        ctx.stats_db.insert_batch(&[entry]).await.unwrap();
        ctx.stats_db.cleanup_detailed_retention(90).await.unwrap();

        let before = ctx
            .stats_db
            .get_global_stats(200 * 86_400_000)
            .await
            .unwrap();
        assert!(
            before
                .top_clients
                .iter()
                .any(|(label, _)| label == "live-named-device"),
            "the seed rollup must retain the client name: {:?}",
            before.top_clients
        );

        let mut scrubbed = with_names.clone();
        let mut stats = scrubbed.get_stats_config();
        stats.rollup_client_names = false;
        scrubbed.stats = Some(toml::Value::try_from(stats).unwrap());
        apply_and_persist_config(&ctx, &scrubbed, FilterApply::Deferred, None)
            .await
            .unwrap();

        let after = ctx
            .stats_db
            .get_global_stats(200 * 86_400_000)
            .await
            .unwrap();
        assert!(
            !after
                .top_clients
                .iter()
                .any(|(label, _)| label == "live-named-device"),
            "the live apply must scrub the existing name: {:?}",
            after.top_clients
        );
        assert!(
            after
                .top_clients
                .iter()
                .any(|(label, _)| label.starts_with("blake3:")),
            "the scrubbed rollup must expose only the hashed identifier: {:?}",
            after.top_clients
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// D11: an admin write that changes a restart-only field returns 409 and
    /// must not apply or persist anything.
    #[tokio::test]
    async fn test_restart_only_write_is_conflict_and_not_persisted() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_restart_conflict");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();

        let mut candidate = original.clone();
        candidate.server.data_dir = std::path::PathBuf::from("/srv/other");

        let err = apply_and_persist_config(&ctx, &candidate, FilterApply::Deferred, None)
            .await
            .expect_err("restart-only write must be rejected");
        assert_eq!(err.status, 409);
        assert!(
            err.restart_required
                .as_deref()
                .is_some_and(|fields| fields == &["server.data_dir".to_string()])
        );
        assert_eq!(ctx.config.load().server.data_dir, original.server.data_dir);
        assert!(
            !ctx.config_path.exists(),
            "a rejected restart-only write must not persist a file"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// A no-HA build must report the actionable feature message for `[ha]` and
    /// slave-role writes, not a 409 telling the operator to restart into a
    /// configuration this binary will refuse to load.
    #[cfg(not(feature = "ha"))]
    #[tokio::test]
    async fn test_no_ha_config_write_rejects_ha_before_restart_gate() {
        for (field, mutate) in [
            (
                "ha",
                Box::new(|candidate: &mut Config| {
                    candidate.ha = Some(toml::from_str("replication_port = 8953").unwrap());
                }) as Box<dyn Fn(&mut Config)>,
            ),
            (
                "role",
                Box::new(|candidate: &mut Config| {
                    candidate.server.role = "slave".to_string();
                }) as Box<dyn Fn(&mut Config)>,
            ),
        ] {
            let temp_dir = crate::test_support::temp_dir(&format!("sito_cfg_no_ha_{field}"));
            let ctx = crate::test_support::mock_context(&temp_dir).await;
            let mut candidate = (**ctx.config.load()).clone();
            mutate(&mut candidate);

            let err = apply_and_persist_config(&ctx, &candidate, FilterApply::Deferred, None)
                .await
                .expect_err("a no-HA build must reject the HA configuration");
            assert_eq!(err.status, 400, "field {field}: {err:?}");
            assert!(
                err.detail.contains("--features ha"),
                "field {field}: the error must name the feature: {err:?}"
            );
            assert!(
                !ctx.config_path.exists(),
                "field {field}: a rejected no-HA write must not persist"
            );

            let _ = std::fs::remove_dir_all(&temp_dir);
        }
    }

    /// D11 parity: the HA push path uses the same matrix and returns 409
    /// without applying or persisting.
    #[tokio::test]
    async fn test_ha_restart_only_push_is_conflict_and_not_persisted() {
        let temp_dir = crate::test_support::temp_dir("sito_cfg_ha_restart_conflict");
        let ctx = crate::test_support::mock_context(&temp_dir).await;
        let original = (**ctx.config.load()).clone();
        tokio::fs::write(&ctx.config_path, toml::to_string_pretty(&original).unwrap())
            .await
            .unwrap();

        let mut candidate = original.clone();
        candidate.server.data_dir = std::path::PathBuf::from("/srv/other");
        let document = toml::to_string_pretty(&candidate).unwrap();

        let err = apply_and_persist_document_rejecting_restart(
            &ctx,
            &candidate,
            &document,
            FilterApply::Deferred,
            None,
        )
        .await
        .expect_err("HA push must reject restart-only fields");
        assert_eq!(err.status, 409);
        assert!(
            err.restart_required
                .as_deref()
                .is_some_and(|fields| fields.contains(&"server.data_dir".to_string()))
        );
        assert_eq!(ctx.config.load().server.data_dir, original.server.data_dir);
        assert_eq!(
            tokio::fs::read_to_string(&ctx.config_path).await.unwrap(),
            toml::to_string_pretty(&original).unwrap(),
            "the HA file must keep the previous document"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

#[cfg(test)]
mod rollback_document_tests {
    use super::*;

    fn temp_config_path(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = crate::test_support::temp_dir(label);
        let path = dir.join("config.toml");
        (dir, path)
    }

    /// A read error is not "no previous document": the rollback must preserve
    /// the newly written file instead of deleting the only copy.
    #[tokio::test]
    async fn test_unreadable_previous_document_preserves_the_new_file() {
        let (dir, path) = temp_config_path("sito_rollback_unreadable");
        tokio::fs::write(&path, "new-document")
            .await
            .expect("write new document");
        let unreadable = PreviousDocumentRead::Unreadable(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        ));

        rollback_document_after_oversized_bundle(&path, &Config::default(), &unreadable).await;

        assert_eq!(
            tokio::fs::read_to_string(&path)
                .await
                .expect("new document must survive"),
            "new-document"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_missing_previous_document_removes_the_new_file() {
        let (dir, path) = temp_config_path("sito_rollback_missing");
        tokio::fs::write(&path, "new-document")
            .await
            .expect("write new document");

        rollback_document_after_oversized_bundle(
            &path,
            &Config::default(),
            &PreviousDocumentRead::Missing,
        )
        .await;

        assert!(
            !path.exists(),
            "a genuinely absent previous document is removed so restart cannot load the rejected config"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }

    #[tokio::test]
    async fn test_present_previous_document_is_restored() {
        let (dir, path) = temp_config_path("sito_rollback_present");
        tokio::fs::write(&path, "new-document")
            .await
            .expect("write new document");

        rollback_document_after_oversized_bundle(
            &path,
            &Config::default(),
            &PreviousDocumentRead::Present("config_version = 2\n".to_string()),
        )
        .await;

        assert_eq!(
            tokio::fs::read_to_string(&path)
                .await
                .expect("restored document"),
            "config_version = 2\n"
        );
        let _ = tokio::fs::remove_dir_all(&dir).await;
    }
}
