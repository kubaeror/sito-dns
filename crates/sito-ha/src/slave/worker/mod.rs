//! Background slave replication worker and state apply coordinator.

mod apply;
mod config_merge;
mod session;
mod stats;
#[cfg(test)]
mod tests;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use sito_core::config::Config;
use sito_filter::HostsFilterEngine;
use sito_stats::MetricsRegistry;

use crate::error::HaError;

pub use apply::apply_config_push;
pub use session::spawn_slave_worker;
#[cfg(test)]
pub(crate) use tests::test_support;

/// Merged result of a pushed bundle: the configuration to publish and the
/// exact document to persist.
pub struct MergedPushConfig {
    pub config: Config,
    pub document: String,
}

/// Future returned by a [`PushMerge`] builder.
///
/// It borrows the live node-local snapshot passed to the builder, so it cannot
/// outlive that borrow.
pub type PushMergeFuture<'live> =
    Pin<Box<dyn Future<Output = Result<MergedPushConfig, HaError>> + Send + 'live>>;

/// Builds the configuration/document for a pushed bundle from the live
/// node-local snapshot.
///
/// The applier invokes this **while holding the configuration apply lock**, so
/// the `live` snapshot it receives cannot be changed by a concurrent
/// node-local write before the merged document is persisted. The callback is
/// `FnOnce` and may perform async work (it reads the node-local file so a push
/// is refused instead of overwriting an unreadable/mid-edit configuration).
/// On failure the callback records the degraded reason itself; the returned
/// [`HaError`] is what the worker rejects the push with.
pub type PushMerge<'a> =
    Box<dyn for<'live> FnOnce(&'live Config) -> PushMergeFuture<'live> + Send + 'a>;

/// Why a push could not be applied.
#[derive(Debug)]
pub enum PushApplyError {
    /// Merging the pushed bundle with the node-local snapshot failed. Nothing
    /// was applied or persisted and the merge recorded the degraded reason.
    Merge(HaError),
    /// The merged configuration could not be applied or persisted.
    Apply(String),
}

impl std::fmt::Display for PushApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Merge(error) => write!(f, "{error}"),
            Self::Apply(detail) => f.write_str(detail),
        }
    }
}

/// Applies and persists a configuration pushed by the master.
///
/// Implemented by the `sito` binary on top of
/// `sito_api::config_apply::apply_and_persist_document`, so every component
/// (upstreams, filter, clients, rewrites, cache, query-log privacy, runtime
/// snapshot and the hook-owned DNSSEC/scoped-upstream/rate-limiter/listener/log
/// level pieces) is applied before a pushed bundle is acknowledged. The trait
/// lives here so `sito-ha` does not depend on `sito-api`.
pub trait SlaveConfigApplier: Send + Sync {
    /// Merges `merge` with the live node-local configuration under the
    /// configuration apply lock, then applies and persists the result
    /// atomically.
    ///
    /// The merge callback **must** be invoked while holding the same lock used
    /// by every node-local config write. That ordering is what prevents a push
    /// from persisting a stale node-local snapshot over a concurrent local edit
    /// (and from silently reverting node-local logging, which the shared digest
    /// deliberately excludes). On failure the live components must have been
    /// rolled back to the previous configuration and no document may have been
    /// persisted.
    ///
    /// Returns the exact document that was applied and persisted so the caller
    /// can record the shared-configuration digest of what is actually live.
    fn apply_and_persist<'a>(
        &'a self,
        merge: PushMerge<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<String, PushApplyError>> + Send + 'a>>;
}

/// Active server handles that the slave atomically updates when a new bundle is applied.
///
/// Config/clients/rewrites are published through [`RuntimeState`] so the query
/// pipeline observes them in the same coherent snapshot as the file watcher
/// and API paths do; the individual handles must not be written directly.
/// [`SlaveAppHandles::applier`] is the single apply/persist path.
#[derive(Clone)]
pub struct SlaveAppHandles {
    pub runtime: Arc<sito_runtime::RuntimeState>,
    pub filter: Arc<HostsFilterEngine>,
    pub metrics: MetricsRegistry,
    pub config_path: Option<PathBuf>,
    pub applier: Arc<dyn SlaveConfigApplier>,
}
