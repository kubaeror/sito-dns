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

/// Exact on-disk document captured before a push was applied.
///
/// `Missing` and `Unreadable` are distinct: a restore may remove a file that
/// did not exist, but must never delete one it could not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviousPushDocument {
    /// The file existed and was read.
    Present(String),
    /// The file did not exist before the push.
    Missing,
    /// The file existed but could not be read; a restore must fail instead of
    /// deleting the only copy.
    Unreadable(String),
}

/// State replaced by a successful push, used to undo it when the
/// applied-version watermark cannot be persisted.
#[derive(Debug)]
pub struct PreviousPushState {
    pub config: Config,
    pub document: PreviousPushDocument,
}

/// Result of a successful push apply/persist.
#[derive(Debug)]
pub struct AppliedPush {
    /// The configuration that was applied and is live.
    pub config: Config,
    /// Exact document that was applied and persisted.
    pub document: String,
    /// State captured under the apply lock before the push was applied.
    pub previous: PreviousPushState,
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
/// On any `Err` the callback also records the degraded reason; the returned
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
    /// Returns the exact document that was applied and persisted together with
    /// the applied configuration and the state captured before the apply, so
    /// the caller can record the shared-configuration digest of what is
    /// actually live and undo the apply if the applied-version watermark cannot
    /// be persisted.
    fn apply_and_persist<'a>(
        &'a self,
        merge: PushMerge<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<AppliedPush, PushApplyError>> + Send + 'a>>;

    /// Restores the live configuration and document captured in
    /// `applied.previous`.
    ///
    /// Called only when the pushed configuration was applied but its
    /// applied-version watermark could not be persisted. Implementations must
    /// acquire the configuration apply lock and first verify that the current
    /// live configuration and persisted document still equal `applied.config`
    /// and `applied.document`. If a node-local edit or another apply landed in
    /// the watermark-write window, a restore must be refused: publishing
    /// `ha_watermark_diverged` and returning an error preserves that newer
    /// state instead of overwriting it. On failure the caller marks readiness
    /// with `ha_watermark_diverged`; the implementation must also publish that
    /// reason when it has access to server readiness.
    fn restore_previous<'a>(
        &'a self,
        applied: AppliedPush,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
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
