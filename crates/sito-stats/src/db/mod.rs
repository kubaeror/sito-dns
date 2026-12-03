//! SQLite stats storage: schema, query log, rollups, and retention.
//!
//! The facade keeps the public `StatsDb` type; storage concerns live in the
//! sibling modules.

//! SQLite database storage engine for query logging and historical statistics.

use crate::entry::QueryLogEntry;
use crate::error::StatsError;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Connection, Pool, Row, Sqlite, SqliteConnection};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use utoipa::ToSchema;

mod anonymize;
mod backup;
#[cfg(test)]
mod capacity_tests;
mod cursor;
mod querylog;
mod retention;
mod schema;
mod support;

pub use anonymize::{
    ANONYMIZE_QUERYLOG_CHUNK_ROWS, QueryLogAnonymizeChunk, QueryLogAnonymizePlan,
    QueryLogAnonymizeReport,
};

/// Default number of query-log rows returned by [`StatsDb::query_logs`].
pub const DEFAULT_QUERYLOG_LIMIT: usize = 50;

/// Hard cap on the number of query-log rows in one page.
pub const MAX_QUERYLOG_LIMIT: usize = 500;

/// Maximum number of rows returned by the per-client/per-upstream aggregate
/// queries. The endpoints used to return one row per distinct client or
/// upstream with no bound, so a resolver with many short-lived addresses could
/// produce an unbounded response.
pub const MAX_AGGREGATE_ROWS: usize = 1_000;

/// Number of top entries persisted per hour and dimension in `stats_hourly`.
/// Rollup top lists are a bounded summary of pruned rows, not a full archive.
const ROLLUP_TOP_N: usize = 100;

/// Minimum number of rows a retention sweep must delete before the database is
/// vacuumed. `VACUUM` rewrites the whole file, so it is only worth running
/// after a meaningful amount of data was freed.
const VACUUM_MIN_DELETED_ROWS: u64 = 1_000;

/// Prefix for keyed BLAKE3 client identifiers stored in `stats_hourly`.
/// The colon-only form is deliberately longer than an IP literal can be, and
/// `is_hashed_client_id` additionally requires exactly 64 hex characters.
const ROLLUP_HASH_PREFIX: &str = "blake3:";

/// Legacy prefix used by an earlier unreleased build. Recognized only when it
/// is followed by exactly 64 hex characters, so a real IPv6 address such as
/// `b3::1` is still hashed rather than mistaken for a stored digest.
const LEGACY_ROLLUP_HASH_PREFIX: &str = "b3:";

/// Maximum number of detailed query-log rows processed in one rollup/delete
/// transaction. A single busy hour is sub-chunked by `id` to keep the writer
/// lock short even when millions of rows share one hour. Shared by the normal
/// retention sweep and the bounded `keep_aggregates` clear.
const RETENTION_ROWS_PER_CHUNK: i64 = 5_000;

/// Length of one rollup bucket in milliseconds.
const HOUR_MS: i64 = 3_600_000;

/// Reason recorded in `stats_dirty_hours` for a detailed row inserted after
/// its hour closed. A fixed, bounded string: no client or query data is stored
/// in the marker table.
const DIRTY_HOUR_REASON_CLOSED_HOUR_INSERT: &str = "closed_hour_insert";

/// Per-install salt file name under the stats data directory.
const SALT_FILE_NAME: &str = "stats-salt";

/// Per-install HMAC key for query-log cursors, under the stats data directory.
const CURSOR_KEY_FILE_NAME: &str = "querylog_cursor.key";

/// Schema version written by this binary into `stats_meta.schema_version`.
///
/// Version 1 is implicit: databases written by 1.9.x do not have the marker.
/// Version 2 adds the persisted schema marker (plus the additive `stats_meta`
/// table and runtime indexes). The version is deliberately **not** a sqlx
/// migration row so a 1.9.3 binary can still open an upgraded database.
pub const SCHEMA_VERSION: i64 = 2;

/// Schema version assumed for a database without a `schema_version` marker.
pub const LEGACY_SCHEMA_VERSION: i64 = 1;

/// How [`StatsDb::open_with_options`] treats a database that is older than
/// [`SCHEMA_VERSION`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MigrationMode {
    /// Upgrade an older database on open. This is the pre-2.0 behavior and the
    /// default for [`StatsDb::open`].
    #[default]
    Auto,
    /// Refuse to open an older database without changing it. The operator is
    /// expected to run the explicit migration command first.
    RequireCurrent,
}

/// Options controlling how a [`StatsDb`] is opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatsOpenOptions {
    /// Whether rollups may retain client names. Matches the existing
    /// `rollup_client_names` setting.
    pub rollup_client_names: bool,
    /// Migration policy applied during open.
    pub migration_mode: MigrationMode,
}

/// Read-only view of a database's schema version.
///
/// Produced by [`StatsDb::inspect_schema_version`] so callers (for example an
/// upcoming `sito db migrate` command) can decide whether a migration is
/// needed without opening the database read-write or running any DDL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaInspection {
    /// Version recorded in the database (legacy databases report version 1).
    pub found: i64,
    /// Version supported by this binary.
    pub supported: i64,
}

impl SchemaInspection {
    /// Whether the database is exactly at the supported schema version.
    #[must_use]
    pub fn is_current(self) -> bool {
        self.found == self.supported
    }

    /// Whether the database was written by a newer binary.
    #[must_use]
    pub fn is_too_new(self) -> bool {
        self.found > self.supported
    }

    /// Whether an auto-migration would upgrade the database.
    #[must_use]
    pub fn needs_migration(self) -> bool {
        self.found < self.supported
    }
}

/// How long dashboard aggregates may be served from memory before a fresh
/// scan is allowed. Keeps 5 s UI polling from repeatedly scanning SQLite while
/// bounding how stale a dashboard can be.
const DASHBOARD_CACHE_TTL: Duration = Duration::from_secs(30);

/// Rows per transaction in the one-time legacy rollup PII backfill.
const ROLLUP_PII_BACKFILL_BATCH: i64 = 1_000;

/// One row-bounded retention chunk: hour plus `(ts, id)` cursor bounds.
#[derive(Clone, Copy)]
struct RetentionChunk {
    hour: i64,
    lower: (i64, i64),
    upper: (i64, i64),
}

/// Floors a millisecond timestamp to its hour bucket and returns the
/// `[start, end)` bounds.
///
/// A plain `ts.div_euclid(HOUR_MS) * HOUR_MS` is less than `i64::MIN` for
/// `ts == i64::MIN`, which panics in debug builds and wraps into a bogus
/// positive bucket in release builds. The `i128` intermediate makes the floor
/// exact for every input. The unrepresentable start below `i64::MIN` is
/// clamped to `i64::MIN`, and the end above `i64::MAX` is clamped to
/// `i64::MAX`, so the representable part of the extreme buckets is still
/// processed exactly once (only malformed timestamps can reach them).
fn hour_bounds(ts: i64) -> (i64, i64) {
    let start = i128::from(ts).div_euclid(i128::from(HOUR_MS)) * i128::from(HOUR_MS);
    let end = start + i128::from(HOUR_MS);
    (
        i64::try_from(start).unwrap_or(i64::MIN),
        i64::try_from(end).unwrap_or(i64::MAX),
    )
}

/// Stored top lists for one `stats_hourly` row:
/// `(top_domains, top_clients, top_upstreams)`.
type StoredTops = (Option<String>, Option<String>, Option<String>);

/// Complete stored value of one `stats_hourly` row for retention: counters plus
/// top lists.
type StoredHourRollup = ((i64, i64, i64), StoredTops);

/// Raw `sqlx` row shape for [`load_existing_hour_rollup`].
type StoredHourRow = (
    i64,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// Where a rollup/delete chunk takes its baseline top lists from.
enum ChunkRollupBase<'a> {
    /// Normal retention: write the **complete** hour value from the pre-sweep
    /// rollup plus the chunks processed so far. Counters and top lists are
    /// replacement values, not blind increments, so a reopened hour is
    /// recomputed exactly if a chunk is retried.
    Retention(&'a mut RetentionRollupState),
    /// Bounded keep-aggregates clear: merge the run's cumulative temp counts
    /// into the pre-clear snapshot, plus any external updates observed since
    /// the previous chunk. `state` carries those per-hour values across chunks.
    CurrentRow(&'a mut ClearRollupState),
}

/// Per-hour merge state for the normal retention sweep.
///
/// `existing` is the durable rollup when the sweep reaches the hour (possibly
/// zero if the hour was never aggregated or its rollup was deleted). Each
/// committed chunk writes `existing + cumulative`, a replacement value, so a
/// late/backdated row reopens the hour without double counting on a retry or a
/// repeated sweep.
struct RetentionRollupState {
    /// Top lists stored for the hour before this sweep.
    existing: StoredTops,
    /// `(queries, blocked, cached)` stored for the hour before this sweep.
    existing_counts: (i64, i64, i64),
    /// Counters aggregated by the chunks this epoch has committed so far.
    cumulative: (i64, i64, i64),
    /// The conceptual complete value (`existing + cumulative`) last written.
    /// Used to add only the progress since that write to the row read inside
    /// the next chunk transaction, and to detect a concurrent rollup deletion.
    last_written: Option<StoredHourRollup>,
}

/// Per-hour merge state for the bounded keep-aggregates clear.
struct ClearRollupState {
    /// Top lists stored for the hour before this run (or before the retry).
    existing: StoredTops,
    /// Positive-only top-list deltas made by another writer between chunks.
    /// Under the maintenance lock this is normally empty, but preserving it
    /// keeps an external (for example operator/retention) update from being
    /// replaced by our pre-run snapshot.
    external: HourRollup,
    /// Exactly the top lists written by the previous chunk of this run, used
    /// to derive `external` deltas.
    last_written: Option<StoredTops>,
    /// Whether a missing row may be inserted. `false` when the row existed at
    /// hour start but was deleted in the meantime: the clear only deletes
    /// detailed rows then, and does not resurrect a rollup that rollup
    /// retention removed.
    allow_insert: bool,
}

/// Bounded per-hour rollup payloads extracted from rows about to be pruned.
#[derive(Default, Clone)]
struct HourRollup {
    /// `(qname, total, blocked)`
    domains: Vec<(String, i64, i64)>,
    /// `(client_ip, client_name, total, blocked, last_seen)`
    clients: Vec<(String, Option<String>, i64, i64, i64)>,
    /// `(upstream, total, errors, elapsed_us_sum)`
    upstreams: Vec<(String, i64, i64, i64)>,
}

type DomainTop = (String, i64, i64);
type ClientTop = (String, Option<String>, i64, i64, i64);
type UpstreamTop = (String, i64, i64, i64);

fn decode_tops<T: serde::de::DeserializeOwned>(json: Option<&str>) -> Vec<T> {
    json.and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

fn encode_tops<T: Serialize>(items: &[T]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".to_string())
}

/// Keeps the lexicographically largest non-empty client name so the label is
/// deterministic when a client IP was seen under several names.
fn keep_max_name(current: &mut Option<String>, candidate: Option<String>) {
    if let Some(candidate) = candidate
        && current
            .as_deref()
            .is_none_or(|existing| existing < candidate.as_str())
    {
        *current = Some(candidate);
    }
}

fn merge_domain_tops(
    existing: Vec<DomainTop>,
    incoming: Vec<DomainTop>,
    limit: usize,
) -> Vec<DomainTop> {
    let mut merged: HashMap<String, (i64, i64)> = HashMap::new();
    for (qname, total, blocked) in existing.into_iter().chain(incoming) {
        let entry = merged.entry(qname).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(total);
        entry.1 = entry.1.saturating_add(blocked);
    }
    let mut items: Vec<DomainTop> = merged
        .into_iter()
        .map(|(qname, (total, blocked))| (qname, total, blocked))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

fn merge_blocked_domains(
    existing: Vec<(String, i64)>,
    incoming: Vec<(String, i64)>,
    limit: usize,
) -> Vec<(String, i64)> {
    let mut merged: HashMap<String, i64> = HashMap::new();
    for (qname, blocked) in existing.into_iter().chain(incoming) {
        let entry = merged.entry(qname).or_insert(0);
        *entry = entry.saturating_add(blocked);
    }
    let mut items: Vec<(String, i64)> = merged.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

fn merge_client_tops(
    existing: Vec<ClientTop>,
    incoming: Vec<ClientTop>,
    limit: usize,
) -> Vec<ClientTop> {
    let mut merged: HashMap<String, (Option<String>, i64, i64, i64)> = HashMap::new();
    for (ip, name, total, blocked, last_seen) in existing.into_iter().chain(incoming) {
        let entry = merged.entry(ip).or_insert((None, 0, 0, 0));
        keep_max_name(&mut entry.0, name);
        entry.1 = entry.1.saturating_add(total);
        entry.2 = entry.2.saturating_add(blocked);
        entry.3 = entry.3.max(last_seen);
    }
    let mut items: Vec<ClientTop> = merged
        .into_iter()
        .map(|(ip, (name, total, blocked, last_seen))| (ip, name, total, blocked, last_seen))
        .collect();
    items.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

fn merge_upstream_tops(
    existing: Vec<UpstreamTop>,
    incoming: Vec<UpstreamTop>,
    limit: usize,
) -> Vec<UpstreamTop> {
    let mut merged: HashMap<String, (i64, i64, i64)> = HashMap::new();
    for (upstream, total, errors, elapsed_sum) in existing.into_iter().chain(incoming) {
        let entry = merged.entry(upstream).or_insert((0, 0, 0));
        entry.0 = entry.0.saturating_add(total);
        entry.1 = entry.1.saturating_add(errors);
        entry.2 = entry.2.saturating_add(elapsed_sum);
    }
    let mut items: Vec<UpstreamTop> = merged
        .into_iter()
        .map(|(upstream, (total, errors, elapsed_sum))| (upstream, total, errors, elapsed_sum))
        .collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(limit);
    items
}

/// Query log filter parameters for pagination and search.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct QueryLogFilter {
    pub client: Option<String>,
    pub domain: Option<String>,
    pub status: Option<String>,
    pub qtype: Option<u16>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// Opaque, server-keyed v2 cursor from the previous page's
    /// [`QueryLogPage::next_cursor`].
    ///
    /// Tamper-evident: an HMAC-SHA256 tag covers the version, position and
    /// filter binding, so a changed position or filter set is rejected with
    /// [`StatsError::InvalidCursor`]. The string is bound to the other filter
    /// fields: replaying it with a different filter set is rejected. Its wire
    /// format is internal and may change between releases.
    pub cursor: Option<String>,
    /// Page size. Clamped to `1..=`[`MAX_QUERYLOG_LIMIT`]; defaults to
    /// [`DEFAULT_QUERYLOG_LIMIT`]. Not part of the cursor's filter binding.
    pub limit: Option<usize>,
}

/// Paginated page of query logs, newest first.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct QueryLogPage {
    /// Rows for this page, ordered by `(ts, id)` descending.
    pub items: Vec<QueryLogEntry>,
    /// Opaque, server-keyed v2 cursor for the next page, or `None` when this
    /// is the last page.
    pub next_cursor: Option<String>,
}

/// Aggregated global statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct GlobalStats {
    pub total_queries: i64,
    pub blocked_queries: i64,
    pub cached_queries: i64,
    pub blocked_percentage: f64,
    pub top_domains: Vec<(String, i64)>,
    pub top_blocked_domains: Vec<(String, i64)>,
    pub top_clients: Vec<(String, i64)>,
}

/// Aggregated statistics per client.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ClientStats {
    pub client_ip: String,
    pub client_name: Option<String>,
    pub total_queries: i64,
    pub blocked_queries: i64,
    pub last_seen: i64,
}

/// Aggregated statistics per upstream resolver.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpstreamStats {
    pub upstream: String,
    pub total_queries: i64,
    /// Queries whose response was an upstream error. NXDOMAIN (rcode 3) is a
    /// normal negative answer, not an error, and is excluded.
    pub error_queries: i64,
    pub avg_elapsed_us: i64,
    pub share_percentage: f64,
}

/// Retention pruning report.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RetentionReport {
    /// Hourly buckets folded into `stats_hourly` by this sweep.
    pub aggregated_hours: usize,
    /// Detailed query-log rows deleted by this sweep.
    pub deleted_records: u64,
    /// Expired `stats_hourly` rows deleted by rollup retention.
    #[serde(default)]
    pub rollup_deleted_records: u64,
    /// Number of short retention transactions/batches committed.
    #[serde(default)]
    pub chunks: usize,
    /// Closed, row-free hours the conservative skip guard skipped. Near zero in
    /// normal operation: discovery starts from rows, so only a candidate whose
    /// rows disappeared after discovery can be skipped. This is **not** a
    /// performance signal.
    #[serde(default)]
    pub skipped_hours: usize,
    /// Hours processed while a `stats_dirty_hours` marker was present (a late
    /// row reopened them). Zero when `stats.watermark_skip` is disabled.
    #[serde(default)]
    pub reopened_hours: usize,
    /// Stale no-row dirty markers removed by the explicit bounded cleanup.
    #[serde(default)]
    pub markers_cleaned: u64,
    /// Remaining dirty markers after the sweep (a gauge input).
    #[serde(default)]
    pub dirty_hours: i64,
    /// `now - stats_watermark.last_ts` in seconds, when a watermark exists.
    /// Diagnostic only; never a skip input.
    #[serde(default)]
    pub watermark_lag_seconds: Option<i64>,
    /// Why the skip guard was disabled for this sweep, if it was. The sweep
    /// then ran the normal full path.
    #[serde(default)]
    pub skip_error: Option<String>,
}

/// Cached dashboard aggregates. Each entry is keyed by the requested window
/// and expires after [`DASHBOARD_CACHE_TTL`].
#[derive(Default)]
struct StatsCache {
    global: Mutex<Option<CachedGlobal>>,
    hourly: Mutex<Option<CachedHourly>>,
    upstream: Mutex<Option<CachedUpstream>>,
}

struct CachedGlobal {
    window_ms: i64,
    at: Instant,
    value: GlobalStats,
}

struct CachedHourly {
    hours: u32,
    at: Instant,
    value: Vec<HourlyActivity>,
}

struct CachedUpstream {
    window_ms: i64,
    at: Instant,
    value: Vec<UpstreamStats>,
}

/// SQLite database client managing WAL connections, migrations, and queries.
#[derive(Clone)]
pub struct StatsDb {
    pool: Pool<Sqlite>,
    db_path: Option<PathBuf>,
    /// Per-install key for hashing rollup client identifiers.
    salt: Arc<[u8; 32]>,
    /// Per-install HMAC key for query-log cursors. Never exposed to callers;
    /// only the cursor encode/decode helpers receive it.
    cursor_key: Arc<cursor::CursorKey>,
    /// Live policy used by the compatibility retention wrapper, rollup merge
    /// and one-time rollup backfill. Shared across clones so a hot config
    /// apply changes the policy for every handle without a restart.
    rollup_client_names: Arc<AtomicBool>,
    /// Serializes rollup-writing maintenance (retention sweeps and the
    /// keep-aggregates clear) inside this process. Both paths read existing
    /// rollup state and then replace top lists; without this lock a live API
    /// clear could race the retention scheduler and overwrite each other's
    /// contributions. The CLI path holds the service lease, so no cross-process
    /// clear can run while the server (and its scheduler) is up.
    maintenance_lock: Arc<tokio::sync::Mutex<()>>,
    cache: Arc<StatsCache>,
}

/// Builds the shared `query_log` filter predicate used by the page query.
/// Cursor pagination and `LIMIT` are deliberately not part of this predicate.
fn filtered_query(base: &str, filter: &QueryLogFilter) -> sqlx::QueryBuilder<Sqlite> {
    let mut builder = sqlx::QueryBuilder::new(base);

    if let Some(from) = filter.from {
        builder.push(" AND ts >= ");
        builder.push_bind(from);
    }
    if let Some(to) = filter.to {
        builder.push(" AND ts <= ");
        builder.push_bind(to);
    }
    if let Some(ref status) = filter.status {
        builder.push(" AND verdict = ");
        builder.push_bind(status);
    }
    if let Some(qtype) = filter.qtype {
        builder.push(" AND qtype = ");
        builder.push_bind(i64::from(qtype));
    }
    if let Some(ref client) = filter.client {
        builder.push(" AND (client_ip = ");
        builder.push_bind(client);
        builder.push(" OR client_name = ");
        builder.push_bind(client);
        builder.push(")");
    }
    if let Some(ref domain) = filter.domain {
        builder.push(" AND qname LIKE ");
        let escaped = domain
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");
        builder.push_bind(pattern);
        builder.push(" ESCAPE '\\'");
    }

    builder
}

/// Existing `stats_hourly` top lists for the hours being rolled up again:
/// `hour -> (top_domains, top_clients, top_upstreams)`.
type ExistingRollups = HashMap<i64, StoredTops>;

/// Loads the already-stored top lists for the hours being rolled up. Queries
/// are chunked so a very long retention period cannot exceed SQLite's bound
/// variable limit.
async fn load_existing_rollups(
    conn: &mut SqliteConnection,
    hours: &[i64],
) -> Result<ExistingRollups, StatsError> {
    /// Hours per `IN (...)` statement.
    const HOURS_PER_QUERY: usize = 500;

    let mut existing = ExistingRollups::new();
    for chunk in hours.chunks(HOURS_PER_QUERY) {
        let mut builder = sqlx::QueryBuilder::new(
            "SELECT hour, top_domains, top_clients, top_upstreams FROM stats_hourly WHERE hour IN (",
        );
        {
            let mut separated = builder.separated(", ");
            for hour in chunk {
                separated.push_bind(*hour);
            }
            separated.push_unseparated(")");
        }

        for row in builder.build().fetch_all(&mut *conn).await? {
            existing.insert(
                row.get("hour"),
                (
                    row.get("top_domains"),
                    row.get("top_clients"),
                    row.get("top_upstreams"),
                ),
            );
        }
    }

    Ok(existing)
}

/// Loads the complete stored value of one hourly rollup: `(queries, blocked,
/// cached)` plus its top lists. Used by the retention sweep, which replaces the
/// hour's value with `stored + chunks processed so far`.
async fn load_existing_hour_rollup(
    conn: &mut SqliteConnection,
    hour: i64,
) -> Result<Option<StoredHourRollup>, StatsError> {
    let row: Option<StoredHourRow> = sqlx::query_as(
        r"
        SELECT queries, blocked, cached, top_domains, top_clients, top_upstreams
        FROM stats_hourly WHERE hour = ?
        ",
    )
    .bind(hour)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(
        row.map(|(queries, blocked, cached, domains, clients, upstreams)| {
            ((queries, blocked, cached), (domains, clients, upstreams))
        }),
    )
}

fn random_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    rand::rng().fill(&mut secret);
    secret
}

#[cfg(unix)]
fn set_private_permissions(path: &Path) -> Result<(), StatsError> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(_) => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(unix))]
fn set_private_permissions(_path: &Path) -> Result<(), StatsError> {
    Ok(())
}

/// Creates the database file with mode 0600 before SQLite opens it, and
/// repairs an existing file. Symlinks are refused so a hostile data directory
/// cannot redirect writes outside it.
fn ensure_private_db_file(path: &Path) -> Result<(), StatsError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(StatsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to use symlinked stats database '{}'",
                path.display()
            ),
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                set_private_permissions(path)
            }
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(not(unix))]
    {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Loads the per-install 32-byte salt, creating it atomically with mode 0600
/// when it does not exist. A short/corrupt salt is a hard error: regenerating
/// it would silently change every stored rollup hash.
fn load_or_create_salt(directory: &Path) -> Result<[u8; 32], StatsError> {
    load_or_create_secret(
        directory,
        SALT_FILE_NAME,
        "stats salt",
        "Restore the original salt; deleting it changes every stored rollup hash.",
    )
}

/// Loads the per-install cursor HMAC key, creating it atomically with mode
/// 0600 when it does not exist. A short/corrupt key is a hard error (fail
/// closed): regenerating it silently would invalidate every outstanding cursor
/// without the operator asking for a rotation.
fn load_or_create_cursor_key(directory: &Path) -> Result<[u8; 32], StatsError> {
    load_or_create_secret(
        directory,
        CURSOR_KEY_FILE_NAME,
        "query-log cursor key",
        "Restore the original key, or delete this file to generate a new one. \
         A new key rotates the cursor secret and invalidates every outstanding \
         cursor (clients restart from the first page).",
    )
}

/// Shared 32-byte secret loader: atomic `create_new` at mode 0600, symlinks
/// refused, existing permissions repaired, and corrupt lengths rejected.
fn load_or_create_secret(
    directory: &Path,
    file_name: &str,
    label: &str,
    recovery_hint: &str,
) -> Result<[u8; 32], StatsError> {
    use std::io::Write;

    let path = directory.join(file_name);
    std::fs::create_dir_all(directory)?;
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(StatsError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to use symlinked {label} '{}'", path.display()),
        )));
    }

    #[cfg(unix)]
    let mut options = {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.mode(0o600);
        options
    };
    #[cfg(not(unix))]
    let mut options = std::fs::OpenOptions::new();

    match options.write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            let secret = random_secret();
            file.write_all(&secret)?;
            file.sync_all()?;
            set_private_permissions(&path)?;
            Ok(secret)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Repair permissions on an existing file before reading it.
            set_private_permissions(&path)?;
            let bytes = std::fs::read(&path)?;
            let secret: [u8; 32] = bytes.try_into().map_err(|_| {
                StatsError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{label} '{}' must contain exactly 32 bytes. {recovery_hint}",
                        path.display()
                    ),
                ))
            })?;
            Ok(secret)
        }
        Err(e) => Err(e.into()),
    }
}

/// Hourly activity bucket for dashboard time-series charts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct HourlyActivity {
    pub timestamp_sec: i64,
    pub total_queries: i64,
    pub blocked_queries: i64,
}
