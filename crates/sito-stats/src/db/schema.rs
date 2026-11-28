//! Schema creation, additive migrations, and rollup PII backfill.

use super::cursor::CursorKey;
#[allow(clippy::wildcard_imports, unused_imports)]
use super::*;

impl StatsDb {
    /// Opens or creates an in-memory SQLite database (primarily for testing).
    pub async fn in_memory() -> Result<Self, StatsError> {
        Self::in_memory_with_options(StatsOpenOptions::default()).await
    }

    /// In-memory database with an explicit rollup client-name policy.
    pub async fn in_memory_with_rollup_client_names(
        rollup_client_names: bool,
    ) -> Result<Self, StatsError> {
        Self::in_memory_with_options(StatsOpenOptions {
            rollup_client_names,
            ..StatsOpenOptions::default()
        })
        .await
    }

    /// In-memory database with explicit open options.
    pub async fn in_memory_with_options(options: StatsOpenOptions) -> Result<Self, StatsError> {
        let connection_options = SqliteConnectOptions::from_str("sqlite::memory:")?
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(Duration::from_secs(5))
            .pragma("secure_delete", "ON");

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(connection_options)
            .await?;

        let cursor_key = CursorKey::new(&random_secret());
        let db = Self::new(pool, None, random_secret(), cursor_key, options);
        db.run_migrations_with_mode(options.migration_mode).await?;
        Self::cleanup_dirty_markers_on_open(&db).await;
        db.backfill_rollup_pii().await?;
        db.sync_rollup_name_policy().await?;
        Ok(db)
    }

    /// Opens or creates a SQLite database on disk in WAL mode.
    pub async fn open(db_path: impl AsRef<Path>) -> Result<Self, StatsError> {
        Self::open_with_rollup_client_names(db_path, false).await
    }

    /// Opens or creates a SQLite database on disk with an explicit rollup
    /// client-name policy. The per-install salt and cursor HMAC key live next
    /// to the database as `<data_dir>/stats-salt` and
    /// `<data_dir>/querylog_cursor.key`.
    pub async fn open_with_rollup_client_names(
        db_path: impl AsRef<Path>,
        rollup_client_names: bool,
    ) -> Result<Self, StatsError> {
        Self::open_with_options(
            db_path,
            StatsOpenOptions {
                rollup_client_names,
                ..StatsOpenOptions::default()
            },
        )
        .await
    }

    /// Opens or creates a SQLite database on disk with explicit options.
    ///
    /// With [`MigrationMode::RequireCurrent`] an older database is refused
    /// before any schema DDL runs, so its schema and data stay untouched.
    pub async fn open_with_options(
        db_path: impl AsRef<Path>,
        options: StatsOpenOptions,
    ) -> Result<Self, StatsError> {
        let path = db_path.as_ref().to_path_buf();
        let directory = path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        tokio::fs::create_dir_all(&directory).await?;
        let salt = load_or_create_salt(&directory)?;
        let cursor_key = CursorKey::new(&load_or_create_cursor_key(&directory)?);
        ensure_private_db_file(&path)?;

        let connection_options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            // A retention chunk can hold the writer lock on a slow disk. Give
            // the single-writer pipeline enough room to wait it out instead of
            // returning SQLITE_BUSY and dropping a query-log batch.
            .busy_timeout(Duration::from_secs(30))
            .pragma("secure_delete", "ON");

        let pool = SqlitePoolOptions::new()
            .max_connections(10)
            .connect_with(connection_options)
            .await?;

        let db = Self::new(pool, Some(path), salt, cursor_key, options);
        db.run_migrations_with_mode(options.migration_mode).await?;
        Self::cleanup_dirty_markers_on_open(&db).await;
        db.repair_permissions()?;
        db.backfill_rollup_pii().await?;
        db.sync_rollup_name_policy().await?;
        Ok(db)
    }

    fn new(
        pool: Pool<Sqlite>,
        db_path: Option<PathBuf>,
        salt: [u8; 32],
        cursor_key: CursorKey,
        options: StatsOpenOptions,
    ) -> Self {
        Self {
            pool,
            db_path,
            salt: Arc::new(salt),
            cursor_key: Arc::new(cursor_key),
            rollup_client_names: Arc::new(AtomicBool::new(options.rollup_client_names)),
            maintenance_lock: Arc::new(tokio::sync::Mutex::new(())),
            cache: Arc::new(StatsCache::default()),
        }
    }

    /// Runs embedded SQL migrations followed by idempotent additive schema
    /// changes under the default [`MigrationMode::Auto`] policy.
    pub async fn run_migrations(&self) -> Result<(), StatsError> {
        self.run_migrations_with_mode(MigrationMode::Auto).await
    }

    /// Checks the stored schema version and, when allowed, upgrades the
    /// database to [`SCHEMA_VERSION`].
    ///
    /// A database written by a newer binary is always refused before any DDL
    /// runs. Under [`MigrationMode::RequireCurrent`] an older database is
    /// refused before any DDL runs as well. A current database is left at the
    /// same version, which makes reopening idempotent; only the additive
    /// dirty-hour marker table is ensured on every successful open (see
    /// [`Self::ensure_dirty_hours_table`]).
    pub async fn run_migrations_with_mode(&self, mode: MigrationMode) -> Result<(), StatsError> {
        let found = self.schema_version().await?;
        if found > SCHEMA_VERSION {
            return Err(StatsError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        if found == SCHEMA_VERSION {
            // The version marker is committed atomically with the additive
            // DDL, so a current database is already fully migrated. The
            // dirty-hour table is added outside that pass, so an existing v2
            // database opened by this build still gets it without a version
            // bump.
            return self.ensure_dirty_hours_table().await;
        }
        if mode == MigrationMode::RequireCurrent {
            return Err(StatsError::MigrationRequired {
                found,
                supported: SCHEMA_VERSION,
            });
        }

        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(StatsError::Migration)?;
        self.ensure_additive_schema().await?;
        self.ensure_dirty_hours_table().await
    }

    /// Ensures the additive `stats_dirty_hours` table exists.
    ///
    /// This runs on every database open, including an already-current v2
    /// database where [`Self::ensure_additive_schema`] returns early. The
    /// table records hours that received a detailed row after the hour closed
    /// (a late/backdated insert), so retention can re-aggregate those hours
    /// without a skip hiding an unaggregated row. It is deliberately **not** a
    /// sqlx migration and does not bump [`SCHEMA_VERSION`]: a 1.9.x or existing
    /// v2 database opens in place.
    ///
    /// The version is re-read under the same `BEGIN IMMEDIATE` transaction that
    /// creates the table. A concurrent binary could have advanced the database
    /// between the caller's pre-flight check and this DDL; in that case the open
    /// fails closed with [`StatsError::SchemaTooNew`] and creates nothing.
    ///
    /// # Shapes
    ///
    /// The canonical shape has `first_seen` and `last_seen` `NOT NULL`, matching
    /// ADR-0013. A table created by an earlier 2.0.0-rc build had those columns
    /// nullable. Because the table holds only disposable operational markers
    /// (no client or query data), it is rebuilt in the same transaction when a
    /// nullable shape is detected: rows are copied with `COALESCE(...)` (never
    /// NULL), the provisional `late_insert` reason is normalized to
    /// `closed_hour_insert`, and the old table is dropped. A crash rolls the
    /// whole rebuild back, leaving the previous table intact.
    ///
    /// # Size and cleanup
    ///
    /// The table holds at most one row per dirty hour (not per query), so it is
    /// bounded by the number of hours that received a late row. A marker is
    /// removed when its hour is re-aggregated, and the explicit bounded
    /// no-row cleanup ([`Self::cleanup_stale_dirty_markers`]) removes markers
    /// whose hour no longer has detailed rows. That cleanup runs at startup and
    /// after every retention/clear sweep regardless of `stats.watermark_skip`;
    /// a full query-log clear can therefore leave markers behind only until the
    /// next startup or sweep, and they are harmless in the meantime.
    async fn ensure_dirty_hours_table(&self) -> Result<(), StatsError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let found = Self::read_stored_schema_version_conn(&mut tx).await?;
        if found > SCHEMA_VERSION {
            tx.rollback().await?;
            return Err(StatsError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }

        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'stats_dirty_hours'",
        )
        .fetch_one(&mut *tx)
        .await?;
        if exists > 0 {
            let nullable_times: i64 = sqlx::query_scalar(
                r#"
                SELECT COUNT(*) FROM pragma_table_info('stats_dirty_hours')
                WHERE name IN ('first_seen', 'last_seen') AND "notnull" = 0
                "#,
            )
            .fetch_one(&mut *tx)
            .await?;
            if nullable_times > 0 {
                // Recreate only the old nullable shape. The rebuild is inside
                // the open transaction, so a crash cannot leave a half-renamed
                // table or lose committed markers.
                sqlx::query("DROP TABLE IF EXISTS stats_dirty_hours_upgrade")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    r"
                    CREATE TABLE stats_dirty_hours_upgrade (
                        hour_ts INTEGER PRIMARY KEY,
                        first_seen INTEGER NOT NULL,
                        last_seen INTEGER NOT NULL,
                        reason TEXT NOT NULL
                    )
                    ",
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    r"
                    INSERT INTO stats_dirty_hours_upgrade (hour_ts, first_seen, last_seen, reason)
                    SELECT hour_ts,
                           COALESCE(first_seen, last_seen, 0),
                           COALESCE(last_seen, first_seen, 0),
                           CASE WHEN reason = 'late_insert'
                                THEN 'closed_hour_insert'
                                ELSE reason
                           END
                    FROM stats_dirty_hours
                    ",
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query("DROP TABLE stats_dirty_hours")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query("ALTER TABLE stats_dirty_hours_upgrade RENAME TO stats_dirty_hours")
                    .execute(&mut *tx)
                    .await?;
            }
        }

        // `IF NOT EXISTS` keeps this idempotent on every open.
        sqlx::query(
            r"
            CREATE TABLE IF NOT EXISTS stats_dirty_hours (
                hour_ts INTEGER PRIMARY KEY,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                reason TEXT NOT NULL
            )
            ",
        )
        .execute(&mut *tx)
        .await?;
        // Normalize the provisional T8a reason even when the shape already had
        // NOT NULL columns. Any reason marks the hour dirty, but ADR-0013 pins
        // the documented value.
        sqlx::query(
            "UPDATE stats_dirty_hours SET reason = 'closed_hour_insert' \
             WHERE reason = 'late_insert'",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Best-effort startup cleanup of stale `stats_dirty_hours` markers.
    ///
    /// A missing or malformed table is already refused by the open path; a
    /// cleanup failure must not make an otherwise valid database unopenable, so
    /// it is logged and retried by the next sweep.
    async fn cleanup_dirty_markers_on_open(db: &Self) {
        if let Err(e) = db.cleanup_stale_dirty_markers().await {
            tracing::warn!(
                error = %e,
                "stats dirty-hour marker startup cleanup failed; the next sweep retries"
            );
        }
    }

    /// Applies additive tables that old 1.9.3 binaries can ignore, then
    /// records the supported schema version in the same transaction.
    ///
    /// This deliberately does **not** use a new sqlx migration file: an old
    /// binary's embedded migrator rejects `_sqlx_migrations` rows whose version
    /// it does not know (`VersionMissing`). Running idempotent DDL instead
    /// keeps the database openable by 1.9.3 while new code gets the table.
    ///
    /// The version marker is re-read under the `BEGIN IMMEDIATE` write lock
    /// before any DDL. A newer binary may have migrated the database after the
    /// caller's pre-flight check, so this guard is what actually prevents an
    /// older binary from overwriting a newer marker. Every caller must go
    /// through this method (it is deliberately private) rather than writing
    /// the marker itself.
    async fn ensure_additive_schema(&self) -> Result<(), StatsError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let found = Self::read_stored_schema_version_conn(&mut tx).await?;
        if found > SCHEMA_VERSION {
            tx.rollback().await?;
            return Err(StatsError::SchemaTooNew {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        if found == SCHEMA_VERSION {
            // Another current binary won the race between the pre-flight
            // check and this transaction. Its commit already included the
            // additive objects, so leave the database untouched.
            tx.rollback().await?;
            return Ok(());
        }

        sqlx::query(
            r"
            CREATE TABLE IF NOT EXISTS stats_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            ",
        )
        .execute(&mut *tx)
        .await?;
        // Supports row-bounded retention chunk cursors `(ts, id)` without a
        // temp B-tree. Additive runtime DDL keeps old binaries compatible.
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_ql_ts_id ON query_log(ts, id)")
            .execute(&mut *tx)
            .await?;
        // Commit the marker with the additive objects: a crash cannot leave a
        // database that claims to be current without the runtime schema. The
        // `WHERE` clause is defense in depth: only an older/legacy value may
        // be advanced, never an equal or newer marker.
        sqlx::query(
            "INSERT INTO stats_meta (key, value) VALUES ('schema_version', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value \
             WHERE CAST(stats_meta.value AS INTEGER) < CAST(excluded.value AS INTEGER)",
        )
        .bind(SCHEMA_VERSION.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Schema version recorded in this database, or
    /// [`LEGACY_SCHEMA_VERSION`] when it predates the marker.
    pub async fn schema_version(&self) -> Result<i64, StatsError> {
        Self::read_stored_schema_version(&self.pool).await
    }

    /// Highest schema version this binary can operate on.
    #[must_use]
    pub const fn supported_schema_version() -> i64 {
        SCHEMA_VERSION
    }

    /// Whether this database is exactly at [`SCHEMA_VERSION`].
    pub async fn is_schema_current(&self) -> Result<bool, StatsError> {
        Ok(self.schema_version().await? == SCHEMA_VERSION)
    }

    /// Reads the schema version of a database file without creating,
    /// migrating, or otherwise writing to it.
    ///
    /// Returns `Ok(None)` when the file does not exist. Existing databases
    /// without a marker report [`LEGACY_SCHEMA_VERSION`]. This is the dry-run
    /// entry point for an explicit migration command.
    pub async fn inspect_schema_version(
        db_path: impl AsRef<Path>,
    ) -> Result<Option<SchemaInspection>, StatsError> {
        let path = db_path.as_ref();
        if !path.exists() {
            return Ok(None);
        }

        let connection_options = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(connection_options)
            .await?;
        let found = Self::read_stored_schema_version(&pool).await;
        pool.close().await;
        found.map(|found| {
            Some(SchemaInspection {
                found,
                supported: SCHEMA_VERSION,
            })
        })
    }

    async fn read_stored_schema_version(pool: &Pool<Sqlite>) -> Result<i64, StatsError> {
        let mut conn = pool.acquire().await?;
        Self::read_stored_schema_version_conn(&mut conn).await
    }

    /// Reads and validates the stored marker through an existing connection.
    ///
    /// Running this inside the additive `BEGIN IMMEDIATE` transaction is what
    /// makes the newer-version guard race-free: no other writer can commit
    /// between this read and the conditional marker write.
    async fn read_stored_schema_version_conn(
        conn: &mut SqliteConnection,
    ) -> Result<i64, StatsError> {
        // Do not create `stats_meta` here: a version check must not run DDL,
        // both so refusal is side-effect free and so a read-only connection
        // can perform the check.
        let has_meta: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'stats_meta'",
        )
        .fetch_one(&mut *conn)
        .await?;
        if has_meta == 0 {
            return Ok(LEGACY_SCHEMA_VERSION);
        }

        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'schema_version'")
                .fetch_optional(&mut *conn)
                .await?;
        let Some(raw) = value else {
            return Ok(LEGACY_SCHEMA_VERSION);
        };
        parse_schema_version(&raw)
    }

    /// Repairs permissions on the database file, its WAL/SHM sidecars and the
    /// per-install secrets so a pre-existing loose file cannot leak query
    /// history or key material to other local users. No-op for in-memory
    /// databases.
    pub fn repair_permissions(&self) -> Result<(), StatsError> {
        let Some(ref path) = self.db_path else {
            return Ok(());
        };
        for suffix in ["", "-wal", "-shm"] {
            let mut candidate = path.as_os_str().to_os_string();
            candidate.push(suffix);
            set_private_permissions(Path::new(&candidate))?;
        }
        if let Some(directory) = path.parent() {
            set_private_permissions(&directory.join(SALT_FILE_NAME))?;
            set_private_permissions(&directory.join(CURSOR_KEY_FILE_NAME))?;
        }
        Ok(())
    }

    /// One-time backfill for rollups written by older versions: hash raw
    /// client identifiers and drop client names unless explicitly enabled.
    /// Idempotent via the `rollup_pii_v2` marker in `stats_meta`. v2 also
    /// re-runs over databases written by the unreleased base that may have
    /// marked v1 complete while skipping malformed payloads.
    pub(super) async fn backfill_rollup_pii(&self) -> Result<(), StatsError> {
        let done: Option<String> =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'rollup_pii_v2'")
                .fetch_optional(&self.pool)
                .await?;
        if done.as_deref() == Some("1") {
            return Ok(());
        }

        // Process in bounded batches so a large legacy rollup table does not
        // hold one long write transaction during startup. The operation is
        // idempotent, so a crash before the marker simply re-runs it.
        let mut last_hour = i64::MIN;
        loop {
            let rows = sqlx::query(
                "SELECT hour, top_clients FROM stats_hourly \
                 WHERE hour > ? AND top_clients IS NOT NULL AND top_clients != '[]' \
                 ORDER BY hour ASC LIMIT ?",
            )
            .bind(last_hour)
            .bind(ROLLUP_PII_BACKFILL_BATCH)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }

            let mut tx = self.pool.begin().await?;
            for row in &rows {
                let hour: i64 = row.get("hour");
                last_hour = last_hour.max(hour);
                let raw: Option<String> = row.get("top_clients");
                let Some(raw) = raw else { continue };
                let transformed: Vec<ClientTop> = match serde_json::from_str::<Vec<ClientTop>>(&raw)
                {
                    Ok(clients) => clients
                        .into_iter()
                        .map(|(client_ip, client_name, total, blocked, last_seen)| {
                            (
                                self.hash_client_ip(&client_ip),
                                if self.rollup_client_names_enabled() {
                                    client_name
                                } else {
                                    None
                                },
                                total,
                                blocked,
                                last_seen,
                            )
                        })
                        .collect(),
                    Err(e) => {
                        // Never leave an unparseable legacy payload in place:
                        // it may contain raw identifiers and the marker below
                        // would prevent another attempt. Dropping only the
                        // bounded top-N list keeps the aggregate counts.
                        tracing::warn!(
                            hour,
                            error = %e,
                            "Discarding unparseable legacy stats_hourly.top_clients payload"
                        );
                        Vec::new()
                    }
                };
                sqlx::query("UPDATE stats_hourly SET top_clients = ? WHERE hour = ?")
                    .bind(encode_tops(&transformed))
                    .bind(hour)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }

        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO stats_meta (key, value) VALUES ('rollup_pii_v2', '1') \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO stats_meta (key, value) VALUES ('rollup_client_names_policy', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if self.rollup_client_names_enabled() {
            "true"
        } else {
            "false"
        })
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Re-applies a new `rollup_client_names` policy to the live database.
    ///
    /// Config apply calls this when the setting changes so the new policy takes
    /// effect without a restart. Turning names off scrubs every existing
    /// rollup (irreversible); turning them on only affects future rollups.
    pub async fn set_rollup_client_names(&self, enabled: bool) -> Result<(), StatsError> {
        self.rollup_client_names.store(enabled, Ordering::Relaxed);
        self.sync_rollup_name_policy().await
    }

    /// Enforces the current `rollup_client_names` policy on existing rollups.
    ///
    /// When the operator switches the setting from `true` to `false`, rewrite
    /// every stored `top_clients` list with names removed. A marker stores the
    /// last policy so this full scrub runs only on the transition (or once when
    /// upgrading from a build that had no policy marker).
    ///
    /// The whole check/scrub/marker sequence runs in one `BEGIN IMMEDIATE`
    /// transaction on a pooled write connection. That serializes it with
    /// in-flight retention chunks and keep-aggregates clears: the scrub waits
    /// for a writer already holding the lock, and a writer that starts after
    /// the scrub commits observes the live `false` policy and strips names.
    /// The marker is committed with the scrubbed rows, so a later startup
    /// cannot skip the scrub while a name-bearing row is still visible.
    pub(super) async fn sync_rollup_name_policy(&self) -> Result<(), StatsError> {
        // Take the write lock before the first read. An in-flight writer is
        // either included in this scan (it committed before we acquired the
        // lock) or blocked until the marker is committed.
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT value FROM stats_meta WHERE key = 'rollup_client_names_policy'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let current = if self.rollup_client_names_enabled() {
            "true"
        } else {
            "false"
        };

        if !self.rollup_client_names_enabled() && stored.as_deref() != Some("false") {
            self.scrub_rollup_client_names(&mut tx).await?;
        }

        sqlx::query(
            "INSERT INTO stats_meta (key, value) VALUES ('rollup_client_names_policy', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(current)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Rewrites every rollup client list with names removed (and raw IPs
    /// hashed), using the caller's transaction so the scrub and the policy
    /// marker are atomic with respect to concurrent rollup writers.
    async fn scrub_rollup_client_names(
        &self,
        conn: &mut SqliteConnection,
    ) -> Result<(), StatsError> {
        let mut last_hour = i64::MIN;
        loop {
            let rows = sqlx::query(
                "SELECT hour, top_clients FROM stats_hourly \
                 WHERE hour > ? AND top_clients IS NOT NULL AND top_clients != '[]' \
                 ORDER BY hour ASC LIMIT ?",
            )
            .bind(last_hour)
            .bind(ROLLUP_PII_BACKFILL_BATCH)
            .fetch_all(&mut *conn)
            .await?;
            if rows.is_empty() {
                break;
            }

            for row in &rows {
                let hour: i64 = row.get("hour");
                last_hour = last_hour.max(hour);
                let raw: Option<String> = row.get("top_clients");
                let Some(raw) = raw else { continue };
                let transformed: Vec<ClientTop> = match serde_json::from_str::<Vec<ClientTop>>(&raw)
                {
                    Ok(clients) => clients
                        .into_iter()
                        .map(|(client_ip, _name, total, blocked, last_seen)| {
                            (
                                self.hash_client_ip(&client_ip),
                                None,
                                total,
                                blocked,
                                last_seen,
                            )
                        })
                        .collect(),
                    Err(e) => {
                        tracing::warn!(
                            hour,
                            error = %e,
                            "Discarding unparseable stats_hourly.top_clients payload during name scrub"
                        );
                        Vec::new()
                    }
                };
                sqlx::query("UPDATE stats_hourly SET top_clients = ? WHERE hour = ?")
                    .bind(encode_tops(&transformed))
                    .bind(hour)
                    .execute(&mut *conn)
                    .await?;
            }
        }
        Ok(())
    }

    /// Timestamp (unix millis) of the last successful retention sweep, if any.
    pub async fn retention_last_success_ms(&self) -> Result<Option<i64>, StatsError> {
        let value: Option<String> =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'retention_last_success'")
                .fetch_optional(&self.pool)
                .await?;
        Ok(value.and_then(|raw| raw.parse::<i64>().ok()))
    }

    pub(super) async fn record_retention_success(&self, now_ms: i64) -> Result<(), StatsError> {
        sqlx::query(
            "INSERT INTO stats_meta (key, value) VALUES ('retention_last_success', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(now_ms.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

/// Parses a stored `schema_version` marker. Anything that is not a positive
/// version number is rejected rather than guessed at, so a corrupt marker can
/// never silently downgrade a database or skip an upgrade.
fn parse_schema_version(raw: &str) -> Result<i64, StatsError> {
    match raw.trim().parse::<i64>() {
        Ok(version) if version >= LEGACY_SCHEMA_VERSION => Ok(version),
        _ => Err(StatsError::InvalidSchemaVersion {
            value: raw.to_string(),
        }),
    }
}

#[cfg(test)]
mod schema_version_tests {
    use super::*;

    fn temp_dir(prefix: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sito-stats-{prefix}-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Regression: a newer binary can commit a newer marker between the
    /// pre-flight check in `run_migrations_with_mode` and the additive
    /// transaction. The in-transaction guard must refuse it and must not
    /// rewrite the marker to the older supported version.
    #[tokio::test]
    async fn test_additive_pass_refuses_newer_marker_written_after_preflight() {
        let dir = temp_dir("schema-race-guard");
        let db_path = dir.join("stats.db");
        let db = StatsDb::open(&db_path).await.unwrap();

        let newer = SCHEMA_VERSION + 1;
        sqlx::query("UPDATE stats_meta SET value = ? WHERE key = 'schema_version'")
            .bind(newer.to_string())
            .execute(db.pool())
            .await
            .unwrap();

        // Bypass the pre-flight check exactly as a lost race would.
        let err = db.ensure_additive_schema().await.unwrap_err();
        assert!(
            matches!(
                err,
                StatsError::SchemaTooNew { found, supported }
                    if found == newer && supported == SCHEMA_VERSION
            ),
            "expected SchemaTooNew from the in-transaction guard, got {err}"
        );

        let stored: String =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'schema_version'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(
            stored,
            newer.to_string(),
            "a newer marker must never be overwritten"
        );

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The guarded additive pass still advances a legacy/older marker to the
    /// supported version (the conditional upsert must not block real
    /// upgrades).
    #[tokio::test]
    async fn test_additive_pass_advances_legacy_marker() {
        let dir = temp_dir("schema-legacy-advance");
        let db_path = dir.join("stats.db");
        let db = StatsDb::open(&db_path).await.unwrap();

        sqlx::query("UPDATE stats_meta SET value = ? WHERE key = 'schema_version'")
            .bind(LEGACY_SCHEMA_VERSION.to_string())
            .execute(db.pool())
            .await
            .unwrap();

        db.ensure_additive_schema().await.unwrap();

        let stored: String =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'schema_version'")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(stored, SCHEMA_VERSION.to_string());

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T8a: an existing v2 database short-circuits the additive pass, but the
    /// dirty-hour table is still created on every open without a version bump.
    #[tokio::test]
    async fn test_current_v2_open_recreates_dirty_hours_table_without_version_bump() {
        let dir = temp_dir("schema-dirty-v2-in-place");
        let db_path = dir.join("stats.db");
        let db = StatsDb::open(&db_path).await.unwrap();
        assert_eq!(db.schema_version().await.unwrap(), SCHEMA_VERSION);

        sqlx::query("DROP TABLE stats_dirty_hours")
            .execute(db.pool())
            .await
            .unwrap();
        drop(db);

        let db = StatsDb::open(&db_path).await.unwrap();
        assert_eq!(
            db.schema_version().await.unwrap(),
            SCHEMA_VERSION,
            "creating the additive table must not bump the schema version"
        );
        let has_table: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type = 'table' AND name = 'stats_dirty_hours'",
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(has_table, 1, "a current v2 open must recreate the table");

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T8a: a database written by a newer binary is still refused before any
    /// DDL, so the fail-closed path does not create the dirty-hour table or
    /// rewrite the newer marker.
    #[tokio::test]
    async fn test_too_new_schema_open_does_not_create_dirty_hours_table() {
        let dir = temp_dir("schema-dirty-too-new");
        let db_path = dir.join("stats.db");
        let db = StatsDb::open(&db_path).await.unwrap();

        let newer = SCHEMA_VERSION + 1;
        sqlx::query("UPDATE stats_meta SET value = ? WHERE key = 'schema_version'")
            .bind(newer.to_string())
            .execute(db.pool())
            .await
            .unwrap();
        sqlx::query("DROP TABLE stats_dirty_hours")
            .execute(db.pool())
            .await
            .unwrap();
        drop(db);

        let Err(err) = StatsDb::open(&db_path).await else {
            panic!("a too-new database must be refused");
        };
        assert!(
            matches!(
                err,
                StatsError::SchemaTooNew { found, supported }
                    if found == newer && supported == SCHEMA_VERSION
            ),
            "expected SchemaTooNew, got {err}"
        );

        let pool = Pool::<Sqlite>::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        let has_table: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master \
             WHERE type = 'table' AND name = 'stats_dirty_hours'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            has_table, 0,
            "a too-new database must be refused before creating the table"
        );
        let stored: String =
            sqlx::query_scalar("SELECT value FROM stats_meta WHERE key = 'schema_version'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(stored, newer.to_string());
        pool.close().await;

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// T8b / ADR-0013 shape: an existing v2 database created by the earlier
    /// T8a build has a nullable `first_seen`/`last_seen` table and the
    /// provisional `late_insert` reason. Opening it rebuilds the table in the
    /// additive path with `NOT NULL` columns, preserves the markers, normalizes
    /// the reason and keeps the schema version unchanged.
    #[tokio::test]
    async fn test_current_v2_open_upgrades_nullable_dirty_hours_table() {
        let dir = temp_dir("schema-dirty-nullable-upgrade");
        let db_path = dir.join("stats.db");
        let db = StatsDb::open(&db_path).await.unwrap();
        assert_eq!(db.schema_version().await.unwrap(), SCHEMA_VERSION);

        // Reproduce the earlier T8a shape and a marker with a NULL first_seen.
        sqlx::query("DROP TABLE stats_dirty_hours")
            .execute(db.pool())
            .await
            .unwrap();
        sqlx::query(
            r"
            CREATE TABLE stats_dirty_hours (
                hour_ts INTEGER PRIMARY KEY,
                first_seen INTEGER,
                last_seen INTEGER,
                reason TEXT NOT NULL
            )
            ",
        )
        .execute(db.pool())
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO stats_dirty_hours (hour_ts, first_seen, last_seen, reason) \
             VALUES (?, NULL, ?, 'late_insert')",
        )
        .bind(1_600_000_000_000i64)
        .bind(1_700_000_000_000i64)
        .execute(db.pool())
        .await
        .unwrap();
        // Keep the marker alive across the startup no-row cleanup.
        sqlx::query(
            "INSERT INTO query_log (ts, client_ip, qname, qtype, verdict, proto) \
             VALUES (?, '198.51.100.1', 'keep.example', 1, 'allowed', 'udp')",
        )
        .bind(1_600_000_000_001i64)
        .execute(db.pool())
        .await
        .unwrap();
        drop(db);

        let db = StatsDb::open(&db_path).await.unwrap();
        assert_eq!(
            db.schema_version().await.unwrap(),
            SCHEMA_VERSION,
            "the shape upgrade must not bump the schema version"
        );
        let nullable_times: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM pragma_table_info('stats_dirty_hours')
            WHERE name IN ('first_seen', 'last_seen') AND "notnull" = 0
            "#,
        )
        .fetch_one(db.pool())
        .await
        .unwrap();
        assert_eq!(nullable_times, 0, "both time columns must be NOT NULL");
        let row: (i64, i64, i64, String) =
            sqlx::query_as("SELECT hour_ts, first_seen, last_seen, reason FROM stats_dirty_hours")
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(
            row,
            (
                1_600_000_000_000,
                1_700_000_000_000,
                1_700_000_000_000,
                "closed_hour_insert".to_string()
            ),
            "markers must survive the rebuild with a normalized reason and no NULL times"
        );

        // A second open is idempotent.
        drop(db);
        let db = StatsDb::open(&db_path).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM stats_dirty_hours")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(rows, 1);

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
