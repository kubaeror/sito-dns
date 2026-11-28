# ADR-0013: `stats_watermark` Skip with Dirty/Reopen Hours

* **Status:** Accepted for 2.0.0, flag-gated (`stats.watermark_skip = false`);
  design, not yet implemented
* **Date:** 2026-11-28
* **Deciders:** sito core team
* **Consulted:** Stats/storage review, operations review, 2.0 release planning
* **Informed:** All contributors

## Context

Retention and the explicit `--keep-aggregates` clear are the most expensive
routine operations on `stats.db`. The 1M-row/90-day capacity evidence in
[`docs/2.0-migration.md`](../2.0-migration.md#101-backendstats-residual-b7)
measured:

- a `keep_aggregates` clear of the remaining fixture at
  **35.4, 44.5, 46.3, 47.7, 85.0 and 169.9 s**;
- a retention sweep draining a full 90-day backlog at
  **35.6, 37.0, 45.4 and 52.9 s**.

The spread is a shared-host artifact, but the shape is not: each sweep walks
every expired hour, opens a bounded transaction, aggregates the detailed rows,
writes the hourly rollup, and deletes the rows. At 90 days / 1M rows that is
2,160 hours and roughly 2,100 row-bounded chunks. Most expired hours are empty
between active periods, yet the sweep still pays the per-hour discovery,
existence check and transaction setup. A full sweep also runs at startup
catch-up, so a restart after a long pause can repeat that cost.

`stats_watermark` already exists. It is written on every aggregated chunk as
`MAX(last_id)`/`MAX(last_ts)` and is deliberately **not** read to decide which
rows to aggregate. That is the accepted 2.0 residual B7:

- `query_log.id` is insertion order, not event time. A backdated row can arrive
  after its hour was aggregated with a newer `id` but an older `ts`.
- A naive `id > watermark` predicate misses that row.
- A global `ts > watermark` predicate skips every late row below the
  high-water timestamp.
- Either mistake can then delete an unaggregated row, losing its rollup
  contribution.

The watermark is also written by the v1.9-compatible schema and is part of the
existing progress/diagnostic contract. This ADR does not remove or reinterpret
it. It adds the missing durable state that makes a *safe* skip possible: a
per-hour dirty/reopen marker written by the query-log writer when a row arrives
for an hour that is already in the past.

## Problem

The retention loop needs to answer, cheaply and safely:

> May this expired hour be skipped without aggregating or deleting anything?

Today the only safe answer is "no": the sweep must inspect the hour and read
every remaining detailed row. The `stats_watermark` cannot answer it because it
is global and event-time and insertion-time can disagree. The design therefore
needs:

1. a durable record that a late/backdated row **reopened** an hour after it was
   aggregated;
2. a skip predicate that never skips an hour containing an unaggregated row;
3. a reopen path that re-aggregates and **replaces** the hour rollup without
   double counting on a crash, retry or repeated sweep;
4. preservation of the explicit `--keep-aggregates` clear, including its
   deleted-rollup exception;
5. no stats schema-version break, so a 1.9 database remains readable and a
   downgrade does not need a migration.

## Decision

1. **Add an additive `stats_dirty_hours` table.** It records hours that a late
   or backdated detailed row has reopened. It is created with
   `CREATE TABLE IF NOT EXISTS` and does not bump the stats schema version or
   the 1.9-compatible schema. An old binary ignores the extra table; a new
   binary creates it on first open.
2. **The query-log writer marks a closed-hour insert.** When a batch contains a
   row whose event hour has already ended, the writer upserts the hour into
   `stats_dirty_hours` in the **same transaction** as the detailed insert. The
   marker is idempotent and conservative: it may mark an hour that has not yet
   been aggregated, which only disables the skip for that hour.
3. **Retention skips an hour only when all of the following hold:**
   - the hour is **closed** (its end is at or before the sweep's `now`, and it
     is older than the retention cutoff);
   - it is **not dirty** (`stats_dirty_hours` has no row for the hour);
   - it is **covered by `stats_watermark`** (`last_ts >= hour_end - 1`, or the
     hour never had rows);
   - it has **no detailed rows** (an indexed `LIMIT 1` existence probe finds
     none);
   - it either has an existing `stats_hourly` rollup (keep the aggregate) or it
     is empty (no detailed rows and no rollup; nothing to do).
   If any condition is unknown or unreadable, do not skip.
4. **A late row reopens the hour.** The writer marks it dirty; the next
   retention sweep processes that hour even if the watermark is above it. The
   sweep re-aggregates the remaining detailed rows for the hour, merges them
   with the durable prior rollup, **replaces** the hour rollup row with the
   complete new value, deletes the detailed rows and deletes the dirty marker,
   all in one `BEGIN IMMEDIATE` transaction.
5. **Never additive on replay.** The rollup write is a replacement computed from
   the prior rollup plus the reopened rows, not a blind
   `queries = queries + excluded.queries` increment. The detailed rows and the
   dirty marker are deleted in the same transaction, so a crash before commit
   leaves all three unchanged and a retry recomputes the same result; a crash
   after commit leaves none of them to process again.
6. **Preserve `keep_aggregates` and the deleted-rollup exception.** The explicit
   `--keep-aggregates` clear may use the same skip only for an hour that has no
   detailed rows (rollup-only or empty); it always processes an hour that still
   has detailed rows, and it continues to clear dirty markers for hours it
   aggregates. Its documented exception is unchanged: if a rollup existed when
   the clear reached the hour but rollup retention deleted it mid-run, the clear
   deletes the detailed rows without resurrecting that rollup.
7. **Gate the skip with `stats.watermark_skip`, default `false`.** The table and
   writer marking are additive and always present; the flag controls only
   whether retention consults them. With the flag off, behavior is byte-for-byte
   the current full sweep. Do not flip the default until the 1M-row plus
   backdated-row evidence in this ADR has been reproduced on the release build.
8. **Fail closed on an unknown schema.** A missing/unexpected
   `stats_dirty_hours` shape, an unreadable watermark, a failed existence probe
   or a newer-than-supported stats schema disables the skip for the sweep,
   logs a warning and runs the normal full sweep. "Unknown" never means "clean".

## `stats_dirty_hours`

```sql
CREATE TABLE IF NOT EXISTS stats_dirty_hours (
    hour_ts    INTEGER PRIMARY KEY,  -- UTC hour start, Unix milliseconds
    first_seen INTEGER NOT NULL,     -- first closed-hour insert (Unix ms)
    last_seen  INTEGER NOT NULL,     -- most recent closed-hour insert (Unix ms)
    reason     TEXT    NOT NULL      -- 'closed_hour_insert'
);
```

- **Primary key:** the UTC hour start (`ts - (ts % 3_600_000)`), in the same
  Unix-millisecond unit as `query_log.ts` and `stats_hourly.hour`. One row per
  reopened hour; repeated late rows update `last_seen` and keep `first_seen`
  stable, not add rows.
- **`reason`:** currently only `closed_hour_insert` (a detailed row arrived for
  an hour whose end is in the past). A future reason can be added without a
  schema change; the skip treats any row as dirty regardless of reason.
- **No client data:** the table contains timestamps and a reason only. It has no
  IP, name, domain, qtype, verdict or upstream value, so it adds no PII and no
  per-client cardinality.
- **No schema-version bump:** the table is an additive object alongside the
  existing v1.9-compatible schema. Stats creates it in the additive-schema step
  with `CREATE TABLE IF NOT EXISTS`; an old binary that does not know the table
  continues to read and write the rest of the database. A downgrade leaves the
  table behind; it is ignored and can be dropped manually, but no migration is
  required.
- **Privacy/permissions:** the database file keeps its existing `0600`
  discipline. The table is small (at most one row per dirty hour), so it does
  not need retention of its own; a marker is deleted when its hour is
  re-aggregated. A marker for an hour that no longer has detailed rows and no
  rollup is also deleted by the sweep (nothing to aggregate). That marker
  cleanup runs regardless of `stats.watermark_skip`, so disabling the skip does
  not leave unreferenced rows behind.

### Writer rule

The query-log writer already batches inserts in a transaction. For each batch:

1. Insert the detailed rows as today.
2. Collect the distinct event hours that are already closed
   (`hour_end <= now`) and that contain at least one inserted row.
3. Upsert those hours into `stats_dirty_hours` in the same transaction:
   insert `first_seen = last_seen = now` when absent, and update only
   `last_seen = now` when present. `first_seen` stays stable for the life of
   the marker.
4. Commit.

The rule does not try to decide whether the hour was "already aggregated". A
closed-hour insert is always marked, even if the hour has never been processed.
There is no separate grace period: the hour boundary is the grace boundary, and
a row for a closed hour is late immediately. This is deliberately conservative:

- it costs at most one upsert per distinct closed hour per batch (normally zero,
  because live rows are in the current hour);
- it can only make retention do more work, never less;
- it removes a read of `stats_watermark` from the write path;
- it is correct when a late row arrives before the first aggregation, because
  the marker is simply cleared after that aggregation.

Rows for the current hour are not marked. At the hour boundary, a row for the
previous hour marks that hour; this is the normal "just after midnight" case and
is safe.

The marker write is independent of `stats.watermark_skip`. It is part of the
normal writer so that enabling the flag later does not need a special
backfill or a "first sweep" mode. With the flag off, the rows are written but
never read by retention; they are cleared by the normal sweep and by the
explicit clear.

## Skip predicate

For each expired hour candidate, before opening a write transaction:

```text
hour_start, hour_end = hour bucket and bucket end (UTC, 3,600,000 ms)
closed        = hour_end <= now
has_rows      = EXISTS(query_log WHERE ts >= hour_start AND ts < hour_end LIMIT 1)
has_rollup    = EXISTS(stats_hourly WHERE hour = hour_start)
empty         = !has_rows && !has_rollup
covered       = watermark.last_ts >= hour_end - 1 || !has_rows
dirty         = EXISTS(stats_dirty_hours WHERE hour_ts = hour_start)

skip = closed
    && covered
    && !dirty
    && !has_rows
    && (has_rollup || empty)
```

The final clause is intentionally exhaustive: with `has_rows = false`, an hour
is either already aggregated (has a rollup, which must be kept) or empty (no
rollup, nothing to do). Both are safe to skip. The important guard is
`!has_rows`: as long as any detailed row remains, the hour is processed even if
the watermark is stale, too high, or does not cover it.

- **Watermark coverage.** `last_ts` is the maximum event timestamp already
  aggregated by a prior chunk. `last_id` is diagnostic and is **not** used for
  the skip: insertion order is not event order. If `last_ts` is below the hour
  end, the hour is not covered and is processed normally. This can only reduce
  the optimization, never correctness.
- **Empty hours.** An hour with no detailed rows and no rollup is skipped
  without requiring watermark coverage; there is nothing to aggregate or keep.
  A rollup-only hour is skipped because the aggregate is already durable; there
  are no detailed rows to fold or delete.
- **Open hours.** The current hour, and any hour whose end is in the future, is
  never skipped, even if it has no rows yet.
- **Dirty hours.** A dirty hour is processed even when it has no detailed rows
  at the instant of the check; the sweep re-reads the hour inside its
  transaction and clears the marker if there is genuinely nothing to do. This
  closes the race with a concurrent insert.
- **Unknown state.** A failed `EXISTS`, a missing table, a malformed row or an
  unreadable watermark sets `skip = false` for that hour and logs
  `stats.retention.skip_unavailable` once per sweep. It never guesses.

The predicate is evaluated per hour inside the same sweep loop. A concurrent
insert that lands after the check but before the skip simply leaves a detailed
row for the next sweep; it cannot be deleted because the skipped hour performs
no delete. A concurrent insert that lands before the check is either visible as
`has_rows` or marked dirty, so it is processed.

## Reopen and replace

When retention reaches a dirty hour (or any expired hour with detailed rows),
it processes the hour as today, with one additional rule for the rollup:

1. `BEGIN IMMEDIATE`.
2. Read all remaining detailed rows for the hour in `(ts, id)` chunks. Because
   the hour may have been aggregated before, its rollup already contains the
   prior rows.
3. Read the current `stats_hourly` row **inside** the transaction (if any).
4. Merge the prior rollup's counters and bounded top lists with the reopened
   rows' contributions in the per-connection temp tables. The top-list
   accumulator is cumulative for the hour, as in the current chunked path.
5. **Write the complete merged value** to `stats_hourly` for the hour. This is a
   replacement upsert, not an increment:
   - if the hour had a rollup, the new row is `prior + reopened` computed from
     the values read in step 3;
   - if the hour had no rollup (for example a full clear removed it), the new
     row is the reopened rows' aggregate;
   - a zero-row chunk never creates an empty rollup.
6. Delete the detailed rows processed in this chunk.
7. When the hour has no remaining detailed rows, delete its
   `stats_dirty_hours` row.
8. `COMMIT`.

The transaction boundary is the correctness argument:

- **Crash before commit:** the prior rollup, the detailed rows and the dirty
  marker are all unchanged. The next sweep recomputes the same merged value.
- **Crash after commit:** the rollup is replaced, the detailed rows are gone and
  the dirty marker is gone. There is nothing to replay.
- **Repeated sweep without a new late row:** the hour has no detailed rows and
  no dirty marker, so it is skipped (or, if the flag is off, processed as an
  empty hour with no change).
- **Multiple late rows in the same hour:** one marker, one merged replacement;
  counts add once.
- **Late row arrives while the sweep is running:** SQLite serializes the
  writer's insert against the sweep's `BEGIN IMMEDIATE`. If the insert commits
  first, the sweep sees it and merges it. If the sweep commits first, the insert
  marks the hour dirty for the next sweep. In neither case is the row deleted
  unaggregated.

This is the "re-aggregate and replace" rule: the rollup is recomputed from its
durable prior value plus the reopened rows and written as a whole. The
implementation must not use a blind `ON CONFLICT DO UPDATE SET queries =
queries + excluded.queries` for the reopened path, because a retry after a
partial failure could double count. The existing chunked merge code already
computes deltas and can be reused, but the replacement must be pinned by a test
that forces a retry and asserts exact totals.

## `keep_aggregates` and the deleted-rollup exception

The explicit `--keep-aggregates` clear is a destructive, operator-initiated
operation, not a background retention sweep. It keeps its current semantics:

- It processes every remaining detailed row in the requested range; it does not
  use the watermark skip to avoid an hour that still has rows.
- It reads the current rollup inside each chunk, merges the pre-clear snapshot
  plus the run's cumulative temp counts, and adds any positive-only top-list
  delta from another writer.
- It clears dirty markers for hours it aggregates, in the same transaction as
  the row deletion. A marker left by a late row that the clear also processes
  does not survive.
- **Deleted-rollup exception (unchanged):** `hour_had_rollup` is evaluated when
  the clear reaches the hour with `allow_insert = hour_had_rollup == 0`. If the
  hour's `stats_hourly` row existed when the clear reached it but rollup
  retention deleted it mid-run, the `ChunkRollupBase::CurrentRow` path sets
  `write_rollup = false`, skips the upsert and still deletes the detailed rows;
  the already-deleted rollup is deliberately not resurrected. If the rollup was
  already absent when the clear reached the hour, `allow_insert` stays true and
  the clear creates it normally.
- A late row arriving after a `keep_aggregates = false` clear creates a new
  detailed row and a dirty marker. The next retention sweep creates a new
  rollup from that row; a full clear intentionally removed the old aggregate, so
  this is a new aggregate, not a resurrection of the deleted one.

The skip predicate does not change any of these branches. A test must run the
clear against an hour with a dirty marker and against the mid-run rollup
deletion case, and assert the same totals and no resurrected rollup.

## Feature flag and rollout

```toml
[stats]
# Skip expired hours that are closed, clean, watermark-covered, have no detailed
# rows and either keep a rollup or are empty. Default false in 2.0.0.
watermark_skip = false
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `stats.watermark_skip` | boolean | `false` | When `true`, retention may skip an hour that satisfies the predicate above. When `false`, retention runs the current full sweep; `stats_dirty_hours` is still written but not consulted. |

- **Default false.** The flag is a kill switch and an evidence gate, not a
  permanent compatibility default. 2.0.0 ships the table, writer marking and
  skip code, but does not enable the skip in normal deployments. The typed
  `stats.watermark_skip` field already exists in the 2.0 config foundation; this
  ADR binds its runtime semantics.
- **Enabling is hot-applied** for the next retention sweep. The table already
  contains markers from closed-hour inserts, so no backfill or bootstrap sweep
  is required. A sweep that starts with the flag off completes with the old
  path; the next sweep uses the new predicate.
- **Disabling is immediate** for the next sweep. Existing markers and rollups
  remain; the full sweep ignores them. No data migration is needed.
- **Evidence gate before changing the default:** reproduce the 1M-row/90-day
  fixture with the flag on, including at least 1,000 backdated rows inserted
  into already-aggregated hours, and assert:
  - exact rollup totals (no lost or doubled rows);
  - the backdated rows are aggregated exactly once;
  - no hour with remaining detailed rows is skipped;
  - sweep wall time and skipped-hour counts are recorded in
    [`docs/2.0-migration.md`](../2.0-migration.md#101-backendstats-residual-b7)
    as observations, not SLA bounds, and show a meaningful improvement for both
    normal retention and `keep_aggregates` clear before the default is flipped;
  - the process peak RSS stays bounded by one hour of distinct values.
- **Fail-closed on unknown schema:** if the table is absent, has an unexpected
  shape or the stats schema is newer than this build understands, the sweep
  logs `stats.retention.skip_unavailable`, disables the skip for that sweep and
  runs the full path. A failed read is never treated as `!dirty`.
- **Downgrade:** an older binary ignores `stats_dirty_hours` and the config key.
  Remove the key before running a v2 parser that rejects unknown keys, and
  leave the table in place; it is harmless. Do not drop the table while a new
  binary may be running.

## Metrics and observability

```text
sito_stats_retention_hours_total{result="processed"|"skipped"|"dirty"|"empty"}
sito_stats_retention_skipped_hours_total{reason="clean"|"rollup_only"|"empty"}
sito_stats_retention_dirty_hours
sito_stats_retention_reopened_hours_total
sito_stats_retention_skip_errors_total{reason="table_missing"|"schema_unknown"|"probe_failed"|"watermark_unreadable"}
sito_stats_retention_duration_seconds{phase="discover"|"aggregate"|"delete"|"vacuum"}
sito_stats_retention_rows_deleted_total
sito_stats_retention_watermark_lag_seconds
```

- `sito_stats_retention_dirty_hours` is a gauge of the current table count; a
  steadily growing value means late writes are outrunning retention.
- `sito_stats_retention_reopened_hours_total` counts hours processed because of
  a dirty marker. It is the audit signal that the skip is not hiding late rows.
- `sito_stats_retention_skipped_hours_total{reason}` separates "already had a
  rollup" from "empty"; both are safe, but they answer different operational
  questions.
- `sito_stats_retention_skip_errors_total` must be zero in normal operation; a
  non-zero value means the sweep fell back to the full path.
- `sito_stats_retention_watermark_lag_seconds` is `now - watermark.last_ts`; a
  growing lag means aggregation is behind the writer and the skip must not be
  trusted to hide it.
- Audit/log events: `stats.retention.hour_reopened` (hour start only, no client
  data), `stats.retention.skip_unavailable` (reason), and the existing sweep
  summary (hours, rows, chunks, duration, vacuum).
- No metric label contains a client IP, name, domain, qtype or upstream.

## Tests

The implementation task must add:

- **Schema/upgrade:** opening a 1.9 fixture creates `stats_dirty_hours` without
  changing the existing schema version; a second open is idempotent; the 1.9
  schema remains readable; an old-binary-shaped read ignores the extra table.
- **Writer:** a current-hour insert does not mark; a closed-hour insert marks
  in the same transaction; two late rows in one hour produce one marker with a
  stable `first_seen` and a later `last_seen`; a batch with two closed hours
  produces two markers; a rolled-back batch leaves no marker; a marker write
  failure rolls back the detailed insert (or is retried) rather than creating an
  unmarked late row.
- **Skip predicate:** skip a clean closed hour with a rollup and no detailed
  rows; skip an empty hour; do not skip an open hour; do not skip a covered hour
  with detailed rows; do not skip a dirty hour; do not skip an hour below the
  watermark coverage; do not skip when the watermark is unreadable; do not skip
  when the table is missing or has an unknown shape.
- **Stale watermark:** a deliberately too-high `last_ts`/`last_id` plus a
  backdated detailed row still processes the hour (the existing
  `test_retention_aggregates_backdated_rows_after_watermark` and
  `test_keep_aggregates_clear_reaggregates_backdated_rows_once` must keep
  passing, and a new skip-enabled variant must assert the row is not skipped).
- **Reopen/replace:** a late row after aggregation reopens the hour; the rollup
  is replaced with exact totals; a second late row adds once; repeated sweep
  does not double count; a forced failure/retry between merge and commit leaves
  no double count; top-N is preserved across the merge.
- **Clear:** `keep_aggregates` with a dirty marker aggregates and clears the
  marker; the mid-run deleted-rollup case still does not resurrect the rollup;
  a full clear followed by a late row creates a new rollup from that row.
- **Concurrency:** an insert during the skip decision is not lost; an insert
  during the sweep is either merged or left for the next sweep, never deleted
  unaggregated; the retention/clear maintenance lock is still respected.
- **Scale:** the gated 1M-row/90-day capacity test runs with the flag on and
  asserts exact totals, the 1,000-row backdated case, bounded RSS, and recorded
  wall times; the flag-off path remains the baseline.
- **Flag:** off is behavior-identical to the current sweep; on is hot-applied
  for the next sweep; off after on returns to the full path without migration.
- **Downgrade:** a binary without the table can read the database; the extra
  table and markers do not affect query-log or stats reads.

## Alternatives considered

### Alternative 1: Naive `id > stats_watermark.last_id` skip

- **Pros:** One integer comparison; trivial to implement.
- **Cons:** `query_log.id` is insertion order, not event time. A backdated row
  can have a newer `id` and an older `ts`, so it is either skipped or (if the
  watermark is inflated) missed; a row skipped this way can then be deleted
  without its rollup contribution.
- **Why rejected:** It is exactly the lossy shortcut the B7 residual warns
  about. The existing watermark tests deliberately force a too-high `last_id`;
  a skip based on it would fail them.

### Alternative 2: Global `ts > stats_watermark.last_ts` skip

- **Pros:** Uses event time, which matches the hourly rollups.
- **Cons:** A late row for an old hour is below the global high-water timestamp
  by definition. The predicate skips every late row, and the next delete loses
  its contribution. There is no per-hour reopen state.
- **Why rejected:** It makes backdated inserts unsafe, which is the opposite of
  the required reopen semantics.

### Alternative 3: Per-hour watermark only, without a dirty table

- **Pros:** One row per hour, no separate marker table.
- **Cons:** A per-hour high-water mark still cannot distinguish "this hour is
  fully aggregated and empty" from "a late row arrived after aggregation and
  needs a rebuild" without scanning the hour. Adding a per-hour high-water also
  changes the existing watermark shape and write path for every chunk.
- **Why rejected:** The dirty table records only the exceptional reopen event;
  the common path stays a single indexed existence probe.

### Alternative 4: Keep the current full sweep (status quo)

- **Pros:** Already correct and tested; no new table, writer rule or flag.
- **Cons:** Every sweep pays the per-hour cost at 1M rows/90 days; startup
  catch-up repeats it; empty hours are indistinguishable from dirty ones without
  a scan.
- **Why not chosen as the permanent design:** The safe skip is additive and can
  be introduced without changing rollup semantics. The status quo remains the
  default until the flag is enabled by evidence, so this is a deliberate
  migration path rather than a rejection.

### Alternative 5: Recompute every hour from detailed rows on every sweep

- **Pros:** No watermark, no dirty table, always exact.
- **Cons:** That is the current cost; it cannot skip empty or already-aggregated
  hours, and the detailed rows are deleted after aggregation, so a recompute
  from scratch is impossible for old hours anyway.
- **Why rejected:** It does not solve the problem and is not a different design.

## Consequences

### Positive

- Retention can skip empty/rollup-only hours safely, reducing per-hour
  discovery and transaction overhead at 1M rows/90 days once the flag is
  enabled.
- Backdated rows have a durable reopen path and are aggregated exactly once;
  the rollup is replaced, not blindly incremented.
- The skip is fail-closed: a stale watermark, missing table, failed probe or
  unknown schema falls back to the full sweep.
- The watermark keeps its existing diagnostic/v1.9 role; no schema-version
  break and no 1.9 data migration.
- `keep_aggregates` and the deleted-rollup exception are preserved and tested.

### Negative

- One more table and one write-path rule. A late row costs one upsert; a busy
  backfill marks many hours dirty and disables the skip for them, which is the
  correct conservative behavior.
- The skip only helps when an hour has no remaining detailed rows; heavy active
  hours are still processed in full. The 1M-row cost is dominated by deleting
  those rows, so the flag is not a substitute for capacity planning, chunk
  tuning or a shorter detailed retention.
- The flag is another configuration key and another state combination to test.
- A dirty marker can be left behind if a process crashes between the detailed
  insert and the sweep; it is harmless (it forces a reprocess) and is cleared on
  the next sweep.

### Neutral / operational

- `stats_dirty_hours` is not PII and is not included in rollups or backups as
  query data; it is operational state in `stats.db`.
- The table is bounded by the number of dirty hours, not by rows.
- Monitoring should alert on a growing dirty-hour gauge, a non-zero skip-error
  counter and any `stats.retention.hour_reopened` burst after a backfill.

## References

- [ADR-0003: Log Store — SQLite with WAL](0003-log-store-sqlite-wal.md)
- [2.0 migration §10.1 — Backend/stats residual (B7)](../2.0-migration.md#101-backendstats-residual-b7)
- [Configuration reference §12 `[stats]`](../configuration-reference.md#12-stats--metrics-and-query-logging)
- [Release notes 2.0.0 rc.2 — `stats_watermark` is diagnostic](../release-notes-2.0.0-rc.2.md)
- [`crates/sito-stats/src/db/retention.rs`](../../crates/sito-stats/src/db/retention.rs)
