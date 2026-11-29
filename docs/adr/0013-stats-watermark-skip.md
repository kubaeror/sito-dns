# ADR-0013: Dirty/Reopen Hour Guard for Retention

* **Status:** Accepted and implemented in 2.0.0, flag-gated
  (`stats.watermark_skip = false` by default). The implemented guard is
  conservative: it skips a closed hour only when it is not dirty and has no
  detailed rows, discovery is unchanged, and `stats_watermark` is never read
  to skip rows. **No performance benefit is claimed.**
* **Date:** 2026-11-28
* **Updated:** 2026-11-28 after second design review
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

That fixture is **dense**: it has 1,000,000 rows spread across all 2,160 hours
of the 90-day window, including a 60,435-row heavy hour. Every hour has
detailed rows. A safe skip predicate can only skip an hour with **no detailed
rows**, so it cannot skip any hour in that fixture. Dense aggregation cost is
linear in rows and is not addressed here.

The existing retention loop discovers the next hour with `SELECT MIN(ts) FROM
query_log` (or an equivalent oldest-row query). Every candidate it produces has
at least one detailed row. Empty hours are never candidates, and rollup-only
hours are not candidates either. That is important for honesty:

> Adding a probe for every empty/rollup-only hour would add work to a loop that
> currently avoids those hours entirely. There is no measured evidence that the
> old path pays a meaningful cost for empty hours, and no basis for a
> wall-time-improvement claim.

This ADR therefore does **not** add hour-range enumeration and does **not**
claim a speedup. It adds the durable state needed to handle late/backdated rows
correctly and a conservative skip guard that is safe if a row-free hour ever
reaches the predicate. `stats.watermark_skip` remains `false` by default and is
not presented as a performance feature.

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
it, and the safe skip below does **not** use it as an input. The durable state
that makes the skip safe is a per-hour dirty/reopen marker written by the
query-log writer when a row arrives for an hour that is already in the past.

## Problem

The retention loop needs to answer, cheaply and safely:

> May this closed, expired hour be skipped without aggregating or deleting
> anything?

Today the only safe answer is "no": the sweep starts from the oldest row and
must inspect every hour that has rows. The design therefore needs:

1. a durable record that a late/backdated row **reopened** an hour after it was
   aggregated;
2. a skip guard that never skips an hour containing an unaggregated row;
3. a reopen path that re-aggregates and **replaces** the hour rollup without
   double counting on a crash, retry or repeated sweep;
4. preservation of the explicit `--keep-aggregates` clear, including its
   deleted-rollup exception;
5. no stats schema-version break, so a 1.9 database remains readable and a
   downgrade does not need a migration;
6. no new enumeration that scans empty hours without a demonstrated benefit.

## Decision

1. **Add an additive `stats_dirty_hours` table and create it unconditionally on
   every open.** The table records hours that a late or backdated detailed row
   has reopened. It is created with `CREATE TABLE IF NOT EXISTS` from the
   database open path, **not** only from a migration branch that returns early
   when the database is already at `SCHEMA_VERSION`. It does not bump the stats
   schema version or the 1.9-compatible schema. A 1.9 database, an existing v2
   database and a fresh database all create or retain the table and remain
   readable; an old binary ignores it.
2. **The query-log writer marks a closed-hour insert.** When a batch contains a
   row whose event hour has already ended, the writer upserts the hour into
   `stats_dirty_hours` in the **same transaction** as the detailed insert. The
   marker is idempotent and conservative: it may mark an hour that has not yet
   been aggregated, which only disables the skip guard for that hour.
3. **Do not change retention discovery.** Retention keeps the current
   `MIN(ts)`-style oldest-row loop. Range enumeration over every closed hour in
   the expired window was considered and rejected: it would add an existence
   probe for hours the current loop already avoids, it has no measured benefit,
   and a naive `cutoff_hour..current_hour` range is wrong because retention
   processes the backlog **older** than the cutoff (`ts < cutoff`), not the
   interval from the cutoff to now. A future enumeration proposal must start at
   the oldest expired hour and end at the hour containing the cutoff (inclusive
   of that boundary hour, while still applying the per-row `ts < cutoff`
   deletion); it is not part of this ADR.
4. **Retention skips a closed hour only when it is not dirty and has no
   detailed rows.** If either condition is unknown, do not skip. A rollup-only
   hour is skipped and its rollup is kept; a completely empty hour is skipped
   because there is nothing to aggregate. Because discovery starts from rows,
   this guard is expected to fire only when rows disappear after discovery (for
   example a concurrent clear) or through a future discovery path. It is a
   conservative correctness/cleanup guard, not a speedup. The
   `stats_watermark` is **not** part of this predicate; it remains a diagnostic.
5. **A late row reopens the hour.** The writer marks it dirty; the next
   retention sweep processes that hour even when the watermark is above it. The
   sweep re-aggregates the remaining detailed rows for the hour, merges them
   with the durable prior rollup, **replaces** the hour rollup row with the
   complete new value, deletes the detailed rows and deletes the dirty marker,
   all in one `BEGIN IMMEDIATE` transaction.
6. **Never additive on replay.** The rollup write is a replacement computed from
   the prior rollup plus the reopened rows, not a blind
   `queries = queries + excluded.queries` increment. The detailed rows and the
   dirty marker are deleted in the same transaction, so a crash before commit
   leaves all three unchanged and a retry recomputes the same result; a crash
   after commit leaves none of them to process again.
7. **`keep_aggregates` does not use the skip.** The explicit
   `--keep-aggregates` clear keeps its current `MIN(ts)` discovery and processes
   every remaining detailed row in the requested range. It does not enumerate
   empty/rollup-only hours and it does not claim a speedup. It clears dirty
   markers for hours it aggregates, and its documented deleted-rollup exception
   is unchanged: if a rollup existed when the clear reached the hour but rollup
   retention deleted it mid-run, the clear deletes the detailed rows without
   resurrecting that rollup.
8. **Gate the skip guard with `stats.watermark_skip`, default `false`.** The
   table and writer marking are additive and always present; the flag controls
   whether retention applies the no-rows/not-dirty guard. With the flag off,
   behavior is the current full sweep. The flag is not a performance feature;
   leaving it `false` is the supported default and enabling it is not
   recommended for speed.
9. **Fail closed on an unknown schema.** A missing/unexpected
   `stats_dirty_hours` shape, a failed existence probe or a
   newer-than-supported stats schema disables the skip for the sweep, logs a
   warning and runs the normal full sweep. "Unknown" never means "clean".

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
  existing v1.9-compatible schema. It is created **unconditionally on every
  database open**, including when `run_migrations_with_mode` finds the database
  already at the current version and returns before `ensure_additive_schema`.
  The implementation must execute `CREATE TABLE IF NOT EXISTS
  stats_dirty_hours` after that early-return path (or move it to a helper that
  always runs), not only from `ensure_additive_schema`. A 1.9 fixture, an
  existing v2 fixture and a fresh database all open; a second open is
  idempotent; an old binary that does not know the table continues to read and
  write the rest of the database. A downgrade leaves the table behind; it is
  ignored and can be dropped manually, but no migration is required.
- **Privacy/permissions:** the database file keeps its existing `0600`
  discipline. The table is small (at most one row per dirty hour), so it does
  not need retention of its own; a marker is deleted when its hour is
  re-aggregated.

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
never read by retention; they are cleaned by the explicit cleanup below and by
the normal sweep for hours it processes.

### Marker cleanup

The flag-off full sweep only visits hours that have rows. A dirty marker for an
hour with no detailed rows would therefore never be visited. Cleanup is an
explicit, bounded query that runs at startup and after each retention/clear
sweep **regardless of `stats.watermark_skip`**:

```sql
DELETE FROM stats_dirty_hours
WHERE hour_ts IN (
    SELECT d.hour_ts
    FROM stats_dirty_hours d
    WHERE NOT EXISTS (
        SELECT 1 FROM query_log q
        WHERE q.ts >= d.hour_ts
          AND q.ts <  d.hour_ts + 3600000
    )
    LIMIT 1000
);
-- repeat in bounded batches until no rows are deleted
```

- The query deletes a marker only when its hour has no detailed rows; there is
  nothing to aggregate. A rollup may or may not exist; either way the marker is
  stale.
- It is bounded and repeated so it cannot hold the writer lock for a long time.
- It is a separate statement from the retention candidate loop, so it does not
  rely on the loop visiting an empty hour.
- A late row that arrives after cleanup re-marks the hour in the same writer
  transaction; the next sweep processes it.

## Skip predicate

For each hour candidate produced by the current discovery loop, before opening a
write transaction:

```text
hour_start, hour_end = hour bucket and bucket end (UTC, 3,600,000 ms)
closed        = hour_end <= now
has_rows      = EXISTS(query_log WHERE ts >= hour_start AND ts < hour_end LIMIT 1)
dirty         = EXISTS(stats_dirty_hours WHERE hour_ts = hour_start)

skip = closed && !dirty && !has_rows
```

- **No watermark term.** `stats_watermark` is not read by this predicate. It is
  global, event-time and insertion-time can disagree, and it cannot distinguish
  an empty hour from an unaggregated one. A `last_ts >= hour_end - 1` term would
  be tautologically true once `!has_rows` is required, so it is deliberately
  absent rather than claimed. The watermark remains written and diagnostic.
- **Rollups are not a skip condition.** If the hour has a rollup, skipping
  keeps it. If it has no rollup, skipping is safe because there are no detailed
  rows to fold. The predicate does not need to probe `stats_hourly`; a rollup
  probe is optional observability/ordering, not correctness.
- **Open hours are never skipped.** The predicate rechecks `closed`.
- **Dirty hours are processed.** A dirty hour is never skipped, even when it has
  no detailed rows at the instant of the check; the sweep re-reads the hour
  inside its transaction and clears the marker if there is genuinely nothing to
  do. This closes the race with a concurrent insert.
- **Unknown state means process.** A failed `EXISTS`, a missing table or a
  malformed row sets `skip = false` for that hour and logs
  `stats.retention.skip_unavailable` once per sweep. It never guesses.

The predicate is evaluated per hour inside the same sweep loop. A concurrent
insert that lands after the check but before the skip simply leaves a detailed
row for the next sweep; it cannot be deleted because the skipped hour performs
no delete. A concurrent insert that lands before the check is either visible as
`has_rows` or marked dirty, so it is processed.

### What the skip can and cannot do

- **Dense hour:** has detailed rows → `has_rows = true` → never skipped. The
  1M dense fixture has rows in every hour, so the skip count is zero.
- **Row-free candidate:** if a clear or a concurrent transaction removes the
  rows after discovery, the guard can skip the now-empty hour safely. This is
  rare and is not a performance feature.
- **Empty/rollup-only hours that discovery never visits:** not visited, so the
  guard does not fire for them. The explicit marker cleanup handles markers
  without adding an hour-range scan.
- **No speedup claim:** the current loop already avoids empty hours. Do not
  describe this feature, the flag, or the 35–53 s dense numbers as a performance
  improvement.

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

- It uses its current `MIN(ts)` discovery and processes every remaining detailed
  row in the requested range. It does **not** use the skip guard and does not
  enumerate empty/rollup-only hours.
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

The skip guard does not change any of these branches. The clear's behavior and
cost are unchanged; no clear speedup is claimed.

## Feature flag and rollout

```toml
[stats]
# Applies the conservative no-rows/not-dirty skip guard when a row-free hour
# reaches the retention loop. It does not add hour-range enumeration and it is
# not a performance feature. Default false in 2.0.0.
watermark_skip = false
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `stats.watermark_skip` | boolean | `false` | When `true`, retention may skip a closed hour only when it is not dirty and has no detailed rows. It does not change discovery and does not enumerate empty hours. When `false`, behavior is the current full sweep; `stats_dirty_hours` is still written and cleaned but not consulted. |

- **Default false.** The flag is a conservative guard and a kill switch, not a
  performance feature. 2.0.0 ships the table, writer marking, marker cleanup and
  skip guard; it does not enable the guard in normal deployments.
- **No performance claim.** Do not enable the flag expecting a faster sweep.
  The current loop already avoids empty hours; the guard can only fire when a
  candidate becomes row-free after discovery.
- **Enabling is hot-applied** for the next retention sweep. No backfill or
  bootstrap sweep is required; the table already contains markers from
  closed-hour inserts.
- **Disabling is immediate** for the next sweep. Existing markers and rollups
  remain; the full sweep ignores them. No data migration is needed.
- **Acceptance is correctness, not speed:**
  - exact rollup totals after a late/backdated row (no lost or doubled rows);
  - no hour with remaining detailed rows is skipped;
  - a row-free candidate is skipped safely when the flag is on;
  - dense 1M/90-day flag-on is a no-regression test: exact totals, no skipped
    row-bearing hour, bounded RSS and no material slowdown;
  - flag-off behavior is identical to the current sweep (including `MIN(ts)`
    discovery).
- **No sparse wall-time gate.** A sparse fixture may be used to assert
  correctness and that empty hours are not newly scanned, but it is not
  evidence of a speedup and must not be presented as one.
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
sito_stats_retention_hours_total{result="processed"|"skipped"|"dirty"}
sito_stats_retention_skipped_hours_total{reason="row_free"}
sito_stats_retention_dirty_hours
sito_stats_retention_reopened_hours_total
sito_stats_retention_markers_cleaned_total
sito_stats_retention_skip_errors_total{reason="table_missing"|"schema_unknown"|"probe_failed"}
sito_stats_retention_duration_seconds{phase="discover"|"aggregate"|"delete"|"vacuum"}
sito_stats_retention_rows_deleted_total
sito_stats_retention_watermark_lag_seconds
```

- `sito_stats_retention_dirty_hours` is a gauge of the current table count; a
  steadily growing value means late writes are outrunning retention.
- `sito_stats_retention_reopened_hours_total` counts hours processed because of
  a dirty marker. It is the audit signal that the skip is not hiding late rows.
- `sito_stats_retention_markers_cleaned_total` counts markers removed by the
  explicit no-row cleanup; a growing value after a backfill is normal.
- `sito_stats_retention_skipped_hours_total{reason="row_free"}` should be near
  zero in normal operation because discovery starts from rows. A large value is
  a clue that a concurrent clear is racing the sweep, not a performance win.
- `sito_stats_retention_skip_errors_total` must be zero in normal operation; a
  non-zero value means the sweep fell back to the full path.
- `sito_stats_retention_watermark_lag_seconds` is `now - watermark.last_ts`. It
  is diagnostic only; it is not a skip input and does not suppress a row probe.
- Audit/log events: `stats.retention.hour_reopened` (hour start only, no client
  data), `stats.retention.skip_unavailable` (reason), and the existing sweep
  summary (hours, rows, chunks, duration, vacuum).
- No metric label contains a client IP, name, domain, qtype or upstream.

## Tests

The implementation task must add:

- **Schema/upgrade:** opening a 1.9 fixture creates `stats_dirty_hours` without
  changing the existing schema version; opening an **existing v2 database whose
  schema version already equals `SCHEMA_VERSION`** also creates the table on
  open (the regression test for the migration early return); a second open is
  idempotent; the 1.9 and v2 schemas remain readable; an old-binary-shaped read
  ignores the extra table.
- **Writer:** a current-hour insert does not mark; a closed-hour insert marks
  in the same transaction; two late rows in one hour produce one marker with a
  stable `first_seen` and a later `last_seen`; a batch with two closed hours
  produces two markers; a rolled-back batch leaves no marker; a marker write
  failure rolls back the detailed insert (or is retried) rather than creating an
  unmarked late row.
- **No enumeration change:** flag-on retention still uses the current `MIN(ts)`
  discovery; empty and rollup-only hours are not newly scanned; adding the flag
  does not change the candidate set; a sparse fixture is used only to assert
  correctness, not speed.
- **Skip guard:** skip a row-free candidate (for example after a concurrent
  clear) when it is not dirty; do not skip an open hour; do not skip an hour
  with detailed rows; do not skip a dirty hour; do not skip when the table is
  missing or has an unknown shape. The watermark is not read, so there is no
  "watermark unreadable" skip test.
- **Stale watermark:** a deliberately too-high `last_ts`/`last_id` plus a
  backdated detailed row still processes the hour (the existing
  `test_retention_aggregates_backdated_rows_after_watermark` and
  `test_keep_aggregates_clear_reaggregates_backdated_rows_once` must keep
  passing, and a new skip-enabled variant must assert the row is not skipped).
- **Reopen/replace:** a late row after aggregation reopens the hour; the rollup
  is replaced with exact totals; a second late row adds once; repeated sweep
  does not double count; a forced failure/retry between merge and commit leaves
  no double count; top-N is preserved across the merge.
- **Clear:** `keep_aggregates` uses `MIN(ts)` and does not skip empty hours; a
  dirty marker is aggregated and cleared; the mid-run deleted-rollup case still
  does not resurrect the rollup; a full clear followed by a late row creates a
  new rollup from that row.
- **Marker cleanup:** the explicit cleanup deletes a no-row marker with the flag
  both on and off; it does not delete a marker whose hour still has detailed
  rows; it is bounded/repeated; a late row after cleanup re-marks the hour.
- **Concurrency:** an insert during the skip decision is not lost; an insert
  during the sweep is either merged or left for the next sweep, never deleted
  unaggregated; the retention/clear maintenance lock is still respected.
- **Dense 1M no-regression:** the existing 1M/90-day fixture runs with the flag
  on and off and asserts exact totals, no skipped row-bearing hour, bounded RSS
  and no material slowdown. The skip count is zero; this is not a benefit test.
- **Flag:** off is behavior-identical to the current sweep (including `MIN(ts)`
  discovery); on is hot-applied for the next sweep; off after on returns to the
  full path without migration.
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

### Alternative 3: Enumerate every closed hour in the expired window

- **Pros:** Reaches empty and rollup-only hours; could skip them cheaply in
  principle.
- **Cons:** The current loop already avoids row-free hours, so added probes are
  new work with no measured benefit. A range must be bounded by the expired
  backlog (oldest expired hour to the cutoff), not `cutoff..now`; getting that
  wrong skips or scans the wrong interval. The 1M dense fixture has rows in every
  hour and cannot benefit at all.
- **Why rejected for 2.0.0:** No benchmark shows the old path pays for empty
  hours. This is a correctness/cleanup ADR, not a performance feature. A future
  proposal needs its own ADR, a correctly bounded range and sparse-fixture
  measurements.

### Alternative 4: Per-hour watermark only, without a dirty table

- **Pros:** One row per hour, no separate marker table.
- **Cons:** A per-hour high-water mark still cannot distinguish "this hour is
  fully aggregated and empty" from "a late row arrived after aggregation and
  needs a rebuild" without scanning the hour. Adding a per-hour high-water also
  changes the existing watermark shape and write path for every chunk.
- **Why rejected:** The dirty table records only the exceptional reopen event;
  the common path stays a single indexed existence probe.

### Alternative 5: Keep the current full sweep (status quo)

- **Pros:** Already correct and tested; no new table, writer rule or flag.
- **Cons:** Late/backdated rows have no durable reopen marker, so the rollout
  cannot prove the reopen path; there is no safe guard if a row-free candidate
  reaches retention.
- **Why not chosen as the permanent design:** The dirty/reopen state is useful
  independent of any speed claim. The flag remains off by default, so the
  behavioral risk is bounded.

### Alternative 6: Recompute every hour from detailed rows on every sweep

- **Pros:** No watermark, no dirty table, always exact.
- **Cons:** That is the current cost; it cannot skip empty or already-aggregated
  hours, and the detailed rows are deleted after aggregation, so a recompute
  from scratch is impossible for old hours anyway.
- **Why rejected:** It does not solve the problem and is not a different design.

## Consequences

### Positive

- Late/backdated rows have a durable reopen marker and are aggregated exactly
  once; the rollup is replaced, not blindly incremented.
- The table is created on 1.9, existing v2 and fresh databases; no schema
  version bump and no in-place migration command.
- The marker cleanup query removes stale no-row markers even when the flag is
  off, so disabling the feature does not leak rows.
- The skip guard is fail-closed: missing table, failed probe or unknown schema
  falls back to the full sweep. The watermark is not used as a skip input, so a
  stale or too-high watermark cannot hide a row.
- `keep_aggregates` and the deleted-rollup exception are preserved and tested.

### Negative

- **No performance benefit is claimed or expected.** The current loop already
  avoids empty hours; the guard can only fire when rows disappear after
  discovery. Dense 1M aggregation is unchanged. Do not cite this ADR as a
  speedup.
- One more table and one write-path rule. A late row costs one upsert; a busy
  backfill marks many hours dirty and disables the guard for them, which is the
  correct conservative behavior.
- The flag is another configuration key and another state combination to test,
  with little operational value while it stays off.
- A dirty marker can be left behind if a process crashes between the detailed
  insert and cleanup; it is harmless (it forces a reprocess) and is cleaned on
  the next explicit cleanup or sweep.

### Neutral / operational

- `stats_dirty_hours` is not PII and is not included in rollups or backups as
  query data; it is operational state in `stats.db`.
- The table is bounded by the number of dirty hours, not by rows.
- Monitoring should alert on a growing dirty-hour gauge, a non-zero skip-error
  counter and any `stats.retention.hour_reopened` burst after a backfill.
- The feature retains the `stats.watermark_skip` name for compatibility, but
  the safe guard is dirty/no-rows based; `stats_watermark` remains diagnostic
  and is never used to skip a row.

## References

- [ADR-0003: Log Store — SQLite with WAL](0003-log-store-sqlite-wal.md)
- [2.0 migration §10.1 — Backend/stats residual (B7)](../2.0-migration.md#101-backendstats-residual-b7)
- [Configuration reference §12 `[stats]`](../configuration-reference.md#12-stats--metrics-and-query-logging)
- [Release notes 2.0.0 rc.2 — `stats_watermark` is diagnostic](../release-notes-2.0.0-rc.2.md)
- [`crates/sito-stats/src/db/retention.rs`](../../crates/sito-stats/src/db/retention.rs)
