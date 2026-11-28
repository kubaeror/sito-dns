# ADR-0013: Sparse-Hour Retention Skip with Dirty/Reopen Hours

* **Status:** Accepted for 2.0.0, flag-gated (`stats.watermark_skip = false`);
  design, not yet implemented
* **Date:** 2026-11-28
* **Updated:** 2026-11-28 after design review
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
detailed rows, so there is no hour that a safe "already aggregated / nothing to
do" predicate can skip. This ADR does **not** claim a speedup on that dense
fixture. Dense aggregation cost is linear in rows and can only be addressed by
capacity, chunking, a shorter detailed retention or a different rollup design.

The opportunity is **sparse/idle-hour backlog**, which the dense fixture does
not model:

- a homelab or small office resolves heavily for a few hours a day and not at
  all overnight, on weekends or during holidays;
- a restored or long-stopped instance has a startup catch-up with long idle
  gaps between active periods;
- old hours may have a durable `stats_hourly` rollup and no detailed rows left,
  or may be completely empty.

At 90 days that is still 2,160 hour buckets, but most of them contain no
detailed rows. The current sweep cannot skip them.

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

### Why the obvious discovery is not enough

The current retention loop discovers the next hour to process with
`SELECT MIN(ts) FROM query_log` (or an equivalent oldest-row query). Every
candidate produced that way has at least one detailed row. A predicate that
requires "no detailed rows" is therefore always false for every candidate, and
empty/rollup-only hours are never visited at all. The skip would be
unreachable even though the table and writer marking exist.

The feature therefore has two parts, not one:

1. a safe per-hour skip predicate; and
2. an enumeration change that makes empty and rollup-only closed hours
   candidates in the first place.

## Problem

The retention loop needs to answer, cheaply and safely:

> May this closed, expired hour be skipped without aggregating or deleting
> anything?

Today the only safe answer is "no": the sweep starts from the oldest row and
must inspect every hour that has rows. It cannot reach an hour with no rows,
and it cannot distinguish "already aggregated, nothing left" from "not visited
yet" without a scan. The design therefore needs:

1. an enumeration of closed hours in the expired retention window, including
   hours with no detailed rows;
2. a durable record that a late/backdated row **reopened** an hour after it was
   aggregated;
3. a skip predicate that never skips an hour containing an unaggregated row;
4. a reopen path that re-aggregates and **replaces** the hour rollup without
   double counting on a crash, retry or repeated sweep;
5. preservation of the explicit `--keep-aggregates` clear, including its
   deleted-rollup exception;
6. no stats schema-version break, so a 1.9 database remains readable and a
   downgrade does not need a migration.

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
   been aggregated, which only disables the skip for that hour.
3. **When the skip is enabled, retention enumerates closed candidate hours
   explicitly.** Instead of `MIN(ts)` on `query_log`, it walks every closed hour
   in the expired retention window (from the retention cutoff hour up to, but
   not including, the current hour), plus any dirty hour outside that range.
   At the default 90-day retention this is 2,160 bounded hour checks; each check
   is an indexed `LIMIT 1` probe, not a row scan. Dirty hours are processed
   first. When the flag is off, discovery and behavior remain the current
   `MIN(ts)` sweep byte-for-byte.
4. **Retention skips a closed hour only when it is not dirty and has no
   detailed rows.** If either condition is unknown, do not skip. A rollup-only
   hour is skipped and its rollup is kept; a completely empty hour is skipped
   because there is nothing to aggregate or keep. The `stats_watermark` is
   **not** part of this predicate; it remains a diagnostic.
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
7. **Preserve `keep_aggregates` and the deleted-rollup exception.** The explicit
   `--keep-aggregates` clear may use the same skip only for an hour that has no
   detailed rows (rollup-only or empty); it always processes an hour that still
   has detailed rows, and it continues to clear dirty markers for hours it
   aggregates. Its documented exception is unchanged: if a rollup existed when
   the clear reached the hour but rollup retention deleted it mid-run, the clear
   deletes the detailed rows without resurrecting that rollup.
8. **Gate the skip with `stats.watermark_skip`, default `false`.** The table and
   writer marking are additive and always present; the flag controls whether
   retention uses the hour-range enumeration and skip predicate. With the flag
   off, behavior is the current full sweep. Do not flip the default until the
   **sparse** fixture evidence in this ADR is green.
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

## Hour enumeration

With `stats.watermark_skip = true`, the sweep does not use
`SELECT MIN(ts) FROM query_log` as its only iterator. It builds an ordered set
of closed hour starts:

```text
cutoff_hour = floor((now - retention_days * 86_400_000) / 3_600_000) * 3_600_000
current_hour = floor(now / 3_600_000) * 3_600_000

candidates = { cutoff_hour, cutoff_hour + 1h, ..., current_hour - 1h }
           ∪ { hour_ts in stats_dirty_hours }          -- process dirty first
```

- **Why a bounded range.** It is the only enumeration that reaches an hour with
  no detailed rows and no rollup, which is the common idle-hour case. The range
  is bounded by the configured detailed retention (90 days = 2,160 hours by
  default). Each hour costs at most one indexed `LIMIT 1` existence probe plus
  one dirty-marker probe; it does not read row content. The boundary hour is
  still processed with the existing per-row cutoff deletion; the range is a
  discovery aid, not permission to delete a non-expired row.
- **Dirty markers outside the range.** A dirty marker older than the cutoff can
  exist after a long outage or a backdated restore. It is added to the
  candidate set and processed first, so its late rows are aggregated and then
  deleted rather than left behind. Only closed dirty hours are added; an
  open-hour marker is malformed and is ignored with a warning until the hour
  closes, so it cannot cause a live hour to be aggregated early.
- **Rollup-only hours.** A `stats_hourly` row without detailed rows is still
  found by the range and skipped, keeping the aggregate. No separate
  `stats_hourly` enumeration is required, but the implementation may use
  `stats_hourly` to order or prioritize hours without changing the set.
- **No duplicate work.** Candidates are deduplicated and ordered ascending;
  dirty hours are moved to the front. An hour is visited once per sweep.
- **Flag off.** Discovery remains the current `MIN(ts)` loop. The flag is a
  behavior switch, not only a predicate switch.

## Skip predicate

For each candidate closed hour, before opening a write transaction:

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
- **Open hours are never skipped.** The candidate set already ends at
  `current_hour - 1h`, and the predicate rechecks `closed`.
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

### Dense vs sparse behavior

- **Dense hour:** has detailed rows → `has_rows = true` → never skipped. The
  1M dense fixture has rows in every hour, so the skip count is zero. The dense
  benchmark is a no-regression test, not a skip-benefit test.
- **Rollup-only hour:** no detailed rows, rollup exists → skipped; the rollup is
  kept. This is the common result after a previous retention pass.
- **Empty hour:** no detailed rows, no rollup → skipped; there is nothing to do.
- **Dirty hour:** processed regardless of the other checks.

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

- It processes every remaining detailed row in the requested range; it may use
  the skip only for an hour that has no detailed rows (rollup-only or empty).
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
# With true, retention enumerates closed hours in the expired window and skips
# an hour only when it is not dirty and has no detailed rows. Dense hours are
# still processed. Default false in 2.0.0.
watermark_skip = false
```

| Key | Type | Default | Meaning |
|---|---|---|---|
| `stats.watermark_skip` | boolean | `false` | When `true`, retention uses the hour-range enumeration and skips a closed hour only when it is not dirty and has no detailed rows. When `false`, retention runs the current full sweep and discovery; `stats_dirty_hours` is still written but not consulted. |

- **Default false.** The flag is a kill switch and an evidence gate, not a
  permanent compatibility default. 2.0.0 ships the table, writer marking and
  skip code, but does not enable the skip in normal deployments. The typed
  `stats.watermark_skip` field already exists in the 2.0 config foundation; this
  ADR binds its runtime semantics.
- **Enabling is hot-applied** for the next retention sweep. The table already
  contains markers from closed-hour inserts, so no backfill or bootstrap sweep
  is required. A sweep that starts with the flag off completes with the old
  path; the next sweep uses the new enumeration and predicate.
- **Disabling is immediate** for the next sweep. Existing markers and rollups
  remain; the full sweep ignores them. No data migration is needed.
- **Evidence gate before changing the default:** use a **sparse 90-day fixture**
  (2,160 hours, most empty or rollup-only, a bounded number with rows) and at
  least 1,000 backdated rows inserted into already-aggregated hours. Assert:
  - exact rollup totals (no lost or doubled rows);
  - the backdated rows are aggregated exactly once;
  - no hour with remaining detailed rows is skipped;
  - empty and rollup-only hours are actually visited and skipped (a test that
    would pass with the old `MIN(ts)` discovery is not sufficient);
  - normal retention and `keep_aggregates` clear show a meaningful wall-time
    improvement on the sparse fixture, recorded in
    [`docs/2.0-migration.md`](../2.0-migration.md#101-backendstats-residual-b7)
    as observations, not SLA bounds;
  - the process peak RSS stays bounded by one hour of distinct values.
- **Dense 1M is a no-regression test, not the benefit gate.** Run the existing
  1M/90-day fixture with the flag on and assert exact totals, no skipped
  row-bearing hour, bounded RSS and no material slowdown. Do not require a
  speedup: all 2,160 hours have rows, so the safe predicate cannot skip any.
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
sito_stats_retention_skipped_hours_total{reason="empty"|"rollup_only"}
sito_stats_retention_hours_considered_total
sito_stats_retention_dirty_hours
sito_stats_retention_reopened_hours_total
sito_stats_retention_skip_errors_total{reason="table_missing"|"schema_unknown"|"probe_failed"}
sito_stats_retention_duration_seconds{phase="discover"|"aggregate"|"delete"|"vacuum"}
sito_stats_retention_rows_deleted_total
sito_stats_retention_watermark_lag_seconds
```

- `sito_stats_retention_hours_considered_total` is the size of the enumerated
  candidate set; on a 90-day window it is about 2,160, not the row count.
- `sito_stats_retention_dirty_hours` is a gauge of the current table count; a
  steadily growing value means late writes are outrunning retention.
- `sito_stats_retention_reopened_hours_total` counts hours processed because of
  a dirty marker. It is the audit signal that the skip is not hiding late rows.
- `sito_stats_retention_skipped_hours_total{reason}` separates "empty" from
  "rollup-only"; both are safe, but they answer different operational questions.
- `sito_stats_retention_skip_errors_total` must be zero in normal operation; a
  non-zero value means the sweep fell back to the full path.
- `sito_stats_retention_watermark_lag_seconds` is `now - watermark.last_ts`. It
  is diagnostic only; it is not a skip input and does not suppress a row probe.
- Audit/log events: `stats.retention.hour_reopened` (hour start only, no client
  data), `stats.retention.skip_unavailable` (reason), and the existing sweep
  summary (hours considered, hours skipped, rows, chunks, duration, vacuum).
- No metric label contains a client IP, name, domain, qtype or upstream.

## Tests

The implementation task must add:

- **Schema/upgrade:** opening a 1.9 fixture creates `stats_dirty_hours` without
  changing the existing schema version; opening an **existing v2 database whose
  schema version already equals `SCHEMA_VERSION`** also creates the table on
  open (this is the regression test for the migration early return); a second
  open is idempotent; the 1.9 and v2 schemas remain readable; an
  old-binary-shaped read ignores the extra table.
- **Writer:** a current-hour insert does not mark; a closed-hour insert marks
  in the same transaction; two late rows in one hour produce one marker with a
  stable `first_seen` and a later `last_seen`; a batch with two closed hours
  produces two markers; a rolled-back batch leaves no marker; a marker write
  failure rolls back the detailed insert (or is retried) rather than creating an
  unmarked late row.
- **Enumeration:** with the flag on, a sparse fixture containing empty and
  rollup-only closed hours visits them and skips them; a test using only
  `MIN(ts)` discovery would not reach them and must fail; dirty hours outside
  the cutoff are included and processed first; the candidate set is bounded by
  the retention window and deduplicated.
- **Skip predicate:** skip a clean closed hour with a rollup and no detailed
  rows; skip an empty hour; do not skip an open hour; do not skip an hour with
  detailed rows; do not skip a dirty hour; do not skip when the table is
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
- **Clear:** `keep_aggregates` with a dirty marker aggregates and clears the
  marker; the mid-run deleted-rollup case still does not resurrect the rollup;
  a full clear followed by a late row creates a new rollup from that row.
- **Concurrency:** an insert during the skip decision is not lost; an insert
  during the sweep is either merged or left for the next sweep, never deleted
  unaggregated; the retention/clear maintenance lock is still respected.
- **Sparse scale:** the sparse 90-day fixture runs with the flag on and off and
  demonstrates a meaningful improvement in both normal retention and
  `keep_aggregates` clear, with exact totals and bounded RSS.
- **Dense 1M no-regression:** the existing 1M/90-day fixture runs with the flag
  on and off and asserts exact totals, no skipped row-bearing hour, bounded RSS
  and no material slowdown. It is not a benefit test; the skip count is zero.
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

### Alternative 3: Keep `MIN(ts)` discovery and only add the predicate

- **Pros:** Smallest code change.
- **Cons:** Unreachable optimization. `MIN(ts)` only returns hours with rows;
  `!has_rows` is always false; empty and rollup-only hours are never candidates.
  The sparse benefit gate cannot pass.
- **Why rejected:** The enumeration change is required for the feature to do
  anything. It is specified separately from the predicate so it can be tested
  independently.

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
- **Cons:** Every sweep pays the per-hour cost; startup catch-up repeats it;
  empty hours are never skipped because discovery starts from rows.
- **Why not chosen as the permanent design:** The safe skip is additive and can
  be introduced without changing rollup semantics. The status quo remains the
  default until the flag is enabled by sparse-fixture evidence, so this is a
  deliberate migration path rather than a rejection.

### Alternative 6: Recompute every hour from detailed rows on every sweep

- **Pros:** No watermark, no dirty table, always exact.
- **Cons:** That is the current cost; it cannot skip empty or already-aggregated
  hours, and the detailed rows are deleted after aggregation, so a recompute
  from scratch is impossible for old hours anyway.
- **Why rejected:** It does not solve the problem and is not a different design.

## Consequences

### Positive

- Sparse/idle-hour backlogs and startup catch-up can skip empty and
  rollup-only closed hours once the flag is enabled. Long idle periods are the
  target; dense active hours are not.
- Backdated rows have a durable reopen path and are aggregated exactly once;
  the rollup is replaced, not blindly incremented.
- The table is created on 1.9, existing v2 and fresh databases; no schema
  version bump and no in-place migration command.
- The skip is fail-closed: missing table, failed probe or unknown schema falls
  back to the full sweep. The watermark is not used as a skip input, so a stale
  or too-high watermark cannot hide a row.
- `keep_aggregates` and the deleted-rollup exception are preserved and tested.

### Negative

- Dense 1M aggregation is not improved. Every hour has rows, the skip count is
  zero, and the 35–53 s class of sweep remains a capacity/chunking/retention
  decision. This ADR must not be cited as a dense-1M speedup.
- The enabled path enumerates up to one bucket per hour in the retention window
  (2,160 at 90 days). That is cheap compared with scanning rows but is a new
  fixed cost; a very large detailed retention grows it linearly and is a reason
  to keep the flag off by default.
- One more table and one write-path rule. A late row costs one upsert; a busy
  backfill marks many hours dirty and disables the skip for them, which is the
  correct conservative behavior.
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
- The feature retains the `stats.watermark_skip` name for compatibility, but
  the safe predicate is dirty/no-rows based; `stats_watermark` remains
  diagnostic and is never used to skip a row.

## References

- [ADR-0003: Log Store — SQLite with WAL](0003-log-store-sqlite-wal.md)
- [2.0 migration §10.1 — Backend/stats residual (B7)](../2.0-migration.md#101-backendstats-residual-b7)
- [Configuration reference §12 `[stats]`](../configuration-reference.md#12-stats--metrics-and-query-logging)
- [Release notes 2.0.0 rc.2 — `stats_watermark` is diagnostic](../release-notes-2.0.0-rc.2.md)
- [`crates/sito-stats/src/db/retention.rs`](../../crates/sito-stats/src/db/retention.rs)
